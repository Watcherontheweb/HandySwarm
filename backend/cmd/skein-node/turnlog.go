// G4-22: the conversation-log reader the turn Facts run on, and the appender that
// gives it something to read.
//
// nodeTurnLog answers turn.TurnLog over the node's conversation log: Entries in
// log order, an empty conversation asking for every conversation the log holds.
// It maps a log record to turn.LogEntry and never reads plaintext content: a
// content entry carries no body, and only a turn.request or turn.consumed body is
// handed on, because those are the only bodies turn.LogFacts decodes (CONTRACT 6,
// 11).
//
// G4-10 built the turn.request and turn.consumed entry kinds and the encoder that
// seals their bodies, but nothing in the running node ever appended one: the turn
// service of G4-16 fills a request, runs it and releases what it holds, and never
// touches a conversation log. So Consumed, PostedAfter and CurrentLease had nothing
// to read and kept the conservative defaults of turn.LogFacts. This slice adds the
// write side through an injected appender: a turn.request entry when a turn is
// accepted and a turn.consumed entry when the turn ends, so the reader has
// something to read and the replay and stale-lease fences are real in a running
// node.
//
// FLAG (D121): the node process holds no per-conversation convlog.Log yet (serve.go opens the authority log and
// the projection only), so the turn entries live in the in-process log below. It starts empty with the process,
// like the lease table it is read beside, so replay and stale-lease fences hold within one run of the node; they
// are not durable across a restart until the node holds real conversation logs. The reader and the appender go
// through turnLogBackend, so that swap is one constructor call.
//
// No timer, no sleep and no clock read lives in this file (CONTRACT R5): a log
// position is a sequence number the log assigns, never a wall-clock reading. No
// error string carries a prompt, a token or any plaintext (CONTRACT 6).
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"skeinworks/shim/internal/node/convlog"
	"skeinworks/shim/internal/node/turn"
)

// turnLogBackend is the node's conversation log as the turn reader and the turn
// appender see it. TurnEntries returns the log's entries in log order; an empty
// conversation asks for every conversation the log holds. AppendTurnRequest and
// AppendTurnConsumed append the two turn entry kinds and assign the log position.
// A backend never decrypts a content entry and never returns a body it cannot
// read.
type turnLogBackend interface {
	TurnEntries(conversation string) ([]turn.LogEntry, error)
	AppendTurnRequest(req turn.Request) (uint64, error)
	AppendTurnConsumed(conversation, idempotencyKey string) error
}

// turnLogAppender is the slice of the node's conversation log the turn service
// writes to. NoteTurnRequest runs when a turn is accepted and NoteTurnConsumed
// when the turn ends, so the reader has something to read.
type turnLogAppender interface {
	NoteTurnRequest(req turn.Request) (uint64, error)
	NoteTurnConsumed(conversation, idempotencyKey string) error
}

// turnLogHead is the optional conversation head position the turn service reads
// instead of answering 0 for every request.
type turnLogHead interface {
	Head(conversation string) uint64
}

// nodeTurnLog is the turn.TurnLog adapter over the node's conversation log. It is
// also the appender the turn service injects and, when the backend offers one, the
// head source.
type nodeTurnLog struct {
	back turnLogBackend
}

var (
	_ turn.TurnLog    = (*nodeTurnLog)(nil)
	_ turnLogAppender = (*nodeTurnLog)(nil)
	_ turnLogHead     = (*nodeTurnLog)(nil)
	_ turnLogBackend  = (*convLog)(nil)
	_ turnLogHead     = (*convLog)(nil)
)

// newNodeTurnLog builds the reader over a conversation log. A nil backend leaves
// the conservative defaults of turn.LogFacts: nothing consumed, no later post, no
// lease.
func newNodeTurnLog(back turnLogBackend) *nodeTurnLog { return &nodeTurnLog{back: back} }

// Entries returns the log's entries in log order, mapped to turn.LogEntry. An
// empty conversation asks for every conversation. A backend that cannot be read is
// an error, never an empty answer: the caller refuses rather than permits.
func (l *nodeTurnLog) Entries(conversation string) ([]turn.LogEntry, error) {
	if l == nil || l.back == nil {
		return nil, turn.ErrNoTurnLog
	}
	entries, err := l.back.TurnEntries(conversation)
	if err != nil {
		return nil, fmt.Errorf("skein-node: conversation log: %w", err)
	}
	out := make([]turn.LogEntry, 0, len(entries))
	for _, e := range entries {
		if e.Kind != convlog.KindTurnRequest && e.Kind != convlog.KindTurnConsumed {
			// A content entry, an epoch entry or a fault notice: the reader never
			// looks inside one, so it carries no body at all.
			continue
		}
		out = append(out, turn.LogEntry{
			Seq:          e.Seq,
			Kind:         e.Kind,
			Conversation: e.Conversation,
			SignerKind:   e.SignerKind,
			SignerID:     e.SignerID,
			Author:       e.Author,
			Body:         append([]byte(nil), e.Body...),
		})
	}
	return out, nil
}

// NoteTurnRequest appends the turn.request entry of an accepted turn. The body
// carries the idempotency key and the lease token the turn was admitted with, and
// nothing else: no prompt, no model text (CONTRACT 6).
func (l *nodeTurnLog) NoteTurnRequest(req turn.Request) (uint64, error) {
	if l == nil || l.back == nil {
		return 0, turn.ErrNoTurnLog
	}
	return l.back.AppendTurnRequest(req)
}

// NoteTurnConsumed appends the turn.consumed entry of a turn that ended.
func (l *nodeTurnLog) NoteTurnConsumed(conversation, idempotencyKey string) error {
	if l == nil || l.back == nil {
		return turn.ErrNoTurnLog
	}
	return l.back.AppendTurnConsumed(conversation, idempotencyKey)
}

// Head is the conversation's log position: the highest position any entry of the
// conversation was appended at. A conversation the log has never seen is 0.
func (l *nodeTurnLog) Head(conversation string) uint64 {
	if l == nil || l.back == nil {
		return 0
	}
	if h, ok := l.back.(turnLogHead); ok {
		return h.Head(conversation)
	}
	return 0
}

// convLog is the node's conversation log for turn entries: one append-only list of
// turn entries, in the order they were appended, with the log position assigned on
// append. It is safe to read and write from several goroutines.
//
// FLAG (slice flag 1): see the file comment. This is the log a running node holds
// for turn entries until a slice gives the node a real per-conversation log; the
// reader and the appender both go through turnLogBackend, so the swap is one
// constructor call.
type convLogFile struct {
	Next    uint64          `json:"next"`
	Entries []turn.LogEntry `json:"entries"`
}

type convLog struct {
	mu      sync.Mutex
	path    string
	next    uint64
	entries []turn.LogEntry
}

// newConvLog builds an empty in-memory conversation log.
func newConvLog() *convLog { return &convLog{} }

// openConvLog builds a conversation log persisted atomically at path (0600).
func openConvLog(path string) *convLog {
	c := &convLog{path: path}
	if path == "" {
		return c
	}
	var f convLogFile
	if benchReadJSON(path, &f) {
		c.next = f.Next
		c.entries = f.Entries
	}
	return c
}

func (c *convLog) saveLocked() {
	if c.path == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(c.path), 0o700)
	raw, err := json.Marshal(convLogFile{Next: c.next, Entries: c.entries})
	if err != nil {
		return
	}
	_ = benchWriteAtomic(c.path, append(raw, '\n'))
}

// TurnEntries returns the entries of one conversation, or of every conversation
// when conversation is empty, in log order.
func (c *convLog) TurnEntries(conversation string) ([]turn.LogEntry, error) {
	if c == nil {
		return nil, errors.New("skein-node: no conversation log")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]turn.LogEntry, 0, len(c.entries))
	for _, e := range c.entries {
		if conversation != "" && e.Conversation != conversation {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

// AppendTurnRequest appends a turn.request entry for an accepted turn.
func (c *convLog) AppendTurnRequest(req turn.Request) (uint64, error) {
	if c == nil {
		return 0, errors.New("skein-node: no conversation log")
	}
	if req.Conversation == "" {
		return 0, errors.New("skein-node: turn entry with no conversation")
	}
	body, err := convlog.EncodeTurnRequest(convlog.TurnRequestBody{
		IdempotencyKey: req.IdempotencyKey,
		LeaseToken:     req.LeaseToken,
		SessionID:      req.SessionID,
		CredentialID:   req.CredentialID,
	})
	if err != nil {
		// The body is sealed by the log package; a failure here means the entry is
		// not written. The error carries no key and no plaintext.
		return 0, errors.New("skein-node: turn request entry could not be encoded")
	}
	return c.append(turn.LogEntry{
		Kind:         convlog.KindTurnRequest,
		Conversation: req.Conversation,
		SignerKind:   convlog.SignerSession,
		SignerID:     req.SessionID,
		Author:       req.Requester,
		Body:         body,
	})
}

// AppendTurnConsumed appends a turn.consumed entry for a turn that ended.
func (c *convLog) AppendTurnConsumed(conversation, idempotencyKey string) error {
	if c == nil {
		return errors.New("skein-node: no conversation log")
	}
	if conversation == "" {
		return errors.New("skein-node: turn entry with no conversation")
	}
	id, err := convlog.TurnRequestID(conversation, idempotencyKey)
	if err != nil {
		return errors.New("skein-node: turn consumed entry could not be encoded")
	}
	body, err := convlog.EncodeTurnConsumed(convlog.TurnConsumedBody{RequestHash: id, IdempotencyKey: idempotencyKey})
	if err != nil {
		return errors.New("skein-node: turn consumed entry could not be encoded")
	}
	_, err = c.append(turn.LogEntry{
		Kind:         convlog.KindTurnConsumed,
		Conversation: conversation,
		SignerKind:   convlog.SignerSession,
		Author:       "",
		Body:         body,
	})
	return err
}

// Head is the highest log position of the conversation.
func (c *convLog) Head(conversation string) uint64 {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var highest uint64
	for _, e := range c.entries {
		if conversation != "" && e.Conversation != conversation {
			continue
		}
		if e.Seq > highest {
			highest = e.Seq
		}
	}
	return highest
}

func (c *convLog) append(e turn.LogEntry) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.next++
	e.Seq = c.next
	c.entries = append(c.entries, e)
	c.saveLocked()
	return e.Seq, nil
}
