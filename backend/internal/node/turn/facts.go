// G4-10: turn.Facts answered from the conversation log. Every node judges a turn
// request from the same entries, so the answers come from the log and from three
// small injected authority views: whether the signing session ended, whether the
// signing credential was revoked, and whether the requester is still entitled.
// This file reads no clock, waits for nothing and decrypts nothing: a reader that
// holds sealed entries opens them before handing them over.
package turn

import (
	"errors"
	"fmt"

	"skeinworks/shim/internal/node/convlog"
)

// LogEntry is one entry of a conversation as LogFacts reads it. Seq is the
// conversation position the entry was posted at. Author is the session principal
// the entry was made by; when the reader cannot say, SignerID is used if the
// envelope signer is a session signer.
type LogEntry struct {
	Seq          uint64
	Kind         string
	Conversation string
	SignerKind   string
	SignerID     string
	Author       string
	Body         []byte
}

// TurnLog is the read interface LogFacts needs: the entries of a conversation, in
// log order. An empty conversation asks for every conversation the reader holds,
// which is what the per-key consumed rule needs.
type TurnLog interface {
	Entries(conversation string) ([]LogEntry, error)
}

// TurnLogFunc adapts a function to TurnLog.
type TurnLogFunc func(conversation string) ([]LogEntry, error)

// Entries looks the entries up through fn.
func (f TurnLogFunc) Entries(conversation string) ([]LogEntry, error) { return f(conversation) }

// Refusals this file adds. Each has its own negative test.
var (
	// ErrNoTurnLog reports LogFacts asked for entries with no log to read.
	ErrNoTurnLog = errors.New("turn: no conversation log")
	// ErrTurnRead reports a conversation log that could not be read.
	ErrTurnRead = errors.New("turn: conversation log could not be read")
)

// LogFacts answers Facts from a conversation log and three injected authority
// views. It is safe to read from several goroutines as long as the log and the
// views are.
type LogFacts struct {
	log               TurnLog
	sessionEnded      func(sessionID string) bool
	credentialRevoked func(id string) bool
	entitled          func(requester, conversation string) bool
}

var _ Facts = (*LogFacts)(nil)

// NewLogFacts builds LogFacts over a conversation log and three injected
// authority views. A nil view means nothing is known about it: the session and
// the credential are then treated as not ended and not revoked, and the
// requester as not entitled, so a caller with no view does not dispatch.
func NewLogFacts(log TurnLog, sessionEnded func(sessionID string) bool, credentialRevoked func(id string) bool, entitled func(requester, conversation string) bool) *LogFacts {
	return &LogFacts{
		log:               log,
		sessionEnded:      sessionEnded,
		credentialRevoked: credentialRevoked,
		entitled:          entitled,
	}
}

// Consumed reports whether any turn.consumed entry in the log carries the key.
// The marker is per key, not per request entry.
func (f *LogFacts) Consumed(idempotencyKey string) bool {
	if idempotencyKey == "" {
		return false
	}
	entries, err := f.entries("")
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.Kind != convlog.KindTurnConsumed {
			continue
		}
		body, err := convlog.DecodeTurnConsumed(e.Body)
		if err != nil {
			continue
		}
		if body.IdempotencyKey == idempotencyKey {
			return true
		}
	}
	return false
}

// PostedAfter reports whether the requester posted any later turn request in the
// conversation at a position above seq, including from another session of the
// same person.
func (f *LogFacts) PostedAfter(conversation, requester string, seq uint64) bool {
	if requester == "" {
		return false
	}
	entries, err := f.entries(conversation)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.Kind != convlog.KindTurnRequest || e.Seq <= seq {
			continue
		}
		if entryAuthor(e) == requester {
			return true
		}
	}
	return false
}

// CurrentLease returns the highest lease token seen in the log for the
// conversation.
func (f *LogFacts) CurrentLease(conversation string) uint64 {
	entries, err := f.entries(conversation)
	if err != nil {
		return 0
	}
	var highest uint64
	for _, e := range entries {
		if e.Kind != convlog.KindTurnRequest {
			continue
		}
		body, err := convlog.DecodeTurnRequest(e.Body)
		if err != nil {
			continue
		}
		if body.LeaseToken > highest {
			highest = body.LeaseToken
		}
	}
	return highest
}

// SessionEnded reports whether the signing session was revoked or cut, through
// the injected authority view. It never reads a clock.
func (f *LogFacts) SessionEnded(sessionID string) bool {
	if f == nil || f.sessionEnded == nil || sessionID == "" {
		return false
	}
	return f.sessionEnded(sessionID)
}

// CredentialRevoked reports whether the signing credential was revoked, through
// the injected authority view.
func (f *LogFacts) CredentialRevoked(id string) bool {
	if f == nil || f.credentialRevoked == nil || id == "" {
		return false
	}
	return f.credentialRevoked(id)
}

// Entitled reports whether the requester is still entitled to the conversation
// at the dispatching node's head, through the injected authority view. With no
// view nothing is known, so the answer is no and the caller does not dispatch.
func (f *LogFacts) Entitled(requester, conversation string) bool {
	if f == nil || f.entitled == nil || requester == "" || conversation == "" {
		return false
	}
	return f.entitled(requester, conversation)
}

func (f *LogFacts) entries(conversation string) ([]LogEntry, error) {
	if f == nil || f.log == nil {
		return nil, ErrNoTurnLog
	}
	entries, err := f.log.Entries(conversation)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTurnRead, err)
	}
	return entries, nil
}

func entryAuthor(e LogEntry) string {
	if e.Author != "" {
		return e.Author
	}
	if e.SignerKind == convlog.SignerSession {
		return e.SignerID
	}
	return ""
}
