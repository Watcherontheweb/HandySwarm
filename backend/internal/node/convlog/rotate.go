// Package convlog rotate.go (G3-46) decides which authority events must
// rotate a conversation's epoch keys or re-wrap them for a new content key,
// and which must not. The rules come from plan 4.9 (rotation on membership
// change, credential revocation of a recipient, revocation for cause of any
// session of an entitled person, node-key revocation or unassignment of a
// model host; re-wraps for empty slots when a new generation is published),
// plan 4.6 (re-wraps after peer recovery and after sheet recovery) and
// version 11 step d. Sign-out, session end, idle lock and expiry never
// rotate.
package convlog

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
)

// Authority event kinds this file dispatches on.
const (
	EventChannelRecipientAdd    = "channel_recipient.add"
	EventChannelRecipientRemove = "channel_recipient.remove"
	EventCredentialRevoke       = "credential.revoke"
	EventSessionRevoke          = "session.revoke"
	EventNodeRevoke             = "node.revoke"
	EventAgentHostUnassign      = "agent_host.unassign"
	EventGenerationPublish      = "content_key.generation_publish"
	EventPeerRecovery           = "peer.recover"
	EventSheetRecovery          = "sheet.recover"

	// Events that must never rotate.
	EventSignOut    = "session.sign_out"
	EventSessionEnd = "session.end"
	EventIdleLock   = "session.idle_lock"
	EventExpiry     = "session.expiry"
)

// Rotation reasons.
const (
	ReasonMembership          = "membership"
	ReasonCredentialRevoked   = "credential_revoked"
	ReasonSessionRevoked      = "session_revoked"
	ReasonNodeRevoked         = "node_revoked"
	ReasonModelHostUnassigned = "model_host_unassigned"
	ReasonGenerationPublish   = "generation_publish"
	ReasonPeerRecovery        = "peer_recovery"
	ReasonSheetRecovery       = "sheet_recovery"
)

// Errors.
var (
	ErrNoPrincipal         = errors.New("convlog: a re-wrap names a principal")
	ErrUnknownConversation = errors.New("convlog: unknown conversation")
	ErrNoEpochKey          = errors.New("convlog: node holds no live epoch key for the conversation")
	ErrNotRecoverable      = errors.New("convlog: a conversation only the target reads cannot be recovered by a peer")
	ErrDuplicateEpoch      = errors.New("convlog: epoch already exists")
)

// AuthorityEvent is one authority event the rotation triggers consider.
type AuthorityEvent struct {
	Kind         string
	Conversation string
	Recipient    string // principal the event is about, when it names one
	Node         string
	Generation   uint32
}

// Trigger is one conversation that must rotate, and why.
type Trigger struct {
	Conversation string
	Reason       string
}

// Triggers returns the (conversation, reason) pairs for every event that must
// rotate. Membership changes, credential revocation of a recipient, session
// revocation for cause (dispatch only; G3-44 performs it), node revocation and
// agent host unassignment rotate. Sign-out, session end, idle lock and expiry
// never rotate, and neither does an unknown kind.
func Triggers(events []AuthorityEvent) []Trigger {
	out := []Trigger{}
	for _, e := range events {
		switch e.Kind {
		case EventChannelRecipientAdd, EventChannelRecipientRemove:
			out = append(out, Trigger{Conversation: e.Conversation, Reason: ReasonMembership})
		case EventCredentialRevoke:
			if e.Recipient == "" {
				continue
			}
			out = append(out, Trigger{Conversation: e.Conversation, Reason: ReasonCredentialRevoked})
		case EventSessionRevoke:
			// Dispatch only: the revocation for cause is G3-44's work.
			out = append(out, Trigger{Conversation: e.Conversation, Reason: ReasonSessionRevoked})
		case EventNodeRevoke:
			out = append(out, Trigger{Conversation: e.Conversation, Reason: ReasonNodeRevoked})
		case EventAgentHostUnassign:
			out = append(out, Trigger{Conversation: e.Conversation, Reason: ReasonModelHostUnassigned})
		}
	}
	return out
}

// RewrapEntry is one appended re-wrap: epoch e of conversation c was wrapped
// for principal p (empty p means the whole epoch) under content key generation
// g, by node n.
type RewrapEntry struct {
	Conversation string `json:"conversation"`
	Epoch        uint64 `json:"epoch"`
	Principal    string `json:"principal,omitempty"`
	Reason       string `json:"reason"`
	Generation   uint32 `json:"generation"`
	Node         string `json:"node"`
}

func (e RewrapEntry) line() string {
	return fmt.Sprintf("%s\x00%d\x00%s\x00%s\x00%d\x00%s", e.Conversation, e.Epoch, e.Principal, e.Reason, e.Generation, e.Node)
}

type epochState struct {
	epoch  uint64
	holder string
	live   bool
	filled map[string]bool
}

type ring struct {
	conversation string
	shared       bool
	recipients   []string
	epochs       []epochState
}

// RewrapStore is the per-node record of conversation epochs, their key slots
// and the re-wraps this node has appended. It is pure state: no clock, no
// storage, no network.
type RewrapStore struct {
	mu      sync.Mutex
	rings   map[string]*ring
	entries []RewrapEntry
}

// NewRewrapStore returns an empty store.
func NewRewrapStore() *RewrapStore {
	return &RewrapStore{rings: map[string]*ring{}}
}

// OpenConversation records a conversation. shared marks it as readable by more
// than its target, which is what makes it peer-recoverable.
func (s *RewrapStore) OpenConversation(conversation string, shared bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.rings[conversation]; ok {
		return
	}
	s.rings[conversation] = &ring{conversation: conversation, shared: shared}
}

// AddRecipient adds a principal entitled to the conversation.
func (s *RewrapStore) AddRecipient(conversation, principal string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.rings[conversation]
	if !ok {
		return
	}
	for _, rec := range r.recipients {
		if rec == principal {
			return
		}
	}
	r.recipients = append(r.recipients, principal)
}

// AddEpoch records epoch e of the conversation. holder is the node that holds
// the epoch key; filled lists the recipients whose slot is already wrapped;
// live marks the epoch as still in use.
func (s *RewrapStore) AddEpoch(conversation string, epoch uint64, holder string, filled []string, live bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.rings[conversation]
	if !ok {
		return ErrUnknownConversation
	}
	for _, e := range r.epochs {
		if e.epoch == epoch {
			return ErrDuplicateEpoch
		}
	}
	st := epochState{epoch: epoch, holder: holder, live: live, filled: map[string]bool{}}
	for _, rec := range filled {
		st.filled[rec] = true
	}
	r.epochs = append(r.epochs, st)
	return nil
}

// SetEpochLive marks or unmarks an epoch as live.
func (s *RewrapStore) SetEpochLive(conversation string, epoch uint64, live bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.rings[conversation]
	if !ok {
		return ErrUnknownConversation
	}
	for i := range r.epochs {
		if r.epochs[i].epoch == epoch {
			r.epochs[i].live = live
			return nil
		}
	}
	return ErrUnknownConversation
}

func (s *RewrapStore) ringLocked(conversation string) (*ring, error) {
	r, ok := s.rings[conversation]
	if !ok {
		return nil, ErrUnknownConversation
	}
	return r, nil
}

// Rewrap appends re-wrap entries for every epoch where principal's slot is
// empty, made only by node, which must hold the epoch key. Epochs whose slot
// is already filled are left alone. It is called when a new generation is
// published (version 11 step d).
func (s *RewrapStore) Rewrap(conversation, principal string, generation uint32, node string) ([]RewrapEntry, error) {
	if principal == "" {
		return nil, ErrNoPrincipal
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.ringLocked(conversation)
	if err != nil {
		return nil, err
	}
	out := []RewrapEntry{}
	holds := false
	for i := range r.epochs {
		e := &r.epochs[i]
		if e.holder != node {
			continue
		}
		holds = true
		if e.filled[principal] {
			continue
		}
		e.filled[principal] = true
		out = append(out, RewrapEntry{
			Conversation: conversation,
			Epoch:        e.epoch,
			Principal:    principal,
			Reason:       ReasonGenerationPublish,
			Generation:   generation,
			Node:         node,
		})
	}
	if !holds {
		return nil, ErrNoEpochKey
	}
	s.entries = append(s.entries, out...)
	return out, nil
}

// PeerRecover re-wraps the live epochs of a shared conversation to the new
// content key generation for target, made by node. A conversation only the
// target reads is not recoverable by a peer and is refused.
func (s *RewrapStore) PeerRecover(conversation, target string, generation uint32, node string) ([]RewrapEntry, error) {
	if target == "" {
		return nil, ErrNoPrincipal
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.ringLocked(conversation)
	if err != nil {
		return nil, err
	}
	if !r.shared {
		return nil, ErrNotRecoverable
	}
	out := []RewrapEntry{}
	holds := false
	for i := range r.epochs {
		e := &r.epochs[i]
		if !e.live || e.holder != node {
			continue
		}
		holds = true
		if e.filled[target] {
			continue
		}
		e.filled[target] = true
		out = append(out, RewrapEntry{
			Conversation: conversation,
			Epoch:        e.epoch,
			Principal:    target,
			Reason:       ReasonPeerRecovery,
			Generation:   generation,
			Node:         node,
		})
	}
	if !holds {
		return nil, ErrNoEpochKey
	}
	s.entries = append(s.entries, out...)
	return out, nil
}

// SheetRecover re-wraps every live epoch key node holds to the new content key
// generation after a sheet recovery, so old conversations stay readable.
func (s *RewrapStore) SheetRecover(conversation string, generation uint32, node string) ([]RewrapEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.ringLocked(conversation)
	if err != nil {
		return nil, err
	}
	out := []RewrapEntry{}
	holds := false
	for i := range r.epochs {
		e := &r.epochs[i]
		if !e.live || e.holder != node {
			continue
		}
		holds = true
		for _, rec := range r.recipients {
			e.filled[rec] = true
		}
		out = append(out, RewrapEntry{
			Conversation: conversation,
			Epoch:        e.epoch,
			Reason:       ReasonSheetRecovery,
			Generation:   generation,
			Node:         node,
		})
	}
	if !holds {
		return nil, ErrNoEpochKey
	}
	s.entries = append(s.entries, out...)
	return out, nil
}

// Entries returns the re-wrap entries appended for a conversation, in order.
func (s *RewrapStore) Entries(conversation string) []RewrapEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []RewrapEntry{}
	for _, e := range s.entries {
		if e.Conversation == conversation {
			out = append(out, e)
		}
	}
	return out
}

// CanRead reports whether principal can read a live epoch of the conversation
// at or after the given content key generation.
func (s *RewrapStore) CanRead(conversation, principal string, generation uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.ringLocked(conversation)
	if err != nil {
		return false
	}
	for _, e := range r.epochs {
		if !e.live || !e.filled[principal] {
			continue
		}
		for _, en := range s.entries {
			if en.Conversation == conversation && en.Epoch == e.epoch && en.Generation >= generation {
				return true
			}
		}
	}
	return false
}

// StateHash is SHA-256 over the canonical re-wrap entries, in order. Two
// stores with the same hash appended the same re-wraps.
func (s *RewrapStore) StateHash() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := sha256.New()
	for _, e := range s.entries {
		_, _ = fmt.Fprintf(h, "%s\n", e.line())
	}
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:]), nil
}
