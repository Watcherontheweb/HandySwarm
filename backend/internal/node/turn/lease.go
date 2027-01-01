// Package turn holds the per-node turn runtime foundations.
//
// This slice adds the per-conversation lease table with fencing tokens
// (Gate 4, plan section 5 first bullet and the section 12 Gate 4 line). A
// lease names one holder for one conversation and carries a fencing token
// that only ever goes up. A stale holder can never write after a newer lease
// was granted: Check refuses any token that is not the current one, and Do
// runs an operation only while its token is current, holding the table lock
// across the check and the whole of the operation so a Grant cannot slip
// between them.
//
// Where a lease lives is a product decision (slice flag 1). The default here
// is that a lease is local to the serving node and persisted through the
// Store interface; a multi-node hand-over is a later slice.
//
// There is no clock and no file layer in this package. Time never enters a
// lease: a lease ends only by being re-granted, and a token is never reused
// or reset. Persistence is the Store interface, and Grant saves before it
// hands out a lease, so no lease is ever in circulation that the store does
// not already hold.
package turn

import (
	"errors"
	"sync"
)

// ErrStaleLease is returned when the token presented is not the current one
// for the conversation: a newer lease exists, or the token was never granted.
var ErrStaleLease = errors.New("turn: lease is stale; a newer lease exists")

// ErrNoLease is returned when no lease was ever granted for the conversation.
var ErrNoLease = errors.New("turn: no lease was ever granted for this conversation")

// Lease is a per-conversation grant. Token is the fencing token: it starts at
// 1 for the first grant on a conversation and increases by one on every
// later grant, is never reused and never reset. Holder is the principal that
// currently holds the lease.
type Lease struct {
	Conversation string
	Holder       string
	Token        uint64
}

// Store is the persistence seam for a Table. The real file store is not in
// this slice. Load returns the conversation-to-token map as saved; Save
// replaces the whole map. Grant calls Save before it returns a lease, and
// returns the save error unchanged: when the save fails, no lease is handed
// out and the in-memory counter does not advance.
type Store interface {
	Load() (map[string]uint64, error)
	Save(map[string]uint64) error
}

// Table is the per-conversation lease table. It is safe for concurrent use.
// The holder is not part of the persisted map, so after a restart the token
// is restored but the holder of the current lease is unknown until the next
// grant.
type Table struct {
	mu      sync.Mutex
	store   Store
	tokens  map[string]uint64
	holders map[string]string
}

// NewTable builds a Table over store, restoring the saved tokens. A load
// error is returned unchanged and no Table is produced.
func NewTable(store Store) (*Table, error) {
	loaded, err := store.Load()
	if err != nil {
		return nil, err
	}
	t := &Table{
		store:   store,
		tokens:  make(map[string]uint64, len(loaded)),
		holders: make(map[string]string),
	}
	for conv, tok := range loaded {
		t.tokens[conv] = tok
	}
	return t, nil
}

// Grant issues a new lease on conversation to holder. The token is the
// previous token for that conversation plus one (the first grant is 1), so
// every grant is a new token even when the holder is unchanged. The new
// state is saved through the store before the lease is returned; if the save
// fails, the error is returned, no lease is handed out and the in-memory
// counter does not advance. Grant takes the table lock, so it waits while a
// fenced operation is running.
func (t *Table) Grant(conversation, holder string) (Lease, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	next := t.tokens[conversation] + 1
	snapshot := make(map[string]uint64, len(t.tokens)+1)
	for conv, tok := range t.tokens {
		snapshot[conv] = tok
	}
	snapshot[conversation] = next
	if err := t.store.Save(snapshot); err != nil {
		return Lease{}, err
	}
	t.tokens[conversation] = next
	t.holders[conversation] = holder
	return Lease{Conversation: conversation, Holder: holder, Token: next}, nil
}

// Current returns the lease currently held on conversation. When no lease
// was ever granted, the zero Lease is returned.
func (t *Table) Current(conversation string) Lease {
	t.mu.Lock()
	defer t.mu.Unlock()
	tok, ok := t.tokens[conversation]
	if !ok {
		return Lease{}
	}
	return Lease{Conversation: conversation, Holder: t.holders[conversation], Token: tok}
}

// Check reports whether token is the current token for conversation. It
// returns nil only when token equals the current token, ErrNoLease when no
// lease was ever granted, and ErrStaleLease for any other token (a lower one
// means a newer lease exists; a higher one was never granted).
func (t *Table) Check(conversation string, token uint64) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	cur, ok := t.tokens[conversation]
	if !ok {
		return ErrNoLease
	}
	if token == cur {
		return nil
	}
	return ErrStaleLease
}

// Do runs op only when token is the current token for conversation, and
// returns op's error unchanged. The table lock is held across the check and
// the whole of op, so a Grant cannot slip between them: Grant waits until op
// returns. op must not call back into the table (Grant, Check, Current or
// Do); doing so deadlocks, because the lock op holds is the lock those calls
// need. When no lease exists, Do returns ErrNoLease without running op; when
// the token is stale, Do returns ErrStaleLease without running op.
func (t *Table) Do(conversation string, token uint64, op func() error) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	cur, ok := t.tokens[conversation]
	if !ok {
		return ErrNoLease
	}
	if token != cur {
		return ErrStaleLease
	}
	return op()
}
