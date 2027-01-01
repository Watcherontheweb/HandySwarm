package session

import (
	"errors"
	"sync"

	"skeinworks/shim/internal/node/fold"
)

// Revoker is the part of the session registry the fold-revocation bridge needs.
// SignIns satisfies it.
type Revoker interface {
	ApplyRevocation(principal string, all bool) error
	RevokeSession(sessionID string) error
}

// RevokeEvent is one revocation entry as the bridge sees it: the fold position
// it landed at, its kind, and the two body fields the bridge acts on.
type RevokeEvent struct {
	Pos       uint64
	Kind      string
	Principal string
	SessionID string
}

// Bridge folds revocation entries into the live session registry. It keeps the
// set of handled positions in memory only, so every position is handled once,
// in whatever order the positions arrive, and a position whose handling failed
// is not marked handled (a retry runs it again).
// There is no goroutine, timer or polling: the caller drives Apply after each
// commit.
type Bridge struct {
	mu   sync.Mutex
	rev  Revoker
	done map[uint64]bool
}

// NewBridge builds a bridge over rev.
func NewBridge(r Revoker) *Bridge {
	return &Bridge{rev: r, done: map[uint64]bool{}}
}

// Apply handles every event whose position it has not handled yet.
// session.revoke ends that one session; an unknown session, or one that has
// already ended, needs nothing more and is not an error. session.revoke_all
// ends every session of the principal. Any other kind changes nothing. A
// revoker error stops the call and leaves that position unhandled.
func (b *Bridge) Apply(events []RevokeEvent) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.rev == nil {
		return errors.New("session: no revoker wired")
	}
	for _, ev := range events {
		if b.done[ev.Pos] {
			continue
		}
		switch ev.Kind {
		case fold.KindSessionRevoke:
			if err := b.rev.RevokeSession(ev.SessionID); err != nil && !alreadyOver(err) {
				return err
			}
		case fold.KindSessionRevokeAll:
			if err := b.rev.ApplyRevocation(ev.Principal, true); err != nil {
				return err
			}
		}
		b.done[ev.Pos] = true
	}
	return nil
}

// alreadyOver reports whether err only says the session is not live any more.
func alreadyOver(err error) bool {
	return errors.Is(err, ErrSessionUnknown) || errors.Is(err, ErrSessionEnded) || errors.Is(err, ErrSessionRevoked) ||
		errors.Is(err, ErrSessionReplaced) || errors.Is(err, ErrSessionExpired)
}
