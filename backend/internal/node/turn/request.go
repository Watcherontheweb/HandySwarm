// G4-01: turn request validity. One pure function says whether a queued turn
// request is still valid, judged only against the node's view at its head
// (Facts, injected). No model, no network, no clock. The inner signature and
// the envelope are verified elsewhere (convlog, G3-45/G3-49); this file never
// verifies a signature.
package turn

import "errors"

// Request is one queued turn request. Seq is the conversation position the
// request was posted at; LeaseToken is the fencing token of the lease the
// request was taken under, or 0 when no lease was taken.
type Request struct {
	ID             string
	Conversation   string
	Requester      string
	SessionID      string
	CredentialID   string
	IdempotencyKey string
	LeaseToken     uint64
	Seq            uint64
}

// Facts is the node's view at its head, injected by the caller. A test fake
// implements it; production wiring reads the authority state.
type Facts interface {
	// Consumed reports whether the idempotency key was already consumed.
	Consumed(idempotencyKey string) bool
	// PostedAfter reports whether the requester posted any later entry in the
	// conversation at a position above seq, including from another session of
	// the same person.
	PostedAfter(conversation, requester string, seq uint64) bool
	// CurrentLease returns the conversation's current fencing token.
	CurrentLease(conversation string) uint64
	// SessionEnded reports whether the signing session was revoked or cut.
	SessionEnded(sessionID string) bool
	// CredentialRevoked reports whether the signing credential was revoked.
	CredentialRevoked(id string) bool
	// Entitled reports whether the requester is still entitled to the
	// conversation at the dispatching node's head.
	Entitled(requester, conversation string) bool
}

// Sentinel errors, one per rule that can end a turn request.
var (
	// ErrConsumed reports a request already consumed under its idempotency key.
	ErrConsumed = errors.New("turn: request was already consumed under its idempotency key")
	// ErrSupersededByPost reports the requester posted a later entry in the
	// conversation.
	ErrSupersededByPost = errors.New("turn: requester posted a later entry in the conversation")
	// ErrLeaseSuperseded reports the request's lease fencing token was
	// superseded by a newer lease.
	ErrLeaseSuperseded = errors.New("turn: request lease is superseded by a newer lease")
	// ErrSessionEnded reports the signing session was revoked or cut.
	ErrSessionEnded = errors.New("turn: signing session was revoked or cut")
	// ErrCredentialRevoked reports the signing credential was revoked.
	ErrCredentialRevoked = errors.New("turn: signing credential was revoked")
	// ErrNotEntitled reports the requester is no longer entitled to the
	// conversation at the dispatching node's head.
	ErrNotEntitled = errors.New("turn: requester is no longer entitled to the conversation")
)

// Why returns every rule that has ended the request, in the fixed order:
// consumed, session ended, credential revoked, not entitled, posted after,
// lease superseded. An empty slice means the request is still valid.
func Why(f Facts, r Request) []error {
	if f == nil {
		// No view means nothing is known to have ended; the caller that has no
		// view must not dispatch.
		return nil
	}
	var out []error
	if f.Consumed(r.IdempotencyKey) {
		out = append(out, ErrConsumed)
	}
	if f.SessionEnded(r.SessionID) {
		out = append(out, ErrSessionEnded)
	}
	if f.CredentialRevoked(r.CredentialID) {
		out = append(out, ErrCredentialRevoked)
	}
	if !f.Entitled(r.Requester, r.Conversation) {
		out = append(out, ErrNotEntitled)
	}
	if f.PostedAfter(r.Conversation, r.Requester, r.Seq) {
		out = append(out, ErrSupersededByPost)
	}
	if r.LeaseToken != 0 && f.CurrentLease(r.Conversation) > r.LeaseToken {
		out = append(out, ErrLeaseSuperseded)
	}
	return out
}

// Valid returns nil while the request is still valid, otherwise the FIRST
// failing rule in the fixed order: consumed, session ended, credential
// revoked, not entitled, posted after, lease superseded.
func Valid(f Facts, r Request) error {
	why := Why(f, r)
	if len(why) == 0 {
		return nil
	}
	return why[0]
}
