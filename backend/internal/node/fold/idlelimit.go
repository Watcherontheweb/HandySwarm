package fold

// The per-principal idle screen lock limit (G2-50): the entry kind session.idle_limit sets how long a GUI window of
// that principal may sit without user input before the node locks it. The setting only ever decides when power is
// TAKEN AWAY (a window locks); nothing in it unlocks, grants or approves anything (gate2-shared R1).
//
// Who may set it (G2-50b):
//   - the principal's own passkey: a credential signer whose principal is the body's principal. The signature itself
//     (user verified, active credential, counter) is checked by the fold verifier (api.PasskeyVerifier, G2-52)
//     before this rule runs. Any valid value may be set this way, raises and never included;
//   - the serving node (an enrolled, active node signer), relaying a request it checked over that principal's own GUI
//     session (proof of possession), ONLY when the new limit is strictly lower than the limit in effect, because a
//     lower limit only takes power away. A node-signed raise, an equal value or never is refused
//     (ErrIdleNodeMayOnlyLower), so a misbehaving node that appends one gets it refused by every fold.
//
// "The limit in effect" is exactly st.IdleLimitOf(principal) at the entry's fold position: the last session.idle_limit
// folded for that principal before this entry (or the 15 minute default), with a recorded never counted only while
// the household has exactly one active user. The fold records every accepted entry at once; the GUI session's
// "a raise applies from the next idle period" (session.Locks) is runtime behaviour of one window and never changes what
// the fold compares against. So after a passkey raise from 15 to 60 minutes, a node-signed 30 is accepted (30 < 60),
// and the running window still locks at 15 because session.Locks takes the lower of the period's limit and the current
// one. A recorded never counts as no limit, so any finite value is lower than it.
//
// Values: 1 to 240 whole minutes, or never. Never is accepted only while the household has exactly one active user
// (a human principal with at least one active credential); otherwise it is refused (ErrIdleNeverNeedsOneUser). A
// never recorded while the household had one user stops counting once it has more: the limit in effect is then the
// default again (power taken away, never granted). The record lives in a per-state table in this file (the G2-38 import pattern): fold.State is owned
// by another slice, so this slice adds no field to it. The table is keyed by the *State the entry was folded into,
// so a rebuild folds the same entries into a fresh state and records the same limits, and two logs stay apart.

import (
	"fmt"

	"skeinworks/shim/internal/node/entry"
)

// KindSessionIdleLimit is the entry kind of the idle lock limit.
const KindSessionIdleLimit = "session.idle_limit"

// EventIdleLimit is raised when an idle limit is folded.
const EventIdleLimit = "session.idle_limit"

// The idle limit bounds, in milliseconds.
const (
	IdleLimitDefaultMs int64 = 15 * 60 * 1000
	IdleLimitMinMs     int64 = 1 * 60 * 1000
	IdleLimitMaxMs     int64 = 240 * 60 * 1000
)

// IdleLimitBody is the body of session.idle_limit. With Never set, LimitMs must be 0.
type IdleLimitBody struct {
	Principal string `json:"principal"`
	LimitMs   int64  `json:"limit_ms"`
	Never     bool   `json:"never,omitempty"`
}

// IdleLimit is a principal's idle lock limit as folded. RecordedIn is empty for the default.
type IdleLimit struct {
	Ms         int64
	Never      bool
	RecordedIn string
}

// Refusals of the idle limit rule. Both are ErrNotAuthorized as well.
var (
	ErrIdleNodeMayOnlyLower  = fmt.Errorf("%w: the serving node may only lower an idle limit", ErrNotAuthorized)
	ErrIdleNeverNeedsOneUser = fmt.Errorf("%w: never is only for a household with exactly one active user", ErrNotAuthorized)
)

func init() {
	registerKind(KindSessionIdleLimit, applyIdleLimit)
}

// ValidIdleLimit checks a limit for a household with activeUsers active users: whole minutes from 1 to 240, or never
// with exactly one active user.
func ValidIdleLimit(ms int64, never bool, activeUsers int) error {
	if never {
		if ms != 0 {
			return fmt.Errorf("%w: never carries no limit", ErrInvalidBody)
		}
		if activeUsers != 1 {
			return ErrIdleNeverNeedsOneUser
		}
		return nil
	}
	if ms < IdleLimitMinMs || ms > IdleLimitMaxMs || ms%IdleLimitMinMs != 0 {
		return fmt.Errorf("%w: the idle limit must be 1 to 240 whole minutes", ErrInvalidBody)
	}
	return nil
}

// IdleLimitLowers reports whether the limit (ms, never) is strictly lower than cur: never is never lower, and every
// finite limit is lower than a never in effect.
func IdleLimitLowers(cur IdleLimit, ms int64, never bool) bool {
	if never {
		return false
	}
	if cur.Never {
		return true
	}
	return ms < cur.Ms
}

// ActiveUsers counts the human principals with at least one active credential.
func (st *State) ActiveUsers() int {
	n := 0
	for id, p := range st.Principals {
		if p != nil && p.AccountType == AccountHuman && st.activeCredential(id) {
			n++
		}
	}
	return n
}

// IdleLimitOf returns principal's idle lock limit in effect in st: the last session.idle_limit folded for it, else
// the default of 15 minutes. A recorded never counts only while the household has exactly one active user; otherwise
// the default is in effect.
func (st *State) IdleLimitOf(principal string) IdleLimit {
	l, ok := st.side.idleLimits[principal]
	if !ok {
		return IdleLimit{Ms: IdleLimitDefaultMs}
	}
	if l.Never && st.ActiveUsers() != 1 {
		return IdleLimit{Ms: IdleLimitDefaultMs, RecordedIn: l.RecordedIn}
	}
	return l
}

func recordIdleLimit(st *State, principal string, l IdleLimit) {
	m := st.side.idleLimits
	if m == nil {
		m = map[string]IdleLimit{}
		st.side.idleLimits = m
	}
	m[principal] = l
}

func applyIdleLimit(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b IdleLimitBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.Principal == "" {
		return nil, fmt.Errorf("%w: principal is required", ErrInvalidBody)
	}
	if err := ValidIdleLimit(b.LimitMs, b.Never, st.ActiveUsers()); err != nil {
		return nil, err
	}
	switch e.Signer.Kind {
	case entry.SignerCredential:
		p, _, err := st.author(e)
		if err != nil {
			return nil, err
		}
		if p.ID != b.Principal {
			return nil, fmt.Errorf("%w: a principal sets only their own idle limit", ErrNotAuthorized)
		}
	case entry.SignerNode:
		if _, err := st.hostNode(e); err != nil {
			return nil, err
		}
		p := st.Principals[b.Principal]
		if p == nil || p.AccountType != AccountHuman {
			return nil, fmt.Errorf("%w: no such person", ErrNotAuthorized)
		}
		if !IdleLimitLowers(st.IdleLimitOf(b.Principal), b.LimitMs, b.Never) {
			return nil, ErrIdleNodeMayOnlyLower
		}
	default:
		return nil, fmt.Errorf("%w: the idle limit is set by its principal or the serving node", ErrNotAuthorized)
	}
	recordIdleLimit(st, b.Principal, IdleLimit{Ms: b.LimitMs, Never: b.Never, RecordedIn: hash})
	return []Event{{Kind: EventIdleLimit, Principal: b.Principal, Subject: b.Principal}}, nil
}
