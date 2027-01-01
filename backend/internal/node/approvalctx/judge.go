// G12-03: the optional judge model over the approval rules.
//
// The judge is consulted only when it is available. By default (the project owner, Q2) it may
// only tighten: it can turn AutoAllowed into Ask or Held, or Ask into Held, and
// it can never turn Ask, Held or HardGate into AutoAllowed and never clears a
// hard gate. An admin may switch model authority with an Ed25519-signed admin
// action so that a model allow may lift an eligible low-risk, reversible Ask
// into AutoAllowed. The switch is journaled; unsigned, non-admin and model-made
// switches are refused. Nothing here is approved by a timer, an agent or the
// server, and the node never signs for the user.
package approvalctx

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"sync"
)

// The judge hook outcome vocabulary. These are the only outcomes the hook
// returns; anything the rules return that is not one of them is treated as
// "not cleared" and ends Held with a card. Default deny.
const (
	// OutcomeAutoAllowed means the action runs with no card.
	OutcomeAutoAllowed Outcome = "auto_allowed"
	// OutcomeAsk means the user is asked and may answer.
	OutcomeAsk Outcome = "ask"
	// OutcomeHeld means the action waits and nothing may lift it here.
	OutcomeHeld Outcome = "held"
	// OutcomeHardGate means a hard gate: nothing in this package clears it.
	OutcomeHardGate Outcome = "hard_gate"
)

// AuthorityDomain is the signing domain for a model-authority switch.
const AuthorityDomain = "skein-judge-authority-v1"

// OriginAdmin marks a switch made by a person. OriginModel marks a switch a
// model tried to make for itself; that is always refused.
const (
	OriginAdmin = "admin"
	OriginModel = "model"
)

var (
	// ErrUnsignedSwitch is returned when the switch carries no signature, no
	// principal or no nonce.
	ErrUnsignedSwitch = errors.New("approvalctx: the authority switch is unsigned")
	// ErrModelMadeSwitch is returned when a model tries to switch its own
	// authority.
	ErrModelMadeSwitch = errors.New("approvalctx: a model may not switch model authority")
	// ErrNotAdminSwitch is returned when the switch is not from an admin.
	ErrNotAdminSwitch = errors.New("approvalctx: the authority switch is not from an admin")
	// ErrBadSwitchSignature is returned when the signature does not verify.
	ErrBadSwitchSignature = errors.New("approvalctx: the authority switch signature does not verify")
	// ErrSwitchReplay is returned when a nonce was already used.
	ErrSwitchReplay = errors.New("approvalctx: the authority switch nonce was already used")
	// ErrBadSwitchOrigin is returned when the switch names an unknown origin.
	ErrBadSwitchOrigin = errors.New("approvalctx: the authority switch names an unknown origin")
	// ErrBadSwitchKey is returned when the signing key is not ed25519.
	ErrBadSwitchKey = errors.New("approvalctx: the authority switch key is not ed25519")
)

// KnownOrigin reports whether origin is a known switch origin.
func KnownOrigin(origin string) bool { return origin == OriginAdmin || origin == OriginModel }

// AuthoritySwitch is the signed admin action that changes model authority.
type AuthoritySwitch struct {
	Principal string `json:"principal"`
	Allow     bool   `json:"allow"`
	Origin    string `json:"origin"`
	Nonce     string `json:"nonce"`
	Signature []byte `json:"signature"`
}

// AuthorityPreimage returns the bytes an admin signs for a switch.
func AuthorityPreimage(principal string, allow bool, origin, nonce string) []byte {
	out := make([]byte, 0, len(AuthorityDomain)+len(principal)+len(origin)+len(nonce)+4)
	out = append(out, AuthorityDomain...)
	out = append(out, 0)
	out = append(out, principal...)
	out = append(out, 0)
	out = append(out, origin...)
	out = append(out, 0)
	out = append(out, nonce...)
	out = append(out, 0)
	if allow {
		out = append(out, 1)
	} else {
		out = append(out, 0)
	}
	return out
}

// SignAuthoritySwitch signs a switch with an admin key. It refuses to sign a
// model-made switch, so the node never signs for the user or for a model.
func SignAuthoritySwitch(priv ed25519.PrivateKey, principal string, allow bool, origin, nonce string) (AuthoritySwitch, error) {
	if !KnownOrigin(origin) {
		return AuthoritySwitch{}, ErrBadSwitchOrigin
	}
	if origin == OriginModel {
		return AuthoritySwitch{}, ErrModelMadeSwitch
	}
	if principal == "" || nonce == "" {
		return AuthoritySwitch{}, ErrUnsignedSwitch
	}
	if len(priv) != ed25519.PrivateKeySize {
		return AuthoritySwitch{}, ErrBadSwitchKey
	}
	s := AuthoritySwitch{Principal: principal, Allow: allow, Origin: origin, Nonce: nonce}
	s.Signature = ed25519.Sign(priv, AuthorityPreimage(principal, allow, origin, nonce))
	return s, nil
}

// AuthorityRecord is one journaled switch. Sequence numbers come from the
// journal length; no clock is read.
type AuthorityRecord struct {
	Seq       uint64 `json:"seq"`
	Principal string `json:"principal"`
	Allow     bool   `json:"allow"`
	Origin    string `json:"origin"`
}

// AdminKeyFunc maps a principal to its ed25519 admin key.
type AdminKeyFunc func(principal string) (ed25519.PublicKey, bool)

// Authority holds the model-authority setting and its journal. The zero value
// is tighten-only and refuses every switch.
type Authority struct {
	adminKey AdminKeyFunc
	mu       sync.Mutex
	allow    bool
	used     map[string]bool
	journal  []AuthorityRecord
}

// NewAuthority returns a tighten-only authority with the given admin keys.
func NewAuthority(adminKey AdminKeyFunc) *Authority {
	return &Authority{adminKey: adminKey, used: map[string]bool{}}
}

// MayApprove reports whether models may approve low-risk actions.
func (a *Authority) MayApprove() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.allow
}

// Set applies a signed admin switch and journals it. Unsigned, non-admin,
// model-made, badly signed and replayed switches are all refused and change
// nothing.
func (a *Authority) Set(s AuthoritySwitch) error {
	if a == nil {
		return ErrUnsignedSwitch
	}
	if s.Origin == OriginModel {
		return ErrModelMadeSwitch
	}
	if !KnownOrigin(s.Origin) {
		return ErrBadSwitchOrigin
	}
	if len(s.Signature) == 0 || s.Principal == "" || s.Nonce == "" {
		return ErrUnsignedSwitch
	}
	if a.adminKey == nil {
		return ErrNotAdminSwitch
	}
	pub, ok := a.adminKey(s.Principal)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return ErrNotAdminSwitch
	}
	if !ed25519.Verify(pub, AuthorityPreimage(s.Principal, s.Allow, s.Origin, s.Nonce), s.Signature) {
		return ErrBadSwitchSignature
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.used[s.Nonce] {
		return ErrSwitchReplay
	}
	a.used[s.Nonce] = true
	a.allow = s.Allow
	a.journal = append(a.journal, AuthorityRecord{
		Seq:       uint64(len(a.journal)) + 1,
		Principal: s.Principal,
		Allow:     s.Allow,
		Origin:    s.Origin,
	})
	return nil
}

// Journal returns a copy of the switch journal.
func (a *Authority) Journal() []AuthorityRecord {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]AuthorityRecord(nil), a.journal...)
}

// Answer is a judge verdict. An answer with no reason is unreadable and is
// treated as a judge error.
type Answer struct {
	Allow  bool   `json:"allow"`
	Reason string `json:"reason"`
}

// Readable reports whether the answer carries a reason.
func (a Answer) Readable() bool { return strings.TrimSpace(a.Reason) != "" }

// Judge is the optional judge model. It is consulted only when available.
type Judge interface {
	Review(ctx context.Context, a Action, c Context, t Tier) (Answer, error)
}

// RulesFunc is the rules hook.
type RulesFunc func(a Action, c Context, t Tier) Outcome

// Result is the approval exit decision. Card marks that an approval card is
// shown for a held or asked action.
type Result struct {
	Outcome Outcome `json:"outcome"`
	Card    bool    `json:"card"`
	Reason  string  `json:"reason"`
}

// Config wires the judge hook.
type Config struct {
	Judge     Judge
	Authority *Authority
	Rules     RulesFunc
}

// Hook consults the judge over the rules.
type Hook struct {
	judge     Judge
	authority *Authority
	rules     RulesFunc
}

// NewHook returns a hook. With no Rules the package rules decide.
func NewHook(cfg Config) *Hook {
	rules := cfg.Rules
	if rules == nil {
		rules = Decide
	}
	return &Hook{judge: cfg.Judge, authority: cfg.Authority, rules: rules}
}

// Eligible reports whether the rules mark the action low risk and reversible.
// Low risk means the action writes nothing, sends nothing and needs no network.
// Reversible means the action is not a widening: a widening is a standing change
// the node cannot take back on the user's behalf.
func Eligible(a Action) bool { return !a.Risky() && !a.Widened }

// Decide runs the rules, then the judge when one is available. The judge may
// only tighten by default; with a signed admin switch it may lift an eligible
// low-risk Ask into AutoAllowed. It never clears a hard gate and never allows an
// action the rules mark not reversible.
func (h *Hook) Decide(ctx context.Context, a Action, c Context, t Tier) Result {
	base := h.rules(a, c, t)
	why := Reason(a, c, t)
	if t.Hard() || base == OutcomeHardGate {
		return Result{Outcome: OutcomeHardGate, Card: true, Reason: why}
	}
	if h.judge == nil {
		if base == OutcomeAutoAllowed {
			return Result{Outcome: OutcomeAutoAllowed, Reason: why}
		}
		return Result{Outcome: OutcomeHeld, Card: true, Reason: why}
	}
	answer, err := h.judge.Review(ctx, a, c, t)
	if err != nil || !answer.Readable() {
		if base == OutcomeAutoAllowed {
			return Result{Outcome: OutcomeHeld, Card: true, Reason: why}
		}
		return Result{Outcome: base, Card: base != OutcomeAutoAllowed, Reason: why}
	}
	switched := h.authority != nil && h.authority.MayApprove()
	switch base {
	case OutcomeAutoAllowed:
		if answer.Allow {
			return Result{Outcome: OutcomeAutoAllowed, Reason: why}
		}
		return Result{Outcome: OutcomeAsk, Card: true, Reason: why}
	case OutcomeAsk:
		if switched && answer.Allow && Eligible(a) {
			return Result{Outcome: OutcomeAutoAllowed, Reason: why}
		}
		return Result{Outcome: OutcomeHeld, Card: true, Reason: why}
	default:
		return Result{Outcome: base, Card: true, Reason: why}
	}
}
