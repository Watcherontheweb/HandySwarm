// PolicyProxy is the Gate 11 decision point for agent actions on this node.
//
// It is deliberately small and deliberately paranoid:
//
//   - Default deny. Every path that is not explicitly allowed ends in a Deny.
//   - Fail closed. Any error from an injected seam, a cancelled or expired
//     context, an unknown action kind or a missing grant is a Deny.
//   - Nothing is approved by a timer, by an agent or by the server. An action
//     that needs a person raises an approval card and stays pending until a
//     person signs it with an Ed25519 key. There is no clock in this file and
//     no expiry: a card waits forever or is refused.
//   - Spend only takes power away. A spend is refused when the agent has no
//     cap or when the cap is spent; a spend never lifts a restriction.
//
// The process, filesystem, network and grant seams are injected, so this file
// never starts a process, opens a socket or reads a home directory.
package dock

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// Action kinds the policy proxy understands. Anything else is unknown and is
// denied without consulting a seam.
const (
	ActionKindTool  = "tool"
	ActionKindSend  = "send"
	ActionKindFile  = "file"
	ActionKindWeb   = "web"
	ActionKindSpend = "spend"
)

// ActionKinds lists the kinds this proxy decides, in a stable order.
func ActionKinds() []string {
	return []string{ActionKindTool, ActionKindSend, ActionKindFile, ActionKindWeb, ActionKindSpend}
}

// KnownActionKind reports whether kind is one of the kinds this proxy decides.
func KnownActionKind(kind string) bool {
	switch kind {
	case ActionKindTool, ActionKindSend, ActionKindFile, ActionKindWeb, ActionKindSpend:
		return true
	}
	return false
}

// Refusals the policy proxy can produce. None of them carries agent supplied
// text, a key or a message body.
var (
	ErrPolicyDenied      = errors.New("dock: the policy proxy denied the action")
	ErrPolicyNoSeam      = errors.New("dock: the policy proxy holds no seam for this action")
	ErrPolicyGrantError  = errors.New("dock: the grant lookup failed")
	ErrPolicyNoGrant     = errors.New("dock: no grant covers the action")
	ErrPolicyUnknownKind = errors.New("dock: the action kind is unknown")
	ErrPolicyNoCard      = errors.New("dock: no approval card is pending")
	ErrPolicyNotPerson   = errors.New("dock: only a person may approve an action")
	ErrPolicyBadApproval = errors.New("dock: the approval signature does not verify")
	ErrPolicyCapMissing  = errors.New("dock: the agent has no spend cap")
	ErrPolicyCapSpent    = errors.New("dock: the spend cap is spent")
)

// ToolGrant is the shape this proxy needs from a Gate 5 tool grant. The node
// adapts the real grant records onto it (see GrantFunc); the proxy never
// imports a grant store, so the Gate 5 types stay behind the seam.
type ToolGrant struct {
	// Agent is the agent the grant was issued to.
	Agent string
	// Kind is the action kind the grant covers.
	Kind string
	// Tool names the tool for a tool grant; empty for the other kinds.
	Tool string
	// Allowed says the grant exists and permits the action.
	Allowed bool
	// Signed says the grant was signed by a person, so it lifts restrictions.
	Signed bool
	// NeedsAsk says the grant only covers the action once a person signs off.
	NeedsAsk bool
}

// Grants answers what an agent has been granted. It is injected. An error, a
// nil seam or a missing grant is a Deny.
type Grants interface {
	For(agentID string) ([]ToolGrant, error)
}

// GrantFunc adapts a function to the Grants interface.
type GrantFunc func(agentID string) ([]ToolGrant, error)

// For calls f.
func (f GrantFunc) For(agentID string) ([]ToolGrant, error) { return f(agentID) }

// SpendCap is the Gate 8-10 spend cap for one agent. Limit and Used are in the
// same unit; a cap with no limit is not a cap.
type SpendCap struct {
	Limit int64
	Used  int64
}

// Spent reports whether the cap is spent.
func (c SpendCap) Spent() bool { return c.Limit <= 0 || c.Used >= c.Limit }

// SpendCaps answers the spend caps. It is injected. A missing seam, a missing
// cap or an error is a Deny: spend only takes power away.
type SpendCaps interface {
	Cap(agentID string) (SpendCap, bool, error)
}

// SpendCapFunc adapts a function to the SpendCaps interface.
type SpendCapFunc func(agentID string) (SpendCap, bool, error)

// Cap calls f.
func (f SpendCapFunc) Cap(agentID string) (SpendCap, bool, error) { return f(agentID) }

// People answers whether a principal is a person in the household. Only a
// person may sign an approval; an agent and the server never may.
type People interface {
	IsPerson(principal string) (bool, error)
}

// PeopleFunc adapts a function to the People interface.
type PeopleFunc func(principal string) (bool, error)

// IsPerson calls f.
func (f PeopleFunc) IsPerson(principal string) (bool, error) { return f(principal) }

// Card is the approval card request raised for an action that needs a person.
// Summary is plain text for the person to read; it is never written to a log
// or an error string.
type Card struct {
	ID      string
	AgentID string
	Kind    string
	Summary string
}

// Approval is a person's signed sign-off for one pending card.
type Approval struct {
	CardID    string
	Principal string
	Sig       []byte
}

// ApprovalPreimage is the byte string a person signs. It binds the card and
// the approver, so a signature cannot be replayed onto another card.
func ApprovalPreimage(card Card, principal string) []byte {
	return []byte("skein-dock-approval-v1\x00" + card.ID + "\x00" + card.AgentID + "\x00" +
		card.Kind + "\x00" + card.Summary + "\x00" + principal)
}

// SignApproval signs the card for principal with an Ed25519 key.
func SignApproval(priv ed25519.PrivateKey, card Card, principal string) (Approval, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Approval{}, ErrPolicyBadApproval
	}
	if principal == "" {
		return Approval{}, ErrPolicyNotPerson
	}
	return Approval{
		CardID:    card.ID,
		Principal: principal,
		Sig:       ed25519.Sign(priv, ApprovalPreimage(card, principal)),
	}, nil
}

// Verify checks the approval against the card and the approver's public key.
// Only Ed25519 is accepted.
func (a Approval) Verify(card Card, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return ErrPolicyBadApproval
	}
	if a.CardID != card.ID || a.Principal == "" || len(a.Sig) == 0 {
		return ErrPolicyBadApproval
	}
	if !ed25519.Verify(pub, ApprovalPreimage(card, a.Principal), a.Sig) {
		return ErrPolicyBadApproval
	}
	return nil
}

// PolicyConfig wires the policy proxy. Every field is a seam; a nil field is
// not a default, it is a refusal.
type PolicyConfig struct {
	// Grants answers the Gate 5 tool grants.
	Grants Grants
	// Caps answers the Gate 8-10 spend caps.
	Caps SpendCaps
	// People answers whether a principal is a person.
	People People
	// Keys answers the Ed25519 public key of an approver.
	Keys func(principal string) (ed25519.PublicKey, bool)
	// NewCardID mints a card id. When nil the proxy mints one from a counter.
	NewCardID func(card Card) string
}

// PolicyProxy decides agent actions. It is safe for concurrent use.
type PolicyProxy struct {
	cfg PolicyConfig

	mu      sync.Mutex
	last    error
	pending map[string]Card
	order   []string
	seq     uint64
}

// NewPolicyProxy builds a proxy from the injected seams.
func NewPolicyProxy(cfg PolicyConfig) *PolicyProxy {
	return &PolicyProxy{cfg: cfg, pending: map[string]Card{}}
}

// Decide answers one agent action. It never returns an error: a refusal is a
// Decision that does not lift, and the reason is available from Err().
func (p *PolicyProxy) Decide(ctx context.Context, agentID string, act Action) Decision {
	if p == nil {
		return Decision{}
	}
	if agentID == "" {
		return p.refuse(ErrPolicyDenied)
	}
	if ctx == nil {
		return p.refuse(ErrPolicyDenied)
	}
	if err := ctx.Err(); err != nil {
		return p.refuse(ErrPolicyDenied)
	}
	kind := strings.ToLower(strings.TrimSpace(string(act.Kind)))
	if !KnownActionKind(kind) {
		return p.refuse(ErrPolicyUnknownKind)
	}
	if p.cfg.Grants == nil {
		return p.refuse(ErrPolicyNoSeam)
	}
	grants, err := p.cfg.Grants.For(agentID)
	if err != nil {
		return p.refuse(ErrPolicyGrantError)
	}
	if err := ctx.Err(); err != nil {
		return p.refuse(ErrPolicyDenied)
	}
	g, ok := pickGrant(grants, agentID, kind)
	if !ok {
		return p.refuse(ErrPolicyNoGrant)
	}
	if g.NeedsAsk {
		p.raise(agentID, kind)
		return p.refuse(ErrPolicyDenied)
	}
	if !g.Allowed {
		return p.refuse(ErrPolicyNoGrant)
	}
	if kind == ActionKindSpend {
		return p.decideSpend(agentID)
	}
	return p.allow(g.Signed)
}

// decideSpend checks the Gate 8-10 caps. Spend only takes power away, so a
// spend never lifts a restriction even when the grant was signed.
func (p *PolicyProxy) decideSpend(agentID string) Decision {
	if p.cfg.Caps == nil {
		return p.refuse(ErrPolicyNoSeam)
	}
	cap, ok, err := p.cfg.Caps.Cap(agentID)
	if err != nil {
		return p.refuse(ErrPolicyCapMissing)
	}
	if !ok {
		return p.refuse(ErrPolicyCapMissing)
	}
	if cap.Spent() {
		return p.refuse(ErrPolicyCapSpent)
	}
	return p.allow(false)
}

// pickGrant finds the single grant that covers this agent and kind. Zero or
// more than one is not a grant: it is a refusal.
func pickGrant(grants []ToolGrant, agentID, kind string) (ToolGrant, bool) {
	var found ToolGrant
	hits := 0
	for _, g := range grants {
		if g.Agent != agentID || g.Kind != kind {
			continue
		}
		hits++
		found = g
	}
	if hits != 1 {
		return ToolGrant{}, false
	}
	return found, true
}

// raise queues an approval card and returns its id.
func (p *PolicyProxy) raise(agentID, kind string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seq++
	card := Card{
		ID:      fmt.Sprintf("card-%d", p.seq),
		AgentID: agentID,
		Kind:    kind,
		Summary: "An agent asked for something that needs a person. Nothing happens until you sign it.",
	}
	if p.cfg.NewCardID != nil {
		card.ID = p.cfg.NewCardID(card)
	}
	p.pending[card.ID] = card
	p.order = append(p.order, card.ID)
	return card.ID
}

// Pending lists the approval cards that are still waiting, oldest first. A
// card waits until a person signs it; no timer expires it.
func (p *PolicyProxy) Pending() []Card {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]Card, 0, len(p.order))
	for _, id := range p.order {
		if c, ok := p.pending[id]; ok {
			out = append(out, c)
		}
	}
	return out
}

// Card returns one pending card.
func (p *PolicyProxy) Card(id string) (Card, bool) {
	if p == nil {
		return Card{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	c, ok := p.pending[id]
	return c, ok
}

// Approve signs off a pending card. The approval must be signed by a person
// with an Ed25519 key; an unsigned approval, an approval by an agent, an
// unknown card and a bad signature all leave the card pending and refuse.
func (p *PolicyProxy) Approve(ap Approval) (Decision, error) {
	if p == nil {
		return Decision{}, ErrPolicyNoCard
	}
	p.mu.Lock()
	card, ok := p.pending[ap.CardID]
	p.mu.Unlock()
	if !ok {
		return Decision{}, ErrPolicyNoCard
	}
	if p.cfg.People == nil || p.cfg.Keys == nil {
		return Decision{}, ErrPolicyNoSeam
	}
	isPerson, err := p.cfg.People.IsPerson(ap.Principal)
	if err != nil || !isPerson {
		return Decision{}, ErrPolicyNotPerson
	}
	pub, ok := p.cfg.Keys(ap.Principal)
	if !ok {
		return Decision{}, ErrPolicyBadApproval
	}
	if err := ap.Verify(card, pub); err != nil {
		return Decision{}, err
	}
	p.mu.Lock()
	if _, still := p.pending[ap.CardID]; !still {
		p.mu.Unlock()
		return Decision{}, ErrPolicyNoCard
	}
	delete(p.pending, ap.CardID)
	for i, id := range p.order {
		if id == ap.CardID {
			p.order = append(p.order[:i], p.order[i+1:]...)
			break
		}
	}
	p.mu.Unlock()
	return Decision{Allow: true, Signed: true}, nil
}

// refuse records the reason and returns a decision that does not lift.
func (p *PolicyProxy) refuse(reason error) Decision {
	p.mu.Lock()
	p.last = reason
	p.mu.Unlock()
	return Decision{}
}

// allow returns a decision; a signed grant lifts, an unsigned one does not.
func (p *PolicyProxy) allow(signed bool) Decision {
	p.mu.Lock()
	p.last = nil
	p.mu.Unlock()
	return Decision{Allow: true, Signed: signed}
}

// Err returns the reason for the last decision of this proxy, or nil when the
// last decision allowed the action. The reason never carries agent supplied
// text.
func (p *PolicyProxy) Err() error {
	if p == nil {
		return ErrPolicyNoSeam
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.last
}
