package dock

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
)

// Synthetic identities only: no real names, hosts, addresses or home paths.

func policyTestKeys(t *testing.T) map[string]ed25519.PrivateKey {
	t.Helper()
	out := map[string]ed25519.PrivateKey{}
	for _, id := range []string{"owner-1", "coowner-1", "agent-1"} {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("key generation failed")
		}
		out[id] = priv
	}
	return out
}

func policyTestPeople() PeopleFunc {
	return func(principal string) (bool, error) {
		return principal == "owner-1" || principal == "coowner-1", nil
	}
}

func policyKeysFor(privs map[string]ed25519.PrivateKey) func(string) (ed25519.PublicKey, bool) {
	return func(principal string) (ed25519.PublicKey, bool) {
		priv, ok := privs[principal]
		if !ok {
			return nil, false
		}
		return priv.Public().(ed25519.PublicKey), true
	}
}

func policyGrantFor(agent, kind string, signed, ask bool) ToolGrant {
	return ToolGrant{Agent: agent, Kind: kind, Allowed: true, Signed: signed, NeedsAsk: ask}
}

func policyProxyWith(grants []ToolGrant, caps map[string]SpendCap) *PolicyProxy {
	return NewPolicyProxy(PolicyConfig{
		Grants: GrantFunc(func(agentID string) ([]ToolGrant, error) {
			if agentID != "agent-1" {
				return nil, nil
			}
			return grants, nil
		}),
		Caps: SpendCapFunc(func(agentID string) (SpendCap, bool, error) {
			c, ok := caps[agentID]
			return c, ok, nil
		}),
		People: policyTestPeople(),
	})
}

func TestG11DockPolicyProxy_FailClosedOnGrantError(t *testing.T) {
	p := NewPolicyProxy(PolicyConfig{
		Grants: GrantFunc(func(string) ([]ToolGrant, error) {
			return nil, errors.New("grant store is unavailable")
		}),
		Caps:   SpendCapFunc(func(string) (SpendCap, bool, error) { return SpendCap{}, false, nil }),
		People: policyTestPeople(),
	})
	got := p.Decide(context.Background(), "agent-1", Action{Kind: ActionKindTool})
	if got.Lifts() {
		t.Fatalf("a grant error must deny, not allow")
	}
	if !errors.Is(p.Err(), ErrPolicyGrantError) {
		t.Fatalf("the refusal reason must name the grant error")
	}
}

func TestG11DockPolicyProxy_FailClosedOnUnknownKind(t *testing.T) {
	p := policyProxyWith([]ToolGrant{policyGrantFor("agent-1", ActionKindTool, true, false)}, nil)
	got := p.Decide(context.Background(), "agent-1", Action{Kind: "shell"})
	if got.Lifts() {
		t.Fatalf("an unknown kind must deny")
	}
	if !errors.Is(p.Err(), ErrPolicyUnknownKind) {
		t.Fatalf("the refusal reason must name the unknown kind")
	}
	if len(p.Pending()) != 0 {
		t.Fatalf("an unknown kind must not raise a card")
	}
}

func TestG11DockPolicyProxy_FailClosedOnCancelledContext(t *testing.T) {
	p := policyProxyWith([]ToolGrant{policyGrantFor("agent-1", ActionKindTool, true, false)}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got := p.Decide(ctx, "agent-1", Action{Kind: ActionKindTool})
	if got.Lifts() {
		t.Fatalf("a cancelled context must deny")
	}
	if got.Allow || got.Signed {
		t.Fatalf("a cancelled context must not allow anything")
	}
}

func TestG11DockPolicyProxy_FailClosedOnNilContext(t *testing.T) {
	p := policyProxyWith([]ToolGrant{policyGrantFor("agent-1", ActionKindTool, true, false)}, nil)
	got := p.Decide(nil, "agent-1", Action{Kind: ActionKindTool})
	if got.Lifts() {
		t.Fatalf("a nil context must deny")
	}
}

func TestG11DockPolicyProxy_FailClosedOnMissingGrant(t *testing.T) {
	for _, kind := range ActionKinds() {
		p := policyProxyWith(nil, map[string]SpendCap{"agent-1": {Limit: 10, Used: 1}})
		got := p.Decide(context.Background(), "agent-1", Action{Kind: kind})
		if got.Lifts() {
			t.Fatalf("kind %q with no grant must deny", kind)
		}
		if !errors.Is(p.Err(), ErrPolicyNoGrant) {
			t.Fatalf("kind %q must refuse for a missing grant", kind)
		}
	}
}

func TestG11DockPolicyProxy_FailClosedOnNilSeams(t *testing.T) {
	p := NewPolicyProxy(PolicyConfig{})
	got := p.Decide(context.Background(), "agent-1", Action{Kind: ActionKindTool})
	if got.Lifts() {
		t.Fatalf("a proxy with no seams must deny")
	}
	if !errors.Is(p.Err(), ErrPolicyNoSeam) {
		t.Fatalf("the refusal reason must name the missing seam")
	}
}

func TestG11DockPolicyProxy_FailClosedOnEmptyAgent(t *testing.T) {
	p := policyProxyWith([]ToolGrant{policyGrantFor("agent-1", ActionKindTool, true, false)}, nil)
	got := p.Decide(context.Background(), "", Action{Kind: ActionKindTool})
	if got.Lifts() {
		t.Fatalf("an empty agent id must deny")
	}
}

func TestG11DockPolicyProxy_CardForAskAction(t *testing.T) {
	p := policyProxyWith([]ToolGrant{policyGrantFor("agent-1", ActionKindSend, false, true)}, nil)
	got := p.Decide(context.Background(), "agent-1", Action{Kind: ActionKindSend})
	if got.Lifts() {
		t.Fatalf("an ask action must not be allowed before a person signs")
	}
	cards := p.Pending()
	if len(cards) != 1 {
		t.Fatalf("an ask action must raise exactly one card")
	}
	if cards[0].AgentID != "agent-1" || cards[0].Kind != ActionKindSend {
		t.Fatalf("the card must name the agent and the kind")
	}
	if cards[0].Summary == "" {
		t.Fatalf("the card must carry a plain text summary")
	}
}

func TestG11DockPolicyProxy_CardStaysPendingWithoutApproval(t *testing.T) {
	p := policyProxyWith([]ToolGrant{policyGrantFor("agent-1", ActionKindFile, false, true)}, nil)
	p.Decide(context.Background(), "agent-1", Action{Kind: ActionKindFile})
	if len(p.Pending()) != 1 {
		t.Fatalf("the card must stay pending")
	}
	again := p.Decide(context.Background(), "agent-1", Action{Kind: ActionKindFile})
	if again.Lifts() {
		t.Fatalf("a second ask must not lift while the card is pending")
	}
	if len(p.Pending()) != 2 {
		t.Fatalf("each ask raises its own card")
	}
}

func TestG11DockPolicyProxy_ApprovalMustBeSigned(t *testing.T) {
	privs := policyTestKeys(t)
	p := NewPolicyProxy(PolicyConfig{
		Grants: GrantFunc(func(string) ([]ToolGrant, error) {
			return []ToolGrant{policyGrantFor("agent-1", ActionKindWeb, false, true)}, nil
		}),
		Caps:   SpendCapFunc(func(string) (SpendCap, bool, error) { return SpendCap{}, false, nil }),
		People: policyTestPeople(),
		Keys:   policyKeysFor(privs),
	})
	p.Decide(context.Background(), "agent-1", Action{Kind: ActionKindWeb})
	cards := p.Pending()
	if len(cards) != 1 {
		t.Fatalf("the ask action must raise a card")
	}

	unsigned := Approval{CardID: cards[0].ID, Principal: "owner-1"}
	if _, err := p.Approve(unsigned); !errors.Is(err, ErrPolicyBadApproval) {
		t.Fatalf("an unsigned approval must be refused")
	}
	if len(p.Pending()) != 1 {
		t.Fatalf("a refused approval must leave the card pending")
	}

	wrong := policyTestKeys(t)["coowner-1"]
	forged, err := SignApproval(wrong, cards[0], "owner-1")
	if err != nil {
		t.Fatalf("signing failed")
	}
	if _, err := p.Approve(forged); !errors.Is(err, ErrPolicyBadApproval) {
		t.Fatalf("an approval signed by the wrong key must be refused")
	}
	if len(p.Pending()) != 1 {
		t.Fatalf("a forged approval must leave the card pending")
	}

	good, err := SignApproval(privs["owner-1"], cards[0], "owner-1")
	if err != nil {
		t.Fatalf("signing failed")
	}
	dec, err := p.Approve(good)
	if err != nil {
		t.Fatalf("a signed approval must be accepted: %v", err)
	}
	if !dec.Lifts() {
		t.Fatalf("a signed approval must lift")
	}
	if len(p.Pending()) != 0 {
		t.Fatalf("an accepted approval must clear the card")
	}
}

func TestG11DockPolicyProxy_ApprovalByAgentRefused(t *testing.T) {
	privs := policyTestKeys(t)
	p := NewPolicyProxy(PolicyConfig{
		Grants: GrantFunc(func(string) ([]ToolGrant, error) {
			return []ToolGrant{policyGrantFor("agent-1", ActionKindTool, false, true)}, nil
		}),
		Caps:   SpendCapFunc(func(string) (SpendCap, bool, error) { return SpendCap{}, false, nil }),
		People: policyTestPeople(),
		Keys:   policyKeysFor(privs),
	})
	p.Decide(context.Background(), "agent-1", Action{Kind: ActionKindTool})
	cards := p.Pending()
	if len(cards) != 1 {
		t.Fatalf("the ask action must raise a card")
	}
	ap, err := SignApproval(privs["agent-1"], cards[0], "agent-1")
	if err != nil {
		t.Fatalf("signing failed")
	}
	if _, err := p.Approve(ap); !errors.Is(err, ErrPolicyNotPerson) {
		t.Fatalf("an agent must never approve")
	}
	if len(p.Pending()) != 1 {
		t.Fatalf("an agent approval must leave the card pending")
	}
}

func TestG11DockPolicyProxy_ApprovalOfUnknownCardRefused(t *testing.T) {
	privs := policyTestKeys(t)
	p := NewPolicyProxy(PolicyConfig{
		Grants: GrantFunc(func(string) ([]ToolGrant, error) { return nil, nil }),
		Caps:   SpendCapFunc(func(string) (SpendCap, bool, error) { return SpendCap{}, false, nil }),
		People: policyTestPeople(),
		Keys:   policyKeysFor(privs),
	})
	ap := Approval{CardID: "card-999", Principal: "owner-1", Sig: []byte{1, 2, 3}}
	if _, err := p.Approve(ap); !errors.Is(err, ErrPolicyNoCard) {
		t.Fatalf("an approval of a card that was never raised must be refused")
	}
}

func TestG11DockPolicyProxy_SignedGrantLifts(t *testing.T) {
	p := policyProxyWith([]ToolGrant{policyGrantFor("agent-1", ActionKindTool, true, false)}, nil)
	got := p.Decide(context.Background(), "agent-1", Action{Kind: ActionKindTool})
	if !got.Lifts() {
		t.Fatalf("a signed grant must lift")
	}
}

func TestG11DockPolicyProxy_UnsignedGrantDoesNotLift(t *testing.T) {
	p := policyProxyWith([]ToolGrant{policyGrantFor("agent-1", ActionKindTool, false, false)}, nil)
	got := p.Decide(context.Background(), "agent-1", Action{Kind: ActionKindTool})
	if !got.Allow {
		t.Fatalf("an unsigned grant still allows the action")
	}
	if got.Signed {
		t.Fatalf("an unsigned grant must not be marked signed")
	}
	if got.Lifts() {
		t.Fatalf("only a signed action lifts a restriction")
	}
}

func TestG11DockPolicyProxy_SpendCapRefusal(t *testing.T) {
	p := policyProxyWith([]ToolGrant{policyGrantFor("agent-1", ActionKindSpend, true, false)},
		map[string]SpendCap{"agent-1": {Limit: 10, Used: 10}})
	got := p.Decide(context.Background(), "agent-1", Action{Kind: ActionKindSpend})
	if got.Lifts() {
		t.Fatalf("a spent cap must refuse the spend")
	}
	if !errors.Is(p.Err(), ErrPolicyCapSpent) {
		t.Fatalf("the refusal reason must name the spent cap")
	}
}

func TestG11DockPolicyProxy_SpendMissingCapRefused(t *testing.T) {
	p := policyProxyWith([]ToolGrant{policyGrantFor("agent-1", ActionKindSpend, true, false)}, nil)
	got := p.Decide(context.Background(), "agent-1", Action{Kind: ActionKindSpend})
	if got.Lifts() {
		t.Fatalf("a spend with no cap must be refused")
	}
	if !errors.Is(p.Err(), ErrPolicyCapMissing) {
		t.Fatalf("the refusal reason must name the missing cap")
	}
}

func TestG11DockPolicyProxy_SpendNeverLifts(t *testing.T) {
	p := policyProxyWith([]ToolGrant{policyGrantFor("agent-1", ActionKindSpend, true, false)},
		map[string]SpendCap{"agent-1": {Limit: 10, Used: 1}})
	got := p.Decide(context.Background(), "agent-1", Action{Kind: ActionKindSpend})
	if !got.Allow {
		t.Fatalf("a spend inside the cap is allowed")
	}
	if got.Lifts() {
		t.Fatalf("spend only takes power away; it never lifts")
	}
}

func TestG11DockPolicyProxy_SpendCapErrorRefused(t *testing.T) {
	p := NewPolicyProxy(PolicyConfig{
		Grants: GrantFunc(func(string) ([]ToolGrant, error) {
			return []ToolGrant{policyGrantFor("agent-1", ActionKindSpend, true, false)}, nil
		}),
		Caps: SpendCapFunc(func(string) (SpendCap, bool, error) {
			return SpendCap{}, false, errors.New("cap store is unavailable")
		}),
		People: policyTestPeople(),
	})
	got := p.Decide(context.Background(), "agent-1", Action{Kind: ActionKindSpend})
	if got.Lifts() {
		t.Fatalf("a cap lookup error must refuse the spend")
	}
	if !errors.Is(p.Err(), ErrPolicyCapMissing) {
		t.Fatalf("the refusal reason must name the missing cap")
	}
}

func TestG11DockPolicyProxy_DuplicateGrantsRefused(t *testing.T) {
	p := policyProxyWith([]ToolGrant{
		policyGrantFor("agent-1", ActionKindTool, true, false),
		policyGrantFor("agent-1", ActionKindTool, true, false),
	}, nil)
	got := p.Decide(context.Background(), "agent-1", Action{Kind: ActionKindTool})
	if got.Lifts() {
		t.Fatalf("two grants for one kind are not a grant")
	}
	if !errors.Is(p.Err(), ErrPolicyNoGrant) {
		t.Fatalf("the refusal reason must name the missing grant")
	}
}

func TestG11DockPolicyProxy_GrantForAnotherAgentRefused(t *testing.T) {
	p := NewPolicyProxy(PolicyConfig{
		Grants: GrantFunc(func(string) ([]ToolGrant, error) {
			return []ToolGrant{policyGrantFor("agent-2", ActionKindTool, true, false)}, nil
		}),
		Caps:   SpendCapFunc(func(string) (SpendCap, bool, error) { return SpendCap{}, false, nil }),
		People: policyTestPeople(),
	})
	got := p.Decide(context.Background(), "agent-1", Action{Kind: ActionKindTool})
	if got.Lifts() {
		t.Fatalf("a grant for another agent must not allow this agent")
	}
}

func TestG11DockPolicyProxy_ConcurrentDecisionsStayClosed(t *testing.T) {
	p := policyProxyWith([]ToolGrant{policyGrantFor("agent-1", ActionKindSend, false, true)}, nil)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got := p.Decide(context.Background(), "agent-1", Action{Kind: ActionKindSend})
			if got.Lifts() {
				t.Errorf("an ask action must never lift on its own")
			}
		}()
	}
	wg.Wait()
	if len(p.Pending()) != 8 {
		t.Fatalf("every ask must raise its own card, got %d", len(p.Pending()))
	}
}
