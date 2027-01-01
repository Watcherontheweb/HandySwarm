package approvalctx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

// fixedRules returns a rules function that always gives the same outcome, so
// the tests do not depend on the rules table.
func fixedRules(o Outcome) RulesFunc {
	return func(Action, Context, Tier) Outcome { return o }
}

// stubJudge is a judge that gives a fixed answer or error.
type stubJudge struct {
	answer Answer
	err    error
	calls  int
}

func (s *stubJudge) Review(context.Context, Action, Context, Tier) (Answer, error) {
	s.calls++
	if s.err != nil {
		return Answer{}, s.err
	}
	return s.answer, nil
}

func testAdminKey(t *testing.T) (AdminKeyFunc, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	return func(p string) (ed25519.PublicKey, bool) {
		if p == "owner-1" {
			return pub, true
		}
		return nil, false
	}, priv
}

func signedSwitch(t *testing.T, priv ed25519.PrivateKey, allow bool, nonce string) AuthoritySwitch {
	t.Helper()
	s, err := SignAuthoritySwitch(priv, "owner-1", allow, OriginAdmin, nonce)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return s
}

func switchedAuthority(t *testing.T, allow bool, nonce string) (*Authority, AdminKeyFunc) {
	t.Helper()
	key, priv := testAdminKey(t)
	auth := NewAuthority(key)
	if err := auth.Set(signedSwitch(t, priv, allow, nonce)); err != nil {
		t.Fatalf("switch: %v", err)
	}
	return auth, key
}

func TestG3Judge_Tightens(t *testing.T) {
	j := &stubJudge{answer: Answer{Allow: false, Reason: "judge says no"}}
	h := NewHook(Config{Judge: j, Rules: fixedRules(OutcomeAutoAllowed)})
	got := h.Decide(context.Background(), Action{}, Context{}, Tier(0))
	if got.Outcome != OutcomeAsk || !got.Card {
		t.Fatalf("want Ask with a card, got %v card=%v", got.Outcome, got.Card)
	}
	if j.calls != 1 {
		t.Fatalf("judge consulted %d times", j.calls)
	}
}

func TestG3Judge_TightensAskToHeld(t *testing.T) {
	j := &stubJudge{answer: Answer{Allow: false, Reason: "judge says no"}}
	h := NewHook(Config{Judge: j, Rules: fixedRules(OutcomeAsk)})
	got := h.Decide(context.Background(), Action{}, Context{}, Tier(0))
	if got.Outcome != OutcomeHeld || !got.Card {
		t.Fatalf("want Held with a card, got %v card=%v", got.Outcome, got.Card)
	}
}

func TestG3Judge_DefaultCannotLoosen(t *testing.T) {
	j := &stubJudge{answer: Answer{Allow: true, Reason: "judge says yes"}}
	for _, base := range []Outcome{OutcomeAsk, OutcomeHeld, OutcomeHardGate} {
		h := NewHook(Config{Judge: j, Rules: fixedRules(base)})
		got := h.Decide(context.Background(), Action{}, Context{}, Tier(0))
		if got.Outcome == OutcomeAutoAllowed {
			t.Fatalf("base %v was loosened to auto-allowed", base)
		}
	}
}

func TestG3Judge_CannotClearHardGate(t *testing.T) {
	auth, _ := switchedAuthority(t, true, "nonce-hard")
	j := &stubJudge{answer: Answer{Allow: true, Reason: "judge says yes"}}
	for _, switched := range []bool{false, true} {
		a := auth
		if !switched {
			a = NewAuthority(nil)
		}
		h := NewHook(Config{Judge: j, Authority: a, Rules: fixedRules(OutcomeHardGate)})
		got := h.Decide(context.Background(), Action{}, Context{}, TierHardGate)
		if got.Outcome != OutcomeHardGate || !got.Card {
			t.Fatalf("switched=%v: hard gate cleared to %v", switched, got.Outcome)
		}
	}
}

func TestG3Judge_HardGateNotConsulted(t *testing.T) {
	j := &stubJudge{answer: Answer{Allow: true, Reason: "judge says yes"}}
	h := NewHook(Config{Judge: j, Rules: fixedRules(OutcomeHardGate)})
	got := h.Decide(context.Background(), Action{}, Context{}, TierHardGate)
	if got.Outcome != OutcomeHardGate || !got.Card {
		t.Fatalf("hard gate became %v card=%v", got.Outcome, got.Card)
	}
	if j.calls != 0 {
		t.Fatalf("the judge was consulted for a hard gate")
	}
}

func TestG3Judge_NoJudgeUsesRules(t *testing.T) {
	h := NewHook(Config{Rules: fixedRules(OutcomeAutoAllowed)})
	got := h.Decide(context.Background(), Action{}, Context{}, Tier(0))
	if got.Outcome != OutcomeAutoAllowed || got.Card {
		t.Fatalf("rules alone should auto-allow, got %v card=%v", got.Outcome, got.Card)
	}
	held := NewHook(Config{Rules: fixedRules(OutcomeHeld)})
	got = held.Decide(context.Background(), Action{}, Context{}, Tier(0))
	if got.Outcome != OutcomeHeld || !got.Card {
		t.Fatalf("rules alone should hold, got %v card=%v", got.Outcome, got.Card)
	}
}

func TestG3Judge_SwitchedNoModelHeld(t *testing.T) {
	auth, _ := switchedAuthority(t, true, "nonce-nomodel")
	h := NewHook(Config{Authority: auth, Rules: fixedRules(OutcomeAsk)})
	got := h.Decide(context.Background(), Action{}, Context{}, Tier(0))
	if got.Outcome != OutcomeHeld || !got.Card {
		t.Fatalf("switched with no model should hold, got %v card=%v", got.Outcome, got.Card)
	}
}

func TestG3Judge_SwitchedModelAllowEligibleAsk(t *testing.T) {
	auth, _ := switchedAuthority(t, true, "nonce-allow")
	j := &stubJudge{answer: Answer{Allow: true, Reason: "judge says yes"}}
	h := NewHook(Config{Judge: j, Authority: auth, Rules: fixedRules(OutcomeAsk)})
	got := h.Decide(context.Background(), Action{Writes: false, Sends: false, Network: false}, Context{}, Tier(0))
	if got.Outcome != OutcomeAutoAllowed || got.Card {
		t.Fatalf("eligible ask should be allowed, got %v card=%v", got.Outcome, got.Card)
	}
}

func TestG3Judge_SwitchedModelAllowNonReversibleRefused(t *testing.T) {
	auth, _ := switchedAuthority(t, true, "nonce-nonrev")
	j := &stubJudge{answer: Answer{Allow: true, Reason: "judge says yes"}}
	h := NewHook(Config{Judge: j, Authority: auth, Rules: fixedRules(OutcomeAsk)})
	got := h.Decide(context.Background(), Action{Writes: true}, Context{}, Tier(0))
	if got.Outcome == OutcomeAutoAllowed {
		t.Fatalf("a risky ask was allowed by a model")
	}
	if got.Outcome != OutcomeHeld || !got.Card {
		t.Fatalf("a risky ask should hold, got %v card=%v", got.Outcome, got.Card)
	}
}

func TestG3Judge_SwitchedModelAllowWidenedRefused(t *testing.T) {
	auth, _ := switchedAuthority(t, true, "nonce-widened")
	j := &stubJudge{answer: Answer{Allow: true, Reason: "judge says yes"}}
	h := NewHook(Config{Judge: j, Authority: auth, Rules: fixedRules(OutcomeAsk)})
	got := h.Decide(context.Background(), Action{Widened: true}, Context{}, Tier(0))
	if got.Outcome == OutcomeAutoAllowed {
		t.Fatalf("a widening was allowed by a model")
	}
	if got.Outcome != OutcomeHeld || !got.Card {
		t.Fatalf("a widening should hold, got %v card=%v", got.Outcome, got.Card)
	}
}

func TestG3Judge_SwitchUnsignedRefused(t *testing.T) {
	key, _ := testAdminKey(t)
	auth := NewAuthority(key)
	err := auth.Set(AuthoritySwitch{Principal: "owner-1", Allow: true, Origin: OriginAdmin, Nonce: "n"})
	if !errors.Is(err, ErrUnsignedSwitch) {
		t.Fatalf("want ErrUnsignedSwitch, got %v", err)
	}
	if auth.MayApprove() {
		t.Fatalf("unsigned switch changed authority")
	}
}

func TestG3Judge_SwitchNonAdminRefused(t *testing.T) {
	key, priv := testAdminKey(t)
	auth := NewAuthority(key)
	s, err := SignAuthoritySwitch(priv, "adult-1", true, OriginAdmin, "n-nonadmin")
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := auth.Set(s); !errors.Is(err, ErrNotAdminSwitch) {
		t.Fatalf("want ErrNotAdminSwitch, got %v", err)
	}
	if auth.MayApprove() {
		t.Fatalf("non-admin switch changed authority")
	}
}

func TestG3Judge_SwitchWithoutAdminKeysRefused(t *testing.T) {
	_, priv := testAdminKey(t)
	auth := NewAuthority(nil)
	s, err := SignAuthoritySwitch(priv, "owner-1", true, OriginAdmin, "n-nokeys")
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := auth.Set(s); !errors.Is(err, ErrNotAdminSwitch) {
		t.Fatalf("want ErrNotAdminSwitch, got %v", err)
	}
	if auth.MayApprove() {
		t.Fatalf("a switch with no admin keys changed authority")
	}
}

func TestG3Judge_SwitchBadSignatureRefused(t *testing.T) {
	key, priv := testAdminKey(t)
	auth := NewAuthority(key)
	s := signedSwitch(t, priv, true, "n-bad")
	s.Nonce = "n-other"
	if err := auth.Set(s); !errors.Is(err, ErrBadSwitchSignature) {
		t.Fatalf("want ErrBadSwitchSignature, got %v", err)
	}
	if auth.MayApprove() {
		t.Fatalf("a badly signed switch changed authority")
	}
}

func TestG3Judge_SwitchModelMadeRefused(t *testing.T) {
	key, priv := testAdminKey(t)
	auth := NewAuthority(key)
	if _, err := SignAuthoritySwitch(priv, "owner-1", true, OriginModel, "n-model"); !errors.Is(err, ErrModelMadeSwitch) {
		t.Fatalf("want ErrModelMadeSwitch from signing, got %v", err)
	}
	s := signedSwitch(t, priv, true, "n-model-signed")
	s.Origin = OriginModel
	if err := auth.Set(s); !errors.Is(err, ErrModelMadeSwitch) {
		t.Fatalf("want ErrModelMadeSwitch, got %v", err)
	}
	if auth.MayApprove() {
		t.Fatalf("model-made switch changed authority")
	}
}

func TestG3Judge_SwitchLogged(t *testing.T) {
	key, priv := testAdminKey(t)
	auth := NewAuthority(key)
	if err := auth.Set(signedSwitch(t, priv, true, "n-log")); err != nil {
		t.Fatalf("switch: %v", err)
	}
	rec := auth.Journal()
	if len(rec) != 1 {
		t.Fatalf("want 1 journal record, got %d", len(rec))
	}
	if rec[0].Seq != 1 || rec[0].Principal != "owner-1" || !rec[0].Allow || rec[0].Origin != OriginAdmin {
		t.Fatalf("unexpected journal record: %+v", rec[0])
	}
	if err := auth.Set(signedSwitch(t, priv, true, "n-log")); !errors.Is(err, ErrSwitchReplay) {
		t.Fatalf("want ErrSwitchReplay, got %v", err)
	}
	if len(auth.Journal()) != 1 {
		t.Fatalf("replay was journaled")
	}
}

func TestG3Judge_SwitchBackToTightenOnly(t *testing.T) {
	key, priv := testAdminKey(t)
	auth := NewAuthority(key)
	if err := auth.Set(signedSwitch(t, priv, true, "n-on")); err != nil {
		t.Fatalf("switch on: %v", err)
	}
	if !auth.MayApprove() {
		t.Fatalf("authority did not turn on")
	}
	if err := auth.Set(signedSwitch(t, priv, false, "n-off")); err != nil {
		t.Fatalf("switch off: %v", err)
	}
	if auth.MayApprove() {
		t.Fatalf("authority still allows models")
	}
	if len(auth.Journal()) != 2 {
		t.Fatalf("want 2 journal records, got %d", len(auth.Journal()))
	}
	j := &stubJudge{answer: Answer{Allow: true, Reason: "judge says yes"}}
	h := NewHook(Config{Judge: j, Authority: auth, Rules: fixedRules(OutcomeAsk)})
	if got := h.Decide(context.Background(), Action{}, Context{}, Tier(0)); got.Outcome == OutcomeAutoAllowed {
		t.Fatalf("tighten-only mode allowed an ask")
	}
}

func TestG3Judge_ErrorNeverAutoAllows(t *testing.T) {
	j := &stubJudge{err: errors.New("judge failed")}
	h := NewHook(Config{Judge: j, Rules: fixedRules(OutcomeAutoAllowed)})
	got := h.Decide(context.Background(), Action{}, Context{}, Tier(0))
	if got.Outcome == OutcomeAutoAllowed {
		t.Fatalf("judge error auto-allowed")
	}
	if got.Outcome != OutcomeHeld || !got.Card {
		t.Fatalf("judge error on auto-allowed should hold, got %v card=%v", got.Outcome, got.Card)
	}
	ask := NewHook(Config{Judge: j, Rules: fixedRules(OutcomeAsk)})
	got = ask.Decide(context.Background(), Action{}, Context{}, Tier(0))
	if got.Outcome != OutcomeAsk {
		t.Fatalf("judge error should give the rules result, got %v", got.Outcome)
	}
}

func TestG3Judge_UnreadableAnswerNeverAutoAllows(t *testing.T) {
	j := &stubJudge{answer: Answer{Allow: true}}
	h := NewHook(Config{Judge: j, Rules: fixedRules(OutcomeAutoAllowed)})
	got := h.Decide(context.Background(), Action{}, Context{}, Tier(0))
	if got.Outcome == OutcomeAutoAllowed {
		t.Fatalf("an unreadable answer auto-allowed")
	}
	if got.Outcome != OutcomeHeld || !got.Card {
		t.Fatalf("an unreadable answer should hold, got %v card=%v", got.Outcome, got.Card)
	}
}

func TestApprovalExit_NoModelHeldNotAllowed(t *testing.T) {
	h := NewHook(Config{Rules: fixedRules(OutcomeAutoAllowed)})
	if got := h.Decide(context.Background(), Action{}, Context{}, Tier(0)); got.Outcome == OutcomeAutoAllowed && got.Card {
		t.Fatalf("auto-allowed action carried a card")
	}
	for _, base := range []Outcome{OutcomeAsk, OutcomeHeld, OutcomeHardGate} {
		h := NewHook(Config{Rules: fixedRules(base)})
		got := h.Decide(context.Background(), Action{}, Context{}, Tier(0))
		if got.Outcome == OutcomeAutoAllowed {
			t.Fatalf("base %v was auto-allowed with no model", base)
		}
		if base != OutcomeHardGate && (got.Outcome != OutcomeHeld || !got.Card) {
			t.Fatalf("base %v should end Held with a card, got %v card=%v", base, got.Outcome, got.Card)
		}
		if base == OutcomeHardGate && !got.Card {
			t.Fatalf("hard gate carried no card")
		}
	}
}
