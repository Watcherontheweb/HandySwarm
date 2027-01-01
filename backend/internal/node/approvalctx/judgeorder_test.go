package approvalctx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/inventory"
)

type judgeClock struct{ now int64 }

func (c *judgeClock) Fn() Clock        { return func() int64 { return c.now } }
func (c *judgeClock) Advance(ms int64) { c.now += ms }

// judgeBusy is any state the live inventory does not treat as idle.
const judgeBusy = inventory.State("busy")

// judgeOpenSpend is an open household spend cap so a cloud step can be reached.
var judgeOpenSpend = SpendCap{Limit: 1000000}

func judgeItem(id string) Item {
	return Item{
		ID:          id,
		ActionKind:  "tool_call",
		Tool:        "shell",
		RiskClass:   "medium",
		ScopeFlags:  []string{"workspace", "local_only"},
		ReasonCodes: []string{"write_outside_workspace"},
		ModelID:     "judge-model-1",
	}
}

func judgeMachine(label string, state inventory.State, allowed bool, models []string, approved bool) Machine {
	return Machine{
		Label:         label,
		State:         state,
		PolicyAllowed: allowed,
		Installed:     models,
		Approved:      approved,
	}
}

func idleMachine(label string) Machine {
	return judgeMachine(label, inventory.StateIdle, true, []string{"judge-model-1"}, true)
}

func busyMachine(label string) Machine {
	return judgeMachine(label, judgeBusy, true, []string{"judge-model-1"}, true)
}

func holdRules(Action, Context, Tier) Decision  { return DecisionHold }
func allowRules(Action, Context, Tier) Decision { return DecisionAllow }

func judgeKeys(pub ed25519.PublicKey) AdminKeyFunc {
	return func(principal string) (ed25519.PublicKey, bool) {
		if principal == "owner-1" {
			return pub, true
		}
		return nil, false
	}
}

func TestG3JudgeOrder_RunningJudgeUsedFirst(t *testing.T) {
	clk := &judgeClock{now: 1000}
	called := 0
	src := Sources{
		Method: JudgeMethodSingleJudge,
		Clock:  clk.Fn(),
		Inventory: InventoryFunc(func() []Machine {
			return []Machine{judgeMachine("node-a", judgeBusy, true, nil, true)}
		}),
		Running: RunningFunc(func(m Machine) (Answerer, bool) {
			if m.Label != "node-a" {
				return nil, false
			}
			return AnswererFunc(func(context.Context, Summary) (Decision, error) {
				called++
				return DecisionDeny, nil
			}), true
		}),
		Starter: StarterFunc(func(context.Context, Machine, string, Deadline) (Answerer, error) {
			t.Fatal("an on-demand judge must not start while a judge is already running")
			return nil, errors.New("not reached")
		}),
		Cloud: CloudFunc(func(context.Context, Summary) (Decision, error) {
			t.Fatal("the cloud must not be called while a running judge answers")
			return DecisionHold, errors.New("not reached")
		}),
		Rules: holdRules,
	}
	pick := FindJudge(context.Background(), judgeItem("item-1"), src)
	if called != 1 {
		t.Fatalf("the running judge must answer once, got %d", called)
	}
	if pick.Source != StepRunning {
		t.Fatalf("the running judge must be the source, got %s", pick.Source)
	}
	if pick.Decision != DecisionDeny {
		t.Fatalf("the running judge decision must stand, got %s", pick.Decision)
	}
}

func TestG3JudgeOrder_OnDemandOnlyOnIdleAllowedMachine(t *testing.T) {
	clk := &judgeClock{now: 1000}
	var placed string
	src := Sources{
		Method:  JudgeMethodSingleJudge,
		Clock:   clk.Fn(),
		Running: RunningFunc(func(Machine) (Answerer, bool) { return nil, false }),
		Inventory: InventoryFunc(func() []Machine {
			return []Machine{
				busyMachine("node-a"),
				judgeMachine("node-b", inventory.StateIdle, false, []string{"judge-model-1"}, true),
				judgeMachine("node-c", inventory.StateIdle, true, []string{"other-model"}, true),
				idleMachine("node-d"),
			}
		}),
		Starter: StarterFunc(func(_ context.Context, m Machine, modelID string, _ Deadline) (Answerer, error) {
			placed = m.Label + " " + modelID
			return AnswererFunc(func(context.Context, Summary) (Decision, error) { return DecisionDeny, nil }), nil
		}),
		Rules: holdRules,
	}
	pick := FindJudge(context.Background(), judgeItem("item-1"), src)
	if placed != "node-d judge-model-1" {
		t.Fatalf("the judge must start only on the idle allowed machine, got %q", placed)
	}
	if pick.Source != StepOnDemand {
		t.Fatalf("the on-demand judge must be the source, got %s", pick.Source)
	}
}

func TestG3JudgeOrder_BusyMachineSkipsToNextStep(t *testing.T) {
	clk := &judgeClock{now: 1000}
	started := 0
	src := Sources{
		Method:     JudgeMethodSingleJudge,
		Clock:      clk.Fn(),
		Spend:      judgeOpenSpend,
		Running:    RunningFunc(func(Machine) (Answerer, bool) { return nil, false }),
		CloudOptIn: true,
		Inventory: InventoryFunc(func() []Machine {
			return []Machine{busyMachine("node-a")}
		}),
		Starter: StarterFunc(func(context.Context, Machine, string, Deadline) (Answerer, error) {
			started++
			return nil, errors.New("not reached")
		}),
		Cloud: CloudFunc(func(context.Context, Summary) (Decision, error) {
			return DecisionDeny, nil
		}),
		Rules: holdRules,
	}
	pick := FindJudge(context.Background(), judgeItem("item-1"), src)
	if started != 0 {
		t.Fatalf("a busy machine must never be used, starts=%d", started)
	}
	if pick.Source != StepCloud {
		t.Fatalf("a busy machine must skip to the next step, got %s", pick.Source)
	}
}

func TestG3JudgeOrder_ColdStartTimeoutMovesOn(t *testing.T) {
	clk := &judgeClock{now: 1000}
	cloudCalled := 0
	src := Sources{
		Method:     JudgeMethodSingleJudge,
		Clock:      clk.Fn(),
		Spend:      judgeOpenSpend,
		CloudOptIn: true,
		Limits: Limits{
			ColdStartMs:       60000,
			AnswerMs:          20000,
			CloudTimeoutMs:    15000,
			CloudInputTokens:  1000,
			CloudOutputTokens: 50,
			CloudCallsPerDay:  5,
		},
		Running: RunningFunc(func(Machine) (Answerer, bool) { return nil, false }),
		Inventory: InventoryFunc(func() []Machine {
			return []Machine{idleMachine("node-a")}
		}),
		Starter: StarterFunc(func(_ context.Context, _ Machine, _ string, _ Deadline) (Answerer, error) {
			clk.Advance(61000)
			return AnswererFunc(func(context.Context, Summary) (Decision, error) { return DecisionDeny, nil }), nil
		}),
		Cloud: CloudFunc(func(context.Context, Summary) (Decision, error) {
			cloudCalled++
			return DecisionDeny, nil
		}),
		Rules: holdRules,
	}
	pick := FindJudge(context.Background(), judgeItem("item-1"), src)
	if cloudCalled != 1 {
		t.Fatalf("a cold-start timeout must move on to the next step, calls=%d", cloudCalled)
	}
	if pick.Source != StepCloud {
		t.Fatalf("the cold-start timeout must move on, got %s", pick.Source)
	}
	if pick.Decision != DecisionDeny {
		t.Fatalf("the cloud answer must stand, got %s", pick.Decision)
	}
}

func TestG3JudgeOrder_NonUrgentQueuedWhileLoading(t *testing.T) {
	clk := &judgeClock{now: 1000}
	q := NewMemoryQueue()
	src := Sources{
		Method:  JudgeMethodSingleJudge,
		Clock:   clk.Fn(),
		Queue:   q,
		Running: RunningFunc(func(Machine) (Answerer, bool) { return nil, false }),
		Inventory: InventoryFunc(func() []Machine {
			return []Machine{idleMachine("node-a")}
		}),
		Starter: StarterFunc(func(context.Context, Machine, string, Deadline) (Answerer, error) {
			return nil, errors.New("the judge is still loading")
		}),
		Rules: holdRules,
	}
	pick := FindJudge(context.Background(), judgeItem("item-1"), src)
	if q.Len() != 1 {
		t.Fatalf("a non-urgent item must wait in the queue, len=%d", q.Len())
	}
	if !pick.Queued {
		t.Fatal("the pick must report the item is queued")
	}
	if !pick.Held() {
		t.Fatal("a queued item is held, never allowed")
	}
}

func TestG3JudgeOrder_UrgentNotQueued(t *testing.T) {
	clk := &judgeClock{now: 1000}
	q := NewMemoryQueue()
	cloudCalled := 0
	item := judgeItem("item-1")
	item.Urgent = true
	src := Sources{
		Method:     JudgeMethodSingleJudge,
		Clock:      clk.Fn(),
		Queue:      q,
		Spend:      judgeOpenSpend,
		CloudOptIn: true,
		Running:    RunningFunc(func(Machine) (Answerer, bool) { return nil, false }),
		Inventory: InventoryFunc(func() []Machine {
			return []Machine{idleMachine("node-a")}
		}),
		Starter: StarterFunc(func(context.Context, Machine, string, Deadline) (Answerer, error) {
			t.Fatal("an urgent item must not wait for a cold start")
			return nil, errors.New("not reached")
		}),
		Cloud: CloudFunc(func(context.Context, Summary) (Decision, error) {
			cloudCalled++
			return DecisionDeny, nil
		}),
		Rules: holdRules,
	}
	pick := FindJudge(context.Background(), item, src)
	if q.Len() != 0 {
		t.Fatalf("an urgent item must never be queued, len=%d", q.Len())
	}
	if cloudCalled != 1 {
		t.Fatalf("an urgent item must go to the next step, calls=%d", cloudCalled)
	}
	if pick.Source != StepCloud {
		t.Fatalf("an urgent item must go to the next step, got %s", pick.Source)
	}
}

func TestG3JudgeOrder_CloudSkippedWhenOff(t *testing.T) {
	clk := &judgeClock{now: 1000}
	called := 0
	src := Sources{
		Method:     JudgeMethodSingleJudge,
		Clock:      clk.Fn(),
		CloudOptIn: false,
		Cloud: CloudFunc(func(context.Context, Summary) (Decision, error) {
			called++
			return DecisionAllow, nil
		}),
		Rules: holdRules,
	}
	pick := FindJudge(context.Background(), judgeItem("item-1"), src)
	if called != 0 {
		t.Fatalf("the cloud is opt-in only and off by default, calls=%d", called)
	}
	if pick.Source != StepRules {
		t.Fatalf("with the cloud off the rules decide, got %s", pick.Source)
	}
	if !pick.Held() {
		t.Fatal("an unclear item is held")
	}
}

func TestG3JudgeOrder_PrivateJobNeverCloud(t *testing.T) {
	clk := &judgeClock{now: 1000}
	called := 0
	item := judgeItem("item-1")
	item.Private = true
	item.Category = "family"
	item.Provider = "provider-a"
	src := Sources{
		Method:     JudgeMethodSingleJudge,
		Clock:      clk.Fn(),
		CloudOptIn: true,
		Spend:      judgeOpenSpend,
		Cloud: CloudFunc(func(context.Context, Summary) (Decision, error) {
			called++
			return DecisionAllow, nil
		}),
		Rules: holdRules,
	}
	pick := FindJudge(context.Background(), item, src)
	if called != 0 {
		t.Fatalf("a private-marked job never goes to the cloud, calls=%d", called)
	}
	if !pick.Held() {
		t.Fatal("a private-marked job is held, never allowed")
	}
}

func TestG3JudgeOrder_CloudSummaryRedacted(t *testing.T) {
	clk := &judgeClock{now: 1000}
	item := judgeItem("item-1")
	item.ActionKind = "tool_call"
	item.Tool = "shell"
	item.RiskClass = "medium"
	item.ScopeFlags = []string{
		"workspace",
		"/srv/data/private/file.txt",
		"someone@example.test",
		"555-010-1234",
		"the body of the message goes here",
	}
	item.ReasonCodes = []string{"write_outside_workspace", "token=abc123secret"}
	var got Summary
	src := Sources{
		Method:     JudgeMethodSingleJudge,
		Clock:      clk.Fn(),
		CloudOptIn: true,
		Spend:      judgeOpenSpend,
		Cloud: CloudFunc(func(_ context.Context, in Summary) (Decision, error) {
			got = in
			return DecisionDeny, nil
		}),
		Rules: holdRules,
	}
	pick := FindJudge(context.Background(), item, src)
	if pick.Source != StepCloud {
		t.Fatalf("the cloud judge must answer, got %s", pick.Source)
	}
	if !got.Clean() {
		t.Fatalf("the cloud summary must be redacted, got %v", got)
	}
	fields := append([]string{got.ActionKind, got.Tool, got.RiskClass}, got.ScopeFlags...)
	fields = append(fields, got.ReasonCodes...)
	for _, f := range fields {
		for _, bad := range []string{"@", "/", "\\", " ", "example", "555", "secret", "body"} {
			if strings.Contains(f, bad) {
				t.Fatalf("the cloud summary must not carry %q, got %q", bad, f)
			}
		}
	}
	if len(got.ScopeFlags) != 1 || got.ScopeFlags[0] != "workspace" {
		t.Fatalf("only fixed vocabulary tokens may leave the node, got %v", got.ScopeFlags)
	}
	if len(got.ReasonCodes) != 1 || got.ReasonCodes[0] != "write_outside_workspace" {
		t.Fatalf("only fixed reason codes may leave the node, got %v", got.ReasonCodes)
	}
}

func TestG3JudgeOrder_CloudOverBudgetHeld(t *testing.T) {
	clk := &judgeClock{now: 1000}
	called := 0
	src := Sources{
		Method:     JudgeMethodSingleJudge,
		Clock:      clk.Fn(),
		CloudOptIn: true,
		Spend:      SpendCap{Limit: 10, Used: 9},
		Cloud: CloudFunc(func(context.Context, Summary) (Decision, error) {
			called++
			return DecisionAllow, nil
		}),
		Rules: holdRules,
	}
	pick := FindJudge(context.Background(), judgeItem("item-1"), src)
	if called != 0 {
		t.Fatalf("an over-budget call must not be made, calls=%d", called)
	}
	if pick.Source != StepRules || !pick.Held() {
		t.Fatalf("over budget means held, got %s %s", pick.Source, pick.Decision)
	}
}

func TestG3JudgeOrder_CloudOverDailyCapHeld(t *testing.T) {
	clk := &judgeClock{now: 1000}
	limits := DefaultLimits()
	limits.CloudCallsPerDay = 1
	gate := NewCloudGate(limits, SpendCap{Limit: 100000}, clk.Fn())
	gate.Charge(10, 5)
	called := 0
	src := Sources{
		Method:     JudgeMethodSingleJudge,
		Clock:      clk.Fn(),
		CloudOptIn: true,
		Limits:     limits,
		Gate:       gate,
		Cloud: CloudFunc(func(context.Context, Summary) (Decision, error) {
			called++
			return DecisionAllow, nil
		}),
		Rules: holdRules,
	}
	pick := FindJudge(context.Background(), judgeItem("item-1"), src)
	if called != 0 {
		t.Fatalf("a closed daily cap must not be called, calls=%d", called)
	}
	if pick.Source != StepRules || !pick.Held() {
		t.Fatalf("the daily cap means held, got %s %s", pick.Source, pick.Decision)
	}
}

func TestG3JudgeOrder_CloudClosedSpendCapHeld(t *testing.T) {
	clk := &judgeClock{now: 1000}
	called := 0
	src := Sources{
		Method:     JudgeMethodSingleJudge,
		Clock:      clk.Fn(),
		CloudOptIn: true,
		Spend:      SpendCap{Limit: 0, Used: 0},
		Cloud: CloudFunc(func(context.Context, Summary) (Decision, error) {
			called++
			return DecisionAllow, nil
		}),
		Rules: holdRules,
	}
	pick := FindJudge(context.Background(), judgeItem("item-1"), src)
	if called != 0 {
		t.Fatalf("a closed spend cap must not be called, calls=%d", called)
	}
	if pick.Source != StepRules || !pick.Held() {
		t.Fatalf("a closed spend cap means held, got %s %s", pick.Source, pick.Decision)
	}
}

func TestG3JudgeOrder_CloudTimeoutHeld(t *testing.T) {
	clk := &judgeClock{now: 1000}
	called := 0
	src := Sources{
		Method:     JudgeMethodSingleJudge,
		Clock:      clk.Fn(),
		CloudOptIn: true,
		Spend:      judgeOpenSpend,
		Limits: Limits{
			ColdStartMs:       60000,
			AnswerMs:          20000,
			CloudTimeoutMs:    15000,
			CloudInputTokens:  1000,
			CloudOutputTokens: 50,
			CloudCallsPerDay:  5,
		},
		Cloud: CloudFunc(func(context.Context, Summary) (Decision, error) {
			called++
			clk.Advance(16000)
			return DecisionAllow, nil
		}),
		Rules: holdRules,
	}
	pick := FindJudge(context.Background(), judgeItem("item-1"), src)
	if called != 1 {
		t.Fatalf("the cloud call must be attempted once, calls=%d", called)
	}
	if pick.Source != StepRules {
		t.Fatalf("a cloud timeout moves on to the rules, got %s", pick.Source)
	}
	if !pick.Held() {
		t.Fatal("a cloud timeout means held, never allowed")
	}
}

func TestG3JudgeOrder_NoJudgeFallsBackToRules(t *testing.T) {
	clk := &judgeClock{now: 1000}
	called := 0
	src := Sources{
		Method:     JudgeMethodSingleJudge,
		Clock:      clk.Fn(),
		CloudOptIn: false,
		Rules:      holdRules,
		Cloud: CloudFunc(func(context.Context, Summary) (Decision, error) {
			called++
			return DecisionAllow, nil
		}),
	}
	pick := FindJudge(context.Background(), judgeItem("item-1"), src)
	if called != 0 {
		t.Fatalf("the cloud is off, calls=%d", called)
	}
	if pick.Source != StepRules {
		t.Fatalf("with no judge the rules decide, got %s", pick.Source)
	}
	if !pick.Held() {
		t.Fatal("anything the rules cannot clear is held, never allowed")
	}
	if len(pick.Steps) != 4 {
		t.Fatalf("every step must be logged, got %d", len(pick.Steps))
	}
}

func TestG3JudgeOrder_RulesClearItemAllows(t *testing.T) {
	clk := &judgeClock{now: 1000}
	src := Sources{
		Method: JudgeMethodSingleJudge,
		Clock:  clk.Fn(),
		Rules:  allowRules,
	}
	pick := FindJudge(context.Background(), judgeItem("item-1"), src)
	if pick.Decision != DecisionAllow {
		t.Fatalf("the fixed rules may clear an item, got %s", pick.Decision)
	}
}

func TestG3JudgeOrder_JudgeNeverLoosensInDefaultMode(t *testing.T) {
	clk := &judgeClock{now: 1000}
	src := Sources{
		Method:     JudgeMethodSingleJudge,
		Clock:      clk.Fn(),
		CloudOptIn: true,
		Spend:      judgeOpenSpend,
		Rules:      holdRules,
		Cloud: CloudFunc(func(context.Context, Summary) (Decision, error) {
			return DecisionAllow, nil
		}),
	}
	pick := FindJudge(context.Background(), judgeItem("item-1"), src)
	if pick.Decision != DecisionHold {
		t.Fatalf("a judge may only tighten, got %s", pick.Decision)
	}
	if !pick.Held() {
		t.Fatal("a held item stays held")
	}
}

func TestG3JudgeOrder_RulesOnlyLoadsNoModel(t *testing.T) {
	clk := &judgeClock{now: 1000}
	src := Sources{
		Method:     JudgeMethodRulesOnly,
		Clock:      clk.Fn(),
		CloudOptIn: true,
		Inventory: InventoryFunc(func() []Machine {
			return []Machine{idleMachine("node-a")}
		}),
		Running: RunningFunc(func(Machine) (Answerer, bool) {
			t.Fatal("rules only calls no judge")
			return nil, false
		}),
		Starter: StarterFunc(func(context.Context, Machine, string, Deadline) (Answerer, error) {
			t.Fatal("rules only loads no model")
			return nil, errors.New("not reached")
		}),
		Cloud: CloudFunc(func(context.Context, Summary) (Decision, error) {
			t.Fatal("rules only calls no cloud")
			return DecisionHold, errors.New("not reached")
		}),
		Rules: holdRules,
	}
	pick := FindJudge(context.Background(), judgeItem("item-1"), src)
	if pick.Source != StepRules {
		t.Fatalf("rules only is decided by the rules, got %s", pick.Source)
	}
	if !pick.Held() {
		t.Fatal("anything the rules cannot clear is held")
	}
	for _, s := range pick.Steps {
		if s.Step != StepRules && !s.Skipped {
			t.Fatalf("rules only must skip every other step, got %s", s.Line())
		}
	}
}

func TestG3JudgeOrder_MethodChangeUnsignedRefused(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	keys := judgeKeys(pub)
	s := NewSettings()
	if err := s.SetMethod(JudgeMethodCouncil, SignedAdmin{}, keys); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("an unsigned method change must be refused, got %v", err)
	}
	if s.Method() != JudgeMethodSingleJudge {
		t.Fatalf("the method must not change, got %s", s.Method())
	}
	if len(s.Journal()) != 0 {
		t.Fatalf("a refused change is not logged, got %d", len(s.Journal()))
	}
	other := SignedAdmin{Principal: "adult-1", Signature: ed25519.Sign(priv, MethodPreimage(JudgeMethodCouncil))}
	if err := s.SetMethod(JudgeMethodCouncil, other, keys); !errors.Is(err, ErrUnknownAdmin) {
		t.Fatalf("a non-admin method change must be refused, got %v", err)
	}
	signed := SignAdmin(priv, "owner-1", MethodPreimage(JudgeMethodCouncil))
	if err := s.SetMethod(JudgeMethodCouncil, signed, keys); err != nil {
		t.Fatalf("a signed admin method change must apply: %v", err)
	}
	if s.Method() != JudgeMethodCouncil {
		t.Fatalf("the method must change, got %s", s.Method())
	}
	if len(s.Journal()) != 1 {
		t.Fatalf("a signed change is logged, got %d", len(s.Journal()))
	}
}

func TestG3JudgeOrder_UserLimitsReplaceDefaults(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	keys := judgeKeys(pub)
	s := NewSettings()
	next := Limits{
		ColdStartMs:       5000,
		AnswerMs:          3000,
		CloudTimeoutMs:    4000,
		CloudInputTokens:  200,
		CloudOutputTokens: 20,
		CloudCallsPerDay:  3,
	}
	signed := SignAdmin(priv, "owner-1", LimitsPreimage(next))
	if err := s.SetLimits(next, signed, keys); err != nil {
		t.Fatalf("a signed limit change must apply: %v", err)
	}
	if s.Limits() != next {
		t.Fatalf("user-set limits must replace the defaults, got %s", s.Limits())
	}
	if len(s.Journal()) != 1 {
		t.Fatalf("a signed limit change is logged, got %d", len(s.Journal()))
	}
	bad := next
	bad.AnswerMs = 0
	if err := s.SetLimits(bad, SignAdmin(priv, "owner-1", LimitsPreimage(bad)), keys); !errors.Is(err, ErrBadLimits) {
		t.Fatalf("an out-of-range limit must be refused, got %v", err)
	}
}

func TestG3JudgeOrder_LimitChangeUnsignedRefused(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	keys := judgeKeys(pub)
	s := NewSettings()
	next := Limits{
		ColdStartMs:       5000,
		AnswerMs:          3000,
		CloudTimeoutMs:    4000,
		CloudInputTokens:  200,
		CloudOutputTokens: 20,
		CloudCallsPerDay:  3,
	}
	if err := s.SetLimits(next, SignedAdmin{}, keys); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("an unsigned limit change must be refused, got %v", err)
	}
	if s.Limits() != DefaultLimits() {
		t.Fatalf("the defaults must stand, got %s", s.Limits())
	}
	if err := s.SetCloudOptIn(true, SignedAdmin{}, keys); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("an unsigned cloud opt-in must be refused, got %v", err)
	}
	if s.CloudOptIn() {
		t.Fatal("the cloud stays off by default")
	}
}

func TestG3JudgeOrder_LogListsSteps(t *testing.T) {
	clk := &judgeClock{now: 1000}
	var lines []string
	src := Sources{
		Method:     JudgeMethodSingleJudge,
		Clock:      clk.Fn(),
		Log:        func(s StepLog) { lines = append(lines, s.Line()) },
		CloudOptIn: false,
		Rules:      holdRules,
		Cloud: CloudFunc(func(context.Context, Summary) (Decision, error) {
			return DecisionAllow, nil
		}),
	}
	pick := FindJudge(context.Background(), judgeItem("item-1"), src)
	if len(lines) != 4 || len(lines) != len(pick.Steps) {
		t.Fatalf("every step must be logged, got %v", lines)
	}
	for i, want := range StepSources() {
		if pick.Steps[i].Step != want {
			t.Fatalf("step %d must be %s, got %s", i, want, pick.Steps[i].Step)
		}
	}
	if pick.Steps[0].Step != StepRunning || !pick.Steps[0].Skipped {
		t.Fatal("the running step must be logged as skipped")
	}
	if pick.Steps[3].Step != StepRules || !pick.Steps[3].Tried {
		t.Fatal("the rules step must be logged as tried")
	}
	joined := strings.Join(lines, "\n")
	for _, bad := range []string{"@", "/", "judge-model-1", "workspace"} {
		if strings.Contains(joined, bad) {
			t.Fatalf("the step log carries no content, found %q", bad)
		}
	}
}
