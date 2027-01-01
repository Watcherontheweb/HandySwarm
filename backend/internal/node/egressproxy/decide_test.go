package egressproxy

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestApprovalExit_EgressGrantedLookupPassesWithoutMethod(t *testing.T) {
	called := false
	gate := NewUnlistedGate(UnlistedGateConfig{
		Decider: UnlistedDeciderFunc(func(context.Context, UnlistedRequest) (Verdict, error) {
			called = true
			return Verdict{Allow: true, Source: VerdictRules}, nil
		}),
		Grant: TaskGrantFunc(func(taskID, destination string, shape RequestShape) bool {
			return taskID == "task-1" && destination == "models.example" && shape.Method == "GET"
		}),
	})
	req := UnlistedRequest{
		TaskID:      "task-1",
		Destination: "models.example",
		Purpose:     "fetch a model index",
		Shape:       RequestShape{Method: "GET", PathPattern: "/index"},
	}
	out, err := gate.Decide(context.Background(), req)
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if !out.Passed || out.Held {
		t.Fatalf("granted lookup must pass, got %+v", out)
	}
	if called {
		t.Fatal("the decision method must not be consulted for a granted lookup")
	}
	if len(gate.Decisions()) != 0 {
		t.Fatalf("a granted lookup records no decision, got %+v", gate.Decisions())
	}
}

func TestApprovalExit_EgressUnlistedGoesToMethod(t *testing.T) {
	var seen UnlistedRequest
	calls := 0
	gate := NewUnlistedGate(UnlistedGateConfig{
		Decider: UnlistedDeciderFunc(func(_ context.Context, req UnlistedRequest) (Verdict, error) {
			calls++
			seen = req
			return Verdict{Allow: false, Reason: "not on the list", Source: VerdictRules}, nil
		}),
	})
	req := UnlistedRequest{
		TaskID:      "task-1",
		Destination: "other.example",
		Purpose:     "look up a package",
		Shape:       RequestShape{Method: "GET", PathPattern: "/pkg", QueryParams: []string{"q"}},
	}
	out, err := gate.Decide(context.Background(), req)
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if !out.Held || out.Passed {
		t.Fatalf("deny must be held and nothing must pass, got %+v", out)
	}
	if calls != 1 {
		t.Fatalf("the method must be consulted once, got %d", calls)
	}
	if seen.TaskID != "task-1" || seen.Destination != "other.example" || seen.Purpose != "look up a package" {
		t.Fatalf("the method must receive the task id, destination and purpose, got %+v", seen)
	}
	if len(seen.Shape.QueryParams) != 1 || seen.Shape.QueryParams[0] != "q" {
		t.Fatalf("the method must receive the request shape, got %+v", seen.Shape)
	}
	decisions := gate.Decisions()
	if len(decisions) != 1 {
		t.Fatalf("one decision must be recorded, got %d", len(decisions))
	}
	if decisions[0].Reason != "not on the list" {
		t.Fatalf("the reason must be recorded, got %q", decisions[0].Reason)
	}
	if decisions[0].TaskID != "task-1" || decisions[0].Destination != "other.example" {
		t.Fatalf("the decision must name the task and destination, got %+v", decisions[0])
	}
	if !decisions[0].Held {
		t.Fatal("the recorded decision must be marked held")
	}
}

func TestApprovalExit_EgressProxyRefusalNotOverridden(t *testing.T) {
	called := false
	gate := NewUnlistedGate(UnlistedGateConfig{
		Decider: UnlistedDeciderFunc(func(context.Context, UnlistedRequest) (Verdict, error) {
			called = true
			return Verdict{Allow: true, Reason: "looks fine", Source: VerdictRules}, nil
		}),
	})
	req := UnlistedRequest{
		TaskID:      "task-1",
		Destination: "other.example",
		Shape:       RequestShape{Method: "POST", PathPattern: "/upload"},
		Refused:     true,
	}
	out, err := gate.Decide(context.Background(), req)
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if !out.Held || out.Passed {
		t.Fatalf("a proxy refusal must stand, got %+v", out)
	}
	if called {
		t.Fatal("a refused request must not reach the decision method")
	}
	if len(gate.Decisions()) != 1 {
		t.Fatalf("the refusal must be recorded, got %+v", gate.Decisions())
	}
	if len(gate.Approvals()) != 0 {
		t.Fatalf("a proxy refusal raises no approval request, got %+v", gate.Approvals())
	}
}

func TestApprovalExit_EgressDenyHoldsAndRecordsApproval(t *testing.T) {
	gate := NewUnlistedGate(UnlistedGateConfig{
		Decider: UnlistedDeciderFunc(func(context.Context, UnlistedRequest) (Verdict, error) {
			return Verdict{Allow: false, Reason: "denied by rule", Source: VerdictRules}, nil
		}),
	})
	out, err := gate.Decide(context.Background(), UnlistedRequest{
		TaskID: "task-1", Destination: "other.example", Shape: RequestShape{Method: "GET"},
	})
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if !out.Held || out.Passed {
		t.Fatalf("deny must hold, got %+v", out)
	}
	if !out.ApprovalRequested {
		t.Fatalf("deny must raise an approval request, got %+v", out)
	}
	approvals := gate.Approvals()
	if len(approvals) != 1 || approvals[0].TaskID != "task-1" {
		t.Fatalf("an approval request for that task only must be recorded, got %+v", approvals)
	}
	if approvals[0].Reason != "denied by rule" {
		t.Fatalf("the approval must carry the reason, got %q", approvals[0].Reason)
	}
}

func TestApprovalExit_EgressNoVerdictHolds(t *testing.T) {
	cases := []struct {
		name string
		v    Verdict
		err  error
	}{
		{name: "unavailable", err: errors.New("method unavailable")},
		{name: "timeout", err: context.DeadlineExceeded},
		{name: "error", err: errors.New("method failed")},
		{name: "unreadable", v: Verdict{}},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			gate := NewUnlistedGate(UnlistedGateConfig{
				Decider: UnlistedDeciderFunc(func(context.Context, UnlistedRequest) (Verdict, error) {
					return tc.v, tc.err
				}),
			})
			out, err := gate.Decide(context.Background(), UnlistedRequest{
				TaskID: "task-1", Destination: "other.example", Shape: RequestShape{Method: "GET"},
			})
			if err != nil {
				t.Fatalf("decide: %v", err)
			}
			if !out.Held || out.Passed {
				t.Fatalf("no verdict must hold and nothing must pass, got %+v", out)
			}
			if out.ApprovalRequested {
				t.Fatalf("no verdict must not raise an approval request, got %+v", out)
			}
			if len(gate.Approvals()) != 0 {
				t.Fatalf("no verdict must record no approval request, got %+v", gate.Approvals())
			}
			if len(gate.Decisions()) != 1 {
				t.Fatalf("the held decision must be recorded, got %+v", gate.Decisions())
			}
		})
	}
}

func TestApprovalExit_EgressNoDeciderHolds(t *testing.T) {
	gate := NewUnlistedGate(UnlistedGateConfig{})
	out, err := gate.Decide(context.Background(), UnlistedRequest{
		TaskID: "task-1", Destination: "other.example", Shape: RequestShape{Method: "GET"},
	})
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if !out.Held || out.Passed {
		t.Fatalf("with no decision method installed the request must be held, got %+v", out)
	}
}

func TestApprovalExit_EgressCachePerTaskOnly(t *testing.T) {
	calls := 0
	gate := NewUnlistedGate(UnlistedGateConfig{
		Decider: UnlistedDeciderFunc(func(context.Context, UnlistedRequest) (Verdict, error) {
			calls++
			return Verdict{Allow: false, Reason: "denied", Source: VerdictRules}, nil
		}),
	})
	shape := RequestShape{Method: "GET", PathPattern: "/x"}
	first, err := gate.Decide(context.Background(), UnlistedRequest{TaskID: "task-1", Destination: "d.example", Shape: shape})
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if !first.Held {
		t.Fatalf("first call must be held, got %+v", first)
	}
	if first.FromCache {
		t.Fatal("the first call must not come from the cache")
	}
	second, err := gate.Decide(context.Background(), UnlistedRequest{TaskID: "task-1", Destination: "d.example", Shape: shape})
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if calls != 1 {
		t.Fatalf("the same task, destination and shape must reuse the verdict, method calls = %d", calls)
	}
	if !second.FromCache {
		t.Fatalf("the second call must come from the cache, got %+v", second)
	}
	if second.Held != first.Held {
		t.Fatalf("the cached verdict must match the stored one, got %+v and %+v", first, second)
	}
	other, err := gate.Decide(context.Background(), UnlistedRequest{TaskID: "task-2", Destination: "d.example", Shape: shape})
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if other.FromCache || calls != 2 {
		t.Fatalf("another task must not reuse the verdict, got %+v calls=%d", other, calls)
	}
	gate.EndTask("task-1")
	third, err := gate.Decide(context.Background(), UnlistedRequest{TaskID: "task-1", Destination: "d.example", Shape: shape})
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if third.FromCache || calls != 3 {
		t.Fatalf("an ended task's entries must be gone, got %+v calls=%d", third, calls)
	}
	fourth, err := gate.Decide(context.Background(), UnlistedRequest{TaskID: "task-2", Destination: "d.example", Shape: shape})
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if !fourth.FromCache || calls != 3 {
		t.Fatalf("ending one task must not drop another task's entries, got %+v calls=%d", fourth, calls)
	}
}

func TestApprovalExit_EgressNoTimeBasedExpiry(t *testing.T) {
	cache := NewVerdictCache()
	shape := RequestShape{Method: "GET"}
	cache.put("task-1", "d.example", shape, Verdict{Allow: true, Source: VerdictRules, Reason: "ok"})
	for i := 0; i < 3; i++ {
		v, ok := cache.Get("task-1", "d.example", shape)
		if !ok || !v.Allow {
			t.Fatalf("a cached verdict must not expire, got %+v ok=%v", v, ok)
		}
	}
	if cache.Len("task-1") != 1 {
		t.Fatalf("a cached verdict must not be dropped on its own, got %d", cache.Len("task-1"))
	}
	cache.EndTask("task-1")
	if _, ok := cache.Get("task-1", "d.example", shape); ok {
		t.Fatal("EndTask must drop the task's entries")
	}
	rt := reflect.TypeOf(VerdictCache{})
	for i := 0; i < rt.NumField(); i++ {
		if got := rt.Field(i).Type.String(); len(got) >= 5 && got[:5] == "time." {
			t.Fatalf("VerdictCache must hold no timer field, found %s", rt.Field(i).Name)
		}
	}
}

func TestApprovalExit_EgressModelAllowTightenOnlyHolds(t *testing.T) {
	gate := NewUnlistedGate(UnlistedGateConfig{
		Authority: ModelAuthorityTightenOnly,
		Decider: UnlistedDeciderFunc(func(context.Context, UnlistedRequest) (Verdict, error) {
			return Verdict{Allow: true, Reason: "model says fine", Source: VerdictModel}, nil
		}),
	})
	out, err := gate.Decide(context.Background(), UnlistedRequest{
		TaskID: "task-1", Destination: "other.example", Shape: RequestShape{Method: "GET"},
	})
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if !out.Held || out.Passed || !out.ApprovalRequested {
		t.Fatalf("a model allow under tighten-only must hold for admin approval, got %+v", out)
	}
	decisions := gate.Decisions()
	if len(decisions) == 0 || decisions[0].Reason != "model says fine" {
		t.Fatalf("the model's reason must be recorded, got %+v", decisions)
	}
	if len(gate.Approvals()) != 1 || gate.Approvals()[0].TaskID != "task-1" {
		t.Fatalf("the admin approval request must name that task only, got %+v", gate.Approvals())
	}
}

func TestApprovalExit_EgressCouncilAllowTightenOnlyHolds(t *testing.T) {
	gate := NewUnlistedGate(UnlistedGateConfig{
		Authority: ModelAuthorityTightenOnly,
		Decider: UnlistedDeciderFunc(func(context.Context, UnlistedRequest) (Verdict, error) {
			return Verdict{Allow: true, Reason: "council says fine", Source: VerdictCouncil}, nil
		}),
	})
	out, err := gate.Decide(context.Background(), UnlistedRequest{
		TaskID: "task-1", Destination: "other.example", Shape: RequestShape{Method: "GET"},
	})
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if !out.Held || out.Passed || !out.ApprovalRequested {
		t.Fatalf("a council allow under tighten-only must hold for admin approval, got %+v", out)
	}
}

func TestApprovalExit_EgressRulesAllowPasses(t *testing.T) {
	gate := NewUnlistedGate(UnlistedGateConfig{
		Authority: ModelAuthorityTightenOnly,
		Decider: UnlistedDeciderFunc(func(context.Context, UnlistedRequest) (Verdict, error) {
			return Verdict{Allow: true, Reason: "a fixed rule allows it", Source: VerdictRules}, nil
		}),
	})
	out, err := gate.Decide(context.Background(), UnlistedRequest{
		TaskID: "task-1", Destination: "other.example", Shape: RequestShape{Method: "GET"},
	})
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if !out.Passed || out.Held {
		t.Fatalf("a fixed rule allow may pass, got %+v", out)
	}
	if len(gate.Approvals()) != 0 {
		t.Fatalf("a rule allow raises no approval request, got %+v", gate.Approvals())
	}
}

func TestApprovalExit_EgressModelAllowSwitchedLowRiskPasses(t *testing.T) {
	gate := NewUnlistedGate(UnlistedGateConfig{
		Authority: ModelAuthorityMayApproveLowRisk,
		Decider: UnlistedDeciderFunc(func(context.Context, UnlistedRequest) (Verdict, error) {
			return Verdict{Allow: true, Reason: "model says fine", Source: VerdictModel}, nil
		}),
	})
	out, err := gate.Decide(context.Background(), UnlistedRequest{
		TaskID: "task-1", Destination: "other.example", Shape: RequestShape{Method: "GET"},
	})
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if !out.Passed || out.Held {
		t.Fatalf("a low-risk model allow in switched mode must pass for that task, got %+v", out)
	}
}

func TestApprovalExit_EgressModelAllowSwitchedNonLowRiskHolds(t *testing.T) {
	gate := NewUnlistedGate(UnlistedGateConfig{
		Authority: ModelAuthorityMayApproveLowRisk,
		Decider: UnlistedDeciderFunc(func(context.Context, UnlistedRequest) (Verdict, error) {
			return Verdict{Allow: true, Reason: "model says fine", Source: VerdictModel}, nil
		}),
	})
	out, err := gate.Decide(context.Background(), UnlistedRequest{
		TaskID: "task-1", Destination: "other.example", Shape: RequestShape{Method: "PUT", PathPattern: "/write"},
	})
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if !out.Held || out.Passed {
		t.Fatalf("a model may only clear a low-risk lookup, got %+v", out)
	}
}

func TestApprovalExit_EgressModelNeverClearsHardGate(t *testing.T) {
	gate := NewUnlistedGate(UnlistedGateConfig{
		Authority: ModelAuthorityMayApproveLowRisk,
		Decider: UnlistedDeciderFunc(func(context.Context, UnlistedRequest) (Verdict, error) {
			return Verdict{Allow: true, Reason: "model says fine", Source: VerdictModel}, nil
		}),
	})
	out, err := gate.Decide(context.Background(), UnlistedRequest{
		TaskID: "task-1", Destination: "other.example", Shape: RequestShape{Method: "GET"}, HardGate: true,
	})
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if !out.Held || out.Passed {
		t.Fatalf("a model must never clear a hard gate, got %+v", out)
	}
}

func TestApprovalExit_EgressModelCannotWriteCache(t *testing.T) {
	calls := 0
	cache := NewVerdictCache()
	gate := NewUnlistedGate(UnlistedGateConfig{
		Cache:     cache,
		Authority: ModelAuthorityTightenOnly,
		Decider: UnlistedDeciderFunc(func(context.Context, UnlistedRequest) (Verdict, error) {
			calls++
			return Verdict{Allow: true, Reason: "model says fine", Source: VerdictModel}, nil
		}),
	})
	req := UnlistedRequest{TaskID: "task-1", Destination: "other.example", Shape: RequestShape{Method: "GET"}}
	out, err := gate.Decide(context.Background(), req)
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if !out.Held || out.Passed {
		t.Fatalf("a model allow under tighten-only must hold, got %+v", out)
	}
	if cache.Len("task-1") != 1 {
		t.Fatalf("the node must hold exactly one verdict for the task, got %d", cache.Len("task-1"))
	}
	second, err := gate.Decide(context.Background(), req)
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if !second.FromCache || calls != 1 {
		t.Fatalf("the method must not be consulted again, got %+v calls=%d", second, calls)
	}
	if cache.Len("task-2") != 0 {
		t.Fatal("a verdict must never land under another task")
	}
	it := reflect.TypeOf((*UnlistedDecider)(nil)).Elem()
	if it.NumMethod() != 1 {
		t.Fatalf("the decider seam must expose exactly one method, got %d", it.NumMethod())
	}
	m := it.Method(0)
	if m.Name != "Decide" {
		t.Fatalf("the decider seam must expose Decide, got %s", m.Name)
	}
	cacheType := reflect.TypeOf((*VerdictCache)(nil)).Elem()
	for i := 0; i < m.Type.NumIn(); i++ {
		if m.Type.In(i) == cacheType {
			t.Fatal("the decider seam must not receive the verdict cache")
		}
	}
	gt := reflect.TypeOf(&UnlistedGate{}).Elem()
	for i := 0; i < gt.NumField(); i++ {
		if gt.Field(i).IsExported() {
			t.Fatalf("the gate must hold no exported field that could swap the method or cache, found %s", gt.Field(i).Name)
		}
	}
}

func TestApprovalExit_EgressReasonEscapedAsPlainText(t *testing.T) {
	gate := NewUnlistedGate(UnlistedGateConfig{
		Decider: UnlistedDeciderFunc(func(context.Context, UnlistedRequest) (Verdict, error) {
			return Verdict{Allow: false, Reason: "bad\u202eorder\u200f\nnext", Source: VerdictRules}, nil
		}),
	})
	out, err := gate.Decide(context.Background(), UnlistedRequest{
		TaskID: "task-1", Destination: "other.example", Shape: RequestShape{Method: "GET"},
	})
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if out.Held != true {
		t.Fatalf("deny must hold, got %+v", out)
	}
	for _, r := range out.Reason {
		if r == '\u202e' || r == '\u200f' || r == '\n' {
			t.Fatalf("the reason shown to the user must be plain text, got %q", out.Reason)
		}
	}
}
