package swarmdecomp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestStallWatchdog_BothTriggersCooldownNoFalseWakeAndAutoClear(t *testing.T) {
	var fired []WakeEvent
	var mu sync.Mutex
	wd := NewStallWatchdog(WatchdogConfig{
		ProgressDeadline:  5 * time.Minute,
		MaxStalledRetries: 3,
		FeedStarvedGrace:  1 * time.Minute,
		WakeCooldown:      10 * time.Minute,
	}, func(ev WakeEvent) {
		mu.Lock()
		fired = append(fired, ev)
		mu.Unlock()
	})

	t0 := time.Date(2026, 12, 17, 20, 0, 0, 0, time.UTC)

	if ev := wd.Evaluate(ProjectSnapshot{
		ProjectID: "proj-done", Status: ProjectCompleted, InProgress: 0, RunnableQueue: 0,
	}, t0); ev != nil {
		t.Fatalf("completed project must never wake, got %+v", ev)
	}
	if ev := wd.Evaluate(ProjectSnapshot{
		ProjectID: "proj-done", Status: ProjectCompleted, InProgress: 0, RunnableQueue: 0,
	}, t0.Add(10*time.Minute)); ev != nil {
		t.Fatalf("completed project must never wake after grace, got %+v", ev)
	}

	stalledSnap := ProjectSnapshot{
		ProjectID:  "proj-stall",
		Status:     ProjectRunning,
		InProgress: 1,
		ActiveUnits: []ActiveUnitSnapshot{
			{UnitID: "u1", WorkerID: "w1", LastProgressAt: t0},
		},
	}
	if ev := wd.Evaluate(stalledSnap, t0.Add(4*time.Minute)); ev != nil {
		t.Fatalf("should not wake before deadline, got %+v", ev)
	}
	ev1 := wd.Evaluate(stalledSnap, t0.Add(6*time.Minute))
	if ev1 == nil || ev1.Kind != WakeInProgressStall {
		t.Fatalf("expected WakeInProgressStall, got %+v", ev1)
	}
	if evDup := wd.Evaluate(stalledSnap, t0.Add(8*time.Minute)); evDup != nil {
		t.Fatalf("expected cooldown dedup suppression, got %+v", evDup)
	}
	if len(wd.ActiveAlerts()) != 1 {
		t.Fatalf("expected 1 active alert during cooldown, got %d", len(wd.ActiveAlerts()))
	}
	stalledSnap.ActiveUnits[0].LastProgressAt = t0.Add(9 * time.Minute)
	if evRec := wd.Evaluate(stalledSnap, t0.Add(9*time.Minute+10*time.Second)); evRec != nil {
		t.Fatalf("expected nil on recovery, got %+v", evRec)
	}
	if len(wd.ActiveAlerts()) != 0 {
		t.Fatalf("expected active alerts auto-cleared on recovery, got %+v", wd.ActiveAlerts())
	}

	starved := ProjectSnapshot{
		ProjectID: "proj-starved", Status: ProjectRunning, InProgress: 0, RunnableQueue: 0, BlockedUnits: 2,
	}
	if ev := wd.Evaluate(starved, t0); ev != nil {
		t.Fatalf("should wait for FeedStarvedGrace before waking, got %+v", ev)
	}
	evStarved := wd.Evaluate(starved, t0.Add(90*time.Second))
	if evStarved == nil || evStarved.Kind != WakeFeedStarved {
		t.Fatalf("expected WakeFeedStarved after grace window, got %+v", evStarved)
	}
	starved.Status = ProjectCompleted
	_ = wd.Evaluate(starved, t0.Add(2*time.Minute))
	if len(wd.ActiveAlerts()) != 0 {
		t.Fatalf("expected active alerts cleared on completion")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(fired) != 2 {
		t.Fatalf("expected exactly 2 wake callbacks fired, got %d", len(fired))
	}
}

func TestDiagnosticWakeHandler_ReplanEscalateAndHardCap(t *testing.T) {
	var mode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reply string
		if mode.Load() == 0 {
			reply = `{"kind":"requeue_or_replan","root_cause":"unit_u3_context_pressure","summary":"Split blocked unit into 2 smaller chunks","next_wave_hint":"split_u3"}`
		} else {
			reply = `{"kind":"escalate_owner","summary":"Missing external schema definition requires owner input"}`
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"content": reply}}},
		})
	}))
	defer srv.Close()

	ws := []Worker{
		{ID: "w-weak", Role: RoleCoder, NCtx: 32768, OutputReservation: 4096, CapabilityScore: 0.70, Endpoint: srv.URL, Awake: true},
		{ID: "w-strong", Role: RolePlanner, NCtx: 1_048_576, OutputReservation: 16384, CapabilityScore: 0.99, Endpoint: srv.URL, Awake: true},
	}
	client := NewHTTPPlannerClient(HTTPPlannerConfig{Client: srv.Client()})
	var escalations []DiagnosisAction
	handler := NewDiagnosticWakeHandler(2, client, func() []Worker { return ws }, func(ev WakeEvent, act DiagnosisAction) {
		escalations = append(escalations, act)
	})

	snap := DiagnosisSnapshot{
		Wake:    WakeEvent{ProjectID: "proj-1", Kind: WakeFeedStarved, Reason: "feed starved"},
		Project: ProjectSnapshot{ProjectID: "proj-1", Status: ProjectRunning},
	}

	act1 := handler.HandleWake(context.Background(), snap)
	if act1.Kind != ActionRequeueOrReplan || act1.DiagnosedBy != "w-strong" {
		t.Fatalf("expected requeue_or_replan by w-strong, got %+v", act1)
	}

	mode.Store(1)
	act2 := handler.HandleWake(context.Background(), snap)
	if act2.Kind != ActionEscalateOwner || act2.AutoEscalated {
		t.Fatalf("expected model-requested escalate_owner, got %+v", act2)
	}

	mode.Store(0)
	act3 := handler.HandleWake(context.Background(), snap)
	if act3.Kind != ActionEscalateOwner || !act3.AutoEscalated {
		t.Fatalf("expected AutoEscalated owner escalation after cap reached, got %+v", act3)
	}
	if len(escalations) != 2 {
		t.Fatalf("expected 2 owner escalations recorded, got %d", len(escalations))
	}

	handler.ResetEpisode("proj-1")
	if handler.AttemptsFor("proj-1") != 0 {
		t.Fatalf("expected attempt count reset to 0")
	}
}
