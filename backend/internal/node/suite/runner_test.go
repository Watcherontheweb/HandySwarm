package suite

import "testing"

func TestG3Suite_MayStartOnlyWhenIdleAndNoLiveJob(t *testing.T) {
	in := Inputs{State: StateIdle, SuiteVersion: "suite-1"}
	if !MayStart(in) {
		t.Fatal("an idle machine with no live job must allow a start")
	}
}

func TestG3Suite_StartRefusedOnPersonActive(t *testing.T) {
	in := Inputs{State: StatePersonActive, SuiteVersion: "suite-1"}
	if MayStart(in) {
		t.Fatal("a start must be refused while a person is active")
	}
	d := Decide(RunIdleNotStarted, in)
	if d.Action != ActionNone {
		t.Fatalf("want no action, got %v", d.Action)
	}
	if d.Reason != ReasonNotIdle {
		t.Fatalf("want reason %q, got %q", ReasonNotIdle, d.Reason)
	}
}

func TestG3Suite_StartRefusedOnGaming(t *testing.T) {
	in := Inputs{State: StateGaming, SuiteVersion: "suite-1"}
	if MayStart(in) {
		t.Fatal("a start must be refused while the machine is gaming")
	}
	if d := Decide(RunIdleNotStarted, in); d.Action != ActionNone || d.Reason != ReasonNotIdle {
		t.Fatalf("want no action with %q, got %v %q", ReasonNotIdle, d.Action, d.Reason)
	}
}

func TestG3Suite_StartRefusedOnBattery(t *testing.T) {
	in := Inputs{State: StateOnBattery, SuiteVersion: "suite-1"}
	if MayStart(in) {
		t.Fatal("a start must be refused on battery")
	}
	if d := Decide(RunIdleNotStarted, in); d.Action != ActionNone || d.Reason != ReasonNotIdle {
		t.Fatalf("want no action with %q, got %v %q", ReasonNotIdle, d.Action, d.Reason)
	}
}

func TestG3Suite_StartRefusedOnThermalLimit(t *testing.T) {
	in := Inputs{State: StateThermalLimit, SuiteVersion: "suite-1"}
	if MayStart(in) {
		t.Fatal("a start must be refused under a thermal limit")
	}
	if d := Decide(RunIdleNotStarted, in); d.Action != ActionNone || d.Reason != ReasonNotIdle {
		t.Fatalf("want no action with %q, got %v %q", ReasonNotIdle, d.Action, d.Reason)
	}
}

func TestG3Suite_StartRefusedOnUnknownState(t *testing.T) {
	in := Inputs{State: StateUnknown, SuiteVersion: "suite-1"}
	if MayStart(in) {
		t.Fatal("an unknown state must refuse a start")
	}
	d := Decide(RunIdleNotStarted, in)
	if d.Action != ActionNone {
		t.Fatalf("want no action, got %v", d.Action)
	}
	if d.Reason != ReasonUnknownState {
		t.Fatalf("want reason %q, got %q", ReasonUnknownState, d.Reason)
	}
}

func TestG3Suite_StartRefusedOnEmptyState(t *testing.T) {
	in := Inputs{State: "", SuiteVersion: "suite-1"}
	if MayStart(in) {
		t.Fatal("an empty state must refuse a start")
	}
	if d := Decide(RunIdleNotStarted, in); d.Action != ActionNone || d.Reason != ReasonUnknownState {
		t.Fatalf("want no action with %q, got %v %q", ReasonUnknownState, d.Action, d.Reason)
	}
}

func TestG3Suite_StartRefusedWhileLiveJobRunning(t *testing.T) {
	in := Inputs{State: StateIdle, LiveJobRunning: true, SuiteVersion: "suite-1"}
	if MayStart(in) {
		t.Fatal("a start must be refused while a live job is running")
	}
	d := Decide(RunIdleNotStarted, in)
	if d.Action != ActionNone {
		t.Fatalf("want no action, got %v", d.Action)
	}
	if d.Reason != ReasonLiveJobRunning {
		t.Fatalf("want reason %q, got %q", ReasonLiveJobRunning, d.Reason)
	}
}

func TestG3Suite_YieldOnEachNonIdleState(t *testing.T) {
	states := []string{StatePersonActive, StateGaming, StateOnBattery, StateThermalLimit, StateUnknown, ""}
	for _, s := range states {
		in := Inputs{State: s, SuiteVersion: "suite-1"}
		d := Decide(RunRunning, in)
		if d.Action != ActionYield {
			t.Fatalf("state %q: want a yield, got %v", s, d.Action)
		}
		if got := Advance(RunRunning, in); got != RunYielded {
			t.Fatalf("state %q: the run must move to yielded, got %v", s, got)
		}
	}
}

func TestG3Suite_YieldOnLiveJobStart(t *testing.T) {
	in := Inputs{State: StateIdle, LiveJobRunning: true, SuiteVersion: "suite-1"}
	d := Decide(RunRunning, in)
	if d.Action != ActionYield {
		t.Fatalf("want a yield when a live job starts, got %v", d.Action)
	}
	if d.Reason != ReasonLiveJobRunning {
		t.Fatalf("want reason %q, got %q", ReasonLiveJobRunning, d.Reason)
	}
	if got := Advance(RunRunning, in); got != RunYielded {
		t.Fatalf("the run must move to yielded, got %v", got)
	}
}

func TestG3Suite_NoYieldWhileIdleAndNoLiveJob(t *testing.T) {
	in := Inputs{State: StateIdle, SuiteVersion: "suite-1"}
	if d := Decide(RunRunning, in); d.Action != ActionNone {
		t.Fatalf("an idle run with no live job must keep running, got %v", d.Action)
	}
	if got := Advance(RunRunning, in); got != RunRunning {
		t.Fatalf("the run must stay running, got %v", got)
	}
}

func TestG3Suite_UnloadRefusedWhileLiveJobUsesModel(t *testing.T) {
	in := Inputs{State: StateIdle, SuiteVersion: "suite-1"}
	if UnloadAllowed(in, true) {
		t.Fatal("a model a live job uses must never be unloaded")
	}
}

func TestG3Suite_UnloadRefusedWhenLiveJobNeedsMemory(t *testing.T) {
	in := Inputs{State: StateIdle, LiveJobNeedsMemory: true, SuiteVersion: "suite-1"}
	if UnloadAllowed(in, false) {
		t.Fatal("a model must not be unloaded while a live job needs memory")
	}
}

func TestG3Suite_UnloadAllowedWhenIdleAndModelUnused(t *testing.T) {
	in := Inputs{State: StateIdle, SuiteVersion: "suite-1"}
	if !UnloadAllowed(in, false) {
		t.Fatal("an unused model on an idle machine may be unloaded")
	}
}

func TestG3Suite_ResumeOnlyAfterIdleEvent(t *testing.T) {
	still := Inputs{State: StatePersonActive, SuiteVersion: "suite-1"}
	if d := Decide(RunYielded, still); d.Action != ActionNone {
		t.Fatalf("a yielded run must not resume while a person is active, got %v", d.Action)
	}
	back := Inputs{State: StateIdle, SuiteVersion: "suite-1"}
	d := Decide(RunYielded, back)
	if d.Action != ActionResume {
		t.Fatalf("a yielded run must resume on the reported idle event, got %v", d.Action)
	}
	if got := Advance(RunYielded, back); got != RunRunning {
		t.Fatalf("a resumed run must be running again, got %v", got)
	}
}

func TestG3Suite_NoResumeWhileLiveJobRunning(t *testing.T) {
	in := Inputs{State: StateIdle, LiveJobRunning: true, SuiteVersion: "suite-1"}
	if d := Decide(RunYielded, in); d.Action != ActionNone {
		t.Fatalf("a yielded run must not resume while a live job runs, got %v", d.Action)
	}
	if got := Advance(RunYielded, in); got != RunYielded {
		t.Fatalf("the run must stay yielded, got %v", got)
	}
}

func TestG3Suite_YieldedRunDoesNotStart(t *testing.T) {
	in := Inputs{State: StateIdle, SuiteVersion: "suite-1"}
	if d := Decide(RunYielded, in); d.Action == ActionStart {
		t.Fatal("a yielded run resumes, it does not start again")
	}
}

func TestG3Suite_FinishedRunStaysFinished(t *testing.T) {
	in := Inputs{State: StateIdle, SuiteVersion: "suite-1"}
	d := Decide(RunFinished, in)
	if d.Action != ActionNone {
		t.Fatalf("a finished run takes no action, got %v", d.Action)
	}
	if d.Reason != ReasonFinished {
		t.Fatalf("want reason %q, got %q", ReasonFinished, d.Reason)
	}
	if got := Advance(RunFinished, in); got != RunFinished {
		t.Fatalf("a finished run stays finished, got %v", got)
	}
}

func TestG3Suite_CompareAllowedEqualVersions(t *testing.T) {
	if !CompareAllowed("suite-1", "suite-1") {
		t.Fatal("equal non-empty suite versions must compare")
	}
}

func TestG3Suite_CompareRefusedOnEmptyVersion(t *testing.T) {
	if CompareAllowed("", "suite-1") {
		t.Fatal("an empty suite version must not compare")
	}
	if CompareAllowed("suite-1", "") {
		t.Fatal("an empty suite version must not compare")
	}
	if CompareAllowed("", "") {
		t.Fatal("two empty suite versions must not compare")
	}
}

func TestG3Suite_CompareRefusedOnDifferentVersions(t *testing.T) {
	if CompareAllowed("suite-1", "suite-2") {
		t.Fatal("different suite versions must not compare")
	}
}

func TestG3Suite_DecisionCarriesSuiteVersion(t *testing.T) {
	in := Inputs{State: StateIdle, SuiteVersion: "suite-7"}
	d := Decide(RunIdleNotStarted, in)
	if d.Action != ActionStart {
		t.Fatalf("want a start, got %v", d.Action)
	}
	if d.SuiteVersion != "suite-7" {
		t.Fatalf("the decision must carry the suite version, got %q", d.SuiteVersion)
	}
	if !CompareAllowed(d.SuiteVersion, in.SuiteVersion) {
		t.Fatal("the decision version must compare with the input version")
	}
}

func TestG3Suite_RunStateNames(t *testing.T) {
	want := map[RunState]string{
		RunIdleNotStarted: "idle_not_started",
		RunRunning:        "running",
		RunYielded:        "yielded",
		RunFinished:       "finished",
	}
	for s, name := range want {
		if s.String() != name {
			t.Fatalf("want %q, got %q", name, s.String())
		}
	}
}
