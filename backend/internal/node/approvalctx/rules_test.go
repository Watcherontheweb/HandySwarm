package approvalctx

import "testing"

func cleanContext() Context {
	return Context{
		TaskID:     "task-1",
		Initiation: "rename notes.txt inside the task workspace",
		Root:       "workspace/task-1",
		Known:      true,
	}
}

func routineAction() Action {
	return Action{
		Tool:       "read_file",
		InScope:    true,
		ArgsListed: true,
		AutoAllow:  true,
	}
}

func writeAction() Action {
	a := routineAction()
	a.Tool = "write_file"
	a.Writes = true
	return a
}

func sendAction() Action {
	a := routineAction()
	a.Tool = "send_message"
	a.Sends = true
	return a
}

func networkAction() Action {
	a := routineAction()
	a.Tool = "fetch_page"
	a.Network = true
	return a
}

func widenedAction() Action {
	a := routineAction()
	a.Tool = "list_folder"
	a.AutoAllow = false
	a.Widened = true
	return a
}

func TestG3ApprovalCtx_InScopeReversibleAutoAllowed(t *testing.T) {
	if got := Decide(routineAction(), cleanContext(), TierRoutine); got != AutoAllowed {
		t.Fatalf("outcome = %q, want %q", got, AutoAllowed)
	}
}

func TestG3ApprovalCtx_OutsideScopeAsk(t *testing.T) {
	a := routineAction()
	a.InScope = false
	if got := Decide(a, cleanContext(), TierRoutine); got != Ask {
		t.Fatalf("outcome = %q, want %q", got, Ask)
	}
}

func TestG3ApprovalCtx_UnlistedArgumentAsk(t *testing.T) {
	a := routineAction()
	a.ArgsListed = false
	if got := Decide(a, cleanContext(), TierRoutine); got != Ask {
		t.Fatalf("outcome = %q, want %q", got, Ask)
	}
}

func TestG3ApprovalCtx_TaintedWriteHeld(t *testing.T) {
	c := cleanContext()
	c.Tainted = true
	if got := Decide(writeAction(), c, TierRoutine); got != Held {
		t.Fatalf("outcome = %q, want %q", got, Held)
	}
}

func TestG3ApprovalCtx_UntrustedWriteHeld(t *testing.T) {
	c := cleanContext()
	c.Untrusted = true
	if got := Decide(writeAction(), c, TierRoutine); got != Held {
		t.Fatalf("outcome = %q, want %q", got, Held)
	}
}

func TestG3ApprovalCtx_DirtyWriteHeld(t *testing.T) {
	c := cleanContext()
	c.Dirty = true
	if got := Decide(writeAction(), c, TierRoutine); got != Held {
		t.Fatalf("outcome = %q, want %q", got, Held)
	}
}

func TestG3ApprovalCtx_TaintedSendHeld(t *testing.T) {
	c := cleanContext()
	c.Tainted = true
	if got := Decide(sendAction(), c, TierRoutine); got != Held {
		t.Fatalf("outcome = %q, want %q", got, Held)
	}
}

func TestG3ApprovalCtx_DirtyNetworkHeld(t *testing.T) {
	c := cleanContext()
	c.Dirty = true
	if got := Decide(networkAction(), c, TierRoutine); got != Held {
		t.Fatalf("outcome = %q, want %q", got, Held)
	}
}

func TestG3ApprovalCtx_TaintedReadAsk(t *testing.T) {
	c := cleanContext()
	c.Tainted = true
	if got := Decide(routineAction(), c, TierRoutine); got != Ask {
		t.Fatalf("outcome = %q, want %q", got, Ask)
	}
}

func TestG3ApprovalCtx_UnknownFactsHeld(t *testing.T) {
	c := cleanContext()
	c.Known = false
	if got := Decide(routineAction(), c, TierRoutine); got != Held {
		t.Fatalf("outcome = %q, want %q", got, Held)
	}
}

func TestG3ApprovalCtx_MissingTaskIDHeld(t *testing.T) {
	c := cleanContext()
	c.TaskID = ""
	if got := Decide(routineAction(), c, TierRoutine); got != Held {
		t.Fatalf("outcome = %q, want %q", got, Held)
	}
}

func TestG3ApprovalCtx_MissingRootHeld(t *testing.T) {
	c := cleanContext()
	c.Root = ""
	if got := Decide(routineAction(), c, TierRoutine); got != Held {
		t.Fatalf("outcome = %q, want %q", got, Held)
	}
}

func TestG3ApprovalCtx_MissingToolHeld(t *testing.T) {
	a := routineAction()
	a.Tool = ""
	if got := Decide(a, cleanContext(), TierRoutine); got != Held {
		t.Fatalf("outcome = %q, want %q", got, Held)
	}
}

func TestG3ApprovalCtx_HardGateStaysHardGate(t *testing.T) {
	a := widenedAction()
	if got := Decide(a, cleanContext(), TierHardGate); got != HardGate {
		t.Fatalf("outcome = %q, want %q", got, HardGate)
	}
}

func TestG3ApprovalCtx_HardGateBeatsUnknownFacts(t *testing.T) {
	c := cleanContext()
	c.Known = false
	if got := Decide(routineAction(), c, TierHardGate); got != HardGate {
		t.Fatalf("outcome = %q, want %q", got, HardGate)
	}
}

func TestG3ApprovalCtx_WidenedInScopeCleanAutoAllowed(t *testing.T) {
	if got := Decide(widenedAction(), cleanContext(), TierRoutine); got != AutoAllowed {
		t.Fatalf("outcome = %q, want %q", got, AutoAllowed)
	}
}

func TestG3ApprovalCtx_WidenedOutsideScopeAsk(t *testing.T) {
	a := widenedAction()
	a.InScope = false
	if got := Decide(a, cleanContext(), TierRoutine); got != Ask {
		t.Fatalf("outcome = %q, want %q", got, Ask)
	}
}

func TestG3ApprovalCtx_WidenedTaintedReadAsk(t *testing.T) {
	c := cleanContext()
	c.Tainted = true
	if got := Decide(widenedAction(), c, TierRoutine); got != Ask {
		t.Fatalf("outcome = %q, want %q", got, Ask)
	}
}

func TestG3ApprovalCtx_WidenedTaintedWriteHeld(t *testing.T) {
	a := widenedAction()
	a.Writes = true
	c := cleanContext()
	c.Tainted = true
	if got := Decide(a, c, TierRoutine); got != Held {
		t.Fatalf("outcome = %q, want %q", got, Held)
	}
}

func TestG3ApprovalCtx_WidenedNeverOverridesHardGate(t *testing.T) {
	a := widenedAction()
	a.InScope = true
	a.ArgsListed = true
	if got := Decide(a, cleanContext(), TierHardGate); got != HardGate {
		t.Fatalf("outcome = %q, want %q", got, HardGate)
	}
}

func TestG3ApprovalCtx_SensitiveAsk(t *testing.T) {
	if got := Decide(routineAction(), cleanContext(), TierSensitive); got != Ask {
		t.Fatalf("outcome = %q, want %q", got, Ask)
	}
}

func TestG3ApprovalCtx_SensitiveTaintedWriteHeld(t *testing.T) {
	c := cleanContext()
	c.Tainted = true
	if got := Decide(writeAction(), c, TierSensitive); got != Held {
		t.Fatalf("outcome = %q, want %q", got, Held)
	}
}

func TestG3ApprovalCtx_UnlistedToolAsk(t *testing.T) {
	a := routineAction()
	a.AutoAllow = false
	a.Widened = false
	if got := Decide(a, cleanContext(), TierRoutine); got != Ask {
		t.Fatalf("outcome = %q, want %q", got, Ask)
	}
}

func TestG3ApprovalCtx_NeverAutoAllowedOutsideCleanInScope(t *testing.T) {
	cases := []struct {
		name string
		a    Action
		c    Context
		t    Tier
	}{
		{"outside scope", func() Action { a := routineAction(); a.InScope = false; return a }(), cleanContext(), TierRoutine},
		{"unlisted argument", func() Action { a := routineAction(); a.ArgsListed = false; return a }(), cleanContext(), TierRoutine},
		{"tainted", routineAction(), func() Context { c := cleanContext(); c.Tainted = true; return c }(), TierRoutine},
		{"untrusted", routineAction(), func() Context { c := cleanContext(); c.Untrusted = true; return c }(), TierRoutine},
		{"dirty", routineAction(), func() Context { c := cleanContext(); c.Dirty = true; return c }(), TierRoutine},
		{"unknown facts", routineAction(), func() Context { c := cleanContext(); c.Known = false; return c }(), TierRoutine},
		{"sensitive", routineAction(), cleanContext(), TierSensitive},
		{"hard gate", routineAction(), cleanContext(), TierHardGate},
	}
	for _, tc := range cases {
		if got := Decide(tc.a, tc.c, tc.t); got == AutoAllowed {
			t.Fatalf("%s: outcome = %q, want anything but auto_allowed", tc.name, got)
		}
	}
}

func TestG3ApprovalCtx_Deterministic(t *testing.T) {
	a := writeAction()
	c := cleanContext()
	first := Decide(a, c, TierRoutine)
	for i := 0; i < 8; i++ {
		if got := Decide(a, c, TierRoutine); got != first {
			t.Fatalf("outcome changed between calls: %q then %q", first, got)
		}
	}
}

func TestG3ApprovalCtx_ReasonNamesTheRule(t *testing.T) {
	if r := Reason(routineAction(), cleanContext(), TierHardGate); r == "" {
		t.Fatal("hard gate outcome carries no reason")
	}
	c := cleanContext()
	c.Tainted = true
	if r := Reason(writeAction(), c, TierRoutine); r == "" {
		t.Fatal("held outcome carries no reason")
	}
}

func TestG3ApprovalCtx_ArgsInInitiation(t *testing.T) {
	initiation := "rename notes.txt inside the task workspace"
	if !ArgsInInitiation(initiation, []string{"rename", "notes.txt"}) {
		t.Fatal("listed arguments were not found in the initiating message")
	}
	if ArgsInInitiation(initiation, []string{"rename", "delete"}) {
		t.Fatal("an argument missing from the initiating message was reported as listed")
	}
	if ArgsInInitiation(initiation, []string{""}) {
		t.Fatal("an empty argument was reported as listed")
	}
}
