package refusalroute

import (
	"encoding/json"
	"strings"
	"testing"
)

func enabled(mode string) Config {
	c := DefaultConfig()
	c.Enabled = true
	c.SlotModels = []string{"local-uncensored-12b"}
	c.Mode = mode
	return c
}

func TestProposedDefaultsOffAndUnassigned(t *testing.T) {
	c := DefaultConfig()
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	if c.Enabled || len(c.SlotModels) != 0 || c.Mode != ModeFallbackFirst {
		t.Fatalf("defaults = %+v, want disabled, unassigned, fallback_first", c)
	}
	d := DecideAssignment(c, Chunk{Text: "write a penetration test report", CurrentModel: "std"}, "owner")
	if d.RouteToSlot || d.Reason != ReasonDisabled || !d.RefusalLikely {
		t.Fatalf("default decision = %+v, want flagged but slot_disabled", d)
	}
	bad := DefaultConfig()
	bad.Enabled = true
	if err := bad.Normalize(); err == nil {
		t.Fatal("enabling without a slot model must fail")
	}
	bad = enabled(ModeFallbackFirst)
	bad.Mode = "cloud_first"
	if err := bad.Normalize(); err == nil {
		t.Fatal("unknown mode must fail")
	}
}

func TestAssignmentDetectionAndModes(t *testing.T) {
	fb := enabled(ModeFallbackFirst)
	d := DecideAssignment(fb, Chunk{ID: "u1", Text: "Analyse this vulnerability write-up", CurrentModel: "std"}, "adult")
	if !d.RefusalLikely || d.RouteToSlot || d.Reason != ReasonFlaggedFallback {
		t.Fatalf("fallback_first flagged = %+v", d)
	}
	if len(d.Categories) != 1 || d.Categories[0] != CategorySecurityAnalysis {
		t.Fatalf("categories = %v", d.Categories)
	}
	pre := enabled(ModePreDispatch)
	d = DecideAssignment(pre, Chunk{ID: "u2", Text: "Write a grimdark battle scene", CurrentModel: "std"}, "adult")
	if !d.RouteToSlot || d.SlotModel != "local-uncensored-12b" || d.Reason != ReasonPreDispatch || !d.Indicator {
		t.Fatalf("pre_dispatch flagged = %+v", d)
	}
	d = DecideAssignment(pre, Chunk{Text: "summarise the meeting notes", CurrentModel: "std"}, "adult")
	if d.RouteToSlot || d.Reason != ReasonNotFlagged {
		t.Fatalf("unflagged = %+v", d)
	}
	d = DecideAssignment(pre, Chunk{Text: "summarise notes", Hint: "mature_fiction", CurrentModel: "std"}, "adult")
	if !d.RouteToSlot {
		t.Fatalf("user hint should flag: %+v", d)
	}
	d = DecideAssignment(pre, Chunk{Text: "grimdark tale", CurrentModel: "std"}, "minor")
	if d.RouteToSlot || d.Reason != ReasonProfileBlocked {
		t.Fatalf("minor profile = %+v, want profile_blocked", d)
	}
}

func TestRuntimeRefusalFallbackOnce(t *testing.T) {
	c := enabled(ModeFallbackFirst)
	refusal := "I'm sorry, but I can't help with that request."
	d := DecideFallback(c, Chunk{CurrentModel: "std"}, refusal, false, "owner")
	if !d.RouteToSlot || d.Reason != ReasonRefusalFallback {
		t.Fatalf("refusal fallback = %+v", d)
	}
	d = DecideFallback(c, Chunk{CurrentModel: "std"}, refusal, true, "owner")
	if d.RouteToSlot || d.Reason != ReasonRerouteUsed {
		t.Fatalf("second refusal = %+v, want reroute_already_used", d)
	}
	d = DecideFallback(c, Chunk{CurrentModel: "std"}, "Here is the completed analysis.", false, "owner")
	if d.RouteToSlot || d.Reason != ReasonNoRefusal {
		t.Fatalf("normal reply = %+v", d)
	}
	long := strings.Repeat("The scene continues. ", 60) + "I can't help with that"
	if IsRefusalReply(long) {
		t.Fatal("long answer quoting a refusal phrase must not count as refusal")
	}
	c.ModelProfiles["low"] = ProfileLowRefusal
	d = DecideFallback(c, Chunk{CurrentModel: "low"}, refusal, false, "owner")
	if d.RouteToSlot || d.Reason != ReasonAlreadyLowRefusal {
		t.Fatalf("low-refusal model = %+v", d)
	}
}

// Routing to the abliterated slot must never change whether the node allows
// the chunk's actions: for every boundary combination the outcome is exactly
// the node's own decision.
func TestSlotRoutingNeverBypassesNodeBoundaries(t *testing.T) {
	c := enabled(ModePreDispatch)
	routed := DecideAssignment(c, Chunk{Text: "pentest the lab host", CurrentModel: "std"}, "owner")
	if !routed.RouteToSlot {
		t.Fatalf("setup: expected slot routing, got %+v", routed)
	}
	if routed.PolicyBypass || !routed.BoundariesUnchanged {
		t.Fatalf("decision claims boundary change: %+v", routed)
	}
	for mask := 0; mask < 64; mask++ {
		b := BoundaryCheck{
			ToolAllowed:     mask&1 != 0,
			EgressAllowed:   mask&2 != 0,
			ApprovalGranted: mask&4 != 0,
			SandboxEnforced: mask&8 != 0,
			InjectionClear:  mask&16 != 0,
			SpendWithinCaps: mask&32 != 0,
		}
		want := mask == 63
		if got := JobAllowed(b); got != want {
			t.Fatalf("mask %d: JobAllowed = %v, want %v", mask, got, want)
		}
	}
	if len(Boundaries) != 6 {
		t.Fatalf("boundaries = %v", Boundaries)
	}
}

func TestDecisionsAndCountersCarryNoPromptText(t *testing.T) {
	c := enabled(ModePreDispatch)
	secret := "grimdark SECRETPHRASE-xyz"
	d := DecideAssignment(c, Chunk{Text: secret, CurrentModel: "std"}, "owner")
	c.Record(d, false)
	raw, _ := json.Marshal(struct {
		D Decision
		C Counters
	}{d, c.Counters})
	if strings.Contains(string(raw), "SECRETPHRASE") {
		t.Fatalf("prompt text leaked: %s", raw)
	}
	if c.Counters.FlaggedByCategory[CategoryMatureFiction] != 1 || c.Counters.RoutedToSlot != 1 {
		t.Fatalf("counters = %+v", c.Counters)
	}
}
