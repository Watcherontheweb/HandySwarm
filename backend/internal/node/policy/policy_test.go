package policy

import (
	"errors"
	"sync"
	"testing"
)

func newTracker(t *testing.T, caps ...Cap) *Tracker {
	t.Helper()
	tr, err := NewTracker(caps)
	if err != nil {
		t.Fatalf("new tracker: %v", err)
	}
	return tr
}

func cloudSettings() Settings {
	return Settings{
		Cloud:           CloudListed,
		CloudCategories: []string{"chat", "search"},
		Providers:       []string{"provider-a"},
	}
}

func machineSettings() Settings {
	return Settings{
		MachineRules: map[string]MachineRule{
			"machine-a": {Allowed: true, OffHours: []int{1, 2, 3}},
			"machine-b": {Allowed: true, NoBattery: true},
			"machine-c": {Allowed: true, NoGaming: true},
			"machine-d": {Allowed: false},
		},
		AgentMachines: map[string][]string{
			"agent-1": {"machine-a", "machine-b"},
			"agent-3": {},
			"agent-4": {"machine-a"},
		},
	}
}

func TestG3Policy_CloudOffRefuses(t *testing.T) {
	s := cloudSettings()
	s.Cloud = CloudOff
	if CloudAllowed(s, "chat", false, "provider-a") {
		t.Fatal("cloud is off: nothing may go to the cloud")
	}
	if err := CloudRefusal(s, "chat", false, "provider-a"); !errors.Is(err, ErrCloudOff) {
		t.Fatalf("refusal = %v, want %v", err, ErrCloudOff)
	}
}

func TestG3Policy_CloudUnknownModeRefuses(t *testing.T) {
	for _, mode := range []string{"", "on", "LISTED", "all", "off "} {
		s := cloudSettings()
		s.Cloud = mode
		if CloudAllowed(s, "chat", false, "provider-a") {
			t.Fatalf("mode %q is unknown and must be refused", mode)
		}
		if err := CloudRefusal(s, "chat", false, "provider-a"); !errors.Is(err, ErrCloudUnknown) {
			t.Fatalf("mode %q: refusal = %v, want %v", mode, err, ErrCloudUnknown)
		}
	}
}

func TestG3Policy_CloudListedAllowsListedCategory(t *testing.T) {
	if !CloudAllowed(cloudSettings(), "chat", false, "provider-a") {
		t.Fatal("a listed category with a listed provider must be allowed")
	}
}

func TestG3Policy_CloudListedRefusesUnlistedCategory(t *testing.T) {
	if CloudAllowed(cloudSettings(), "backup", false, "provider-a") {
		t.Fatal("a category that is not listed must be refused")
	}
	if err := CloudRefusal(cloudSettings(), "backup", false, "provider-a"); !errors.Is(err, ErrCategoryNotListed) {
		t.Fatalf("refusal = %v, want %v", err, ErrCategoryNotListed)
	}
}

func TestG3Policy_CloudAllNotPrivateAllowsAnyCategory(t *testing.T) {
	s := cloudSettings()
	s.Cloud = CloudAllNotPrivate
	if !CloudAllowed(s, "backup", false, "provider-a") {
		t.Fatal("all_not_private allows any category for a non-private job")
	}
}

func TestG3Policy_CloudPrivateNeverAllowed(t *testing.T) {
	for _, mode := range []string{CloudListed, CloudAllNotPrivate} {
		s := cloudSettings()
		s.Cloud = mode
		if CloudAllowed(s, "chat", true, "provider-a") {
			t.Fatalf("mode %q: a private job must never go to the cloud", mode)
		}
		if err := CloudRefusal(s, "chat", true, "provider-a"); !errors.Is(err, ErrCloudPrivate) {
			t.Fatalf("mode %q: refusal = %v, want %v", mode, err, ErrCloudPrivate)
		}
	}
}

func TestG3Policy_CloudProviderNotListedRefuses(t *testing.T) {
	if CloudAllowed(cloudSettings(), "chat", false, "provider-z") {
		t.Fatal("a provider that is not listed must be refused")
	}
	if err := CloudRefusal(cloudSettings(), "chat", false, "provider-z"); !errors.Is(err, ErrProviderNotListed) {
		t.Fatalf("refusal = %v, want %v", err, ErrProviderNotListed)
	}
}

func TestG3Policy_CloudEmptyCategoryOrProviderRefuses(t *testing.T) {
	s := cloudSettings()
	if CloudAllowed(s, "", false, "provider-a") {
		t.Fatal("an empty category must be refused")
	}
	if CloudAllowed(s, "chat", false, "") {
		t.Fatal("an empty provider must be refused")
	}
	if err := CloudRefusal(s, "", false, "provider-a"); !errors.Is(err, ErrEmptyValue) {
		t.Fatalf("empty category: refusal = %v, want %v", err, ErrEmptyValue)
	}
	if err := CloudRefusal(s, "chat", false, ""); !errors.Is(err, ErrEmptyValue) {
		t.Fatalf("empty provider: refusal = %v, want %v", err, ErrEmptyValue)
	}
}

func TestG3Policy_SpendUnderLimitAllowed(t *testing.T) {
	tr := newTracker(t, Cap{Name: "calls", Limit: 10})
	if err := tr.Spend("calls", 4); err != nil {
		t.Fatalf("spend under the limit: %v", err)
	}
	c, ok := tr.Cap("calls")
	if !ok {
		t.Fatal("cap is gone")
	}
	if c.Used != 4 || c.Closed {
		t.Fatalf("used = %d closed = %v, want 4 and open", c.Used, c.Closed)
	}
}

func TestG3Policy_SpendExactlyAtLimitAllowed(t *testing.T) {
	tr := newTracker(t, Cap{Name: "calls", Limit: 10})
	if err := tr.Spend("calls", 10); err != nil {
		t.Fatalf("a spend that reaches the limit is allowed: %v", err)
	}
	c, _ := tr.Cap("calls")
	if c.Used != 10 || c.Closed {
		t.Fatalf("used = %d closed = %v, want 10 and open", c.Used, c.Closed)
	}
}

func TestG3Policy_SpendOverLimitClosesCap(t *testing.T) {
	tr := newTracker(t, Cap{Name: "calls", Limit: 10})
	if err := tr.Spend("calls", 11); !errors.Is(err, ErrCapExceeded) {
		t.Fatalf("refusal = %v, want %v", err, ErrCapExceeded)
	}
	c, _ := tr.Cap("calls")
	if !c.Closed {
		t.Fatal("a spend past the limit must close the cap")
	}
	if c.Used != 10 {
		t.Fatalf("used = %d, want the limit 10", c.Used)
	}
}

func TestG3Policy_ClosedCapStaysClosedAcrossNewPeriod(t *testing.T) {
	tr := newTracker(t, Cap{Name: "tokens", Limit: 4})
	if err := tr.Spend("tokens", 5); !errors.Is(err, ErrCapExceeded) {
		t.Fatalf("refusal = %v, want %v", err, ErrCapExceeded)
	}
	tr.RollPeriod()
	c, _ := tr.Cap("tokens")
	if !c.Closed {
		t.Fatal("a new period must not reopen a closed cap")
	}
	if err := tr.Spend("tokens", 1); !errors.Is(err, ErrCapClosed) {
		t.Fatalf("refusal = %v, want %v", err, ErrCapClosed)
	}
}

func TestG3Policy_RollPeriodClearsUsedOfOpenCaps(t *testing.T) {
	tr := newTracker(t, Cap{Name: "tokens", Limit: 10}, Cap{Name: "calls", Limit: 2})
	if err := tr.Spend("tokens", 6); err != nil {
		t.Fatalf("spend: %v", err)
	}
	if err := tr.Spend("calls", 3); !errors.Is(err, ErrCapExceeded) {
		t.Fatalf("refusal = %v, want %v", err, ErrCapExceeded)
	}
	tr.RollPeriod()
	open, _ := tr.Cap("tokens")
	if open.Used != 0 || open.Closed {
		t.Fatalf("open cap after a new period: used = %d closed = %v", open.Used, open.Closed)
	}
	closed, _ := tr.Cap("calls")
	if !closed.Closed || closed.Used != 2 {
		t.Fatalf("closed cap after a new period: used = %d closed = %v", closed.Used, closed.Closed)
	}
}

func TestG3Policy_ReopenNeedsSignedFlag(t *testing.T) {
	tr := newTracker(t, Cap{Name: "tokens", Limit: 4})
	if err := tr.Spend("tokens", 5); !errors.Is(err, ErrCapExceeded) {
		t.Fatalf("refusal = %v, want %v", err, ErrCapExceeded)
	}
	if err := tr.Reopen("tokens", false); !errors.Is(err, ErrNotSigned) {
		t.Fatalf("refusal = %v, want %v", err, ErrNotSigned)
	}
	c, _ := tr.Cap("tokens")
	if !c.Closed {
		t.Fatal("an unsigned reopen must not lift the cap")
	}
	if err := tr.Spend("tokens", 1); !errors.Is(err, ErrCapClosed) {
		t.Fatalf("refusal = %v, want %v", err, ErrCapClosed)
	}
}

func TestG3Policy_ReopenWithSignedFlagResets(t *testing.T) {
	tr := newTracker(t, Cap{Name: "tokens", Limit: 4})
	if err := tr.Spend("tokens", 5); !errors.Is(err, ErrCapExceeded) {
		t.Fatalf("refusal = %v, want %v", err, ErrCapExceeded)
	}
	if err := tr.Reopen("tokens", true); err != nil {
		t.Fatalf("signed reopen: %v", err)
	}
	c, _ := tr.Cap("tokens")
	if c.Closed || c.Used != 0 {
		t.Fatalf("after a signed reopen: used = %d closed = %v", c.Used, c.Closed)
	}
	if err := tr.Spend("tokens", 4); err != nil {
		t.Fatalf("spend after a signed reopen: %v", err)
	}
}

func TestG3Policy_ReopenUnknownCapRefuses(t *testing.T) {
	tr := newTracker(t, Cap{Name: "tokens", Limit: 4})
	if err := tr.Reopen("nope", true); !errors.Is(err, ErrCapUnknown) {
		t.Fatalf("refusal = %v, want %v", err, ErrCapUnknown)
	}
}

func TestG3Policy_SpendUnknownCapRefuses(t *testing.T) {
	tr := newTracker(t, Cap{Name: "tokens", Limit: 4})
	if err := tr.Spend("nope", 1); !errors.Is(err, ErrCapUnknown) {
		t.Fatalf("refusal = %v, want %v", err, ErrCapUnknown)
	}
}

func TestG3Policy_SpendNonPositiveAmountRefuses(t *testing.T) {
	tr := newTracker(t, Cap{Name: "tokens", Limit: 4})
	for _, n := range []int64{0, -1} {
		if err := tr.Spend("tokens", n); !errors.Is(err, ErrBadAmount) {
			t.Fatalf("amount %d: refusal = %v, want %v", n, err, ErrBadAmount)
		}
	}
	c, _ := tr.Cap("tokens")
	if c.Used != 0 || c.Closed {
		t.Fatalf("a refused spend changed the cap: used = %d closed = %v", c.Used, c.Closed)
	}
}

func TestG3Policy_SpendCapNeverReopensClosedCap(t *testing.T) {
	closed := Cap{Name: "tokens", Limit: 4, Used: 4, Closed: true}
	next, err := SpendCap(closed, 1)
	if !errors.Is(err, ErrCapClosed) {
		t.Fatalf("refusal = %v, want %v", err, ErrCapClosed)
	}
	if !next.Closed {
		t.Fatal("a closed cap must stay closed")
	}
}

func TestG3Policy_NewTrackerRefusesDuplicateCap(t *testing.T) {
	_, err := NewTracker([]Cap{{Name: "tokens", Limit: 4}, {Name: "tokens", Limit: 8}})
	if !errors.Is(err, ErrDuplicateCap) {
		t.Fatalf("refusal = %v, want %v", err, ErrDuplicateCap)
	}
}

func TestG3Policy_NewTrackerRefusesBadCap(t *testing.T) {
	if _, err := NewTracker([]Cap{{Name: "", Limit: 4}}); !errors.Is(err, ErrEmptyValue) {
		t.Fatalf("empty name: refusal = %v, want %v", err, ErrEmptyValue)
	}
	if _, err := NewTracker([]Cap{{Name: "tokens", Limit: -1}}); !errors.Is(err, ErrBadLimit) {
		t.Fatalf("negative limit: refusal = %v, want %v", err, ErrBadLimit)
	}
}

func TestG3Policy_TrackerForUsesSignedCaps(t *testing.T) {
	s := cloudSettings()
	s.Caps = []Cap{{Name: "calls", Limit: 3}}
	tr, err := TrackerFor(s)
	if err != nil {
		t.Fatalf("tracker for settings: %v", err)
	}
	if err := tr.Spend("calls", 4); !errors.Is(err, ErrCapExceeded) {
		t.Fatalf("refusal = %v, want %v", err, ErrCapExceeded)
	}
}

func TestG3Policy_TrackerSpendIsSerialised(t *testing.T) {
	tr := newTracker(t, Cap{Name: "calls", Limit: 8})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = tr.Spend("calls", 1)
		}()
	}
	wg.Wait()
	c, ok := tr.Cap("calls")
	if !ok {
		t.Fatal("cap is gone")
	}
	if c.Used != 8 {
		t.Fatalf("used = %d, want 8", c.Used)
	}
	if c.Closed {
		t.Fatal("a cap that exactly reached its limit is not closed")
	}
	if err := tr.Spend("calls", 1); !errors.Is(err, ErrCapExceeded) {
		t.Fatalf("refusal = %v, want %v", err, ErrCapExceeded)
	}
}

func TestG3Policy_MachineAllowedHappyPath(t *testing.T) {
	if !MachineAllowed(machineSettings(), "machine-a", "agent-1", 12, false, false) {
		t.Fatal("an allowed machine outside off hours must be allowed")
	}
}

func TestG3Policy_MachineUnknownRefuses(t *testing.T) {
	if MachineAllowed(machineSettings(), "machine-z", "agent-1", 12, false, false) {
		t.Fatal("an unknown machine must be refused")
	}
	if err := MachineRefusal(machineSettings(), "machine-z", "agent-1", 12, false, false); !errors.Is(err, ErrMachineUnknown) {
		t.Fatalf("refusal = %v, want %v", err, ErrMachineUnknown)
	}
}

func TestG3Policy_MachineNotAllowedRefuses(t *testing.T) {
	if MachineAllowed(machineSettings(), "machine-d", "agent-1", 12, false, false) {
		t.Fatal("a machine whose rule is not allowed must be refused")
	}
	if err := MachineRefusal(machineSettings(), "machine-d", "agent-1", 12, false, false); !errors.Is(err, ErrMachineNotAllowed) {
		t.Fatalf("refusal = %v, want %v", err, ErrMachineNotAllowed)
	}
}

func TestG3Policy_MachineAgentListRefusesUnlistedAgent(t *testing.T) {
	if MachineAllowed(machineSettings(), "machine-c", "agent-1", 12, false, false) {
		t.Fatal("a machine outside the agent's list must be refused")
	}
	if err := MachineRefusal(machineSettings(), "machine-c", "agent-1", 12, false, false); !errors.Is(err, ErrAgentNotAllowed) {
		t.Fatalf("refusal = %v, want %v", err, ErrAgentNotAllowed)
	}
}

func TestG3Policy_MachineAgentListAllowsListedAgent(t *testing.T) {
	if !MachineAllowed(machineSettings(), "machine-a", "agent-1", 12, false, false) {
		t.Fatal("a machine on the agent's list must be allowed")
	}
	if !MachineAllowed(machineSettings(), "machine-c", "agent-2", 12, false, false) {
		t.Fatal("an agent with no list is not restricted by the list")
	}
}

func TestG3Policy_MachineEmptyAgentListRefuses(t *testing.T) {
	if MachineAllowed(machineSettings(), "machine-a", "agent-3", 12, false, false) {
		t.Fatal("an agent whose list is empty may use no machine")
	}
	if err := MachineRefusal(machineSettings(), "machine-a", "agent-3", 12, false, false); !errors.Is(err, ErrAgentNotAllowed) {
		t.Fatalf("refusal = %v, want %v", err, ErrAgentNotAllowed)
	}
}

func TestG3Policy_MachineOffHoursRefuses(t *testing.T) {
	for _, hour := range []int{1, 2, 3} {
		if MachineAllowed(machineSettings(), "machine-a", "agent-1", hour, false, false) {
			t.Fatalf("hour %d is inside the off hours and must be refused", hour)
		}
	}
	if err := MachineRefusal(machineSettings(), "machine-a", "agent-1", 2, false, false); !errors.Is(err, ErrOffHours) {
		t.Fatalf("refusal = %v, want %v", err, ErrOffHours)
	}
	if !MachineAllowed(machineSettings(), "machine-a", "agent-1", 4, false, false) {
		t.Fatal("hour 4 is outside the off hours and must be allowed")
	}
}

func TestG3Policy_MachineBatteryRefuses(t *testing.T) {
	if MachineAllowed(machineSettings(), "machine-b", "agent-1", 12, true, false) {
		t.Fatal("a machine that refuses battery must be refused on battery")
	}
	if err := MachineRefusal(machineSettings(), "machine-b", "agent-1", 12, true, false); !errors.Is(err, ErrBattery) {
		t.Fatalf("refusal = %v, want %v", err, ErrBattery)
	}
	if !MachineAllowed(machineSettings(), "machine-b", "agent-1", 12, false, false) {
		t.Fatal("the same machine on mains power must be allowed")
	}
}

func TestG3Policy_MachineGamingRefuses(t *testing.T) {
	if MachineAllowed(machineSettings(), "machine-c", "agent-2", 12, false, true) {
		t.Fatal("a machine that refuses gaming must be refused while gaming")
	}
	if err := MachineRefusal(machineSettings(), "machine-c", "agent-2", 12, false, true); !errors.Is(err, ErrGaming) {
		t.Fatalf("refusal = %v, want %v", err, ErrGaming)
	}
	if !MachineAllowed(machineSettings(), "machine-c", "agent-2", 12, false, false) {
		t.Fatal("the same machine when not gaming must be allowed")
	}
}

func TestG3Policy_MachineBadHourRefuses(t *testing.T) {
	for _, hour := range []int{-1, 24, 99} {
		if MachineAllowed(machineSettings(), "machine-a", "agent-1", hour, false, false) {
			t.Fatalf("hour %d is outside 0..23 and must be refused", hour)
		}
		if err := MachineRefusal(machineSettings(), "machine-a", "agent-1", hour, false, false); !errors.Is(err, ErrBadHour) {
			t.Fatalf("hour %d: refusal = %v, want %v", hour, err, ErrBadHour)
		}
	}
}

func TestG3Policy_MachineEmptyLabelOrAgentRefuses(t *testing.T) {
	if err := MachineRefusal(machineSettings(), "", "agent-1", 12, false, false); !errors.Is(err, ErrEmptyValue) {
		t.Fatalf("empty label: refusal = %v, want %v", err, ErrEmptyValue)
	}
	if err := MachineRefusal(machineSettings(), "machine-a", "", 12, false, false); !errors.Is(err, ErrEmptyValue) {
		t.Fatalf("empty agent: refusal = %v, want %v", err, ErrEmptyValue)
	}
}

func TestG3Policy_MachineEmptySettingsRefuseEverything(t *testing.T) {
	var s Settings
	if CloudAllowed(s, "chat", false, "provider-a") {
		t.Fatal("empty settings must refuse the cloud")
	}
	if MachineAllowed(s, "machine-a", "agent-1", 12, false, false) {
		t.Fatal("empty settings must refuse every machine")
	}
}
