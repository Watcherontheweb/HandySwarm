package community

import (
	"errors"
	"testing"
)

func maxOptTweak() Tweak {
	return Tweak{Key: "settings.speed_mode", Value: "fast", Verified: true}
}

func maxOptAB() ABResult {
	return ABResult{Key: "settings.speed_mode", Won: true, IdleOnly: true}
}

func maxOptLimits() Limits {
	return Limits{Allowed: map[string]bool{"settings.speed_mode": true}}
}

func maxOptReady(t *testing.T) *MaxOpt {
	t.Helper()
	m := NewMaxOpt(LevelRoundedNumbers)
	if err := m.Enable("owner-1", true); err != nil {
		t.Fatalf("signed admin enable refused: %v", err)
	}
	return m
}

func TestG3Community_MaxOptEnableNeedsSignature(t *testing.T) {
	m := NewMaxOpt(LevelRoundedNumbers)
	if err := m.Enable("owner-1", false); !errors.Is(err, ErrMaxOptUnsigned) {
		t.Fatalf("unsigned enable: got %v, want %v", err, ErrMaxOptUnsigned)
	}
	if m.Active() {
		t.Fatal("an unsigned enable turned maximum optimization on")
	}
	if err := m.Enable("", true); !errors.Is(err, ErrMaxOptNotAdmin) {
		t.Fatalf("enable with no admin: got %v, want %v", err, ErrMaxOptNotAdmin)
	}
	if err := m.Enable("owner-1", true); err != nil {
		t.Fatalf("signed enable refused: %v", err)
	}
	if !m.Active() {
		t.Fatal("a signed admin enable did not turn maximum optimization on")
	}
	if m.Admin() != "owner-1" {
		t.Fatalf("standing enable names %q, want owner-1", m.Admin())
	}
}

func TestG3Community_MaxOptRevokeNeedsNoSignature(t *testing.T) {
	m := maxOptReady(t)
	m.Revoke()
	if m.Active() {
		t.Fatal("revoke did not take the power away")
	}
	if m.Admin() != "" {
		t.Fatalf("revoke left the standing enable named %q", m.Admin())
	}
	if _, err := m.AutoApply(maxOptTweak(), maxOptAB(), maxOptLimits()); !errors.Is(err, ErrMaxOptNotEnabled) {
		t.Fatalf("auto-apply after revoke: got %v, want %v", err, ErrMaxOptNotEnabled)
	}
	fresh := NewMaxOpt(LevelRoundedNumbers)
	fresh.Revoke()
	if fresh.Active() {
		t.Fatal("revoking a switch that was never on made it active")
	}
}

func TestG3Community_MaxOptInactiveBelowContributing(t *testing.T) {
	m := NewMaxOpt(LevelRoundedNumbers - 1)
	if err := m.Enable("owner-1", true); err != nil {
		t.Fatalf("signed enable refused: %v", err)
	}
	if m.Active() {
		t.Fatal("maximum optimization is active below the contributing level")
	}
	if _, err := m.AutoApply(maxOptTweak(), maxOptAB(), maxOptLimits()); !errors.Is(err, ErrMaxOptInactive) {
		t.Fatalf("auto-apply below the contributing level: got %v, want %v", err, ErrMaxOptInactive)
	}
	at := NewMaxOpt(LevelRoundedNumbers)
	if err := at.Enable("owner-1", true); err != nil {
		t.Fatalf("signed enable refused: %v", err)
	}
	if !at.Active() {
		t.Fatal("maximum optimization is inactive at the contributing level")
	}
}

func TestG3Community_MaxOptNotEnabledRefuses(t *testing.T) {
	m := NewMaxOpt(LevelRoundedNumbers)
	if _, err := m.AutoApply(maxOptTweak(), maxOptAB(), maxOptLimits()); !errors.Is(err, ErrMaxOptNotEnabled) {
		t.Fatalf("auto-apply with no enable: got %v, want %v", err, ErrMaxOptNotEnabled)
	}
	if len(m.Applied()) != 0 {
		t.Fatal("a refused auto-apply was logged")
	}
}

func TestG3Community_MaxOptRefusesUnverified(t *testing.T) {
	m := maxOptReady(t)
	tw := maxOptTweak()
	tw.Verified = false
	if _, err := m.AutoApply(tw, maxOptAB(), maxOptLimits()); !errors.Is(err, ErrMaxOptNotVerified) {
		t.Fatalf("unverified tweak: got %v, want %v", err, ErrMaxOptNotVerified)
	}
}

func TestG3Community_MaxOptRefusesOffAllowlist(t *testing.T) {
	m := maxOptReady(t)
	tw := Tweak{Key: "settings.something_else", Value: "on", Verified: true}
	lim := Limits{Allowed: map[string]bool{"settings.something_else": true}}
	if _, err := m.AutoApply(tw, ABResult{Key: tw.Key, Won: true, IdleOnly: true}, lim); !errors.Is(err, ErrMaxOptNotAllowlisted) {
		t.Fatalf("off-allowlist tweak: got %v, want %v", err, ErrMaxOptNotAllowlisted)
	}
}

func TestG3Community_MaxOptRefusesWidening(t *testing.T) {
	m := maxOptReady(t)
	for _, key := range []string{"permissions.tools", "caps.spend", "cloud.provider", "grants.agent-1", "quota.storage"} {
		tw := Tweak{Key: key, Value: "more", Verified: true}
		lim := Limits{Allowed: map[string]bool{key: true}}
		ab := ABResult{Key: key, Won: true, IdleOnly: true}
		if _, err := m.AutoApply(tw, ab, lim); !errors.Is(err, ErrMaxOptWidens) {
			t.Fatalf("widening key %q: got %v, want %v", key, err, ErrMaxOptWidens)
		}
		if _, ok := m.Value(key); ok {
			t.Fatalf("widening key %q was applied", key)
		}
	}
}

func TestG3Community_MaxOptRefusesWithoutABWin(t *testing.T) {
	m := maxOptReady(t)
	cases := []struct {
		name string
		ab   ABResult
	}{
		{"lost", ABResult{Key: "settings.speed_mode", Won: false, IdleOnly: true}},
		{"not idle time", ABResult{Key: "settings.speed_mode", Won: true, IdleOnly: false}},
		{"other key", ABResult{Key: "settings.cache_warm", Won: true, IdleOnly: true}},
	}
	for _, c := range cases {
		want := ErrMaxOptNoABWin
		if c.name == "other key" {
			want = ErrMaxOptABKey
		}
		if _, err := m.AutoApply(maxOptTweak(), c.ab, maxOptLimits()); !errors.Is(err, want) {
			t.Fatalf("%s: got %v, want %v", c.name, err, want)
		}
	}
	if v, ok := m.Value("settings.speed_mode"); ok {
		t.Fatalf("a tweak with no A/B win was applied as %q", v)
	}
}

func TestG3Community_MaxOptRefusesOutsideLimits(t *testing.T) {
	m := maxOptReady(t)
	if _, err := m.AutoApply(maxOptTweak(), maxOptAB(), Limits{}); !errors.Is(err, ErrMaxOptOutsideLimits) {
		t.Fatalf("empty limits: got %v, want %v", err, ErrMaxOptOutsideLimits)
	}
	if _, err := m.AutoApply(maxOptTweak(), maxOptAB(), Limits{Allowed: map[string]bool{"settings.cache_warm": true}}); !errors.Is(err, ErrMaxOptOutsideLimits) {
		t.Fatalf("limits for another key: got %v, want %v", err, ErrMaxOptOutsideLimits)
	}
}

func TestG3Community_MaxOptRefusesEmptyKey(t *testing.T) {
	m := maxOptReady(t)
	tw := Tweak{Value: "on", Verified: true}
	if _, err := m.AutoApply(tw, ABResult{}, Limits{}); !errors.Is(err, ErrMaxOptEmptyKey) {
		t.Fatalf("empty key: got %v, want %v", err, ErrMaxOptEmptyKey)
	}
}

func TestG3Community_MaxOptAppliesAndReverts(t *testing.T) {
	m := maxOptReady(t)
	m.SetValue("settings.speed_mode", "balanced")
	rec, err := m.AutoApply(maxOptTweak(), maxOptAB(), maxOptLimits())
	if err != nil {
		t.Fatalf("auto-apply refused: %v", err)
	}
	if rec.Key != "settings.speed_mode" || rec.Value != "fast" {
		t.Fatalf("log line is %+v", rec)
	}
	if !rec.HadPrevious || rec.Previous != "balanced" {
		t.Fatalf("log line carries no previous value: %+v", rec)
	}
	if v, _ := m.Value("settings.speed_mode"); v != "fast" {
		t.Fatalf("value after auto-apply is %q, want fast", v)
	}
	if err := m.Revert(rec.ID); err != nil {
		t.Fatalf("revert refused: %v", err)
	}
	if v, _ := m.Value("settings.speed_mode"); v != "balanced" {
		t.Fatalf("value after revert is %q, want balanced", v)
	}
	if len(m.Applied()) != 0 {
		t.Fatal("a reverted auto-apply is still logged")
	}

	warm := Tweak{Key: "settings.cache_warm", Value: "on", Verified: true}
	lim := Limits{Allowed: map[string]bool{"settings.cache_warm": true}}
	rec2, err := m.AutoApply(warm, ABResult{Key: warm.Key, Won: true, IdleOnly: true}, lim)
	if err != nil {
		t.Fatalf("auto-apply refused: %v", err)
	}
	if rec2.HadPrevious {
		t.Fatalf("a first-time key logged a previous value: %+v", rec2)
	}
	if err := m.Revert(rec2.ID); err != nil {
		t.Fatalf("revert refused: %v", err)
	}
	if _, ok := m.Value("settings.cache_warm"); ok {
		t.Fatal("revert left a key that had no previous value")
	}
	if err := m.Revert("settings.cache_warm#99"); !errors.Is(err, ErrMaxOptNothingToRevert) {
		t.Fatalf("revert of an unknown id: got %v, want %v", err, ErrMaxOptNothingToRevert)
	}
}

func TestG3Community_MaxOptModelGoesToApprovalList(t *testing.T) {
	m := maxOptReady(t)
	model := Tweak{Key: "model.catalog", Value: "model-a", Verified: true, Model: true}
	lim := Limits{Allowed: map[string]bool{"model.catalog": true}}
	ab := ABResult{Key: "model.catalog", Won: true, IdleOnly: true}
	if _, err := m.AutoApply(model, ab, lim); !errors.Is(err, ErrMaxOptModel) {
		t.Fatalf("model tweak: got %v, want %v", err, ErrMaxOptModel)
	}
	if _, ok := m.Value("model.catalog"); ok {
		t.Fatal("a model change was auto-applied")
	}
	list := m.ApprovalList()
	if len(list) != 1 || list[0].Key != "model.catalog" || list[0].Value != "model-a" {
		t.Fatalf("daily approval list is %+v", list)
	}
	if len(m.Applied()) != 0 {
		t.Fatal("a model change was logged as an auto-apply")
	}

	off := NewMaxOpt(LevelRoundedNumbers)
	if _, err := off.AutoApply(model, ab, lim); !errors.Is(err, ErrMaxOptModel) {
		t.Fatalf("model tweak while disabled: got %v, want %v", err, ErrMaxOptModel)
	}
	if len(off.ApprovalList()) != 1 {
		t.Fatalf("a model change while disabled did not reach the approval list: %+v", off.ApprovalList())
	}
}

func TestG3Community_MaxOptAllowlistIsSettingsTuningOnly(t *testing.T) {
	list := MaxOptAllowlist()
	if len(list) == 0 {
		t.Fatal("the allowlist is empty")
	}
	for _, k := range list {
		if MaxOptWidens(k) {
			t.Fatalf("allowlist entry %q widens permissions, caps or cloud", k)
		}
		if len(k) < len("settings.") || k[:len("settings.")] != "settings." {
			t.Fatalf("allowlist entry %q is not settings tuning", k)
		}
	}
	list[0] = "tampered"
	if MaxOptAllowlist()[0] == "tampered" {
		t.Fatal("MaxOptAllowlist handed out the internal slice")
	}
	if MaxOptAllowlisted("permissions.tools") || MaxOptAllowlisted("caps.spend") || MaxOptAllowlisted("cloud.provider") {
		t.Fatal("a widening key is on the allowlist")
	}
}
