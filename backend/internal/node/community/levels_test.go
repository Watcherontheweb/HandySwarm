package community

import (
	"errors"
	"testing"
)

func TestG10Community_DefaultIsLevel1Basic(t *testing.T) {
	d := Default()
	if d.Level != LevelNothing {
		t.Fatalf("default level = %d, want %d", d.Level, LevelNothing)
	}
	if d.OptLevel != OptBasic {
		t.Fatalf("default opt level = %q, want %q", d.OptLevel, OptBasic)
	}
	if d.Signed {
		t.Fatal("default settings must not be signed")
	}
}

func TestG10Community_RaiseNeedsSignedOptIn(t *testing.T) {
	cur := Default()
	if _, err := SetLevel(cur, LevelSuiteScores, false); !errors.Is(err, ErrNeedsSignedOptIn) {
		t.Fatalf("raising without a signed opt-in: err = %v, want %v", err, ErrNeedsSignedOptIn)
	}
	next, err := SetLevel(cur, LevelSuiteScores, true)
	if err != nil {
		t.Fatalf("raising with a signed opt-in: %v", err)
	}
	if next.Level != LevelSuiteScores {
		t.Fatalf("level = %d, want %d", next.Level, LevelSuiteScores)
	}
}

func TestG10Community_LowerNeverNeedsSignature(t *testing.T) {
	cur := Settings{Level: LevelRealUse, OptLevel: OptBasic}
	next, err := SetLevel(cur, LevelNothing, false)
	if err != nil {
		t.Fatalf("lowering without a signature: %v", err)
	}
	if next.Level != LevelNothing {
		t.Fatalf("level = %d, want %d", next.Level, LevelNothing)
	}
}

func TestG10Community_BadLevelRefused(t *testing.T) {
	for _, l := range []int{0, -1, 6, 99} {
		if _, err := SetLevel(Default(), l, true); !errors.Is(err, ErrBadLevel) {
			t.Fatalf("level %d: err = %v, want %v", l, err, ErrBadLevel)
		}
	}
}

func TestG10Community_FieldMapping(t *testing.T) {
	cases := []struct {
		field string
		min   int
	}{
		{"speed_rounded", LevelRoundedNumbers},
		{"memory_rounded", LevelRoundedNumbers},
		{"suite_score", LevelSuiteScores},
		{"real_use_category", LevelRealUse},
		{"real_use_outcome", LevelRealUse},
		{"settings_files", LevelSettingsFiles},
	}
	for _, c := range cases {
		below := Settings{Level: c.min - 1, OptLevel: OptBasic}
		ok, err := Allowed(below, c.field)
		if err != nil {
			t.Fatalf("%s below minimum: %v", c.field, err)
		}
		if ok {
			t.Fatalf("%s allowed below its minimum level %d", c.field, c.min)
		}
		at := Settings{Level: c.min, OptLevel: OptBasic}
		ok, err = Allowed(at, c.field)
		if err != nil {
			t.Fatalf("%s at minimum: %v", c.field, err)
		}
		if !ok {
			t.Fatalf("%s refused at its minimum level %d", c.field, c.min)
		}
	}
}

func TestG10Community_NeverSharedRefused(t *testing.T) {
	top := Settings{Level: LevelSettingsFiles, OptLevel: OptMaximum}
	for _, f := range []string{"prompts", "outputs", "files", "identity", "ip", "cheat_flags", "style_scores"} {
		ok, err := Allowed(top, f)
		if !errors.Is(err, ErrNeverShared) {
			t.Fatalf("%s: err = %v, want %v", f, err, ErrNeverShared)
		}
		if ok {
			t.Fatalf("%s reported allowed", f)
		}
	}
}

func TestG10Community_UnknownFieldRefused(t *testing.T) {
	top := Settings{Level: LevelSettingsFiles, OptLevel: OptBasic}
	ok, err := Allowed(top, "secrets")
	if !errors.Is(err, ErrUnknownField) {
		t.Fatalf("err = %v, want %v", err, ErrUnknownField)
	}
	if ok {
		t.Fatal("unknown field reported allowed")
	}
}

func TestG10Community_MaxOptNeedsContributingLevel(t *testing.T) {
	if _, err := SetOptLevel(Default(), OptMaximum); !errors.Is(err, ErrMaxNeedsContributing) {
		t.Fatalf("maximum at level 1: err = %v, want %v", err, ErrMaxNeedsContributing)
	}
	at2 := Settings{Level: LevelRoundedNumbers, OptLevel: OptBasic}
	next, err := SetOptLevel(at2, OptMaximum)
	if err != nil {
		t.Fatalf("maximum at level 2: %v", err)
	}
	if next.OptLevel != OptMaximum {
		t.Fatalf("opt level = %q, want %q", next.OptLevel, OptMaximum)
	}
}

func TestG10Community_MaxOptFallsBackWhenLevelDrops(t *testing.T) {
	cur := Settings{Level: LevelSettingsFiles, OptLevel: OptMaximum}
	next, err := SetLevel(cur, LevelNothing, false)
	if err != nil {
		t.Fatalf("lowering: %v", err)
	}
	if next.OptLevel != OptOptimization {
		t.Fatalf("opt level after drop = %q, want %q", next.OptLevel, OptOptimization)
	}
	at2 := Settings{Level: LevelRoundedNumbers, OptLevel: OptMaximum}
	next2, err := SetLevel(at2, LevelRoundedNumbers-1, false)
	if err != nil {
		t.Fatalf("lowering to level 1: %v", err)
	}
	if next2.OptLevel != OptOptimization {
		t.Fatalf("opt level after drop to 1 = %q, want %q", next2.OptLevel, OptOptimization)
	}
}

func TestG10Community_BadOptLevelRefused(t *testing.T) {
	cur := Settings{Level: LevelRoundedNumbers, OptLevel: OptBasic}
	if _, err := SetOptLevel(cur, "ultra"); !errors.Is(err, ErrBadOptLevel) {
		t.Fatalf("err = %v, want %v", err, ErrBadOptLevel)
	}
}
