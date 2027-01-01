package community

import (
	"errors"
	"strings"
	"testing"
)

func TestG10ScoutIntakeIsUnproven(t *testing.T) {
	in := NewIntake()
	if err := in.IntakeTip(Tip{ID: "tip-1", Text: "Try a smaller batch size"}); err != nil {
		t.Fatal(err)
	}
	if st, ok := in.Status("tip-1"); !ok || st != StatusUnproven {
		t.Fatalf("status %q %v, want unproven", st, ok)
	}
	if len(in.Offers()) != 0 {
		t.Fatal("an unproven tip is offered")
	}
}

func TestG10ScoutUnprovenNeverApplied(t *testing.T) {
	in := NewIntake()
	_ = in.IntakeTip(Tip{ID: "tip-1", Text: "example"})
	for _, maxOpt := range []bool{false, true} {
		if err := in.Apply("tip-1", maxOpt); !errors.Is(err, ErrUnprovenTip) {
			t.Fatalf("maxOptimization=%v: %v, want ErrUnprovenTip", maxOpt, err)
		}
	}
	if err := in.Apply("tip-x", true); !errors.Is(err, ErrUnknownTip) {
		t.Fatalf("unknown tip: %v", err)
	}
}

func TestG10ScoutTestAttachMakesOffer(t *testing.T) {
	in := NewIntake()
	_ = in.IntakeTip(Tip{ID: "tip-2", Text: "second"})
	_ = in.IntakeTip(Tip{ID: "tip-1", Text: "first"})
	for _, id := range []string{"tip-2", "tip-1"} {
		if err := in.AttachTest(TestResult{TipID: id, IdleMs: 1200, Passed: true}); err != nil {
			t.Fatal(err)
		}
	}
	if st, _ := in.Status("tip-1"); st != StatusOffer {
		t.Fatalf("status %q, want offer", st)
	}
	offers := in.Offers()
	if len(offers) != 2 || offers[0].ID != "tip-1" || offers[1].ID != "tip-2" {
		t.Fatalf("offers %+v, want both in id order", offers)
	}
	if err := in.Apply("tip-1", false); err != nil {
		t.Fatalf("a tested offer: %v", err)
	}
}

func TestG10ScoutAttachRefusals(t *testing.T) {
	in := NewIntake()
	_ = in.IntakeTip(Tip{ID: "tip-1", Text: "example"})
	cases := []struct {
		res  TestResult
		want error
	}{
		{TestResult{TipID: "tip-x", IdleMs: 10, Passed: true}, ErrUnknownTip},
		{TestResult{TipID: "tip-1", IdleMs: 10, Passed: false}, ErrTestFailed},
		{TestResult{TipID: "tip-1", IdleMs: 0, Passed: true}, ErrNoIdleTime},
		{TestResult{TipID: "tip-1", IdleMs: -5, Passed: true}, ErrNoIdleTime},
	}
	for _, c := range cases {
		if err := in.AttachTest(c.res); !errors.Is(err, c.want) {
			t.Fatalf("%+v: %v, want %v", c.res, err, c.want)
		}
	}
	if st, _ := in.Status("tip-1"); st != StatusUnproven {
		t.Fatalf("a refused test changed the status to %q", st)
	}
}

func TestG10ScoutIntakeRefusals(t *testing.T) {
	in := NewIntake()
	if err := in.IntakeTip(Tip{ID: "  ", Text: "x"}); !errors.Is(err, ErrEmptyTipID) {
		t.Fatalf("empty id: %v", err)
	}
	if err := in.IntakeTip(Tip{ID: "tip-1", Text: "\x1b[31m\x00 \t"}); !errors.Is(err, ErrEmptyTipText) {
		t.Fatalf("text that sanitizes to nothing: %v", err)
	}
	_ = in.IntakeTip(Tip{ID: "tip-1", Text: "x"})
	if err := in.IntakeTip(Tip{ID: "tip-1", Text: "y"}); !errors.Is(err, ErrDuplicateTip) {
		t.Fatalf("duplicate: %v", err)
	}
}

func TestG10ScoutSanitizing(t *testing.T) {
	cases := map[string]string{
		"plain  text\n\twith   gaps":       "plain text with gaps",
		"\x1b[1;31mred\x1b[0m text":        "red text",
		"a\x1b]0;title\x07b":               "ab",
		"a\x1b]0;title\x1b\\b":             "ab",
		"bell\x07 and nul\x00 and del\x7f": "bell and nul and del",
		"\x1bXz":                           "z",
		"  leading and trailing  ":         "leading and trailing",
	}
	for in, want := range cases {
		if got := SanitizeTipText(in); got != want {
			t.Fatalf("SanitizeTipText(%q) = %q, want %q", in, got, want)
		}
	}
	long := SanitizeTipText(strings.Repeat("é", MaxTipTextLen+50))
	if n := len([]rune(long)); n != MaxTipTextLen {
		t.Fatalf("capped at %d runes, want %d", n, MaxTipTextLen)
	}
	in := NewIntake()
	_ = in.IntakeTip(Tip{ID: "tip-1", Text: "ok\x1b[2Jcleared"})
	_ = in.AttachTest(TestResult{TipID: "tip-1", IdleMs: 1, Passed: true})
	if got := in.Offers()[0].Text; got != "okcleared" {
		t.Fatalf("stored text %q", got)
	}
}
