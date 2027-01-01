package community

import (
	"errors"
	"testing"

	"skeinworks/shim/internal/node/cheatflag"
)

// testFlagged is a synthetic status used by the pooled flag tests.
const testFlagged = cheatflag.Status("flagged")

// pooledFile builds a small verified recommendation file with synthetic data.
func pooledFile() PooledFile {
	return PooledFile{
		Verified: true,
		Family:   "o17",
		Flags: []PooledFlag{
			{Status: testFlagged, Evidence: "synthetic-evidence-1"},
			{Family: "o19", Status: testFlagged, Evidence: "synthetic-evidence-2"},
		},
	}
}

// TestG3Community_OutgoingCheatFlagsRefusedAtEveryLevel checks that no sharing
// level, signed opt-in or not, ever hands cheat flags out.
func TestG3Community_OutgoingCheatFlagsRefusedAtEveryLevel(t *testing.T) {
	for _, level := range []int{0, 1, 2, 3, 4, 5, 6, 7, 8} {
		s := Default()
		s.Level = level
		got, err := OutgoingCheatFlags(s)
		if !errors.Is(err, ErrNotShared) {
			t.Fatalf("level %d: outgoing cheat flags refused with %v, want ErrNotShared", level, err)
		}
		if got != nil {
			t.Fatalf("level %d: outgoing cheat flags returned %d suggestions", level, len(got))
		}
	}
}

// TestG3Community_OutgoingCheatFlagsRefusedOnZeroSettings checks the default
// deny path with no settings at all.
func TestG3Community_OutgoingCheatFlagsRefusedOnZeroSettings(t *testing.T) {
	got, err := OutgoingCheatFlags(Settings{})
	if !errors.Is(err, ErrNotShared) {
		t.Fatalf("outgoing cheat flags refused with %v, want ErrNotShared", err)
	}
	if got != nil {
		t.Fatalf("outgoing cheat flags returned %d suggestions", len(got))
	}
}

// TestG3Community_PoolShareRefused checks that a pool never shares outward.
func TestG3Community_PoolShareRefused(t *testing.T) {
	p := NewPool()
	got, err := p.Share(Default())
	if !errors.Is(err, ErrNotShared) {
		t.Fatalf("pool share refused with %v, want ErrNotShared", err)
	}
	if got != nil {
		t.Fatalf("pool share returned %d suggestions", len(got))
	}
}

// TestG3Community_IncomingPooledMarksSuggestions checks that pooled flags from
// a verified file arrive as suggestions marked Pooled and never confirmed.
func TestG3Community_IncomingPooledMarksSuggestions(t *testing.T) {
	got, err := IncomingPooled(pooledFile())
	if err != nil {
		t.Fatalf("incoming pooled flags refused: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d suggestions, want 2", len(got))
	}
	for i, s := range got {
		if s.Origin != OriginPooled {
			t.Fatalf("suggestion %d has origin %q, want %q", i, s.Origin, OriginPooled)
		}
		if s.Confirmed {
			t.Fatalf("suggestion %d arrived confirmed", i)
		}
		if s.AffectsRanking() {
			t.Fatalf("suggestion %d affects ranking without an admin confirm", i)
		}
		if s.Status != testFlagged {
			t.Fatalf("suggestion %d has status %q, want %q", i, s.Status, testFlagged)
		}
	}
	if got[0].Family != "o17" {
		t.Fatalf("first suggestion family %q, want the file family o17", got[0].Family)
	}
	if got[1].Family != "o19" {
		t.Fatalf("second suggestion family %q, want its own family o19", got[1].Family)
	}
	if len(Pooled(got)) != 2 {
		t.Fatalf("Pooled returned %d suggestions, want 2", len(Pooled(got)))
	}
	if len(Counted(got)) != 0 {
		t.Fatalf("Counted returned %d suggestions, want 0 before an admin confirm", len(Counted(got)))
	}
}

// TestG3Community_IncomingPooledRefusesUnverifiedFile is the negative test for
// the verified file rule.
func TestG3Community_IncomingPooledRefusesUnverifiedFile(t *testing.T) {
	f := pooledFile()
	f.Verified = false
	got, err := IncomingPooled(f)
	if !errors.Is(err, ErrUnverifiedFile) {
		t.Fatalf("unverified file refused with %v, want ErrUnverifiedFile", err)
	}
	if got != nil {
		t.Fatalf("unverified file returned %d suggestions", len(got))
	}
}

// TestG3Community_IncomingPooledRefusesMissingFamily is the negative test for
// the family rule.
func TestG3Community_IncomingPooledRefusesMissingFamily(t *testing.T) {
	f := pooledFile()
	f.Family = ""
	got, err := IncomingPooled(f)
	if !errors.Is(err, ErrBadFamily) {
		t.Fatalf("file without a family refused with %v, want ErrBadFamily", err)
	}
	if got != nil {
		t.Fatalf("file without a family returned %d suggestions", len(got))
	}
}

// TestG3Community_IncomingPooledRefusesMissingStatus is the negative test for
// the status rule.
func TestG3Community_IncomingPooledRefusesMissingStatus(t *testing.T) {
	f := pooledFile()
	f.Flags[0].Status = ""
	got, err := IncomingPooled(f)
	if !errors.Is(err, ErrBadStatus) {
		t.Fatalf("flag without a status refused with %v, want ErrBadStatus", err)
	}
	if got != nil {
		t.Fatalf("flag without a status returned %d suggestions", len(got))
	}
}

// TestG3Community_IncomingPooledRefusesMissingEvidence is the negative test for
// the evidence rule.
func TestG3Community_IncomingPooledRefusesMissingEvidence(t *testing.T) {
	f := pooledFile()
	f.Flags[1].Evidence = ""
	got, err := IncomingPooled(f)
	if !errors.Is(err, ErrBadEvidence) {
		t.Fatalf("flag without evidence refused with %v, want ErrBadEvidence", err)
	}
	if got != nil {
		t.Fatalf("flag without evidence returned %d suggestions", len(got))
	}
}

// TestG3Community_PooledSuggestionHasNoRankEffectUntilAdminConfirms checks that
// a pooled flag moves nothing until an admin signs a confirmation.
func TestG3Community_PooledSuggestionHasNoRankEffectUntilAdminConfirms(t *testing.T) {
	got, err := IncomingPooled(pooledFile())
	if err != nil {
		t.Fatalf("incoming pooled flags refused: %v", err)
	}
	before, err := RankEffect(got)
	if err != nil {
		t.Fatalf("rank effect of pooled suggestions refused: %v", err)
	}
	if before != 0 {
		t.Fatalf("rank effect %v before an admin confirm, want 0", before)
	}

	// An unsigned confirmation does not lift the suggestion.
	unsigned, err := Confirm(got[0], false)
	if err == nil {
		if unsigned.Confirmed {
			t.Fatal("an unsigned confirmation lifted a pooled flag")
		}
		if unsigned.AffectsRanking() {
			t.Fatal("an unsigned confirmation gave a pooled flag a ranking effect")
		}
	}

	// A signed admin confirmation is what lifts it.
	lifted, err := Confirm(got[0], true)
	if err != nil {
		t.Fatalf("signed admin confirmation refused: %v", err)
	}
	if !lifted.Confirmed {
		t.Fatal("a signed admin confirmation did not lift the pooled flag")
	}
	set := append([]Suggestion(nil), got...)
	set[0] = lifted
	if len(Counted(set)) != 1 {
		t.Fatalf("Counted returned %d suggestions after a signed confirm, want 1", len(Counted(set)))
	}
	if _, err := RankEffect(set); err != nil {
		t.Fatalf("rank effect after a signed confirm refused: %v", err)
	}
}

// TestG3Community_PoolRefusesPreConfirmedSuggestion is the negative test for
// the rule that only Confirm lifts a suggestion.
func TestG3Community_PoolRefusesPreConfirmedSuggestion(t *testing.T) {
	p := NewPool()
	err := p.Add(Suggestion{
		Family:    "o17",
		Status:    testFlagged,
		Evidence:  "synthetic-evidence-1",
		Origin:    OriginPooled,
		Confirmed: true,
	})
	if err == nil {
		t.Fatal("a pre-confirmed suggestion was accepted by the pool")
	}
	if len(p.Suggestions()) != 0 {
		t.Fatalf("pool holds %d suggestions, want 0", len(p.Suggestions()))
	}
}

// TestG3Community_PoolRefusesUnknownOrigin is the negative test for the origin
// rule on both Add and Confirm.
func TestG3Community_PoolRefusesUnknownOrigin(t *testing.T) {
	p := NewPool()
	err := p.Add(Suggestion{Family: "o17", Status: testFlagged, Evidence: "synthetic-evidence-1", Origin: Origin("nowhere")})
	if !errors.Is(err, ErrBadOrigin) {
		t.Fatalf("unknown origin refused with %v, want ErrBadOrigin", err)
	}
	_, err = Confirm(Suggestion{Family: "o17", Status: testFlagged, Evidence: "synthetic-evidence-1", Origin: Origin("nowhere")}, true)
	if !errors.Is(err, ErrBadOrigin) {
		t.Fatalf("confirm of an unknown origin refused with %v, want ErrBadOrigin", err)
	}
}

// TestG3Community_PoolConfirmNeedsIndex checks the bounds rule on Confirm.
func TestG3Community_PoolConfirmNeedsIndex(t *testing.T) {
	p := NewPool()
	got, err := IncomingPooled(pooledFile())
	if err != nil {
		t.Fatalf("incoming pooled flags refused: %v", err)
	}
	for _, s := range got {
		if err := p.Add(s); err != nil {
			t.Fatalf("pool add refused: %v", err)
		}
	}
	if err := p.Confirm(-1, true); err == nil {
		t.Fatal("confirm of index -1 was accepted")
	}
	if err := p.Confirm(len(got), true); err == nil {
		t.Fatal("confirm past the end of the pool was accepted")
	}
	if err := p.Confirm(0, true); err != nil {
		t.Fatalf("confirm of index 0 refused: %v", err)
	}
	if len(p.Pooled()) != len(got) {
		t.Fatalf("pool holds %d pooled suggestions, want %d", len(p.Pooled()), len(got))
	}
}
