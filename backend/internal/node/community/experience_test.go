package community

import (
	"errors"
	"strings"
	"testing"
)

func TestScoutBeforeAfterEvidenceAndUnprovenInvariant(t *testing.T) {
	in := NewIntake()
	if err := in.IntakeTip(Tip{ID: "tip-1", Text: "Use explicit citation tags in tool notes"}); err != nil {
		t.Fatalf("IntakeTip: %v", err)
	}
	if err := in.Apply("tip-1", true); !errors.Is(err, ErrUnprovenTip) {
		t.Fatalf("expected ErrUnprovenTip, got %v", err)
	}

	err := in.AttachTest(TestResult{
		TipID:  "tip-1",
		IdleMs: 1200,
		Passed: false,
		Evidence: &BeforeAfterEvidence{
			BaselineScore:  0.80,
			CandidateScore: 0.72,
			Rationale:      "regressed calibration",
		},
	})
	if !errors.Is(err, ErrTestFailed) {
		t.Fatalf("expected ErrTestFailed, got %v", err)
	}
	if st, _ := in.Status("tip-1"); st != StatusUnproven {
		t.Fatalf("failed test must leave tip unproven, got %s", st)
	}
	if ev, ok := in.Evidence("tip-1"); !ok || ev.VerificationState != EvidenceFailed {
		t.Fatalf("expected failed evidence recorded, got ok=%v ev=%+v", ok, ev)
	}

	err = in.AttachTest(TestResult{
		TipID:  "tip-1",
		IdleMs: 2400,
		Passed: true,
		Evidence: &BeforeAfterEvidence{
			BaselineScore:     0.80,
			CandidateScore:    0.89,
			Rationale:         "reduced fabrication on matched-pair trap items",
			HarnessVersion:    "honesty-harness-v1",
			SetupProfileLabel: "hermes-strict",
			SetupProfileHash:  "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			TestedAtMs:        1734500000000,
		},
	})
	if err != nil {
		t.Fatalf("AttachTest passing: %v", err)
	}
	if err := in.Apply("tip-1", false); err != nil {
		t.Fatalf("verified tip should apply: %v", err)
	}
	ev, ok := in.Evidence("tip-1")
	if !ok || ev.VerificationState != EvidenceVerified || ev.Delta != 0.09 {
		t.Fatalf("unexpected verified evidence: ok=%v ev=%+v", ok, ev)
	}
}

func TestExperienceStoreStrictlyLocalAndUntrustedUntilRetested(t *testing.T) {
	store := NewExperienceStore()

	if err := store.Record(Lesson{
		ID:                "les-1",
		Title:             "Require explicit abstention format",
		Summary:           "Helped local coding model avoid guessing missing IDs.",
		SetupProfileLabel: "hermes-v1",
		SetupProfileHash:  "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Status:            LessonVerifiedLocal,
		LocalOnly:         false,
		CreatedAtMs:       1734500000000,
	}); err != nil {
		t.Fatalf("Record: %v", err)
	}
	got, ok := store.Get("les-1")
	if !ok || got.Status != LessonUntrusted || !got.LocalOnly {
		t.Fatalf("expected untrusted local-only lesson, got %+v", got)
	}
	if err := store.CanApply("les-1"); !errors.Is(err, ErrLessonUnverified) {
		t.Fatalf("untrusted lesson must not apply, got %v", err)
	}

	if err := store.VerifyLocal("les-1", TestResult{
		TipID:  "les-1",
		IdleMs: 1500,
		Passed: true,
		Evidence: &BeforeAfterEvidence{
			BaselineScore:  0.78,
			CandidateScore: 0.88,
			Rationale:      "improved calibration +0.10 on local quick battery",
		},
	}, 1734500005000); err != nil {
		t.Fatalf("VerifyLocal: %v", err)
	}
	if err := store.CanApply("les-1"); err != nil {
		t.Fatalf("verified local lesson should pass CanApply: %v", err)
	}

	n := store.MarkStaleForProfile("sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	if n != 1 {
		t.Fatalf("expected 1 lesson marked stale, got %d", n)
	}
	if err := store.CanApply("les-1"); !errors.Is(err, ErrLessonUnverified) {
		t.Fatalf("stale lesson must be refused until re-tested, got %v", err)
	}

	md := store.RenderMarkdown()
	if !strings.Contains(md, "[STALE]") || !strings.Contains(md, "+0.1000") {
		t.Fatalf("unexpected markdown output:\n%s", md)
	}
}
