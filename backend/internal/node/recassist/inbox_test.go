package recassist

import (
	"errors"
	"math"
	"strings"
	"sync"
	"testing"

	"skeinworks/shim/internal/node/modeldl"
)

func tweakItem(title string) Item {
	return Item{
		Kind:       KindTweak,
		Title:      title,
		Evidence:   "12 local runs on node-a",
		Source:     "local insights",
		SampleSize: 12,
		Versions:   "0.1.0",
		Confidence: 0.8,
	}
}

func verifiedTweak(title string) Item {
	it := tweakItem(title)
	it.Verified = true
	return it
}

func modelItem(title string, req *modeldl.Request) Item {
	return Item{
		Kind:       KindModel,
		Title:      title,
		Evidence:   "3 local runs on node-a",
		Source:     "local insights",
		SampleSize: 3,
		Versions:   "0.2.0",
		Confidence: 0.6,
		Request:    req,
	}
}

func TestG3Recassist_ValidTweakIsAccepted(t *testing.T) {
	b := New()
	if err := b.Add(tweakItem("keep the chat model small")); err != nil {
		t.Fatalf("add: %v", err)
	}
	if got := len(b.Items()); got != 1 {
		t.Fatalf("inbox holds %d items, want 1", got)
	}
	if got := len(b.Applied()); got != 0 {
		t.Fatalf("%d tweaks applied, want 0", got)
	}
}

func TestG3Recassist_AddRefusesUnknownKind(t *testing.T) {
	b := New()
	it := tweakItem("unknown kind")
	it.Kind = Kind("upgrade")
	if err := b.Add(it); !errors.Is(err, ErrKind) {
		t.Fatalf("add returned %v, want %v", err, ErrKind)
	}
	if got := len(b.Items()); got != 0 {
		t.Fatalf("inbox holds %d items, want 0", got)
	}
}

func TestG3Recassist_AddRefusesEmptyTitle(t *testing.T) {
	b := New()
	it := tweakItem("")
	if err := b.Add(it); !errors.Is(err, ErrTitle) {
		t.Fatalf("add returned %v, want %v", err, ErrTitle)
	}
}

func TestG3Recassist_AddRefusesBlankEvidence(t *testing.T) {
	b := New()
	it := tweakItem("no evidence")
	it.Evidence = "   "
	if err := b.Add(it); !errors.Is(err, ErrEvidence) {
		t.Fatalf("add returned %v, want %v", err, ErrEvidence)
	}
}

func TestG3Recassist_AddRefusesEmptySource(t *testing.T) {
	b := New()
	it := tweakItem("no source")
	it.Source = ""
	if err := b.Add(it); !errors.Is(err, ErrSource) {
		t.Fatalf("add returned %v, want %v", err, ErrSource)
	}
}

func TestG3Recassist_AddRefusesConfidenceBelowZero(t *testing.T) {
	b := New()
	it := tweakItem("too low")
	it.Confidence = -0.1
	if err := b.Add(it); !errors.Is(err, ErrConfidence) {
		t.Fatalf("add returned %v, want %v", err, ErrConfidence)
	}
}

func TestG3Recassist_AddRefusesConfidenceAboveOne(t *testing.T) {
	b := New()
	it := tweakItem("too high")
	it.Confidence = 1.5
	if err := b.Add(it); !errors.Is(err, ErrConfidence) {
		t.Fatalf("add returned %v, want %v", err, ErrConfidence)
	}
}

func TestG3Recassist_AddRefusesConfidenceNaN(t *testing.T) {
	b := New()
	it := tweakItem("not a number")
	it.Confidence = math.NaN()
	if err := b.Add(it); !errors.Is(err, ErrConfidence) {
		t.Fatalf("add returned %v, want %v", err, ErrConfidence)
	}
}

func TestG3Recassist_AddRefusesNegativeSampleSize(t *testing.T) {
	b := New()
	it := tweakItem("negative sample")
	it.SampleSize = -1
	if err := b.Add(it); !errors.Is(err, ErrSampleSize) {
		t.Fatalf("add returned %v, want %v", err, ErrSampleSize)
	}
}

func TestG3Recassist_AddRefusesModelWithoutRequest(t *testing.T) {
	b := New()
	it := modelItem("a model with no request", nil)
	if err := b.Add(it); !errors.Is(err, ErrModelRequest) {
		t.Fatalf("add returned %v, want %v", err, ErrModelRequest)
	}
	if got := len(b.Items()); got != 0 {
		t.Fatalf("inbox holds %d items, want 0", got)
	}
}

func TestG3Recassist_AddRefusesDuplicate(t *testing.T) {
	b := New()
	it := tweakItem("same item twice")
	if err := b.Add(it); err != nil {
		t.Fatalf("add: %v", err)
	}
	if err := b.Add(it); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("add returned %v, want %v", err, ErrDuplicate)
	}
	if got := len(b.Items()); got != 1 {
		t.Fatalf("inbox holds %d items, want 1", got)
	}
}

func TestG3Recassist_ApplyRefusesTweakWithoutPick(t *testing.T) {
	b := New()
	res, err := b.Apply(tweakItem("not picked"), false, false)
	if !errors.Is(err, ErrNotPicked) {
		t.Fatalf("apply returned %v, want %v", err, ErrNotPicked)
	}
	if res.Applied() {
		t.Fatalf("apply reported a tweak in force without a pick")
	}
	if got := len(b.Applied()); got != 0 {
		t.Fatalf("%d tweaks applied, want 0", got)
	}
}

func TestG3Recassist_ApplyRefusesModelWithoutPick(t *testing.T) {
	b := New()
	req := &modeldl.Request{}
	res, err := b.Apply(modelItem("not picked model", req), false, false)
	if !errors.Is(err, ErrNotPicked) {
		t.Fatalf("apply returned %v, want %v", err, ErrNotPicked)
	}
	if res.Request != nil {
		t.Fatalf("apply handed back a download request without a pick")
	}
}

func TestG3Recassist_VerifiedTweakAutoAppliesOnlyUnderMaxOptimization(t *testing.T) {
	cases := []struct {
		name     string
		verified bool
		maxOpt   bool
		wantAuto bool
	}{
		{name: "verified without max optimization", verified: true, maxOpt: false},
		{name: "unverified with max optimization", verified: false, maxOpt: true},
		{name: "verified with max optimization", verified: true, maxOpt: true, wantAuto: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := New()
			it := tweakItem("auto apply case")
			it.Verified = tc.verified
			res, err := b.Apply(it, false, tc.maxOpt)
			if !tc.wantAuto {
				if !errors.Is(err, ErrNotPicked) {
					t.Fatalf("apply returned %v, want %v", err, ErrNotPicked)
				}
				if got := len(b.Applied()); got != 0 {
					t.Fatalf("%d tweaks applied, want 0", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("apply: %v", err)
			}
			if !res.Applied() {
				t.Fatalf("outcome %q, want %q", res.Outcome, OutcomeApplied)
			}
			applied := b.Applied()
			if len(applied) != 1 {
				t.Fatalf("%d tweaks applied, want 1", len(applied))
			}
			if !applied[0].Auto {
				t.Fatalf("the tweak went in without being marked as automatic")
			}
		})
	}
}

func TestG3Recassist_ModelApplyReturnsRequestOnly(t *testing.T) {
	b := New()
	req := &modeldl.Request{}
	res, err := b.Apply(modelItem("a suggested model", req), true, false)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if res.Outcome != OutcomeApproval {
		t.Fatalf("outcome %q, want %q", res.Outcome, OutcomeApproval)
	}
	if res.Request != req {
		t.Fatalf("apply did not hand back the download request")
	}
	if res.Applied() {
		t.Fatalf("a model item was reported as applied")
	}
	if got := len(b.Applied()); got != 0 {
		t.Fatalf("%d tweaks applied, want 0", got)
	}
}

func TestG3Recassist_BuyNeverApplies(t *testing.T) {
	b := New()
	it := Item{
		Kind:       KindBuy,
		Title:      "more memory would help",
		Evidence:   "12 local runs on node-a",
		Source:     "local insights",
		SampleSize: 12,
		Versions:   "0.1.0",
		Confidence: 0.9,
		Verified:   true,
	}
	for _, picked := range []bool{false, true} {
		res, err := b.Apply(it, picked, true)
		if err != nil {
			t.Fatalf("apply: %v", err)
		}
		if res.Outcome != OutcomeAdvice {
			t.Fatalf("outcome %q, want %q", res.Outcome, OutcomeAdvice)
		}
		if res.Applied() {
			t.Fatalf("a buy item was applied")
		}
	}
	if got := len(b.Applied()); got != 0 {
		t.Fatalf("%d tweaks applied, want 0", got)
	}
}

func TestG3Recassist_InsightNeverApplies(t *testing.T) {
	b := New()
	it := Item{
		Kind:       KindInsight,
		Title:      "the node is idle in the evening",
		Evidence:   "9 local runs on node-a",
		Source:     "local insights",
		SampleSize: 9,
		Versions:   "0.1.0",
		Confidence: 0.5,
	}
	res, err := b.Apply(it, true, true)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if res.Outcome != OutcomeAdvice {
		t.Fatalf("outcome %q, want %q", res.Outcome, OutcomeAdvice)
	}
	if got := len(b.Applied()); got != 0 {
		t.Fatalf("%d tweaks applied, want 0", got)
	}
}

func TestG3Recassist_StopContributingFallsBackAtOnceAndKeepsAppliedTweaks(t *testing.T) {
	b := New()
	b.SetMaxOptimization(true)
	if !b.MaxOptimization() {
		t.Fatalf("maximum optimization did not turn on")
	}
	it := verifiedTweak("a verified tweak")
	if _, err := b.Apply(it, false, true); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if got := len(b.Applied()); got != 1 {
		t.Fatalf("%d tweaks applied, want 1", got)
	}

	b.StopContributing()

	if b.MaxOptimization() {
		t.Fatalf("maximum optimization is still on after contributing stopped")
	}
	if b.Contributing() {
		t.Fatalf("the inbox still says it is contributing")
	}
	if got := len(b.Applied()); got != 1 {
		t.Fatalf("%d tweaks applied after contributing stopped, want 1", got)
	}

	key := b.Applied()[0].Key
	if err := b.Revert(key); err != nil {
		t.Fatalf("revert: %v", err)
	}
	if got := len(b.Applied()); got != 0 {
		t.Fatalf("%d tweaks applied after the admin reverted, want 0", got)
	}
}

func TestG3Recassist_AutoApplyRefusedAfterContributingStops(t *testing.T) {
	b := New()
	b.StopContributing()
	it := verifiedTweak("verified after contributing stopped")
	if _, err := b.Apply(it, false, true); !errors.Is(err, ErrNotPicked) {
		t.Fatalf("apply returned %v, want %v", err, ErrNotPicked)
	}
	if got := len(b.Applied()); got != 0 {
		t.Fatalf("%d tweaks applied, want 0", got)
	}
}

func TestG3Recassist_RevertRefusesAnItemThatWasNeverApplied(t *testing.T) {
	b := New()
	key, err := tweakItem("never applied").Key()
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	if err := b.Revert(key); !errors.Is(err, ErrNotApplied) {
		t.Fatalf("revert returned %v, want %v", err, ErrNotApplied)
	}
}

func TestG3Recassist_ApplyTwiceRefused(t *testing.T) {
	b := New()
	it := tweakItem("applied once")
	if _, err := b.Apply(it, true, false); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if _, err := b.Apply(it, true, false); !errors.Is(err, ErrAlreadyApplied) {
		t.Fatalf("apply returned %v, want %v", err, ErrAlreadyApplied)
	}
	if got := len(b.Applied()); got != 1 {
		t.Fatalf("%d tweaks applied, want 1", got)
	}
}

func TestG3Recassist_ErrorsCarryNoRecommendationText(t *testing.T) {
	b := New()
	it := tweakItem("owner-1 private note")
	it.Confidence = 2
	err := b.Add(it)
	if !errors.Is(err, ErrConfidence) {
		t.Fatalf("add returned %v, want %v", err, ErrConfidence)
	}
	if strings.Contains(err.Error(), "owner-1") || strings.Contains(err.Error(), "private note") {
		t.Fatalf("the error carries the text of a recommendation: %q", err.Error())
	}
}

func TestG3Recassist_ParallelApplyIsSafe(t *testing.T) {
	b := New()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			it := tweakItem("tweak " + strings.Repeat("x", n+1))
			if err := b.Add(it); err != nil {
				t.Errorf("add: %v", err)
				return
			}
			if _, err := b.Apply(it, true, false); err != nil {
				t.Errorf("apply: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if got := len(b.Applied()); got != 8 {
		t.Fatalf("%d tweaks applied, want 8", got)
	}
	if got := len(b.Items()); got != 8 {
		t.Fatalf("%d items in the inbox, want 8", got)
	}
}
