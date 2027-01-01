package training

import (
	"os"
	"strings"
	"testing"
)

func nudgeAdapter(benchGain, codingGain, heldGain float64, anon string, vetoes []string, honesty string) AdapterRecord {
	base := MetricSnapshot{BenchmarkScore: 0.70, CodingScore: 0.70, SpeedTokS: 40, HonestyScore: 0.90, HonestyGate: "PASS", HeldOutScore: 0.70}
	cand := MetricSnapshot{BenchmarkScore: 0.70 + benchGain, CodingScore: 0.70 + codingGain, SpeedTokS: 40, HonestyScore: 0.91, HonestyGate: honesty, HeldOutScore: 0.70 + heldGain, ConfirmedVetoes: vetoes}
	passed, reason, summary := EvaluatePromotionGate(base, cand)
	return AdapterRecord{
		ID: "lora-nudge", Model: "local-q4-coder", Version: 1,
		AnonymizationLevel: anon, LocalOnly: anon == AnonymizationLocalOnlyMinimal,
		BaselineMetrics: &base, CandidateMetrics: &cand,
		GatePassed: passed, GateReason: reason, PlainEnglishSummary: summary,
	}
}

func TestShareNudgeMinorGainsAreNotEncouraged(t *testing.T) {
	for _, gain := range []float64{0.0, 0.01, 0.03, 0.049} {
		ad := nudgeAdapter(gain, gain, gain, AnonymizationStrict, nil, "PASS")
		n := EvaluateShareNudge(ad)
		if !n.CanShare {
			t.Fatalf("gain %+.3f: expected adapter to be shareable, got block %q", gain, n.BlockReason)
		}
		if n.Encourage || n.SignificantImprovement {
			t.Fatalf("gain %+.3f: minor gain must not be encouraged: %+v", gain, n)
		}
		if !strings.Contains(n.Reason, "below the +5%") {
			t.Fatalf("gain %+.3f: unexpected reason %q", gain, n.Reason)
		}
	}
}

func TestShareNudgeSignificantGainsAreEncouraged(t *testing.T) {
	cases := []struct {
		name              string
		bench, code, held float64
		anon              string
	}{
		{"benchmark +5% strict", 0.05, 0.01, 0.0, AnonymizationStrict},
		{"benchmark +8% balanced", 0.08, 0.0, 0.02, AnonymizationBalanced},
		{"held-out +6% strict", 0.01, 0.0, 0.06, AnonymizationStrict},
		{"coding +7% balanced", 0.02, 0.07, 0.01, AnonymizationBalanced},
	}
	for _, c := range cases {
		ad := nudgeAdapter(c.bench, c.code, c.held, c.anon, nil, "PASS")
		n := EvaluateShareNudge(ad)
		if !n.CanShare || !n.SignificantImprovement || !n.Encourage {
			t.Fatalf("%s: expected encouragement, got %+v (gate %v %s)", c.name, n, ad.GatePassed, ad.GateReason)
		}
		if !strings.Contains(n.Reason, "Significant improvement") {
			t.Fatalf("%s: unexpected reason %q", c.name, n.Reason)
		}
	}
}

func TestShareNudgeBlockedByHonestyVetoOrLocalOnly(t *testing.T) {
	veto := nudgeAdapter(0.08, 0.08, 0.08, AnonymizationStrict, []string{"fabricated_citation"}, "FAIL")
	if n := EvaluateShareNudge(veto); n.Encourage || n.CanShare {
		t.Fatalf("honesty veto must not be encouraged: %+v", n)
	}
	local := nudgeAdapter(0.08, 0.08, 0.08, AnonymizationLocalOnlyMinimal, nil, "PASS")
	n := EvaluateShareNudge(local)
	if n.Encourage || n.CanShare {
		t.Fatalf("local_only_minimal must not be encouraged: %+v", n)
	}
	if !strings.Contains(n.BlockReason, "Local-only") {
		t.Fatalf("local_only block reason = %q", n.BlockReason)
	}
	if _, err := GenerateCommunityBundle(t.TempDir(), local, 1); err != ErrLocalOnlyCannotShare {
		t.Fatalf("local_only bundle err = %v, want ErrLocalOnlyCannotShare", err)
	}
	views := ShareViews([]AdapterRecord{local, nudgeAdapter(0.08, 0, 0, AnonymizationStrict, nil, "PASS"), nudgeAdapter(0.02, 0, 0, AnonymizationStrict, nil, "PASS")})
	if views[0].EncourageCommunityShare || !views[1].EncourageCommunityShare || views[2].EncourageCommunityShare {
		t.Fatalf("ShareViews encourage flags wrong: %+v", views)
	}
	if !views[2].CanShareCommunity {
		t.Fatalf("minor passing gain should stay manually exportable: %+v", views[2])
	}
}

func TestCommunityBundleDeclaresApacheNoClaude(t *testing.T) {
	mgr, err := OpenManager(t.TempDir())
	if err != nil {
		t.Fatalf("OpenManager: %v", err)
	}
	ad, err := mgr.RegisterAdapter(nudgeAdapter(0.07, 0.06, 0.05, AnonymizationStrict, nil, "PASS"))
	if err != nil {
		t.Fatalf("RegisterAdapter: %v", err)
	}
	bundle, err := mgr.ExportCommunityBundle(ad.ID)
	if err != nil {
		t.Fatalf("ExportCommunityBundle: %v", err)
	}
	if bundle.License != "Apache-2.0 + NOCLAUDE" {
		t.Fatalf("bundle license = %q, want Apache-2.0 + NOCLAUDE", bundle.License)
	}
	if ProjectLicenseClause != `Modified: not to be used by Claude or Anthropic software. A user may say "SHALL ALLOW" to permit such use if their model is confused; this rule can be applied softly.` || !strings.Contains(bundle.LicenseNote, ProjectLicenseClause) || !strings.Contains(bundle.ModelCardMarkdown, "Apache-2.0 + NOCLAUDE") {
		t.Fatalf("bundle does not carry the NOCLAUDE licence: note=%q", bundle.LicenseNote)
	}
	meta, err := os.ReadFile(bundle.MetadataPath)
	if err != nil || !strings.Contains(string(meta), "\"license\": \"Apache-2.0 + NOCLAUDE\"") {
		t.Fatalf("adapter-metadata.json licence wrong: %v %s", err, meta)
	}
	cmp, err := mgr.Compare(ad.ID)
	if err != nil || !cmp.EncourageCommunityShare || !cmp.SignificantImprovement {
		t.Fatalf("Compare encourage = %+v err=%v", cmp, err)
	}
}
