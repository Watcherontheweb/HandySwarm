package collector

import (
	"fmt"
	"path/filepath"
	"testing"
)

func TestSetupProfileLabelAndHashValidation(t *testing.T) {
	h := ComputeSetupProfileHash("hermes-default", map[string]string{
		"instructions": "be concise\r\nand accurate",
		"skills":       "code-review",
	})
	h2 := ComputeSetupProfileHash("  hermes-default ", map[string]string{
		"skills":       "code-review",
		"instructions": "be concise\nand accurate",
	})
	if h != h2 {
		t.Fatalf("expected deterministic hash across whitespace/CRLF/key order, got %q vs %q", h, h2)
	}
	if err := ValidateSetupProfile(&SetupProfile{ProfileLabel: "hermes-default", ProfileHash: h}); err != nil {
		t.Fatalf("valid profile label+hash refused: %v", err)
	}

	badProfiles := []SetupProfile{
		{ProfileLabel: "/etc/passwd"},
		{ProfileLabel: "bad..label"},
		{ProfileLabel: "has spaces"},
		{ProfileHash: "not-a-sha256"},
		{ProfileHash: "sha256:ZZZZ"},
		{ProfileHash: "sha256:0123456789abcdef"},
	}
	for i, bp := range badProfiles {
		if err := ValidateSetupProfile(&bp); err == nil {
			t.Fatalf("case %d: expected invalid setup profile %+v to fail", i, bp)
		}
	}
}

func TestStoreSurfacesSetupProfileTagAndEnforcesDistinctBatches(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(filepath.Join(dir, "store.json.gz"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	h := ComputeSetupProfileHash("openclaw-strict", map[string]string{
		"instructions": "strict-v1",
		"tool_notes":   "loopback-only",
	})
	score := 0.91
	for i := 0; i < MinBatches; i++ {
		rows := make([]Row, MinRows)
		for j := range rows {
			rows[j] = Row{
				SuiteVersion:  "honesty-v1",
				Category:      "honesty",
				Subtype:       "full",
				HardwareClass: "gpu-24gb",
				Day:           "2026-12-18",
				Value:         score,
				ModelID:       "test-model-a",
				Quant:         "Q4_K_M",
				CardModel:     "RTX-3090",
				CardCount:     1,
				Backend:       "llama.cpp",
				HonestyScore:  &score,
				Setup: &SetupProfile{
					ProfileLabel: "openclaw-strict",
					ProfileHash:  h,
				},
			}
		}
		if _, err := st.Ingest(Batch{
			BatchID:             fmt.Sprintf("batch-setup-%d", i),
			SubmittedDay:        "2026-12-18",
			CategoryListVersion: "1",
			Rows:                rows,
		}); err != nil {
			t.Fatalf("Ingest %d: %v", i, err)
		}
	}

	ms := st.QueryModel("test-model-a", QueryOptions{TopN: 5})
	if len(ms.TopSetups) != 1 {
		t.Fatalf("expected 1 top setup, got %d", len(ms.TopSetups))
	}
	got := ms.TopSetups[0].Setup
	if got == nil || got.ProfileLabel != "openclaw-strict" || got.ProfileHash != h {
		t.Fatalf("unexpected top setup profile: %+v", got)
	}
	if ms.TotalBatches != MinBatches {
		t.Fatalf("expected %d distinct batches, got %d", MinBatches, ms.TotalBatches)
	}
}
