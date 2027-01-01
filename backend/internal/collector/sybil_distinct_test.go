package collector

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestG3Collector_SingleBatchAcrossFineBucketsCannotMeetSybilQuorum(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	rows := make([]Row, 0, 6)
	for i := 0; i < 6; i++ {
		rows = append(rows, Row{
			SuiteVersion:  "v1",
			Category:      "coding",
			Subtype:       "patch",
			HardwareClass: "gpu-24gb",
			ModelID:       fmt.Sprintf("model-%d", i),
			Quant:         "Q4_K_M",
			Value:         80 + float64(i),
			Day:           "2026-12-19",
		})
	}
	if _, err := st.Ingest(Batch{
		BatchID:             "single-sybil-batch-1",
		SubmittedDay:        "2026-12-19",
		CategoryListVersion: "1",
		Rows:                rows,
	}); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if agg := st.PublishAggregates(); len(agg) != 0 {
		t.Fatalf("single batch across 6 fine buckets published %d aggregates, want 0", len(agg))
	}

	makeBatchRows := func(base float64) []Row {
		out := make([]Row, 0, MinRows)
		for i := 0; i < MinRows; i++ {
			out = append(out, Row{
				SuiteVersion:  "v1",
				Category:      "coding",
				Subtype:       "patch",
				HardwareClass: "gpu-24gb",
				ModelID:       fmt.Sprintf("model-%d", i%2),
				Quant:         "Q4_K_M",
				Value:         base + float64(i%3),
				Day:           "2026-12-19",
			})
		}
		return out
	}

	for b := 2; b <= 4; b++ {
		if _, err := st.Ingest(Batch{
			BatchID:             fmt.Sprintf("distinct-batch-%d", b),
			SubmittedDay:        "2026-12-19",
			CategoryListVersion: "1",
			Rows:                makeBatchRows(82),
		}); err != nil {
			t.Fatalf("Ingest %d: %v", b, err)
		}
	}
	if agg := st.PublishAggregates(); len(agg) != 0 {
		t.Fatalf("4 distinct batches published %d aggregates, want 0", len(agg))
	}

	if _, err := st.Ingest(Batch{
		BatchID:             "distinct-batch-5",
		SubmittedDay:        "2026-12-19",
		CategoryListVersion: "1",
		Rows:                makeBatchRows(84),
	}); err != nil {
		t.Fatalf("Ingest 5: %v", err)
	}
	agg := st.PublishAggregates()
	if len(agg) != 1 {
		t.Fatalf("5 distinct batches published %d aggregates, want 1", len(agg))
	}
	if len(agg[0].Batches) != 5 {
		t.Fatalf("published distinct batch count = %d, want 5", len(agg[0].Batches))
	}
}

func TestG3Collector_QueryRollupsUseDistinctBatchCount(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	subtypes := []string{"patch", "review"}
	for i := 1; i <= 5; i++ {
		rows := make([]Row, 0, MinRows)
		for j := 0; j < MinRows; j++ {
			rows = append(rows, Row{
				SuiteVersion: "v1", Category: "coding", Subtype: subtypes[j%2], HardwareClass: "gpu-24gb",
				ModelID: "qwen-test", Quant: "Q4_K_M", CardModel: "RTX-4090", CardCount: 1,
				Backend: "llama.cpp", BackendVersion: "b1", Value: 80 + float64(j%2), Day: "2026-12-19",
			})
		}
		if _, err := st.Ingest(Batch{
			BatchID:             fmt.Sprintf("qbatch-%d", i),
			SubmittedDay:        "2026-12-19",
			CategoryListVersion: "1",
			Rows:                rows,
		}); err != nil {
			t.Fatalf("Ingest %d: %v", i, err)
		}
	}
	ms := st.QueryModel("qwen-test", QueryOptions{})
	if ms.TotalBatches != 5 {
		t.Fatalf("QueryModel TotalBatches = %d, want 5 (not summed 10)", ms.TotalBatches)
	}
	if len(ms.Cards) != 1 || ms.Cards[0].Batches != 5 {
		t.Fatalf("QueryModel Cards batches = %+v, want 5", ms.Cards)
	}
	if len(ms.Quants) != 1 || ms.Quants[0].Batches != 5 {
		t.Fatalf("QueryModel Quants batches = %+v, want 5", ms.Quants)
	}
	if len(ms.TopSetups) != 1 || ms.TopSetups[0].Batches != 5 {
		t.Fatalf("QueryModel TopSetups batches = %+v, want 5", ms.TopSetups)
	}
	cs := st.QueryCard("RTX-4090", QueryOptions{})
	if cs.TotalBatches != 5 {
		t.Fatalf("QueryCard TotalBatches = %d, want 5", cs.TotalBatches)
	}
	if len(cs.Models) != 1 || cs.Models[0].Batches != 5 {
		t.Fatalf("QueryCard Models batches = %+v, want 5", cs.Models)
	}
}

func TestG3Collector_LegacyStateAndTruncatedFallbackConservative(t *testing.T) {
	dir := t.TempDir()
	legacy := persistedState{
		Buckets: map[string]BucketRecord{
			"k1": {SuiteVersion: "v1", Category: "coding", Subtype: "patch", HardwareClass: "gpu-24gb", ModelID: "m1", Count: 2, BatchCount: 2, Sample: []float64{80, 81}, LastDay: "2026-12-19"},
			"k2": {SuiteVersion: "v1", Category: "coding", Subtype: "patch", HardwareClass: "gpu-24gb", ModelID: "m2", Count: 2, BatchCount: 2, Sample: []float64{82, 83}, LastDay: "2026-12-19"},
			"k3": {SuiteVersion: "v1", Category: "coding", Subtype: "patch", HardwareClass: "gpu-24gb", ModelID: "m3", Count: 2, BatchCount: 2, Sample: []float64{84, 85}, LastDay: "2026-12-19"},
		},
	}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state.json"), raw, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("OpenStore legacy: %v", err)
	}
	if agg := st.PublishAggregates(); len(agg) != 0 {
		t.Fatalf("legacy state without BatchIDs published %d aggregates, want 0 (conservative fallback max=2 < 5)", len(agg))
	}

	acc := newDistinctBatchAcc()
	acc.add(&BucketRecord{BatchCount: 6, BatchIDs: []string{"a", "b"}, BatchIDsTruncated: true})
	acc.add(&BucketRecord{BatchCount: 4, BatchIDs: []string{"c", "d", "e", "f"}})
	if got := acc.count(); got != 6 {
		t.Fatalf("truncated fallback count = %d, want 6 (maxSingle, never sum 10)", got)
	}
}
