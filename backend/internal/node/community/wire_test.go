package community_test

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"skeinworks/shim/internal/collector"
	"skeinworks/shim/internal/node/community"
)

func wireRowsAt(n int) []community.ResultRow {
	rows := make([]community.ResultRow, n)
	for i := range rows {
		rows[i] = community.ResultRow{Category: "chat", Subtype: "chat:small", Speed: 41.37, MemoryBytes: 5 << 30, Score: 0.713, TimestampMs: 1765000000000 + int64(i)}
	}
	return rows
}

func wireSettings(t *testing.T, level int) community.Settings {
	t.Helper()
	s, err := community.SetLevel(community.Default(), level, true)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// G10-12: the G10-02 builder asked the settings about field names the level
// table does not know, so every contributed item was empty at every level.
func TestG1012_ContributionCarriesSharedFields(t *testing.T) {
	b, err := community.BuildContribution(wireSettings(t, community.LevelSuiteScores), wireRowsAt(community.MinContributionBatch), "suite-1", "cats-1", rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range b.Items {
		if it.Category != "chat" || it.Subtype != "chat:small" || it.Speed != 41 || it.MemoryGiB != 5 || it.Score != 0.7 || it.Day != "2025-12-06" {
			t.Fatalf("item at the suite-score level: %+v", it)
		}
	}
	b2, _ := community.BuildContribution(wireSettings(t, community.LevelRoundedNumbers), wireRowsAt(community.MinContributionBatch), "suite-1", "cats-1", rand.Reader)
	for _, it := range b2.Items {
		if it.Score != 0 || it.Speed != 41 || it.MemoryGiB != 5 || it.Category == "" {
			t.Fatalf("item at the rounded-numbers level: %+v", it)
		}
	}
}

func TestG1012_CollectorIngestsWireForm(t *testing.T) {
	b, err := community.BuildContribution(wireSettings(t, community.LevelSuiteScores), wireRowsAt(12), "suite-1", "cats-1", rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	c := collector.New()
	got, err := c.IngestRaw(raw)
	if err != nil {
		t.Fatalf("the collector refused the node's batch: %v", err)
	}
	if len(got.Rows) != 12 || got.Rows[0].HardwareClass != "mem-5g" || got.Rows[0].Value != 0.7 || got.Rows[0].SuiteVersion != "suite-1" || got.SubmittedDay != "2025-12-06" {
		t.Fatalf("ingested batch: %+v", got)
	}
	if b.WireRows() != 12 {
		t.Fatalf("wire rows %d", b.WireRows())
	}
}

func TestG1012_NoScoreNoRows(t *testing.T) {
	b, err := community.BuildContribution(wireSettings(t, community.LevelRoundedNumbers), wireRowsAt(12), "suite-1", "cats-1", rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(b)
	if b.WireRows() != 0 || strings.Contains(string(raw), "speed") {
		t.Fatalf("a level that does not share the suite score sent rows or speeds: %s", raw)
	}
	if _, err := collector.New().IngestRaw(raw); err == nil {
		t.Fatalf("collector on an empty batch: %v", err)
	}
}

func TestG1012_TokenNeverSentAndIDsFresh(t *testing.T) {
	s := wireSettings(t, community.LevelSuiteScores)
	a, _ := community.BuildContribution(s, wireRowsAt(12), "suite-1", "cats-1", rand.Reader)
	b, _ := community.BuildContribution(s, wireRowsAt(12), "suite-1", "cats-1", rand.Reader)
	ra, _ := json.Marshal(a)
	rb, _ := json.Marshal(b)
	if strings.Contains(string(ra), a.Token) || strings.Contains(string(rb), b.Token) {
		t.Fatal("a batch token was serialised")
	}
	var wa, wb struct {
		ID string `json:"batch_id"`
	}
	_ = json.Unmarshal(ra, &wa)
	_ = json.Unmarshal(rb, &wb)
	if wa.ID == "" || wa.ID == wb.ID {
		t.Fatalf("batch ids %q %q: want fresh and distinct", wa.ID, wb.ID)
	}
	c := collector.New()
	if _, err := c.IngestRaw(ra); err != nil {
		t.Fatal(err)
	}
	if _, err := c.IngestRaw(ra); !errors.Is(err, collector.ErrDuplicateBatch) {
		t.Fatalf("replayed batch: %v", err)
	}
}

func TestG1012_HardwareClass(t *testing.T) {
	if got := community.HardwareClassOf(community.ContributionItem{}); got != community.Unclassified {
		t.Fatalf("no memory: %q", got)
	}
	if got := community.HardwareClassOf(community.ContributionItem{MemoryGiB: 24}); got != "mem-24g" {
		t.Fatalf("24 GiB: %q", got)
	}
}

func TestG1012_EmptyBatchHasNoID(t *testing.T) {
	raw, err := json.Marshal(community.Batch{})
	if err != nil || !strings.Contains(string(raw), `"batch_id":""`) || !strings.Contains(string(raw), `"rows":[]`) {
		t.Fatalf("empty batch wire form: %s %v", raw, err)
	}
	if _, err := collector.New().IngestRaw(raw); err == nil {
		t.Fatal("the collector took an empty batch")
	}
}
