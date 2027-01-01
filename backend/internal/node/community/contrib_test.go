package community

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
)

// detReader is a deterministic io.Reader for tests. It cycles a fixed byte
// pattern so shuffles and tokens are reproducible without a wall clock.
type detReader struct {
	data []byte
	pos  int
}

func newDetReader(seed byte, n int) *detReader {
	d := make([]byte, n)
	for i := range d {
		d[i] = seed + byte(i)
	}
	return &detReader{data: d}
}

func (r *detReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		r.pos = 0
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

func settingsAtLevel(lvl int) Settings {
	s := Default()
	s.Level = lvl
	return s
}

// coarseningSettings returns the lowest contributing level that allows at least
// one numeric field, so the coarsening checks are not vacuous.
func coarseningSettings(t *testing.T) Settings {
	t.Helper()
	for lvl := 1; lvl <= 16; lvl++ {
		s := settingsAtLevel(lvl)
		if !Contributing(s) {
			continue
		}
		if fieldAllowed(s, speedFieldNames) || fieldAllowed(s, memoryFieldNames) || fieldAllowed(s, scoreFieldNames) {
			return s
		}
	}
	return settingsAtLevel(LevelRoundedNumbers)
}

func manyRows(n int) []ResultRow {
	rows := make([]ResultRow, 0, n)
	for i := 0; i < n; i++ {
		rows = append(rows, ResultRow{
			Category:    "chat",
			Subtype:     "summary",
			Speed:       12.345,
			MemoryBytes: 3*(1<<30) + 100*(1<<20),
			Score:       0.87,
			TimestampMs: 1700000000000 + int64(i)*3600000,
		})
	}
	return rows
}

// TestG10_02_LevelOneRefuses is the negative test for the level gate: a level
// that allows nothing returns ErrNothingToShare and sends no batch.
func TestG10_02_LevelOneRefuses(t *testing.T) {
	s := settingsAtLevel(LevelRoundedNumbers - 1)
	if Contributing(s) {
		t.Fatalf("level %d must not be contributing", LevelRoundedNumbers-1)
	}
	b, err := BuildContribution(s, manyRows(MinContributionBatch), "suite-1", "cats-1", newDetReader(1, 512))
	if !errors.Is(err, ErrNothingToShare) {
		t.Fatalf("a level that allows nothing must refuse with ErrNothingToShare, got %v", err)
	}
	if len(b.Items) != 0 {
		t.Fatalf("a refused build must carry no items, got %d", len(b.Items))
	}
}

// TestG10_02_ContributingLevelSends is the positive counterpart of the gate.
func TestG10_02_ContributingLevelSends(t *testing.T) {
	s := coarseningSettings(t)
	b, err := BuildContribution(s, manyRows(MinContributionBatch), "suite-1", "cats-1", newDetReader(2, 512))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(b.Items) != MinContributionBatch {
		t.Fatalf("want %d items, got %d", MinContributionBatch, len(b.Items))
	}
	if b.SuiteVersion != "suite-1" || b.CategoryListVersion != "cats-1" {
		t.Fatalf("batch must carry the suite and category-list versions")
	}
}

// TestG10_02_CoarseningValues checks the coarsening steps themselves.
func TestG10_02_CoarseningValues(t *testing.T) {
	if got := RoundSpeed(12.345); got != 12 {
		t.Errorf("speed not rounded to 2 significant figures: got %v want 12", got)
	}
	if got := RoundSpeed(0.00123456); got != 0.0012 {
		t.Errorf("small speed not rounded to 2 significant figures: got %v want 0.0012", got)
	}
	if got := RoundSpeed(1234.5); got != 1200 {
		t.Errorf("large speed not rounded to 2 significant figures: got %v want 1200", got)
	}
	if got := RoundGiB(3*(1<<30) + 100*(1<<20)); got != 3 {
		t.Errorf("memory not rounded to 1 GiB: got %v want 3", got)
	}
	if got := RoundGiB(3*(1<<30) + 600*(1<<20)); got != 4 {
		t.Errorf("memory not rounded up to 1 GiB: got %v want 4", got)
	}
	if got := RoundScore(0.87); math.Abs(got-0.85) > 1e-9 {
		t.Errorf("score not rounded to 0.05: got %v want 0.85", got)
	}
	if got := RoundScore(0.88); math.Abs(got-0.9) > 1e-9 {
		t.Errorf("score not rounded to 0.05: got %v want 0.9", got)
	}
}

// TestG10_02_BatchItemsCoarsened checks that values inside a batch carry the
// coarsened form, not the raw one.
func TestG10_02_BatchItemsCoarsened(t *testing.T) {
	s := coarseningSettings(t)
	rows := manyRows(MinContributionBatch)
	b, err := BuildContribution(s, rows, "suite-1", "cats-1", newDetReader(7, 512))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	seenNumeric := false
	for _, it := range b.Items {
		if it.Speed != 0 {
			seenNumeric = true
			if it.Speed != RoundSpeed(rows[0].Speed) {
				t.Errorf("speed in batch is not coarsened: got %v want %v", it.Speed, RoundSpeed(rows[0].Speed))
			}
		}
		if it.MemoryGiB != 0 {
			seenNumeric = true
			if it.MemoryGiB != RoundGiB(rows[0].MemoryBytes) {
				t.Errorf("memory in batch is not coarsened: got %v want %v", it.MemoryGiB, RoundGiB(rows[0].MemoryBytes))
			}
		}
		if it.Score != 0 {
			seenNumeric = true
			if math.Abs(it.Score-RoundScore(rows[0].Score)) > 1e-9 {
				t.Errorf("score in batch is not coarsened: got %v want %v", it.Score, RoundScore(rows[0].Score))
			}
		}
	}
	if !seenNumeric {
		t.Logf("no numeric field is allowed at this level; coarsening checked by RoundSpeed/RoundGiB/RoundScore")
	}
}

// TestG10_02_BatchMinimum is the negative test for the batching rule: fewer
// than MinContributionBatch rows sends nothing.
func TestG10_02_BatchMinimum(t *testing.T) {
	s := coarseningSettings(t)
	b, err := BuildContribution(s, manyRows(MinContributionBatch-1), "suite-1", "cats-1", newDetReader(3, 512))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(b.Items) != 0 {
		t.Fatalf("fewer than %d rows must send nothing, got %d items", MinContributionBatch, len(b.Items))
	}
	if b.Token != "" {
		t.Fatalf("a batch that is not sent must not mint a token")
	}
}

// TestG10_02_DayBlur checks that timestamps are reduced to a UTC day and that
// no finer time survives.
func TestG10_02_DayBlur(t *testing.T) {
	s := coarseningSettings(t)
	rows := manyRows(MinContributionBatch)
	for i := range rows {
		rows[i].TimestampMs = 1700000000000
	}
	b, err := BuildContribution(s, rows, "suite-1", "cats-1", newDetReader(5, 512))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if !fieldAllowed(s, timeFieldNames) {
		for _, it := range b.Items {
			if it.Day != "" {
				t.Fatalf("a level that allows no time must not carry a day")
			}
		}
		return
	}
	for _, it := range b.Items {
		if it.Day == "" {
			t.Fatalf("day blur missing")
		}
		if len(it.Day) != 10 || it.Day[4] != '-' || it.Day[7] != '-' {
			t.Fatalf("day is not a UTC date: %q", it.Day)
		}
		if it.Day != DayUTC(rows[0].TimestampMs) {
			t.Fatalf("day is not the UTC day of the row timestamp")
		}
	}
}

// TestG10_02_FreshTokenPerBatch checks that every batch gets its own token and
// that the token is never serialised. The token value is never printed.
func TestG10_02_FreshTokenPerBatch(t *testing.T) {
	s := coarseningSettings(t)
	rows := manyRows(MinContributionBatch)
	b1, err := BuildContribution(s, rows, "suite-1", "cats-1", newDetReader(11, 512))
	if err != nil {
		t.Fatalf("build 1: %v", err)
	}
	b2, err := BuildContribution(s, rows, "suite-1", "cats-1", newDetReader(23, 512))
	if err != nil {
		t.Fatalf("build 2: %v", err)
	}
	if len(b1.Token) != TokenBytes*2 {
		t.Fatalf("token must be %d hex chars, got %d", TokenBytes*2, len(b1.Token))
	}
	if b1.Token == b2.Token {
		t.Fatalf("each batch must get a fresh token")
	}
	raw, err := json.Marshal(b1)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(raw), b1.Token) {
		t.Fatalf("the batch token must not be serialised")
	}
}

// TestG10_02_NoForbiddenFieldNames scans the batch JSON for field names that
// would identify a machine, a user, a path or a host.
func TestG10_02_NoForbiddenFieldNames(t *testing.T) {
	s := coarseningSettings(t)
	rows := manyRows(MinContributionBatch)
	rows[0].Category = "chat"
	rows[0].Subtype = "summary"
	b, err := BuildContribution(s, rows, "suite-1", "cats-1", newDetReader(13, 512))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	lower := strings.ToLower(string(raw))
	forbidden := []string{
		"user", "path", "host", "machine", "name",
		"ip", "address", "email", "home", "hostname",
		"principal", "account", "login", "password",
		"secret", "seed", "token",
	}
	for _, f := range forbidden {
		if strings.Contains(lower, f) {
			t.Fatalf("batch JSON contains forbidden field name %q", f)
		}
	}
}
