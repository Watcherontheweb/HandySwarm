package collector

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/recfile"
)

func testKind(t *testing.T) string {
	t.Helper()
	kinds := recfile.Kinds()
	if len(kinds) == 0 {
		t.Fatal("the recommendation file format names no kind")
	}
	return kinds[0]
}

func row(day string, v float64) Row {
	return Row{
		SuiteVersion:  "suite-1",
		Category:      "chat",
		Subtype:       "summarise",
		HardwareClass: "class-a",
		Day:           day,
		Value:         v,
	}
}

func batch(id string, rows ...Row) Batch {
	if len(rows) == 0 {
		rows = []Row{row("2024-01-01", 1), row("2024-01-02", 2), row("2024-01-03", 3),
			row("2024-01-04", 4), row("2024-01-05", 5)}
	}
	return Batch{
		BatchID:             id,
		SubmittedDay:        "2024-02-01",
		CategoryListVersion: "cats-1",
		Rows:                rows,
	}
}

func TestG3Collector_IngestAcceptsWellFormedBatch(t *testing.T) {
	c := New()
	if err := c.Ingest(batch("batch-1")); err != nil {
		t.Fatalf("a well formed batch was refused: %v", err)
	}
	if c.Len() != 1 {
		t.Fatalf("stored %d batches, want 1", c.Len())
	}
}

func TestG3Collector_IngestRefusesUnknownField(t *testing.T) {
	raw := []byte(`{"batch_id":"batch-1","submitted_day":"2024-02-01","category_list_version":"cats-1","rows":[{"suite_version":"suite-1","category":"chat","subtype":"summarise","hardware_class":"class-a","day":"2024-01-01","value":1,"extra":2}],"surprise":true}`)
	c := New()
	if _, err := c.IngestRaw(raw); !errors.Is(err, ErrUnknownField) {
		t.Fatalf("err = %v, want ErrUnknownField", err)
	}
	if c.Len() != 0 {
		t.Fatal("a refused batch was stored")
	}
}

func TestG3Collector_IngestRefusesForbiddenField(t *testing.T) {
	for _, name := range []string{"principal", "household_id", "node_id", "token", "path", "email"} {
		raw := []byte(`{"batch_id":"batch-1","submitted_day":"2024-02-01","category_list_version":"cats-1","` + name + `":"x","rows":[{"suite_version":"suite-1","category":"chat","subtype":"summarise","hardware_class":"class-a","day":"2024-01-01","value":1}]}`)
		c := New()
		if _, err := c.IngestRaw(raw); !errors.Is(err, ErrForbiddenField) {
			t.Fatalf("field %q: err = %v, want ErrForbiddenField", name, err)
		}
	}
}

func TestG3Collector_IngestRefusesForbiddenFieldNestedInRow(t *testing.T) {
	raw := []byte(`{"batch_id":"batch-1","submitted_day":"2024-02-01","category_list_version":"cats-1","rows":[{"suite_version":"suite-1","category":"chat","subtype":"summarise","hardware_class":"class-a","day":"2024-01-01","value":1,"hostname":"node-a.example"}]}`)
	c := New()
	if _, err := c.IngestRaw(raw); !errors.Is(err, ErrForbiddenField) {
		t.Fatalf("err = %v, want ErrForbiddenField", err)
	}
}

func TestG3Collector_IngestRefusesTooFewRows(t *testing.T) {
	c := New()
	err := c.Ingest(batch("batch-1", row("2024-01-01", 1), row("2024-01-02", 2)))
	if !errors.Is(err, ErrTooFewRows) {
		t.Fatalf("err = %v, want ErrTooFewRows", err)
	}
	if c.Len() != 0 {
		t.Fatal("a refused batch was stored")
	}
}

func TestG3Collector_IngestRefusesTimestampFinerThanADay(t *testing.T) {
	for _, day := range []string{"2024-01-01T00:00:00Z", "2024-01-01 00:00", "2024-1-1", "20240101", ""} {
		c := New()
		err := c.Ingest(batch("batch-1", row(day, 1), row("2024-01-02", 2), row("2024-01-03", 3),
			row("2024-01-04", 4), row("2024-01-05", 5)))
		if !errors.Is(err, ErrFineTimestamp) {
			t.Fatalf("day %q: err = %v, want ErrFineTimestamp", day, err)
		}
	}
}

func TestG3Collector_IngestRefusesEmptyRequiredField(t *testing.T) {
	c := New()
	b := batch("batch-1")
	b.Rows[0].Category = "  "
	if err := c.Ingest(b); !errors.Is(err, ErrEmptyField) {
		t.Fatalf("err = %v, want ErrEmptyField", err)
	}
	b2 := batch("batch-2")
	b2.BatchID = ""
	if err := c.Ingest(b2); !errors.Is(err, ErrEmptyField) {
		t.Fatalf("err = %v, want ErrEmptyField", err)
	}
}

func TestG3Collector_IngestRefusesNonFiniteValue(t *testing.T) {
	c := New()
	b := batch("batch-1")
	b.Rows[0].Value = math.Inf(1)
	if err := c.Ingest(b); !errors.Is(err, ErrBadValue) {
		t.Fatalf("err = %v, want ErrBadValue", err)
	}
}

func TestG3Collector_IngestRefusesDuplicateBatchID(t *testing.T) {
	c := New()
	if err := c.Ingest(batch("batch-1")); err != nil {
		t.Fatalf("first ingest failed: %v", err)
	}
	if err := c.Ingest(batch("batch-1")); !errors.Is(err, ErrDuplicateBatch) {
		t.Fatalf("err = %v, want ErrDuplicateBatch", err)
	}
	if c.Len() != 1 {
		t.Fatalf("stored %d batches, want 1", c.Len())
	}
}

func TestG3Collector_AggregateMedianAndCount(t *testing.T) {
	c := New()
	if err := c.Ingest(batch("batch-1", row("2024-01-01", 10), row("2024-01-02", 20),
		row("2024-01-03", 30), row("2024-01-04", 40), row("2024-01-05", 50))); err != nil {
		t.Fatalf("ingest failed: %v", err)
	}
	agg := c.Aggregate()
	if len(agg) != 1 {
		t.Fatalf("got %d aggregates, want 1", len(agg))
	}
	if agg[0].Median != 30 || agg[0].Count != 5 || agg[0].Dropped != 0 {
		t.Fatalf("aggregate = %+v, want median 30 count 5 dropped 0", agg[0])
	}
	if agg[0].SuiteVersion != "suite-1" || agg[0].Category != "chat" ||
		agg[0].Subtype != "summarise" || agg[0].HardwareClass != "class-a" {
		t.Fatalf("aggregate key is wrong: %+v", agg[0])
	}
}

func TestG3Collector_AggregateDropsOutliersBeyondThreeMAD(t *testing.T) {
	c := New()
	// median 10, MAD 2, limit 6: 100 is dropped, 16 is kept.
	if err := c.Ingest(batch("batch-1", row("2024-01-01", 8), row("2024-01-02", 9),
		row("2024-01-03", 10), row("2024-01-04", 12), row("2024-01-05", 100))); err != nil {
		t.Fatalf("ingest failed: %v", err)
	}
	agg := c.Aggregate()
	if len(agg) != 1 {
		t.Fatalf("got %d aggregates, want 1", len(agg))
	}
	if agg[0].Dropped != 1 {
		t.Fatalf("dropped %d, want 1", agg[0].Dropped)
	}
	if agg[0].Count != 4 {
		t.Fatalf("count %d, want 4", agg[0].Count)
	}
	if agg[0].Median != 9.5 {
		t.Fatalf("median %v, want 9.5", agg[0].Median)
	}
}

func TestG3Collector_AggregateZeroMADKeepsOnlyTheMedian(t *testing.T) {
	c := New()
	if err := c.Ingest(batch("batch-1", row("2024-01-01", 10), row("2024-01-02", 10),
		row("2024-01-03", 10), row("2024-01-04", 10), row("2024-01-05", 99))); err != nil {
		t.Fatalf("ingest failed: %v", err)
	}
	agg := c.Aggregate()
	if agg[0].Count != 4 || agg[0].Dropped != 1 || agg[0].Median != 10 {
		t.Fatalf("aggregate = %+v, want count 4 dropped 1 median 10", agg[0])
	}
}

func TestG3Collector_PublishRefusesCategoryBackedByTooFewBatches(t *testing.T) {
	c := New()
	for i := 0; i < MinBatches-1; i++ {
		id := "batch-" + string(rune('a'+i))
		if err := c.Ingest(batch(id)); err != nil {
			t.Fatalf("ingest %s failed: %v", id, err)
		}
	}
	if len(c.Publish()) != 0 {
		t.Fatal("a category backed by fewer than MinBatches batches was published")
	}
	if err := c.Ingest(batch("batch-final")); err != nil {
		t.Fatalf("ingest failed: %v", err)
	}
	if len(c.Publish()) != 1 {
		t.Fatalf("published %d categories, want 1", len(c.Publish()))
	}
}

func TestG3Collector_BuildIssueIsUnsigned(t *testing.T) {
	c := New()
	for i := 0; i < MinBatches; i++ {
		id := "batch-" + string(rune('a'+i))
		if err := c.Ingest(batch(id)); err != nil {
			t.Fatalf("ingest %s failed: %v", id, err)
		}
	}
	issue, err := BuildIssue(testKind(t), c.Publish())
	if err != nil {
		t.Fatalf("BuildIssue failed: %v", err)
	}
	if issue.Signed() {
		t.Fatal("the issue claims to be signed")
	}
	if len(issue.Signatures) != 0 {
		t.Fatalf("the issue carries %d signatures, want 0", len(issue.Signatures))
	}
	if issue.FormatVersion != recfile.FormatVersion || issue.Domain != recfile.Domain {
		t.Fatalf("issue header = %+v, want the recommendation file header", issue)
	}
	raw, err := issue.Bytes()
	if err != nil {
		t.Fatalf("Bytes failed: %v", err)
	}
	var back Issue
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("the issue does not round trip: %v", err)
	}
	if len(back.Items) != len(issue.Items) {
		t.Fatalf("round trip lost items: %d vs %d", len(back.Items), len(issue.Items))
	}
}

func TestG3Collector_BuildIssueRefusesUnknownKind(t *testing.T) {
	c := New()
	for i := 0; i < MinBatches; i++ {
		id := "batch-" + string(rune('a'+i))
		if err := c.Ingest(batch(id)); err != nil {
			t.Fatalf("ingest %s failed: %v", id, err)
		}
	}
	if _, err := BuildIssue("not-a-kind", c.Publish()); !errors.Is(err, ErrUnknownKind) {
		t.Fatalf("err = %v, want ErrUnknownKind", err)
	}
}

func TestG3Collector_BuildIssueRefusesEmptyItems(t *testing.T) {
	if _, err := BuildIssue(testKind(t), nil); !errors.Is(err, ErrNoItems) {
		t.Fatalf("err = %v, want ErrNoItems", err)
	}
}

func TestG3Collector_BuildIssueRefusesSybilFailingItem(t *testing.T) {
	one := Aggregate{
		SuiteVersion: "suite-1", Category: "chat", Subtype: "summarise", HardwareClass: "class-a",
		Median: 10, Count: 5, Batches: []string{"batch-1"},
	}
	if _, err := BuildIssue(testKind(t), []Aggregate{one}); !errors.Is(err, ErrSybil) {
		t.Fatalf("err = %v, want ErrSybil", err)
	}
}

func TestG3Collector_NoSecretInErrors(t *testing.T) {
	raw := []byte(`{"batch_id":"batch-1","submitted_day":"2024-02-01","category_list_version":"cats-1","rows":[{"suite_version":"suite-1","category":"chat","subtype":"summarise","hardware_class":"class-a","day":"2024-01-01","value":1}]}`)
	c := New()
	_, err := c.IngestRaw(raw)
	if err == nil {
		t.Fatal("a batch with too few rows was accepted")
	}
	if strings.Contains(err.Error(), "batch-1") {
		t.Fatal("the error string carries batch content")
	}
}
