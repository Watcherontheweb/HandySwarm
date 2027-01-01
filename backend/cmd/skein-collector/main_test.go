package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/collector"
)

func writeBatch(t *testing.T, dir, name, id string) {
	t.Helper()
	rows := make([]collector.Row, 0, collector.MinRows)
	for i := 0; i < collector.MinRows; i++ {
		rows = append(rows, collector.Row{
			SuiteVersion:  "suite-1",
			Category:      "chat",
			Subtype:       "summarise",
			HardwareClass: "class-a",
			Day:           "2024-01-0" + string(rune('1'+i)),
			Value:         float64(i + 1),
		})
	}
	b := collector.Batch{
		BatchID:             id,
		SubmittedDay:        "2024-02-01",
		CategoryListVersion: "cats-1",
		Rows:                rows,
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
		t.Fatalf("write failed: %v", err)
	}
}

func TestG3CollectorMain_WritesUnsignedIssue(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < collector.MinBatches; i++ {
		writeBatch(t, dir, "batch-"+string(rune('a'+i))+".json", "batch-"+string(rune('a'+i)))
	}
	out := filepath.Join(t.TempDir(), "issue.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"-in", dir, "-out", out}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code %d, want 0; stderr: %s", code, stderr.String())
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("the issue was not written: %v", err)
	}
	var issue collector.Issue
	if err := json.Unmarshal(raw, &issue); err != nil {
		t.Fatalf("the issue is not JSON: %v", err)
	}
	if issue.Signed() || len(issue.Signatures) != 0 {
		t.Fatal("the written issue claims to be signed")
	}
	if len(issue.Items) != 1 {
		t.Fatalf("the issue carries %d items, want 1", len(issue.Items))
	}
	if issue.Items[0].Batches != collector.MinBatches {
		t.Fatalf("item backed by %d batches, want %d", issue.Items[0].Batches, collector.MinBatches)
	}
}

func TestG3CollectorMain_RefusesBadBatchAndWritesNothing(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < collector.MinBatches; i++ {
		writeBatch(t, dir, "batch-"+string(rune('a'+i))+".json", "batch-"+string(rune('a'+i)))
	}
	bad := filepath.Join(dir, "zz-bad.json")
	if err := os.WriteFile(bad, []byte(`{"batch_id":"batch-bad","submitted_day":"2024-02-01T00:00:00Z","category_list_version":"cats-1","rows":[]}`), 0o600); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	out := filepath.Join(t.TempDir(), "issue.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"-in", dir, "-out", out}, &stdout, &stderr)
	if code == 0 {
		t.Fatal("a refused batch did not stop the run")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("an issue was written although a batch was refused")
	}
	if strings.Contains(stderr.String(), "batch-bad") && strings.Contains(stderr.String(), "2024-02-01T00:00:00Z") {
		t.Fatal("the error output carries batch content")
	}
}

func TestG3CollectorMain_RefusesMissingDirectory(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"-in", filepath.Join(t.TempDir(), "nope"), "-out", filepath.Join(t.TempDir(), "issue.json")}, &stdout, &stderr)
	if code == 0 {
		t.Fatal("a missing batch directory did not stop the run")
	}
}

func TestG3CollectorMain_RefusesMissingFlags(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(nil, &stdout, &stderr); code == 0 {
		t.Fatal("missing flags did not stop the run")
	}
}
