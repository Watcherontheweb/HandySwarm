package privslice

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestG3PrivSlice_PastJobItemsNeedSigning(t *testing.T) {
	items := []Item{{Category: "chat", Prompt: "say hi", Expected: "hi"}}
	if _, err := Build(items, false); err != nil {
		t.Fatalf("Build without signing refused past-job-free items: %v", err)
	}
	items = append(items, Item{Category: "chat", Prompt: "old job", Expected: "old", FromPastJob: true})
	if _, err := Build(items, false); !errors.Is(err, ErrNeedsSignedAdmin) {
		t.Fatalf("Build with a past-job item and no signature: got %v, want ErrNeedsSignedAdmin", err)
	}
	s, err := Build(items, true)
	if err != nil {
		t.Fatalf("Build with a signed admin action: %v", err)
	}
	if len(s.Items) != 2 {
		t.Fatalf("slice has %d items, want 2", len(s.Items))
	}
}

func TestG3PrivSlice_SaveLoadPermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "slice.json")
	s := Slice{Items: []Item{{Category: "chat", Prompt: "p", Expected: "e"}}, CreatedBy: "local"}
	if err := s.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	fi, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode is %o, want 700", fi.Mode().Perm())
	}
	fi, err = os.Stat(path)
	if err != nil {
		t.Fatalf("stat file: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode is %o, want 600", fi.Mode().Perm())
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(got.Items) != 1 || got.Items[0].Prompt != "p" || got.CreatedBy != "local" {
		t.Fatalf("round trip mismatch: %+v", got)
	}
}

func TestG3PrivSlice_SaveRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.json")
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(real, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	s := Slice{Items: []Item{{Category: "chat", Prompt: "p", Expected: "e"}}, CreatedBy: "local"}
	if err := s.Save(link); !errors.Is(err, ErrSymlink) {
		t.Fatalf("Save through a symlink: got %v, want ErrSymlink", err)
	}
	if _, err := os.Lstat(real); err == nil {
		t.Fatalf("Save wrote through the symlink to the real path")
	}
}

func TestG3PrivSlice_LoadRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.json")
	link := filepath.Join(dir, "link.json")
	if err := os.WriteFile(real, []byte(`{"version":1,"items":[],"created_by":"local"}`), 0o600); err != nil {
		t.Fatalf("write real: %v", err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := Load(link); !errors.Is(err, ErrSymlink) {
		t.Fatalf("Load through a symlink: got %v, want ErrSymlink", err)
	}
}

func TestG3PrivSlice_ExportRefused(t *testing.T) {
	s := Slice{Items: []Item{{Category: "chat", Prompt: "p", Expected: "e"}}, CreatedBy: "local"}
	if s.Shareable() {
		t.Fatalf("Shareable() is true; a private slice is never shareable")
	}
	raw, err := s.Export()
	if !errors.Is(err, ErrNeverShared) {
		t.Fatalf("Export: got %v, want ErrNeverShared", err)
	}
	if raw != nil {
		t.Fatalf("Export returned bytes despite refusing")
	}
}

func TestG3PrivSlice_CompareGap(t *testing.T) {
	cases := []struct {
		sliceScore float64
		suiteScore float64
		want       float64
	}{
		{0.9, 0.4, 0.5},
		{0.2, 0.7, -0.5},
		{0.5, 0.5, 0},
	}
	for _, c := range cases {
		got := Compare(c.sliceScore, c.suiteScore)
		if math.Abs(got-c.want) > 1e-9 {
			t.Fatalf("Compare(%v, %v) = %v, want %v", c.sliceScore, c.suiteScore, got, c.want)
		}
	}
}
