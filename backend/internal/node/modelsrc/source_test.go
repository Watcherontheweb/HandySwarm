package modelsrc

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

type fakeSource struct {
	id      string
	results []Result
	details Details
	plan    Plan
	err     error
}

func (f fakeSource) ID() string { return f.id }

func (f fakeSource) Search(_ context.Context, _ Query) ([]Result, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.results, nil
}

func (f fakeSource) Details(_ context.Context, _ string) (Details, error) {
	if f.err != nil {
		return Details{}, f.err
	}
	return f.details, nil
}

func (f fakeSource) Plan(_ context.Context, _, _ string) (Plan, error) {
	if f.err != nil {
		return Plan{}, f.err
	}
	return f.plan, nil
}

func TestG3Modelsrc_RegisterRefusesEmptyID(t *testing.T) {
	reg := NewRegistry()
	if err := reg.Register(fakeSource{id: ""}); !errors.Is(err, ErrEmptyID) {
		t.Fatalf("empty id: got %v, want %v", err, ErrEmptyID)
	}
	if _, ok := reg.Get(""); ok {
		t.Fatal("an empty id was registered")
	}
}

func TestG3Modelsrc_RegisterRefusesDuplicateID(t *testing.T) {
	reg := NewRegistry()
	if err := reg.Register(fakeSource{id: "src-a"}); err != nil {
		t.Fatalf("first register: %v", err)
	}
	err := reg.Register(fakeSource{id: "src-a"})
	if !errors.Is(err, ErrDuplicateID) {
		t.Fatalf("duplicate id: got %v, want %v", err, ErrDuplicateID)
	}
	src, ok := reg.Get("src-a")
	if !ok {
		t.Fatal("the first source is gone")
	}
	if src.ID() != "src-a" {
		t.Fatalf("id: got %q, want %q", src.ID(), "src-a")
	}
}

func TestG3Modelsrc_RegisterRefusesNilSource(t *testing.T) {
	reg := NewRegistry()
	if err := reg.Register(nil); !errors.Is(err, ErrNilSource) {
		t.Fatalf("nil source: got %v, want %v", err, ErrNilSource)
	}
}

func TestG3Modelsrc_GetReturnsRegisteredSource(t *testing.T) {
	reg := NewRegistry()
	if err := reg.Register(fakeSource{id: "src-a"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	if err := reg.Register(fakeSource{id: "src-b"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	if _, ok := reg.Get("src-c"); ok {
		t.Fatal("an unknown id resolved")
	}
	src, ok := reg.Get("src-b")
	if !ok || src.ID() != "src-b" {
		t.Fatalf("src-b: got (%v, %v)", src, ok)
	}
}

func TestG3Modelsrc_SanitizeStripsControlAndAngleBrackets(t *testing.T) {
	in := Details{
		ModelID: "mo\x00del-1",
		Card:    "a\x00b\x1b[31mc<d>\ne",
		Licence: "MIT\x7f",
		Files: []File{{
			Name:      "weights\x01<x>.safetensors",
			SizeBytes: 10,
			SHA256:    "ab\x00cd",
		}},
	}
	got := Sanitize(in)
	if got.ModelID != "model-1" {
		t.Fatalf("ModelID: got %q", got.ModelID)
	}
	if got.Card != "ab[31mcde" {
		t.Fatalf("Card: got %q", got.Card)
	}
	if got.Licence != "MIT" {
		t.Fatalf("Licence: got %q", got.Licence)
	}
	if len(got.Files) != 1 {
		t.Fatalf("files: got %d, want 1", len(got.Files))
	}
	if got.Files[0].Name != "weightsx.safetensors" {
		t.Fatalf("file name: got %q", got.Files[0].Name)
	}
	if got.Files[0].SHA256 != "abcd" {
		t.Fatalf("file sha: got %q", got.Files[0].SHA256)
	}
	if got.Files[0].SizeBytes != 10 {
		t.Fatalf("file size: got %d, want 10", got.Files[0].SizeBytes)
	}
	for _, r := range got.Card + got.ModelID + got.Licence + got.Files[0].Name {
		if r == '<' || r == '>' || isControlLike(r) {
			t.Fatalf("dirty rune %q survived", r)
		}
	}
}

func TestG3Modelsrc_SanitizeResultsStripsControlAndAngleBrackets(t *testing.T) {
	got := SanitizeResults([]Result{{
		ModelID:   "mo\x00del-1",
		Name:      "<b>name\x02</b>",
		Summary:   "line\x08one\r\ntwo",
		SizeBytes: 7,
	}})
	if len(got) != 1 {
		t.Fatalf("results: got %d, want 1", len(got))
	}
	if got[0].ModelID != "model-1" {
		t.Fatalf("ModelID: got %q", got[0].ModelID)
	}
	if got[0].Name != "bname/b" {
		t.Fatalf("Name: got %q", got[0].Name)
	}
	if got[0].Summary != "lineonetwo" {
		t.Fatalf("Summary: got %q", got[0].Summary)
	}
	if got[0].SizeBytes != 7 {
		t.Fatalf("SizeBytes: got %d, want 7", got[0].SizeBytes)
	}
	if SanitizeResults(nil) != nil {
		t.Fatal("a nil result list became non-nil")
	}
}

func TestG3Modelsrc_SanitizeCapsCardAt64KiB(t *testing.T) {
	got := Sanitize(Details{Card: strings.Repeat("é", 40000) + "<tail>"})
	if len(got.Card) != MaxCardBytes {
		t.Fatalf("card length: got %d, want %d", len(got.Card), MaxCardBytes)
	}
	if !utf8.ValidString(got.Card) {
		t.Fatal("the card was cut mid-rune")
	}
	if strings.ContainsAny(got.Card, "<>") {
		t.Fatalf("angle brackets survived: %q", got.Card[:16])
	}

	got2 := Sanitize(Details{Card: strings.Repeat("a", MaxCardBytes-1) + "é"})
	if len(got2.Card) != MaxCardBytes-1 {
		t.Fatalf("card length: got %d, want %d", len(got2.Card), MaxCardBytes-1)
	}
	if !utf8.ValidString(got2.Card) {
		t.Fatal("the card was cut mid-rune")
	}
}

func TestG3Modelsrc_SanitizeCapsFileListAt1000(t *testing.T) {
	files := make([]File, 0, MaxFileEntries+25)
	for i := 0; i < MaxFileEntries+25; i++ {
		files = append(files, File{Name: "f.safetensors", SizeBytes: int64(i)})
	}
	got := Sanitize(Details{Files: files})
	if len(got.Files) != MaxFileEntries {
		t.Fatalf("files: got %d, want %d", len(got.Files), MaxFileEntries)
	}
	if got.Files[0].SizeBytes != 0 || got.Files[MaxFileEntries-1].SizeBytes != int64(MaxFileEntries-1) {
		t.Fatal("the kept files are not the first ones")
	}
	if Sanitize(Details{}).Files != nil {
		t.Fatal("an empty file list became non-nil")
	}
}

func TestG3Modelsrc_PlanWithoutHashIsUnverified(t *testing.T) {
	got := NormalizePlan(Plan{
		URL:       "https://node-a.example/models/x\x00/y",
		SizeBytes: 5,
	})
	if !got.Unverified {
		t.Fatal("a plan with no expected hash is not marked unverified")
	}
	if got.URL != "https://node-a.example/models/x/y" {
		t.Fatalf("URL: got %q", got.URL)
	}
	if got.SizeBytes != 5 {
		t.Fatalf("SizeBytes: got %d", got.SizeBytes)
	}
}

func TestG3Modelsrc_PlanWithHashIsVerified(t *testing.T) {
	got := NormalizePlan(Plan{
		URL:            "https://node-a.example/models/x/y",
		SizeBytes:      5,
		ExpectedSHA256: "ab\x00cd",
		Unverified:     true,
	})
	if got.Unverified {
		t.Fatal("a plan with an expected hash is still marked unverified")
	}
	if got.ExpectedSHA256 != "abcd" {
		t.Fatalf("ExpectedSHA256: got %q", got.ExpectedSHA256)
	}
}

func TestG3Modelsrc_WrapSanitizesSourceOutput(t *testing.T) {
	src := Wrap(fakeSource{
		id: "src-a",
		results: []Result{{
			ModelID: "mo\x00del-1",
			Name:    "<b>name</b>",
			Summary: "sum\x1bmary",
		}},
		details: Details{
			ModelID: "mo\x00del-1",
			Card:    strings.Repeat("c", MaxCardBytes+10),
			Files:   []File{{Name: "a\x00b", SHA256: "ef\x00"}},
		},
		plan: Plan{URL: "https://node-a.example/m\x00"},
	})
	rs, err := src.Search(context.Background(), Query{Text: "model"})
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if rs[0].ModelID != "model-1" || rs[0].Name != "bname/b" || rs[0].Summary != "summary" {
		t.Fatalf("search results not sanitized: %+v", rs[0])
	}
	d, err := src.Details(context.Background(), "model-1")
	if err != nil {
		t.Fatalf("details: %v", err)
	}
	if len(d.Card) != MaxCardBytes {
		t.Fatalf("card length: got %d, want %d", len(d.Card), MaxCardBytes)
	}
	if d.Files[0].Name != "ab" || d.Files[0].SHA256 != "ef" {
		t.Fatalf("files not sanitized: %+v", d.Files[0])
	}
	p, err := src.Plan(context.Background(), "model-1", "a")
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if !p.Unverified {
		t.Fatal("a plan with no hash is not marked unverified")
	}
	if p.URL != "https://node-a.example/m" {
		t.Fatalf("URL: got %q", p.URL)
	}
}

func TestG3Modelsrc_WrapPassesSourceErrorsThrough(t *testing.T) {
	failure := errors.New("modelsrc: fake source failed")
	src := Wrap(fakeSource{id: "src-a", err: failure})
	if _, err := src.Search(context.Background(), Query{}); !errors.Is(err, failure) {
		t.Fatalf("search: got %v, want %v", err, failure)
	}
	if _, err := src.Details(context.Background(), "model-1"); !errors.Is(err, failure) {
		t.Fatalf("details: got %v, want %v", err, failure)
	}
	if _, err := src.Plan(context.Background(), "model-1", "a"); !errors.Is(err, failure) {
		t.Fatalf("plan: got %v, want %v", err, failure)
	}
}

func isControlLike(r rune) bool {
	return r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f)
}
