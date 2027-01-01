package sorter

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func testList() CategoryList {
	return CategoryList{
		Version:    "cat-3",
		Categories: []string{"chat", "code", "search", "media"},
	}
}

func wantResult(t *testing.T, got Result, source string, cats []string) {
	t.Helper()
	if got.Source != source {
		t.Fatalf("source = %q, want %q", got.Source, source)
	}
	if !reflect.DeepEqual(got.Categories, cats) {
		t.Fatalf("categories = %q, want %q", got.Categories, cats)
	}
	if got.Version != "cat-3" {
		t.Fatalf("version = %q, want %q", got.Version, "cat-3")
	}
}

func TestG3Sorter_ValidModelOutput(t *testing.T) {
	got, err := Sort(testList(), `["code","chat"]`, nil)
	if err != nil {
		t.Fatalf("Sort: %v", err)
	}
	wantResult(t, got, SourceModel, []string{"chat", "code"})
}

func TestG3Sorter_FourEntriesAllowed(t *testing.T) {
	got, err := Sort(testList(), `["media","search","code","chat"]`, nil)
	if err != nil {
		t.Fatalf("Sort: %v", err)
	}
	wantResult(t, got, SourceModel, []string{"chat", "code", "search", "media"})
}

func TestG3Sorter_UnknownDropped(t *testing.T) {
	got, err := Sort(testList(), `["code","not-a-category","search"]`, nil)
	if err != nil {
		t.Fatalf("Sort: %v", err)
	}
	wantResult(t, got, SourceModel, []string{"code", "search"})
}

func TestG3Sorter_DuplicatesRemoved(t *testing.T) {
	got, err := Sort(testList(), `["code","code","chat"]`, nil)
	if err != nil {
		t.Fatalf("Sort: %v", err)
	}
	wantResult(t, got, SourceModel, []string{"chat", "code"})
}

func TestG3Sorter_OrderFollowsList(t *testing.T) {
	got, err := Sort(testList(), `["media","chat","search"]`, nil)
	if err != nil {
		t.Fatalf("Sort: %v", err)
	}
	wantResult(t, got, SourceModel, []string{"chat", "search", "media"})
}

func TestG3Sorter_UnknownOnlyFallsBack(t *testing.T) {
	got, err := Sort(testList(), `["not-a-category","also-unknown"]`, nil)
	if err != nil {
		t.Fatalf("Sort: %v", err)
	}
	wantResult(t, got, SourceFallback, []string{"chat"})
}

func TestG3Sorter_EmptyArrayFallsBack(t *testing.T) {
	got, err := Sort(testList(), `[]`, nil)
	if err != nil {
		t.Fatalf("Sort: %v", err)
	}
	wantResult(t, got, SourceFallback, []string{"chat"})
}

func TestG3Sorter_ProseFallsBack(t *testing.T) {
	got, err := Sort(testList(), `Sure, this looks like a coding job.`, nil)
	if err != nil {
		t.Fatalf("Sort: %v", err)
	}
	wantResult(t, got, SourceFallback, []string{"chat"})
}

func TestG3Sorter_ObjectFallsBack(t *testing.T) {
	got, err := Sort(testList(), `{"categories":["code"]}`, nil)
	if err != nil {
		t.Fatalf("Sort: %v", err)
	}
	wantResult(t, got, SourceFallback, []string{"chat"})
}

func TestG3Sorter_NestedArrayFallsBack(t *testing.T) {
	got, err := Sort(testList(), `[["code"]]`, nil)
	if err != nil {
		t.Fatalf("Sort: %v", err)
	}
	wantResult(t, got, SourceFallback, []string{"chat"})
}

func TestG3Sorter_NumberEntriesFallsBack(t *testing.T) {
	got, err := Sort(testList(), `[1,2]`, nil)
	if err != nil {
		t.Fatalf("Sort: %v", err)
	}
	wantResult(t, got, SourceFallback, []string{"chat"})
}

func TestG3Sorter_TooManyEntriesFallsBack(t *testing.T) {
	got, err := Sort(testList(), `["chat","code","search","media","chat"]`, nil)
	if err != nil {
		t.Fatalf("Sort: %v", err)
	}
	wantResult(t, got, SourceFallback, []string{"chat"})
}

func TestG3Sorter_EntryTooLongFallsBack(t *testing.T) {
	long := strings.Repeat("x", MaxEntryBytes+1)
	got, err := Sort(testList(), `["`+long+`"]`, nil)
	if err != nil {
		t.Fatalf("Sort: %v", err)
	}
	wantResult(t, got, SourceFallback, []string{"chat"})
}

func TestG3Sorter_EmptyOutputFallsBack(t *testing.T) {
	got, err := Sort(testList(), ``, nil)
	if err != nil {
		t.Fatalf("Sort: %v", err)
	}
	wantResult(t, got, SourceFallback, []string{"chat"})
}

func TestG3Sorter_TrailingDataFallsBack(t *testing.T) {
	got, err := Sort(testList(), `["chat"] ["code"]`, nil)
	if err != nil {
		t.Fatalf("Sort: %v", err)
	}
	wantResult(t, got, SourceFallback, []string{"chat"})
}

func TestG3Sorter_NullFallsBack(t *testing.T) {
	got, err := Sort(testList(), `null`, nil)
	if err != nil {
		t.Fatalf("Sort: %v", err)
	}
	wantResult(t, got, SourceFallback, []string{"chat"})
}

func TestG3Sorter_FallbackWithoutChat(t *testing.T) {
	list := CategoryList{Version: "cat-3", Categories: []string{"code", "search"}}
	got, err := Sort(list, `["not-a-category"]`, nil)
	if err != nil {
		t.Fatalf("Sort: %v", err)
	}
	if got.Source != SourceFallback {
		t.Fatalf("source = %q, want %q", got.Source, SourceFallback)
	}
	if !reflect.DeepEqual(got.Categories, []string{"code"}) {
		t.Fatalf("categories = %q, want %q", got.Categories, []string{"code"})
	}
	if got.Version != "cat-3" {
		t.Fatalf("version = %q, want %q", got.Version, "cat-3")
	}
}

func TestG3Sorter_OverrideWins(t *testing.T) {
	got, err := Sort(testList(), `["code"]`, []string{"search"})
	if err != nil {
		t.Fatalf("Sort: %v", err)
	}
	wantResult(t, got, SourcePerson, []string{"search"})
}

func TestG3Sorter_OverrideValidated(t *testing.T) {
	got, err := Sort(testList(), `["code"]`, []string{"media", "media", "not-a-category"})
	if err != nil {
		t.Fatalf("Sort: %v", err)
	}
	wantResult(t, got, SourcePerson, []string{"media"})
}

func TestG3Sorter_OverrideUnknownRefused(t *testing.T) {
	got, err := Sort(testList(), `["code"]`, []string{"not-a-category"})
	if !errors.Is(err, ErrOverride) {
		t.Fatalf("err = %v, want %v", err, ErrOverride)
	}
	if !reflect.DeepEqual(got, Result{}) {
		t.Fatalf("result = %+v, want the zero result", got)
	}
}

func TestG3Sorter_OverrideTooLongRefused(t *testing.T) {
	long := strings.Repeat("x", MaxEntryBytes+1)
	got, err := Sort(testList(), `["code"]`, []string{long})
	if !errors.Is(err, ErrOverride) {
		t.Fatalf("err = %v, want %v", err, ErrOverride)
	}
	if !reflect.DeepEqual(got, Result{}) {
		t.Fatalf("result = %+v, want the zero result", got)
	}
}

func TestG3Sorter_EmptyOverrideUsesModel(t *testing.T) {
	got, err := Sort(testList(), `["code"]`, []string{})
	if err != nil {
		t.Fatalf("Sort: %v", err)
	}
	wantResult(t, got, SourceModel, []string{"code"})
}

func TestG3Sorter_EmptyListRefused(t *testing.T) {
	list := CategoryList{Version: "cat-3"}
	got, err := Sort(list, `["code"]`, nil)
	if !errors.Is(err, ErrEmptyList) {
		t.Fatalf("err = %v, want %v", err, ErrEmptyList)
	}
	if !reflect.DeepEqual(got, Result{}) {
		t.Fatalf("result = %+v, want the zero result", got)
	}
}

func TestG3Sorter_EmptyListRefusedWithOverride(t *testing.T) {
	list := CategoryList{Version: "cat-3"}
	got, err := Sort(list, `["code"]`, []string{"code"})
	if !errors.Is(err, ErrEmptyList) {
		t.Fatalf("err = %v, want %v", err, ErrEmptyList)
	}
	if !reflect.DeepEqual(got, Result{}) {
		t.Fatalf("result = %+v, want the zero result", got)
	}
}

func TestG3Sorter_ListNotMutated(t *testing.T) {
	list := testList()
	before := append([]string(nil), list.Categories...)
	if _, err := Sort(list, `["code"]`, []string{"search"}); err != nil {
		t.Fatalf("Sort: %v", err)
	}
	if !reflect.DeepEqual(list.Categories, before) {
		t.Fatalf("the caller's list changed: %q", list.Categories)
	}
	got, err := Sort(list, `["code","chat"]`, nil)
	if err != nil {
		t.Fatalf("Sort: %v", err)
	}
	got.Categories[0] = "changed"
	if !reflect.DeepEqual(list.Categories, before) {
		t.Fatalf("the caller's list changed: %q", list.Categories)
	}
}
