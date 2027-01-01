package sorter

import (
	"errors"
	"strings"
	"testing"
)

func subtypeRefineTree() SubtypeTree {
	return SubtypeTree{
		Version: "tree-3",
		Subtypes: map[string][]string{
			"chat":      {"smalltalk", "translation"},
			"summarize": {"meeting", "thread"},
		},
	}
}

func TestG3SorterSubtype_RefineValidSubtype(t *testing.T) {
	res, err := RefineSubtype(subtypeRefineTree(), "chat", `"smalltalk"`)
	if err != nil {
		t.Fatalf("RefineSubtype: %v", err)
	}
	if res.Category != "chat" || res.Subtype != "smalltalk" {
		t.Fatalf("got %+v", res)
	}
	if res.Source != SubtypeSourceModel {
		t.Fatalf("source = %q, want %q", res.Source, SubtypeSourceModel)
	}
	if res.Version != "tree-3" {
		t.Fatalf("version = %q, want tree-3", res.Version)
	}
}

func TestG3SorterSubtype_RefineUnknownSubtypeProposedOnly(t *testing.T) {
	res, err := RefineSubtype(subtypeRefineTree(), "chat", `"routing"`)
	if err != nil {
		t.Fatalf("RefineSubtype: %v", err)
	}
	if res.Subtype != "" {
		t.Fatalf("subtype = %q, want empty", res.Subtype)
	}
	if res.Proposed != "routing" {
		t.Fatalf("proposed = %q, want routing", res.Proposed)
	}
	if res.Source != SubtypeSourceModel {
		t.Fatalf("source = %q, want %q", res.Source, SubtypeSourceModel)
	}
	if res.Version != "tree-3" {
		t.Fatalf("version = %q, want tree-3", res.Version)
	}
}

func TestG3SorterSubtype_RefineNotJSONString(t *testing.T) {
	for _, out := range []string{"smalltalk", "", " ", "null", "  null  "} {
		res, err := RefineSubtype(subtypeRefineTree(), "chat", out)
		if err != nil {
			t.Fatalf("RefineSubtype(%q): %v", out, err)
		}
		if res.Source != SubtypeSourceNone || res.Subtype != "" || res.Proposed != "" {
			t.Fatalf("RefineSubtype(%q) = %+v, want none", out, res)
		}
	}
}

func TestG3SorterSubtype_RefineJSONNonString(t *testing.T) {
	for _, out := range []string{`42`, `{"a":"smalltalk"}`, `["smalltalk"]`, `true`} {
		res, err := RefineSubtype(subtypeRefineTree(), "chat", out)
		if err != nil {
			t.Fatalf("RefineSubtype(%q): %v", out, err)
		}
		if res.Source != SubtypeSourceNone || res.Subtype != "" || res.Proposed != "" {
			t.Fatalf("RefineSubtype(%q) = %+v, want none", out, res)
		}
	}
}

func TestG3SorterSubtype_RefineTrailingData(t *testing.T) {
	for _, out := range []string{`"smalltalk" "translation"`, `"smalltalk" {}`} {
		res, err := RefineSubtype(subtypeRefineTree(), "chat", out)
		if err != nil {
			t.Fatalf("RefineSubtype(%q): %v", out, err)
		}
		if res.Source != SubtypeSourceNone || res.Subtype != "" || res.Proposed != "" {
			t.Fatalf("RefineSubtype(%q) = %+v, want none", out, res)
		}
	}
}

func TestG3SorterSubtype_RefineTooLong(t *testing.T) {
	out := `"` + strings.Repeat("x", MaxSubtypeOutputBytes) + `"`
	if len(out) <= MaxSubtypeOutputBytes {
		t.Fatalf("test output too short: %d", len(out))
	}
	res, err := RefineSubtype(subtypeRefineTree(), "chat", out)
	if err != nil {
		t.Fatalf("RefineSubtype: %v", err)
	}
	if res.Source != SubtypeSourceNone || res.Subtype != "" || res.Proposed != "" {
		t.Fatalf("RefineSubtype = %+v, want none", res)
	}
}

func TestG3SorterSubtype_RefineBoundaryLengthAccepted(t *testing.T) {
	// A JSON string of exactly MaxSubtypeOutputBytes bytes is accepted.
	body := strings.Repeat("y", MaxSubtypeOutputBytes-2)
	out := `"` + body + `"`
	if len(out) != MaxSubtypeOutputBytes {
		t.Fatalf("test output length = %d, want %d", len(out), MaxSubtypeOutputBytes)
	}
	res, err := RefineSubtype(subtypeRefineTree(), "chat", out)
	if err != nil {
		t.Fatalf("RefineSubtype: %v", err)
	}
	if res.Source != SubtypeSourceModel || res.Proposed != body {
		t.Fatalf("RefineSubtype = %+v, want model proposal", res)
	}
}

func TestG3SorterSubtype_RefineUnknownCategoryRefused(t *testing.T) {
	res, err := RefineSubtype(subtypeRefineTree(), "nope", `"smalltalk"`)
	if !errors.Is(err, ErrUnknownSubtypeCategory) {
		t.Fatalf("err = %v, want ErrUnknownSubtypeCategory", err)
	}
	if res.Subtype != "" || res.Proposed != "" || res.Source != SubtypeSourceNone {
		t.Fatalf("refused result = %+v, want empty", res)
	}
}

func TestG3SorterSubtype_CountsAddAndCount(t *testing.T) {
	c := NewSubtypeCounts()
	if got := c.Count("chat", "smalltalk"); got != 0 {
		t.Fatalf("empty count = %d, want 0", got)
	}
	c.Add("chat", "smalltalk")
	c.Add("chat", "smalltalk")
	c.Add("chat", "translation")
	if got := c.Count("chat", "smalltalk"); got != 2 {
		t.Fatalf("count = %d, want 2", got)
	}
	if got := c.Count("chat", "translation"); got != 1 {
		t.Fatalf("count = %d, want 1", got)
	}
	if got := c.Count("chat", "routing"); got != 0 {
		t.Fatalf("count = %d, want 0", got)
	}
}

func TestG3SorterSubtype_UseSubtypeMinimum(t *testing.T) {
	c := NewSubtypeCounts()
	const min = 20
	for i := 0; i < 19; i++ {
		c.Add("chat", "smalltalk")
	}
	if c.UseSubtype("chat", "smalltalk", min) {
		t.Fatal("19 results must not reach the minimum")
	}
	c.Add("chat", "smalltalk")
	if !c.UseSubtype("chat", "smalltalk", min) {
		t.Fatal("20 results must reach the minimum")
	}
	c.Add("chat", "smalltalk")
	if !c.UseSubtype("chat", "smalltalk", min) {
		t.Fatal("21 results must reach the minimum")
	}
	if c.UseSubtype("chat", "translation", min) {
		t.Fatal("an unseen subtype must not reach the minimum")
	}
}

func TestG3SorterSubtype_CountsConcurrentAdd(t *testing.T) {
	c := NewSubtypeCounts()
	done := make(chan struct{})
	for i := 0; i < 4; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 25; j++ {
				c.Add("chat", "smalltalk")
			}
		}()
	}
	for i := 0; i < 4; i++ {
		<-done
	}
	if got := c.Count("chat", "smalltalk"); got != 100 {
		t.Fatalf("count = %d, want 100", got)
	}
}
