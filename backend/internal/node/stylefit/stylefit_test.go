package stylefit

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func sfKey() Key {
	return Key{Model: "model-a", Settings: "default", Category: "chat", Subtype: "reply"}
}

func sfClose(a, b float64) bool {
	if math.IsNaN(a) || math.IsNaN(b) {
		return false
	}
	return math.Abs(a-b) < 1e-9
}

func TestG3Stylefit_RecordAndSummaryPerSource(t *testing.T) {
	rec := New()
	k := sfKey()
	cross := Rating{Source: SourceSuiteJudge, Score: 0.8, JudgeFamily: "family-a", ModelFamily: "family-b"}
	if err := rec.Record(k, cross, true); err != nil {
		t.Fatalf("record suite_judge: %v", err)
	}
	lower := Rating{Source: SourceSuiteJudge, Score: 0.6, JudgeFamily: "family-a", ModelFamily: "family-b"}
	if err := rec.Record(k, lower, true); err != nil {
		t.Fatalf("record second suite_judge: %v", err)
	}
	real := Rating{Source: SourceRealWorld, Score: 1}
	if err := rec.Record(k, real, false); err != nil {
		t.Fatalf("record real_world: %v", err)
	}

	sum, ok := rec.Summary(k)
	if !ok {
		t.Fatal("summary missing for a key with ratings")
	}
	if sum.Key != k {
		t.Errorf("summary key = %+v, want %+v", sum.Key, k)
	}
	if len(sum.Sources) != 2 {
		t.Fatalf("got %d source summaries, want 2", len(sum.Sources))
	}
	if sum.Sources[0].Source != SourceRealWorld {
		t.Errorf("first source = %q, want %q", sum.Sources[0].Source, SourceRealWorld)
	}
	if sum.Sources[0].Count != 1 || !sfClose(sum.Sources[0].Mean, 1) {
		t.Errorf("real_world = mean %v count %d, want mean 1 count 1", sum.Sources[0].Mean, sum.Sources[0].Count)
	}
	if sum.Sources[1].Source != SourceSuiteJudge {
		t.Errorf("second source = %q, want %q", sum.Sources[1].Source, SourceSuiteJudge)
	}
	if sum.Sources[1].Count != 2 || !sfClose(sum.Sources[1].Mean, 0.7) {
		t.Errorf("suite_judge = mean %v count %d, want mean 0.7 count 2", sum.Sources[1].Mean, sum.Sources[1].Count)
	}
	if sum.Sources[1].SameFamilyCount != 0 {
		t.Errorf("suite_judge same-family count = %d, want 0", sum.Sources[1].SameFamilyCount)
	}
}

func TestG3Stylefit_SummaryKeepsKeysApart(t *testing.T) {
	rec := New()
	one := sfKey()
	two := Key{Model: "model-b", Settings: "default", Category: "chat", Subtype: "reply"}
	if err := rec.Record(one, Rating{Source: SourceRealWorld, Score: 0.9}, false); err != nil {
		t.Fatalf("record: %v", err)
	}
	if err := rec.Record(two, Rating{Source: SourceRealWorld, Score: 0.1}, false); err != nil {
		t.Fatalf("record: %v", err)
	}
	sum, ok := rec.Summary(two)
	if !ok {
		t.Fatal("summary missing")
	}
	if len(sum.Sources) != 1 || sum.Sources[0].Count != 1 || !sfClose(sum.Sources[0].Mean, 0.1) {
		t.Errorf("summary for model-b = %+v, want one source with mean 0.1", sum.Sources)
	}
}

func TestG3Stylefit_SummaryUnknownKey(t *testing.T) {
	rec := New()
	if _, ok := rec.Summary(Key{Model: "model-zzz", Category: "chat"}); ok {
		t.Error("summary reported ok for a key with no ratings")
	}
	if got := rec.Ratings(Key{Model: "model-zzz", Category: "chat"}); got != nil {
		t.Errorf("ratings = %+v, want nil", got)
	}
}

func TestG3Stylefit_SummaryHasNoBlendedField(t *testing.T) {
	bad := []string{"blend", "overall", "combined", "aggregate", "total", "weighted", "score"}
	for _, typ := range []reflect.Type{reflect.TypeOf(Summary{}), reflect.TypeOf(SourceSummary{})} {
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			low := strings.ToLower(f.Name)
			for _, word := range bad {
				if strings.Contains(low, word) {
					t.Errorf("%s.%s looks like a blended number", typ.Name(), f.Name)
				}
			}
			if typ.Name() == "Summary" && f.Type.Kind() == reflect.Float64 {
				t.Errorf("Summary.%s is a bare float: a single blended number", f.Name)
			}
		}
	}
}

func TestG3Stylefit_SameFamilyJudgeRefusedWhenOtherFamilyAvailable(t *testing.T) {
	rec := New()
	k := sfKey()
	same := Rating{Source: SourceSuiteJudge, Score: 0.5, JudgeFamily: "family-a", ModelFamily: "family-a"}
	err := rec.Record(k, same, true)
	if !errors.Is(err, ErrSameFamilyJudge) {
		t.Fatalf("err = %v, want ErrSameFamilyJudge", err)
	}
	if _, ok := rec.Summary(k); ok {
		t.Error("a refused rating was stored")
	}
}

func TestG3Stylefit_SameFamilyJudgeAcceptedWhenNoOtherFamilyFits(t *testing.T) {
	rec := New()
	k := sfKey()
	same := Rating{Source: SourceSuiteJudge, Score: 0.5, JudgeFamily: "family-a", ModelFamily: "family-a"}
	if err := rec.Record(k, same, false); err != nil {
		t.Fatalf("record: %v", err)
	}
	sum, ok := rec.Summary(k)
	if !ok {
		t.Fatal("summary missing")
	}
	if sum.Sources[0].SameFamilyCount != 1 {
		t.Errorf("same-family count = %d, want 1", sum.Sources[0].SameFamilyCount)
	}
	if !SameFamilyJudge(same) {
		t.Error("SameFamilyJudge = false for a matching judge and model family")
	}
}

func TestG3Stylefit_SuiteJudgeWithUnknownFamiliesIsAccepted(t *testing.T) {
	rec := New()
	k := sfKey()
	unknown := Rating{Source: SourceSuiteJudge, Score: 0.4}
	if err := rec.Record(k, unknown, true); err != nil {
		t.Fatalf("record: %v", err)
	}
	if SameFamilyJudge(unknown) {
		t.Error("empty families counted as same family")
	}
	sum, ok := rec.Summary(k)
	if !ok {
		t.Fatal("summary missing")
	}
	if sum.Sources[0].SameFamilyCount != 0 {
		t.Errorf("same-family count = %d, want 0", sum.Sources[0].SameFamilyCount)
	}
}

func TestG3Stylefit_RealWorldIgnoresFamilies(t *testing.T) {
	rec := New()
	k := sfKey()
	r := Rating{Source: SourceRealWorld, Score: 0.2, JudgeFamily: "family-a", ModelFamily: "family-a"}
	if err := rec.Record(k, r, true); err != nil {
		t.Fatalf("record real_world with matching families: %v", err)
	}
}

func TestG3Stylefit_RefuseScoreAboveOne(t *testing.T) {
	rec := New()
	err := rec.Record(sfKey(), Rating{Source: SourceRealWorld, Score: 1.0000001}, false)
	if !errors.Is(err, ErrScoreRange) {
		t.Fatalf("err = %v, want ErrScoreRange", err)
	}
}

func TestG3Stylefit_RefuseScoreBelowZero(t *testing.T) {
	rec := New()
	err := rec.Record(sfKey(), Rating{Source: SourceRealWorld, Score: -0.0000001}, false)
	if !errors.Is(err, ErrScoreRange) {
		t.Fatalf("err = %v, want ErrScoreRange", err)
	}
}

func TestG3Stylefit_RefuseScoreNaN(t *testing.T) {
	rec := New()
	err := rec.Record(sfKey(), Rating{Source: SourceRealWorld, Score: math.NaN()}, false)
	if !errors.Is(err, ErrScoreRange) {
		t.Fatalf("err = %v, want ErrScoreRange", err)
	}
}

func TestG3Stylefit_AcceptsScoreBounds(t *testing.T) {
	rec := New()
	k := sfKey()
	if err := rec.Record(k, Rating{Source: SourceRealWorld, Score: 0}, false); err != nil {
		t.Fatalf("record score 0: %v", err)
	}
	if err := rec.Record(k, Rating{Source: SourceRealWorld, Score: 1}, false); err != nil {
		t.Fatalf("record score 1: %v", err)
	}
	sum, ok := rec.Summary(k)
	if !ok {
		t.Fatal("summary missing")
	}
	if sum.Sources[0].Count != 2 || !sfClose(sum.Sources[0].Mean, 0.5) {
		t.Errorf("summary = mean %v count %d, want mean 0.5 count 2", sum.Sources[0].Mean, sum.Sources[0].Count)
	}
}

func TestG3Stylefit_RefuseUnknownSource(t *testing.T) {
	rec := New()
	err := rec.Record(sfKey(), Rating{Source: "gut_feel", Score: 0.5}, false)
	if !errors.Is(err, ErrUnknownSource) {
		t.Fatalf("err = %v, want ErrUnknownSource", err)
	}
	if KnownSource("") {
		t.Error("empty source reported known")
	}
}

func TestG3Stylefit_RefuseEmptyModel(t *testing.T) {
	rec := New()
	k := sfKey()
	k.Model = ""
	err := rec.Record(k, Rating{Source: SourceRealWorld, Score: 0.5}, false)
	if !errors.Is(err, ErrEmptyModel) {
		t.Fatalf("err = %v, want ErrEmptyModel", err)
	}
}

func TestG3Stylefit_RefuseEmptyCategory(t *testing.T) {
	rec := New()
	k := sfKey()
	k.Category = ""
	err := rec.Record(k, Rating{Source: SourceRealWorld, Score: 0.5}, false)
	if !errors.Is(err, ErrEmptyCategory) {
		t.Fatalf("err = %v, want ErrEmptyCategory", err)
	}
}

func TestG3Stylefit_StyleCountsList(t *testing.T) {
	listed := StyleCategories()
	want := []string{"chat", "summarizing", "writing"}
	got := append([]string(nil), listed...)
	sort.Strings(got)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("StyleCategories = %v, want %v", got, want)
	}
	for _, c := range listed {
		if !StyleCounts(c) {
			t.Errorf("StyleCounts(%q) = false, want true", c)
		}
	}
	for _, c := range []string{"coding", "translation", "vision", "audio", ""} {
		if StyleCounts(c) {
			t.Errorf("StyleCounts(%q) = true, want false", c)
		}
	}
	if !StyleCounts("  Chat ") {
		t.Error("StyleCounts did not trim and fold case")
	}
}

func TestG3Stylefit_NoApprovalOrRoutingSurface(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "stylefit.go", nil, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse stylefit.go: %v", err)
	}
	names := []string{}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv != nil || d.Name.IsExported() {
				names = append(names, d.Name.Name)
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					if s.Name.IsExported() {
						names = append(names, s.Name.Name)
					}
				case *ast.ValueSpec:
					for _, n := range s.Names {
						if n.IsExported() {
							names = append(names, n.Name)
						}
					}
				}
			}
		}
	}
	if len(names) == 0 {
		t.Fatal("no exported names found; the parse is wrong")
	}
	bad := []string{"approv", "rout", "decide", "admit", "select", "grant"}
	for _, n := range names {
		low := strings.ToLower(n)
		for _, word := range bad {
			if strings.Contains(low, word) {
				t.Errorf("exported %s names a decision; a rating must never decide an approval", n)
			}
		}
	}
}

func TestG3Stylefit_RatingsAreCopies(t *testing.T) {
	rec := New()
	k := sfKey()
	if err := rec.Record(k, Rating{Source: SourceRealWorld, Score: 0.3}, false); err != nil {
		t.Fatalf("record: %v", err)
	}
	got := rec.Ratings(k)
	got[0].Score = 0.9
	again := rec.Ratings(k)
	if !sfClose(again[0].Score, 0.3) {
		t.Errorf("stored score changed through the returned slice: %v", again[0].Score)
	}
}

func TestG3Stylefit_SourcesList(t *testing.T) {
	got := Sources()
	want := []string{SourceSuiteJudge, SourceRealWorld}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Sources = %v, want %v", got, want)
	}
	for _, s := range got {
		if !KnownSource(s) {
			t.Errorf("KnownSource(%q) = false", s)
		}
	}
	if _, err := os.Stat("stylefit.go"); err != nil {
		t.Errorf("stylefit.go missing: %v", err)
	}
}
