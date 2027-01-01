package results

import (
	"bytes"
	"errors"
	"math"
	"sync"
	"testing"

	"skeinworks/shim/internal/node/canon"
)

func sampleRow() Row {
	var r Row
	r.Key = Key{Model: "model-a", Settings: "settings-a", Category: "category-a", Subtype: "subtype-a", SuiteVersion: "suite-1", CategoryListVersion: "catlist-1"}
	r.SuiteCorrectness = Score{Value: 0.5, Samples: 10}
	r.RealWorldOutcome = Score{Value: 0.25, Samples: 4}
	r.StyleFitSuite = Score{Value: 0.75, Samples: 10}
	r.StyleFitRealWorld = Score{Value: 0.6, Samples: 5}
	r.Speed = Score{Value: 12.5, Samples: 10}
	r.Memory = Score{Value: 512, Samples: 10}
	return r
}

func TestG3Results_PutGetRoundTrip(t *testing.T) {
	s := New()
	in := sampleRow()
	if err := s.Put(in); err != nil {
		t.Fatalf("put: %v", err)
	}
	got, ok := s.Get(in.Key)
	if !ok {
		t.Fatal("get: the row is missing")
	}
	if got != in {
		t.Fatalf("row changed on the way in and out: %+v", got)
	}
	if s.Len() != 1 {
		t.Fatalf("len = %d, want 1", s.Len())
	}
}

func TestG3Results_GetMissing(t *testing.T) {
	s := New()
	if _, ok := s.Get(sampleRow().Key); ok {
		t.Fatal("get: an empty store returned a row")
	}
}

func TestG3Results_ReplaceSameKey(t *testing.T) {
	s := New()
	first := sampleRow()
	second := first
	second.SuiteCorrectness = Score{Value: 0.9, Samples: 20}
	if err := s.Put(first); err != nil {
		t.Fatalf("put first: %v", err)
	}
	if err := s.Put(second); err != nil {
		t.Fatalf("put second: %v", err)
	}
	if s.Len() != 1 {
		t.Fatalf("len = %d, want 1: a second row for the same key must replace the first", s.Len())
	}
	got, ok := s.Get(first.Key)
	if !ok {
		t.Fatal("get: the row is missing")
	}
	if got != second {
		t.Fatalf("row = %+v, want the replacement %+v", got, second)
	}
}

func TestG3Results_StableRowOrder(t *testing.T) {
	a := sampleRow()
	b := a
	b.Key.Model = "model-b"
	c := a
	c.Key.Category = "category-c"
	d := a
	d.Key.SuiteVersion = "suite-2"

	build := func(order []Row) []Row {
		s := New()
		for _, row := range order {
			if err := s.Put(row); err != nil {
				t.Fatalf("put: %v", err)
			}
		}
		return s.Rows()
	}

	want := []Row{a, b, c, d}
	sortRows(want)
	for _, order := range [][]Row{{a, b, c, d}, {d, c, b, a}, {c, a, d, b}} {
		got := build(order)
		if len(got) != len(want) {
			t.Fatalf("rows = %d, want %d", len(got), len(want))
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("row %d = %+v, want %+v", i, got[i], want[i])
			}
		}
	}
}

func TestG3Results_RowsIsACopy(t *testing.T) {
	s := New()
	row := sampleRow()
	if err := s.Put(row); err != nil {
		t.Fatalf("put: %v", err)
	}
	rows := s.Rows()
	rows[0].Speed = Score{Value: 99, Samples: 99}
	again, ok := s.Get(row.Key)
	if !ok {
		t.Fatal("get: the row is missing")
	}
	if again != row {
		t.Fatalf("the stored row changed through the returned slice: %+v", again)
	}
}

func TestG3Results_EncodeDecodeRoundTrip(t *testing.T) {
	s := New()
	row := sampleRow()
	other := row
	other.Key.Model = "model-b"
	for _, r := range []Row{other, row} {
		if err := s.Put(r); err != nil {
			t.Fatalf("put: %v", err)
		}
	}
	var buf bytes.Buffer
	if err := s.Encode(&buf); err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := Decode(&buf)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	want := s.Rows()
	if len(got) != len(want) {
		t.Fatalf("decoded %d rows, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("row %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestG3Results_EncodeRefusesNilWriter(t *testing.T) {
	s := New()
	if err := s.Encode(nil); !errors.Is(err, ErrNilWriter) {
		t.Fatalf("encode(nil) = %v, want %v", err, ErrNilWriter)
	}
}

func TestG3Results_DecodeRefusesNilReader(t *testing.T) {
	if _, err := Decode(nil); !errors.Is(err, ErrNilReader) {
		t.Fatalf("decode(nil) = %v, want %v", err, ErrNilReader)
	}
}

func TestG3Results_DecodeRefusesGarbage(t *testing.T) {
	if _, err := Decode(bytes.NewBufferString("not json")); !errors.Is(err, ErrBadFormat) {
		t.Fatalf("decode(garbage) = %v, want %v", err, ErrBadFormat)
	}
}

func TestG3Results_DecodeRefusesUnknownVersion(t *testing.T) {
	raw := []byte(`{"version":99,"rows":[]}`)
	if _, err := Decode(bytes.NewReader(raw)); !errors.Is(err, ErrBadFormat) {
		t.Fatalf("decode(version 99) = %v, want %v", err, ErrBadFormat)
	}
}

func TestG3Results_DecodeRefusesInvalidRow(t *testing.T) {
	bad := sampleRow()
	bad.Key.Model = ""
	raw, err := canon.Marshal(encodedSet{Version: FormatVersion, Rows: []Row{bad}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if _, err := Decode(bytes.NewReader(raw)); err == nil {
		t.Fatal("decode: an invalid row was accepted")
	}
}

func TestG3Results_DecodeRefusesScoreThatIsNotANumber(t *testing.T) {
	raw := []byte(`{"version":1,"rows":[{"key":{"model":"model-a","settings":"","category":"category-a","subtype":"","suite_version":"suite-1","category_list_version":"catlist-1"},"suite_correctness":{"value":"not-a-number","samples":1},"real_world_outcome":{"value":"0.25","samples":1},"style_fit_suite":{"value":"0.5","samples":1},"style_fit_real_world":{"value":"0.5","samples":1},"speed":{"value":"1","samples":1},"memory":{"value":"1","samples":1}}]}`)
	if _, err := Decode(bytes.NewReader(raw)); !errors.Is(err, ErrBadFormat) {
		t.Fatalf("decode(a score that is not a number) = %v, want %v", err, ErrBadFormat)
	}
}

func TestG3Results_ComparableSameVersions(t *testing.T) {
	a := sampleRow()
	b := a
	b.SuiteCorrectness = Score{Value: 0.9, Samples: 3}
	if !Comparable(a, b) {
		t.Fatal("Comparable = false, want true for the same suite and category-list version")
	}
}

func TestG3Results_ComparableDifferentSuiteVersion(t *testing.T) {
	a := sampleRow()
	b := a
	b.Key.SuiteVersion = "suite-2"
	if Comparable(a, b) {
		t.Fatal("Comparable = true across suite versions, want false")
	}
	if Comparable(b, a) {
		t.Fatal("Comparable = true across suite versions in the other direction, want false")
	}
}

func TestG3Results_ComparableDifferentCategoryListVersion(t *testing.T) {
	a := sampleRow()
	b := a
	b.Key.CategoryListVersion = "catlist-2"
	if Comparable(a, b) {
		t.Fatal("Comparable = true across category-list versions, want false")
	}
}

func TestG3Results_ComparableRefusesEmptyVersions(t *testing.T) {
	a := sampleRow()
	b := a
	b.Key.SuiteVersion = ""
	b.Key.CategoryListVersion = ""
	if Comparable(a, b) {
		t.Fatal("Comparable = true for a row with no versions, want false")
	}
}

func TestG3Results_RefuseEmptyModel(t *testing.T) {
	row := sampleRow()
	row.Key.Model = ""
	refuse(t, row, ErrEmptyModel)
}

func TestG3Results_RefuseEmptyCategory(t *testing.T) {
	row := sampleRow()
	row.Key.Category = ""
	refuse(t, row, ErrEmptyCategory)
}

func TestG3Results_RefuseEmptySuiteVersion(t *testing.T) {
	row := sampleRow()
	row.Key.SuiteVersion = ""
	refuse(t, row, ErrEmptySuiteVersion)
}

func TestG3Results_RefuseEmptyCategoryListVersion(t *testing.T) {
	row := sampleRow()
	row.Key.CategoryListVersion = ""
	refuse(t, row, ErrEmptyCategoryList)
}

func TestG3Results_AllowEmptySettingsAndSubtype(t *testing.T) {
	row := sampleRow()
	row.Key.Settings = ""
	row.Key.Subtype = ""
	s := New()
	if err := s.Put(row); err != nil {
		t.Fatalf("put: %v", err)
	}
	if _, ok := s.Get(row.Key); !ok {
		t.Fatal("get: the row is missing")
	}
}

func TestG3Results_RefuseScoreAboveOne(t *testing.T) {
	columns := []struct {
		name string
		set  func(r *Row)
	}{
		{"suite_correctness", func(r *Row) { r.SuiteCorrectness.Value = 1.01 }},
		{"real_world_outcome", func(r *Row) { r.RealWorldOutcome.Value = 2 }},
		{"style_fit_suite", func(r *Row) { r.StyleFitSuite.Value = 1.5 }},
		{"style_fit_real_world", func(r *Row) { r.StyleFitRealWorld.Value = 7 }},
	}
	for _, c := range columns {
		row := sampleRow()
		c.set(&row)
		refuse(t, row, ErrScoreOutOfRange)
	}
}

func TestG3Results_RefuseScoreBelowZero(t *testing.T) {
	columns := []struct {
		name string
		set  func(r *Row)
	}{
		{"suite_correctness", func(r *Row) { r.SuiteCorrectness.Value = -0.1 }},
		{"real_world_outcome", func(r *Row) { r.RealWorldOutcome.Value = -1 }},
		{"style_fit_suite", func(r *Row) { r.StyleFitSuite.Value = -0.5 }},
		{"style_fit_real_world", func(r *Row) { r.StyleFitRealWorld.Value = -3 }},
	}
	for _, c := range columns {
		row := sampleRow()
		c.set(&row)
		refuse(t, row, ErrScoreOutOfRange)
	}
}

func TestG3Results_RefuseNegativeSamples(t *testing.T) {
	columns := []struct {
		name string
		set  func(r *Row)
	}{
		{"suite_correctness", func(r *Row) { r.SuiteCorrectness.Samples = -1 }},
		{"real_world_outcome", func(r *Row) { r.RealWorldOutcome.Samples = -10 }},
		{"style_fit_suite", func(r *Row) { r.StyleFitSuite.Samples = -2 }},
		{"style_fit_real_world", func(r *Row) { r.StyleFitRealWorld.Samples = -3 }},
		{"speed", func(r *Row) { r.Speed.Samples = -4 }},
		{"memory", func(r *Row) { r.Memory.Samples = -5 }},
	}
	for _, c := range columns {
		row := sampleRow()
		c.set(&row)
		refuse(t, row, ErrNegativeSamples)
	}
}

func TestG3Results_RefuseNegativeSpeed(t *testing.T) {
	row := sampleRow()
	row.Speed.Value = -0.5
	refuse(t, row, ErrNegativeSpeed)
}

func TestG3Results_RefuseNegativeMemory(t *testing.T) {
	row := sampleRow()
	row.Memory.Value = -1
	refuse(t, row, ErrNegativeMemory)
}

func TestG3Results_RefuseNotANumber(t *testing.T) {
	nan := math.NaN()
	columns := []struct {
		name string
		set  func(r *Row)
	}{
		{"suite_correctness", func(r *Row) { r.SuiteCorrectness.Value = nan }},
		{"real_world_outcome", func(r *Row) { r.RealWorldOutcome.Value = nan }},
		{"style_fit_suite", func(r *Row) { r.StyleFitSuite.Value = nan }},
		{"style_fit_real_world", func(r *Row) { r.StyleFitRealWorld.Value = nan }},
		{"speed", func(r *Row) { r.Speed.Value = nan }},
		{"memory", func(r *Row) { r.Memory.Value = nan }},
	}
	for _, c := range columns {
		row := sampleRow()
		c.set(&row)
		refuse(t, row, ErrScoreNotFinite)
	}
}

func TestG3Results_RefuseInfinite(t *testing.T) {
	inf := math.Inf(1)
	columns := []struct {
		name string
		set  func(r *Row)
	}{
		{"suite_correctness", func(r *Row) { r.SuiteCorrectness.Value = inf }},
		{"real_world_outcome", func(r *Row) { r.RealWorldOutcome.Value = inf }},
		{"style_fit_suite", func(r *Row) { r.StyleFitSuite.Value = inf }},
		{"style_fit_real_world", func(r *Row) { r.StyleFitRealWorld.Value = inf }},
		{"speed", func(r *Row) { r.Speed.Value = inf }},
		{"memory", func(r *Row) { r.Memory.Value = inf }},
	}
	for _, c := range columns {
		row := sampleRow()
		c.set(&row)
		refuse(t, row, ErrScoreNotFinite)
	}
}

func TestG3Results_RefusedPutLeavesTheStoreUnchanged(t *testing.T) {
	s := New()
	good := sampleRow()
	if err := s.Put(good); err != nil {
		t.Fatalf("put: %v", err)
	}
	bad := good
	bad.Key.Model = ""
	if err := s.Put(bad); err == nil {
		t.Fatal("put: an empty model was accepted")
	}
	got, ok := s.Get(good.Key)
	if !ok {
		t.Fatal("get: the stored row disappeared")
	}
	if got != good {
		t.Fatalf("row = %+v, want %+v", got, good)
	}
	if s.Len() != 1 {
		t.Fatalf("len = %d, want 1", s.Len())
	}
}

func TestG3Results_ColumnsStayIndependent(t *testing.T) {
	s := New()
	base := sampleRow()
	if err := s.Put(base); err != nil {
		t.Fatalf("put: %v", err)
	}
	changed := base
	changed.StyleFitRealWorld = Score{Value: 0.1, Samples: 1}
	if err := s.Put(changed); err != nil {
		t.Fatalf("put: %v", err)
	}
	got, ok := s.Get(base.Key)
	if !ok {
		t.Fatal("get: the row is missing")
	}
	if got.StyleFitRealWorld != changed.StyleFitRealWorld {
		t.Fatalf("style_fit_real_world = %+v, want %+v", got.StyleFitRealWorld, changed.StyleFitRealWorld)
	}
	if got.SuiteCorrectness != base.SuiteCorrectness {
		t.Fatalf("suite_correctness moved: %+v, want %+v", got.SuiteCorrectness, base.SuiteCorrectness)
	}
	if got.RealWorldOutcome != base.RealWorldOutcome {
		t.Fatalf("real_world_outcome moved: %+v, want %+v", got.RealWorldOutcome, base.RealWorldOutcome)
	}
	if got.StyleFitSuite != base.StyleFitSuite {
		t.Fatalf("style_fit_suite moved: %+v, want %+v", got.StyleFitSuite, base.StyleFitSuite)
	}
	if got.Speed != base.Speed {
		t.Fatalf("speed moved: %+v, want %+v", got.Speed, base.Speed)
	}
	if got.Memory != base.Memory {
		t.Fatalf("memory moved: %+v, want %+v", got.Memory, base.Memory)
	}
}

func TestG3Results_ConcurrentAccess(t *testing.T) {
	s := New()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			row := sampleRow()
			row.Key.Model = "model-" + string(rune('a'+i))
			row.Speed.Value = float64(i)
			if err := s.Put(row); err != nil {
				t.Errorf("put: %v", err)
			}
			if _, ok := s.Get(row.Key); !ok {
				t.Errorf("get: the row for %s is missing", row.Key.Model)
			}
			_ = s.Rows()
			var buf bytes.Buffer
			if err := s.Encode(&buf); err != nil {
				t.Errorf("encode: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if s.Len() != 8 {
		t.Fatalf("len = %d, want 8", s.Len())
	}
}

func refuse(t *testing.T, row Row, want error) {
	t.Helper()
	s := New()
	err := s.Put(row)
	if err == nil {
		t.Fatalf("put: %v was accepted, want %v", row.Key.SortKey(), want)
	}
	if !errors.Is(err, want) {
		t.Fatalf("put = %v, want %v", err, want)
	}
	if s.Len() != 0 {
		t.Fatalf("len = %d after a refusal, want 0", s.Len())
	}
}
