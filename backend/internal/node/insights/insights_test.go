package insights

import (
	"reflect"
	"strings"
	"testing"
)

func row(cat, outcome string, cloud bool, spend, at int64) JobRow {
	return JobRow{Category: cat, Outcome: outcome, Cloud: cloud, SpendCents: spend, At: at}
}

func ofKind(items []Item, kind string) []Item {
	var out []Item
	for _, it := range items {
		if it.Kind == kind {
			out = append(out, it)
		}
	}
	return out
}

// catCount is one category and how many jobs it holds.
type catCount struct {
	cat   string
	count int
}

// rowsFor lays out rows for the given categories, all local and all ok, with
// increasing At values so the window can hold them all.
func rowsFor(specs []catCount) []JobRow {
	var rows []JobRow
	var at int64 = 1
	for _, sc := range specs {
		for i := 0; i < sc.count; i++ {
			rows = append(rows, row(sc.cat, "ok", false, 0, at))
			at++
		}
	}
	return rows
}

func TestG3Insights_Counts(t *testing.T) {
	rows := []JobRow{
		row("chat", "ok", false, 0, 10),
		row("chat", "failed", false, 0, 20),
		row("code", "ok", true, 25, 30),
		row("code", "ok", true, 15, 40),
		row("chat", "ok", false, 0, 50),
	}
	s := Summarize(rows, 0, 100)
	if s.Jobs != 5 {
		t.Fatalf("jobs = %d, want 5", s.Jobs)
	}
	if s.ByCategory["chat"] != 3 || s.ByCategory["code"] != 2 || len(s.ByCategory) != 2 {
		t.Fatalf("by category = %v", s.ByCategory)
	}
	if s.ByOutcome["ok"] != 4 || s.ByOutcome["failed"] != 1 || len(s.ByOutcome) != 2 {
		t.Fatalf("by outcome = %v", s.ByOutcome)
	}
	if s.CloudCalls != 2 {
		t.Fatalf("cloud calls = %d, want 2", s.CloudCalls)
	}
	if s.CloudByCategory["code"] != 2 || s.CloudByCategory["chat"] != 0 {
		t.Fatalf("cloud by category = %v", s.CloudByCategory)
	}
	if s.SpendCents != 40 {
		t.Fatalf("spend = %d, want 40", s.SpendCents)
	}
	if s.From != 0 || s.To != 100 {
		t.Fatalf("window = %d..%d, want 0..100", s.From, s.To)
	}
}

func TestG3Insights_UnknownOutcomeCounted(t *testing.T) {
	rows := []JobRow{row("chat", "", false, 0, 1), row("chat", "  ", false, 0, 2)}
	s := Summarize(rows, 0, 10)
	if s.ByOutcome[OutcomeUnknown] != 2 || len(s.ByOutcome) != 1 {
		t.Fatalf("by outcome = %v, want both rows under %q", s.ByOutcome, OutcomeUnknown)
	}
}

func TestG3Insights_FrequentCategoryAtThreshold(t *testing.T) {
	// 10 of 50 is exactly 20 percent and exactly the job floor: shown. The
	// other categories hold 8 of 50 each, under 20 percent, so only one item.
	fifty := []catCount{{"chat", 10}, {"alpha", 8}, {"beta", 8}, {"gamma", 8}, {"delta", 8}, {"epsilon", 8}}
	freq := ofKind(Insights(Summarize(rowsFor(fifty), 0, 1000)), KindFrequentCategory)
	if len(freq) != 1 || freq[0].Category != "chat" {
		t.Fatalf("20 percent and 10 jobs must be shown, got %v", freq)
	}

	// 9 of 50 is under 20 percent: not shown, and no other category reaches it.
	under := []catCount{{"chat", 9}, {"alpha", 9}, {"beta", 9}, {"gamma", 9}, {"delta", 9}, {"epsilon", 5}}
	if got := ofKind(Insights(Summarize(rowsFor(under), 0, 1000)), KindFrequentCategory); len(got) != 0 {
		t.Fatalf("18 percent must not be shown, got %v", got)
	}

	// 10 of 100 is over the job floor but only 10 percent: not shown.
	hundred := []catCount{{"chat", 10}, {"alpha", 10}, {"beta", 10}, {"gamma", 10}, {"delta", 10},
		{"epsilon", 10}, {"zeta", 10}, {"eta", 10}, {"theta", 10}, {"iota", 10}}
	if got := ofKind(Insights(Summarize(rowsFor(hundred), 0, 1000)), KindFrequentCategory); len(got) != 0 {
		t.Fatalf("10 percent must not be shown, got %v", got)
	}

	// 9 of 10 is over 20 percent but under the job floor: not shown.
	tiny := []catCount{{"chat", 9}, {"alpha", 1}}
	if got := ofKind(Insights(Summarize(rowsFor(tiny), 0, 1000)), KindFrequentCategory); len(got) != 0 {
		t.Fatalf("9 jobs must not be shown, got %v", got)
	}
}

func TestG3Insights_HeavyCloudAtThreshold(t *testing.T) {
	build := func(cloud, local int) []JobRow {
		var rows []JobRow
		var at int64 = 1
		for i := 0; i < cloud; i++ {
			rows = append(rows, row("chat", "ok", true, 0, at))
			at++
		}
		for i := 0; i < local; i++ {
			rows = append(rows, row("chat", "ok", false, 0, at))
			at++
		}
		return rows
	}

	heavy := ofKind(Insights(Summarize(build(3, 7), 0, 1000)), KindHeavyCloud)
	if len(heavy) != 1 || heavy[0].Category != "chat" {
		t.Fatalf("30 percent cloud must be shown, got %v", heavy)
	}
	if !strings.Contains(heavy[0].Text, "3 of 10") {
		t.Fatalf("item text = %q, want it to carry the counts", heavy[0].Text)
	}

	if got := ofKind(Insights(Summarize(build(2, 8), 0, 1000)), KindHeavyCloud); len(got) != 0 {
		t.Fatalf("20 percent cloud must not be shown, got %v", got)
	}
}

func TestG3Insights_WindowBounds(t *testing.T) {
	rows := []JobRow{
		row("chat", "ok", false, 0, 99),
		row("chat", "ok", false, 0, 100),
		row("chat", "ok", false, 0, 150),
		row("chat", "ok", false, 0, 200),
		row("chat", "ok", false, 0, 201),
	}
	s := Summarize(rows, 100, 200)
	if s.Jobs != 3 {
		t.Fatalf("jobs = %d, want 3 (both ends included)", s.Jobs)
	}

	empty := Summarize(rows, 200, 100)
	if empty.Jobs != 0 || len(empty.ByCategory) != 0 || len(empty.ByOutcome) != 0 || len(empty.CloudByCategory) != 0 {
		t.Fatalf("a window that ends before it starts must hold nothing, got %+v", empty)
	}
	if got := Insights(empty); len(got) != 0 {
		t.Fatalf("items = %v, want none", got)
	}
}

func TestG3Insights_Empty(t *testing.T) {
	s := Summarize(nil, 5, 10)
	if s.Jobs != 0 || s.CloudCalls != 0 || s.SpendCents != 0 {
		t.Fatalf("empty summary counts = %+v", s)
	}
	if s.ByCategory == nil || s.ByOutcome == nil || s.CloudByCategory == nil {
		t.Fatal("empty summary maps must not be nil")
	}
	if got := Insights(s); len(got) != 0 {
		t.Fatalf("items = %v, want none", got)
	}
	r := Build(nil, 5, 10)
	if len(r.Items) != 0 || r.Text() != "" {
		t.Fatalf("empty report = %+v %q", r, r.Text())
	}
	if r.Shareable() {
		t.Fatal("an empty report must still not be shareable")
	}
}

func TestG3Insights_BlankCategoryRefused(t *testing.T) {
	rows := []JobRow{
		row("", "ok", true, 5, 1),
		row("   ", "ok", true, 5, 2),
		row("chat", "ok", false, 0, 3),
	}
	s := Summarize(rows, 0, 10)
	if s.Jobs != 1 {
		t.Fatalf("jobs = %d, want 1: rows with no category are refused", s.Jobs)
	}
	if s.CloudCalls != 0 || s.SpendCents != 0 {
		t.Fatalf("refused rows leaked into counts: %+v", s)
	}
	if _, ok := s.ByCategory[""]; ok {
		t.Fatal("an empty category must not appear in the counts")
	}
	if got := Insights(s); len(got) != 0 {
		t.Fatalf("items = %v, want none for a single job", got)
	}
}

func TestG3Insights_NegativeSpendRefused(t *testing.T) {
	rows := []JobRow{
		row("chat", "ok", false, -5, 1),
		row("chat", "ok", false, 7, 2),
	}
	s := Summarize(rows, 0, 10)
	if s.Jobs != 2 {
		t.Fatalf("jobs = %d, want 2", s.Jobs)
	}
	if s.SpendCents != 7 {
		t.Fatalf("spend = %d, want 7: a negative spend is refused", s.SpendCents)
	}
}

func TestG3Insights_ItemsSortedByCategory(t *testing.T) {
	var rows []JobRow
	var at int64 = 1
	for i := 0; i < 10; i++ {
		rows = append(rows, row("code", "ok", true, 0, at))
		at++
	}
	for i := 0; i < 10; i++ {
		rows = append(rows, row("chat", "ok", true, 0, at))
		at++
	}
	items := Insights(Summarize(rows, 0, 1000))
	if len(items) != 4 {
		t.Fatalf("items = %v, want four", items)
	}
	if items[0].Category != "chat" || items[1].Category != "chat" ||
		items[2].Category != "code" || items[3].Category != "code" {
		t.Fatalf("items are not ordered by category: %v", items)
	}
	again := Insights(Summarize(rows, 0, 1000))
	if !reflect.DeepEqual(items, again) {
		t.Fatal("the same rows must give the same items")
	}
}

func TestG3Insights_NoSharingFields(t *testing.T) {
	bad := []string{"share", "peer", "remote", "url", "addr", "host", "token", "secret", "key", "export"}
	for _, typ := range []reflect.Type{
		reflect.TypeOf(JobRow{}),
		reflect.TypeOf(Item{}),
		reflect.TypeOf(Summary{}),
		reflect.TypeOf(Report{}),
	} {
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			name := strings.ToLower(f.Name)
			for _, word := range bad {
				if strings.Contains(name, word) {
					t.Fatalf("%s.%s looks like a sharing or secret field", typ.Name(), f.Name)
				}
			}
			switch f.Type.Kind() {
			case reflect.Func, reflect.Interface, reflect.UnsafePointer, reflect.Ptr:
				t.Fatalf("%s.%s is a %s: a report holds plain data only", typ.Name(), f.Name, f.Type.Kind())
			}
		}
	}
	var r Report
	if r.Shareable() {
		t.Fatal("a usage report must never be shareable")
	}
}
