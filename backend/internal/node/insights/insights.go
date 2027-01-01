// Package insights summarises local job log rows for the household's own
// usage view. It is plain code over rows the caller supplies: it opens no
// connection, keeps no peer address, reads no clock and never marks a report
// shareable. The next slice mounts Build on the node's local usage page.
package insights

import (
	"fmt"
	"sort"
	"strings"
)

// JobRow is one local job log row.
type JobRow struct {
	Category   string
	Outcome    string
	Cloud      bool
	SpendCents int64
	At         int64
}

// Thresholds for the plain-text items. They are plain counts, not timers:
// nothing here expires and nothing here is approved by a clock.
const (
	// FrequentCategoryPercent is the share of all jobs a category must
	// reach before it is called frequent.
	FrequentCategoryPercent = 20
	// FrequentCategoryMinJobs is the floor on job count for a frequent
	// category, so a tiny window cannot invent a habit.
	FrequentCategoryMinJobs = 10
	// HeavyCloudPercent is the share of a category's jobs that may go to
	// the cloud before the category is called heavy.
	HeavyCloudPercent = 30
)

// Item kinds.
const (
	KindFrequentCategory = "frequent_category"
	KindHeavyCloud       = "heavy_cloud"
)

// OutcomeUnknown stands in for a row that carries no outcome.
const OutcomeUnknown = "unknown"

// Item is one plain-text insight. It carries counts only: no job body, no
// principal, no host, no address.
type Item struct {
	Kind     string
	Category string
	Text     string
}

// Summary counts the rows that fall inside the window.
type Summary struct {
	From            int64
	To              int64
	Jobs            int
	ByCategory      map[string]int
	ByOutcome       map[string]int
	CloudByCategory map[string]int
	CloudCalls      int
	SpendCents      int64
}

// Summarize counts rows whose At is inside [from, to], both ends included.
// A window whose from is after its to holds nothing. Rows with no category
// are refused: they are not counted anywhere. A negative spend is refused
// too: the job still counts, the spend does not.
func Summarize(rows []JobRow, from, to int64) Summary {
	s := Summary{
		From:            from,
		To:              to,
		ByCategory:      map[string]int{},
		ByOutcome:       map[string]int{},
		CloudByCategory: map[string]int{},
	}
	if from > to {
		return s
	}
	for _, r := range rows {
		if r.At < from || r.At > to {
			continue
		}
		cat := strings.TrimSpace(r.Category)
		if cat == "" {
			continue
		}
		s.Jobs++
		s.ByCategory[cat]++
		out := strings.TrimSpace(r.Outcome)
		if out == "" {
			out = OutcomeUnknown
		}
		s.ByOutcome[out]++
		if r.Cloud {
			s.CloudCalls++
			s.CloudByCategory[cat]++
		}
		if r.SpendCents > 0 {
			s.SpendCents += r.SpendCents
		}
	}
	return s
}

// Insights turns a summary into plain-text items, ordered by category name so
// the same rows always give the same text.
func Insights(s Summary) []Item {
	cats := make([]string, 0, len(s.ByCategory))
	for c := range s.ByCategory {
		cats = append(cats, c)
	}
	sort.Strings(cats)

	var items []Item
	for _, c := range cats {
		n := s.ByCategory[c]
		if n <= 0 || s.Jobs <= 0 {
			continue
		}
		if n*100 >= FrequentCategoryPercent*s.Jobs && n >= FrequentCategoryMinJobs {
			items = append(items, Item{
				Kind:     KindFrequentCategory,
				Category: c,
				Text:     fmt.Sprintf("%s is %d of %d jobs in this window.", c, n, s.Jobs),
			})
		}
		cloud := s.CloudByCategory[c]
		if cloud*100 >= HeavyCloudPercent*n {
			items = append(items, Item{
				Kind:     KindHeavyCloud,
				Category: c,
				Text:     fmt.Sprintf("%s sent %d of %d jobs to the cloud.", c, cloud, n),
			})
		}
	}
	return items
}

// Report is the local usage view: the window, the counts and the items.
type Report struct {
	From    int64
	To      int64
	Summary Summary
	Items   []Item
}

// Shareable is always false. A usage report stays on the node.
func (r Report) Shareable() bool { return false }

// Build summarizes rows and renders the items for them.
func Build(rows []JobRow, from, to int64) Report {
	s := Summarize(rows, from, to)
	return Report{From: s.From, To: s.To, Summary: s, Items: Insights(s)}
}

// Text renders the items as plain lines, one per line.
func (r Report) Text() string {
	lines := make([]string, 0, len(r.Items))
	for _, it := range r.Items {
		lines = append(lines, it.Text)
	}
	return strings.Join(lines, "\n")
}
