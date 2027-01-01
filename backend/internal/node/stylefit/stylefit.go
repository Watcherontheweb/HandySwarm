// Package stylefit records style-fit ratings separately from correctness.
//
// Style fit is not correctness. A rating recorded here never approves, refuses,
// selects or routes anything: this package holds numbers and counts only, and
// exposes no decision surface. Routing may read StyleCounts to learn whether
// style weighs in a category, and may read Summary for per-source means, but
// the decision itself lives elsewhere and is made by a signed action.
package stylefit

import (
	"errors"
	"math"
	"sort"
	"strings"
	"sync"
)

// Rating sources. suite_judge is a cross-family judge rating suite outputs.
// real_world is built from edits that change wording or tone, redone answers
// and thumbs down that carry a style reason.
const (
	SourceSuiteJudge = "suite_judge"
	SourceRealWorld  = "real_world"
)

// Refusal rules. Each one has its own negative test.
var (
	ErrScoreRange      = errors.New("stylefit: score is outside 0..1")
	ErrUnknownSource   = errors.New("stylefit: unknown rating source")
	ErrEmptyModel      = errors.New("stylefit: model is empty")
	ErrEmptyCategory   = errors.New("stylefit: category is empty")
	ErrSameFamilyJudge = errors.New("stylefit: judge family equals model family and a different family is available")
)

// Key identifies the thing a rating is about. Settings and Subtype may be
// empty; Model and Category may not.
type Key struct {
	Model    string
	Settings string
	Category string
	Subtype  string
}

// Rating is one style-fit observation. Score is a fraction in 0..1.
type Rating struct {
	Source      string
	Score       float64
	JudgeFamily string
	ModelFamily string
}

// SourceSummary is the mean and count of one source for one key.
type SourceSummary struct {
	Source          string
	Mean            float64
	Count           int
	SameFamilyCount int
}

// Summary keeps every source apart. There is deliberately no blended field:
// a single number over mixed sources would hide which source said what.
type Summary struct {
	Key     Key
	Sources []SourceSummary
}

// Recorder holds recorded ratings. It is safe for concurrent use.
type Recorder struct {
	mu    sync.Mutex
	byKey map[Key][]Rating
}

// New returns an empty Recorder.
func New() *Recorder { return &Recorder{byKey: map[Key][]Rating{}} }

// Sources lists the known rating sources in a stable order.
func Sources() []string { return []string{SourceSuiteJudge, SourceRealWorld} }

// KnownSource reports whether s is a rating source this package accepts.
func KnownSource(s string) bool {
	for _, known := range Sources() {
		if known == s {
			return true
		}
	}
	return false
}

// SameFamilyJudge reports whether the rating is a suite_judge rating whose
// judge family is the model family. An empty family on either side means the
// families are not comparable, so it is not a same-family rating.
func SameFamilyJudge(r Rating) bool {
	return r.Source == SourceSuiteJudge &&
		r.JudgeFamily != "" &&
		r.JudgeFamily == r.ModelFamily
}

// Record stores one rating. It refuses a score outside 0..1, an unknown
// source, an empty model or category, and a suite_judge rating whose judge
// family equals the model family when the caller says a different family was
// available. When no other family fits, the rating is accepted and marked as
// same-family in the summary.
func (r *Recorder) Record(key Key, rating Rating, crossFamilyAvailable bool) error {
	if key.Model == "" {
		return ErrEmptyModel
	}
	if key.Category == "" {
		return ErrEmptyCategory
	}
	if !KnownSource(rating.Source) {
		return ErrUnknownSource
	}
	if math.IsNaN(rating.Score) || rating.Score < 0 || rating.Score > 1 {
		return ErrScoreRange
	}
	if SameFamilyJudge(rating) && crossFamilyAvailable {
		return ErrSameFamilyJudge
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byKey == nil {
		r.byKey = map[Key][]Rating{}
	}
	r.byKey[key] = append(r.byKey[key], rating)
	return nil
}

// Summary returns the per-source mean and count for key. It reports false when
// nothing was recorded for that key.
func (r *Recorder) Summary(key Key) (Summary, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	recorded := r.byKey[key]
	if len(recorded) == 0 {
		return Summary{}, false
	}
	seen := map[string]*SourceSummary{}
	names := make([]string, 0, len(Sources()))
	for _, rt := range recorded {
		s, ok := seen[rt.Source]
		if !ok {
			s = &SourceSummary{Source: rt.Source}
			seen[rt.Source] = s
			names = append(names, rt.Source)
		}
		s.Mean = (s.Mean*float64(s.Count) + rt.Score) / float64(s.Count+1)
		s.Count++
		if SameFamilyJudge(rt) {
			s.SameFamilyCount++
		}
	}
	sort.Strings(names)
	out := Summary{Key: key, Sources: make([]SourceSummary, 0, len(names))}
	for _, name := range names {
		out.Sources = append(out.Sources, *seen[name])
	}
	return out, true
}

// Ratings returns a copy of the ratings recorded for key, oldest first.
func (r *Recorder) Ratings(key Key) []Rating {
	r.mu.Lock()
	defer r.mu.Unlock()
	recorded := r.byKey[key]
	if len(recorded) == 0 {
		return nil
	}
	out := make([]Rating, len(recorded))
	copy(out, recorded)
	return out
}

// styleCategories lists the categories where style weighs in routing. This is
// the proposed default for routing O16; it is a fact about categories, not a
// routing decision.
var styleCategories = []string{"chat", "summarizing", "writing"}

// StyleCategories lists the categories where style weighs in routing.
func StyleCategories() []string { return append([]string(nil), styleCategories...) }

// StyleCounts reports whether style weighs in routing for category.
func StyleCounts(category string) bool {
	c := strings.ToLower(strings.TrimSpace(category))
	for _, listed := range styleCategories {
		if listed == c {
			return true
		}
	}
	return false
}
