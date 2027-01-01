// Package results is the local results store. It keeps one row per model,
// settings, category and subtype, suite version and category-list version.
//
// The columns are kept apart on purpose: suite correctness, real-world
// outcome, style fit judged by the suite, style fit from real-world signals,
// and speed and memory, each with its own sample count. There is no function
// here that merges the suite scores and the real-world scores into one number,
// and scores are only ever compared inside the same suite version and
// category-list version.
//
// The store chooses no file paths: callers supply the io.Writer and io.Reader
// that Encode and Decode use.
package results

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/canon"
)

// FormatVersion is the version of an encoded row set.
const FormatVersion = 1

// Refusal reasons. Nothing here is refused by a timer, an agent or a server.
var (
	ErrEmptyModel        = errors.New("results: model is empty")
	ErrEmptyCategory     = errors.New("results: category is empty")
	ErrEmptySuiteVersion = errors.New("results: suite version is empty")
	ErrEmptyCategoryList = errors.New("results: category-list version is empty")
	ErrScoreOutOfRange   = errors.New("results: score is outside 0..1")
	ErrScoreNotFinite    = errors.New("results: score is not a finite number")
	ErrNegativeSamples   = errors.New("results: sample count is negative")
	ErrNegativeSpeed     = errors.New("results: speed is negative")
	ErrNegativeMemory    = errors.New("results: memory is negative")
	ErrUnknownKey        = errors.New("results: no row for that key")
	ErrNilWriter         = errors.New("results: no writer to encode to")
	ErrNilReader         = errors.New("results: no reader to decode from")
	ErrBadFormat         = errors.New("results: encoded bytes are not a results row set")
)

// Key identifies one row. Settings and Subtype may be empty; the other four
// fields may not.
type Key struct {
	Model               string `json:"model"`
	Settings            string `json:"settings"`
	Category            string `json:"category"`
	Subtype             string `json:"subtype"`
	SuiteVersion        string `json:"suite_version"`
	CategoryListVersion string `json:"category_list_version"`
}

// SortKey returns the string that gives rows their stable order.
func (k Key) SortKey() string {
	return strings.Join([]string{
		k.Model,
		k.Settings,
		k.Category,
		k.Subtype,
		k.SuiteVersion,
		k.CategoryListVersion,
	}, "\x00")
}

// Score is one measured column: a value and how many samples back it.
type Score struct {
	Value   float64
	Samples int64
}

// scoreWire is the encoded shape of a Score. The value is written as a decimal
// string because canonical JSON carries integers only; a string keeps the exact
// float64 through an encode/decode round trip.
type scoreWire struct {
	Value   string `json:"value"`
	Samples int64  `json:"samples"`
}

// MarshalJSON writes the score with its value as a decimal string.
func (s Score) MarshalJSON() ([]byte, error) {
	return json.Marshal(scoreWire{
		Value:   strconv.FormatFloat(s.Value, 'g', -1, 64),
		Samples: s.Samples,
	})
}

// UnmarshalJSON reads a score written by MarshalJSON.
func (s *Score) UnmarshalJSON(raw []byte) error {
	var w scoreWire
	if err := json.Unmarshal(raw, &w); err != nil {
		return err
	}
	v, err := strconv.ParseFloat(w.Value, 64)
	if err != nil {
		return fmt.Errorf("results: score value is not a number")
	}
	s.Value = v
	s.Samples = w.Samples
	return nil
}

// Row is one stored result. Every column is kept apart; no column is derived
// from another.
type Row struct {
	Key               Key   `json:"key"`
	SuiteCorrectness  Score `json:"suite_correctness"`
	RealWorldOutcome  Score `json:"real_world_outcome"`
	StyleFitSuite     Score `json:"style_fit_suite"`
	StyleFitRealWorld Score `json:"style_fit_real_world"`
	Speed             Score `json:"speed"`
	Memory            Score `json:"memory"`
}

// encodedSet is the wire shape of a row set.
type encodedSet struct {
	Version int   `json:"version"`
	Rows    []Row `json:"rows"`
}

// Store holds rows in memory. Writing a row for a key replaces that row only.
type Store struct {
	mu   sync.RWMutex
	rows map[Key]Row
}

// New returns an empty store.
func New() *Store {
	return &Store{rows: map[Key]Row{}}
}

// Put validates a row and stores it, replacing any row with the same key.
func (s *Store) Put(row Row) error {
	if err := validate(row); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rows == nil {
		s.rows = map[Key]Row{}
	}
	s.rows[row.Key] = row
	return nil
}

// Get returns the row for a key.
func (s *Store) Get(key Key) (Row, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	row, ok := s.rows[key]
	return row, ok
}

// Rows returns every row in a stable order: by model, settings, category,
// subtype, suite version and category-list version.
func (s *Store) Rows() []Row {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Row, 0, len(s.rows))
	for _, row := range s.rows {
		out = append(out, row)
	}
	sortRows(out)
	return out
}

// Len returns how many rows are stored.
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.rows)
}

// Encode writes every stored row as canonical JSON to w.
func (s *Store) Encode(w io.Writer) error {
	if w == nil {
		return ErrNilWriter
	}
	raw, err := canon.Marshal(encodedSet{Version: FormatVersion, Rows: s.Rows()})
	if err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

// Decode reads a row set written by Encode from r and validates every row.
func Decode(r io.Reader) ([]Row, error) {
	if r == nil {
		return nil, ErrNilReader
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	var set encodedSet
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, ErrBadFormat
	}
	if set.Version != FormatVersion {
		return nil, fmt.Errorf("%w: version %d", ErrBadFormat, set.Version)
	}
	out := make([]Row, 0, len(set.Rows))
	for _, row := range set.Rows {
		if err := validate(row); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	sortRows(out)
	return out, nil
}

// Comparable reports whether two rows may be compared at all. Scores are only
// ever compared inside the same suite version and category-list version, so
// this is false whenever either of those differs.
func Comparable(a, b Row) bool {
	if a.Key.SuiteVersion == "" || a.Key.CategoryListVersion == "" {
		return false
	}
	return a.Key.SuiteVersion == b.Key.SuiteVersion &&
		a.Key.CategoryListVersion == b.Key.CategoryListVersion
}

func sortRows(rows []Row) {
	sort.Slice(rows, func(i, j int) bool {
		return rows[i].Key.SortKey() < rows[j].Key.SortKey()
	})
}

func validate(row Row) error {
	k := row.Key
	switch {
	case k.Model == "":
		return ErrEmptyModel
	case k.Category == "":
		return ErrEmptyCategory
	case k.SuiteVersion == "":
		return ErrEmptySuiteVersion
	case k.CategoryListVersion == "":
		return ErrEmptyCategoryList
	}
	fractions := []struct {
		column string
		score  Score
	}{
		{"suite_correctness", row.SuiteCorrectness},
		{"real_world_outcome", row.RealWorldOutcome},
		{"style_fit_suite", row.StyleFitSuite},
		{"style_fit_real_world", row.StyleFitRealWorld},
	}
	for _, f := range fractions {
		if err := validFraction(f.column, f.score); err != nil {
			return err
		}
	}
	if err := validMagnitude("speed", row.Speed, ErrNegativeSpeed); err != nil {
		return err
	}
	return validMagnitude("memory", row.Memory, ErrNegativeMemory)
}

func validFraction(column string, s Score) error {
	if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
		return fmt.Errorf("%w: %s", ErrScoreNotFinite, column)
	}
	if s.Value < 0 || s.Value > 1 {
		return fmt.Errorf("%w: %s", ErrScoreOutOfRange, column)
	}
	if s.Samples < 0 {
		return fmt.Errorf("%w: %s", ErrNegativeSamples, column)
	}
	return nil
}

func validMagnitude(column string, s Score, negative error) error {
	if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
		return fmt.Errorf("%w: %s", ErrScoreNotFinite, column)
	}
	if s.Value < 0 {
		return fmt.Errorf("%w: %s", negative, column)
	}
	if s.Samples < 0 {
		return fmt.Errorf("%w: %s", ErrNegativeSamples, column)
	}
	return nil
}
