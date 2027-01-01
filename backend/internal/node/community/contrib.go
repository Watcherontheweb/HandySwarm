// Package community builds opt-in contribution batches from local benchmark
// result rows.
//
// A batch is coarsened, reduced to UTC days, shuffled and carries a fresh
// random token that is never stored. No machine label, user, path or host ever
// appears in a batch. Nothing in this package is wired into the node yet; the
// next Gate 10 slice mounts it behind the sharing settings.
package community

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strconv"
	"time"
)

// ErrNothingToShare is returned when the sharing level allows no field at all.
var ErrNothingToShare = errors.New("community: nothing to share at this level")

const (
	// MinContributionBatch is the smallest number of rows that may be sent.
	// Fewer rows than this means nothing is sent.
	MinContributionBatch = 10
	// TokenBytes is the size of the fresh random batch token.
	TokenBytes = 16
	// SpeedSigFigs is the number of significant figures kept for speeds.
	SpeedSigFigs = 2

	// gibBytes is one gibibyte, the memory coarsening step.
	gibBytes = float64(1 << 30)
	// scoreStep is the score coarsening step.
	scoreStep = 0.05
	// dayLayout is the UTC day layout used for time blur.
	dayLayout = "2006-01-02"
)

// Field names tried against the sharing settings. The first name the settings
// answer without an error decides; an unanswered name is treated as not
// allowed, so the default stays deny.
var (
	speedFieldNames    = []string{"speed_rounded"}
	memoryFieldNames   = []string{"memory_rounded"}
	scoreFieldNames    = []string{"suite_score"}
	categoryFieldNames = []string{"category"}
	subtypeFieldNames  = []string{"subtype"}
	timeFieldNames     = []string{"day"}
)

// ResultRow is the local view of a benchmark result row used to build a
// contribution batch. It adapts the row type from internal/node/results.
type ResultRow struct {
	Category    string
	Subtype     string
	Speed       float64
	MemoryBytes int64
	Score       float64
	TimestampMs int64
}

// ContributionItem is one coarsened row in a batch. Only fields allowed at the
// current level are populated; the rest stay at their zero value and are
// omitted from JSON.
type ContributionItem struct {
	Category  string  `json:"category,omitempty"`
	Subtype   string  `json:"subtype,omitempty"`
	Speed     float64 `json:"speed,omitempty"`
	MemoryGiB float64 `json:"memory_gib,omitempty"`
	Score     float64 `json:"score,omitempty"`
	Day       string  `json:"day,omitempty"`
}

// Batch is a shuffled, coarsened set of contribution rows. Token is a fresh
// random value that is never stored; it is not serialised, so it cannot reach a
// log, an error string or a test failure message.
type Batch struct {
	Token               string             `json:"-"`
	SuiteVersion        string             `json:"suite_version"`
	CategoryListVersion string             `json:"category_list_version"`
	Items               []ContributionItem `json:"items"`

	// scoreShared records whether the level let the suite score through; the
	// wire form only carries rows with a shared score.
	scoreShared bool
}

// BuildContribution turns rows into a sendable batch. It refuses at a level
// that allows nothing, coarsens every numeric field, reduces timestamps to the
// UTC day, shuffles the batch with rnd and mints a fresh token. Fewer than
// MinContributionBatch rows means nothing is sent.
func BuildContribution(settings Settings, rows []ResultRow, suiteVersion, categoryListVersion string, rnd io.Reader) (Batch, error) {
	if !Contributing(settings) {
		return Batch{}, ErrNothingToShare
	}
	if len(rows) < MinContributionBatch {
		return Batch{}, nil
	}
	allowSpeed := fieldAllowed(settings, speedFieldNames)
	allowMemory := fieldAllowed(settings, memoryFieldNames)
	allowScore := fieldAllowed(settings, scoreFieldNames)
	allowCategory := fieldAllowed(settings, categoryFieldNames)
	allowSubtype := fieldAllowed(settings, subtypeFieldNames)
	allowTime := fieldAllowed(settings, timeFieldNames)

	items := make([]ContributionItem, 0, len(rows))
	for _, row := range rows {
		var it ContributionItem
		if allowCategory {
			it.Category = row.Category
		}
		if allowSubtype {
			it.Subtype = row.Subtype
		}
		if allowSpeed {
			it.Speed = RoundSpeed(row.Speed)
		}
		if allowMemory {
			it.MemoryGiB = RoundGiB(row.MemoryBytes)
		}
		if allowScore {
			it.Score = RoundScore(row.Score)
		}
		if allowTime {
			it.Day = DayUTC(row.TimestampMs)
		}
		items = append(items, it)
	}
	if err := shuffleItems(items, rnd); err != nil {
		return Batch{}, err
	}
	token, err := freshToken(rnd)
	if err != nil {
		return Batch{}, err
	}
	return Batch{
		Token:               token,
		SuiteVersion:        suiteVersion,
		CategoryListVersion: categoryListVersion,
		Items:               items,
		scoreShared:         allowScore,
	}, nil
}

// fieldAllowed reports whether any of the candidate names is allowed at the
// current level. An error from the settings is treated as not allowed.
func fieldAllowed(s Settings, names []string) bool {
	for _, n := range names {
		if ok, err := Allowed(s, n); err == nil && ok {
			return true
		}
	}
	return false
}

// RoundSpeed rounds a speed to SpeedSigFigs significant figures.
func RoundSpeed(v float64) float64 { return roundSignificant(v, SpeedSigFigs) }

// RoundGiB rounds a byte count to the nearest whole gibibyte.
func RoundGiB(bytes int64) float64 { return roundGiB(bytes) }

// RoundScore rounds a score to the nearest scoreStep.
func RoundScore(score float64) float64 { return roundScore(score) }

// DayUTC reduces a millisecond timestamp to its UTC day.
func DayUTC(ms int64) string { return time.UnixMilli(ms).UTC().Format(dayLayout) }

// roundSignificant rounds v to sig significant figures.
func roundSignificant(v float64, sig int) float64 {
	if v == 0 || math.IsInf(v, 0) || math.IsNaN(v) {
		return v
	}
	exp := math.Floor(math.Log10(math.Abs(v)))
	factor := math.Pow10(sig - 1 - int(exp))
	return math.Round(v*factor) / factor
}

// roundGiB rounds a byte count to the nearest whole gibibyte.
func roundGiB(bytes int64) float64 {
	return math.Round(float64(bytes) / gibBytes)
}

// roundScore rounds a score to the nearest scoreStep.
func roundScore(score float64) float64 {
	// Divide by the whole number of steps per unit rather than multiply by
	// the step, so a rounded score is the nearest float to its decimal.
	return math.Round(score/scoreStep) / math.Round(1/scoreStep)
}

// freshToken mints a fresh random token. The token is never stored by this
// package and is never written to a log or an error string.
func freshToken(rnd io.Reader) (string, error) {
	var b [TokenBytes]byte
	if _, err := io.ReadFull(rnd, b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// shuffleItems shuffles items in place with a Fisher-Yates pass driven by rnd.
func shuffleItems(items []ContributionItem, rnd io.Reader) error {
	for i := len(items) - 1; i > 0; i-- {
		j, err := randBelow(rnd, i+1)
		if err != nil {
			return err
		}
		items[i], items[j] = items[j], items[i]
	}
	return nil
}

// randBelow returns a uniform integer in [0, bound) read from rnd.
func randBelow(rnd io.Reader, bound int) (int, error) {
	var b [8]byte
	if _, err := io.ReadFull(rnd, b[:]); err != nil {
		return 0, err
	}
	v := binary.BigEndian.Uint64(b[:])
	return int(v % uint64(bound)), nil
}

// Wire form (G10-12, proposed default). The node sends exactly the shape the
// collector (internal/collector Batch and Row) decodes: a fresh per-batch id
// (derived one-way from the random batch token, never reused), the blurred submission day, the
// category-list version and one row per item whose suite score the level
// shares. The hardware class is the rounded memory bucket, or Unclassified
// when memory is not shared. Speed and memory figures stay on the node: the
// collector has no field for them.
type wireRow struct {
	SuiteVersion  string  `json:"suite_version"`
	Category      string  `json:"category"`
	Subtype       string  `json:"subtype"`
	HardwareClass string  `json:"hardware_class"`
	Day           string  `json:"day"`
	Value         float64 `json:"value"`
}

type wireBatch struct {
	BatchID             string    `json:"batch_id"`
	SubmittedDay        string    `json:"submitted_day"`
	CategoryListVersion string    `json:"category_list_version"`
	Rows                []wireRow `json:"rows"`
}

// wireBatchID is the collector's per-batch id: a one-way digest of the fresh
// random batch token, so the token itself is never serialised and the id
// links nothing beyond the one batch. An empty token gives an empty id, which
// the collector refuses.
func wireBatchID(token string) string {
	if token == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("skein-contribution-batch-v1|" + token))
	return hex.EncodeToString(sum[:16])
}

// HardwareClassOf is the coarse hardware class a contributed row is filed
// under: the rounded memory in whole GiB, or Unclassified.
func HardwareClassOf(it ContributionItem) string {
	if it.MemoryGiB <= 0 {
		return Unclassified
	}
	return "mem-" + strconv.FormatFloat(it.MemoryGiB, 'f', -1, 64) + "g"
}

// WireRows is the number of rows the wire form carries.
func (b Batch) WireRows() int { return len(b.wire().Rows) }

func (b Batch) wire() wireBatch {
	w := wireBatch{BatchID: wireBatchID(b.Token), CategoryListVersion: b.CategoryListVersion, Rows: []wireRow{}}
	if !b.scoreShared {
		return w
	}
	for _, it := range b.Items {
		if it.Category == "" || it.Subtype == "" || it.Day == "" {
			continue
		}
		w.Rows = append(w.Rows, wireRow{
			SuiteVersion: b.SuiteVersion, Category: it.Category, Subtype: it.Subtype,
			HardwareClass: HardwareClassOf(it), Day: it.Day, Value: it.Score,
		})
		if it.Day > w.SubmittedDay {
			w.SubmittedDay = it.Day
		}
	}
	return w
}

// MarshalJSON writes the wire form, so every sender (Send, Sender.Send) posts
// what the collector decodes.
func (b Batch) MarshalJSON() ([]byte, error) { return json.Marshal(b.wire()) }
