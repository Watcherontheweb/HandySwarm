// Package collector ingests benchmark result batches for the community
// benchmark issue and builds the unsigned recommendation file that the
// project signs offline.
//
// The collector holds no signing key, opens no network listener and never
// approves anything on a timer: an issue is published only when a project
// operator signs it offline (proposed default O5). Every refusal here is a
// default-deny rule with its own negative test.
package collector

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"skeinworks/shim/internal/node/recfile"
)

const (
	// MinRows is the smallest number of rows a batch may carry. A batch
	// with fewer rows is refused rather than trimmed.
	MinRows = 5
	// MinBatches is the number of distinct batches that must back a
	// category value before that value may be published (the Sybil check).
	MinBatches = 5
	// OutlierMADFactor is how many median absolute deviations a value may
	// sit from the median of its group before it is dropped.
	OutlierMADFactor = 3.0
)

var (
	ErrUnknownField   = errors.New("collector: unknown field")
	ErrForbiddenField = errors.New("collector: forbidden field")
	ErrBadJSON        = errors.New("collector: the batch is not a JSON object")
	ErrBadField       = errors.New("collector: a field has the wrong type")
	ErrEmptyField     = errors.New("collector: a required field is empty")
	ErrTooFewRows     = errors.New("collector: too few rows")
	ErrFineTimestamp  = errors.New("collector: a timestamp is finer than a day")
	ErrBadValue       = errors.New("collector: a value is not a finite number")
	ErrDuplicateBatch = errors.New("collector: batch id already ingested")
	ErrNoItems        = errors.New("collector: the issue has no items")
	ErrUnknownKind    = errors.New("collector: unknown recommendation kind")
	ErrSybil          = errors.New("collector: a value is not backed by enough distinct batches")
	ErrNoSigningKey   = errors.New("collector: the collector holds no signing key; sign the issue offline")
)

// forbiddenFields are field names that must never appear in a batch, at any
// depth. They would either identify a person or a machine or carry a secret.
var forbiddenFields = []string{
	"principal", "household", "household_id", "owner", "user", "username",
	"name", "email", "address", "ip", "host", "hostname", "node", "node_id",
	"device", "device_id", "path", "token", "secret", "key", "seed",
	"signature", "sig", "private", "password", "code", "phone",
	"location", "latitude", "longitude", "mac", "serial", "account",
}

// batchKeys and rowKeys are the only field names a batch may carry.
var batchKeys = map[string]bool{
	"batch_id":              true,
	"submitted_day":         true,
	"category_list_version": true,
	"rows":                  true,
}

var rowKeys = map[string]bool{
	"suite_version":  true,
	"category":       true,
	"subtype":        true,
	"hardware_class": true,
	"day":            true,
	"value":          true,
}

// Row is one benchmark result. It carries no identity of any kind.
type Row struct {
	SuiteVersion  string  `json:"suite_version"`
	Category      string  `json:"category"`
	Subtype       string  `json:"subtype"`
	HardwareClass string  `json:"hardware_class"`
	Day           string  `json:"day"`
	Value         float64 `json:"value"`

	// Optional rich, strictly de-identified telemetry. Absent on legacy rows.
	ModelID        string             `json:"model_id,omitempty"`
	Quant          string             `json:"quant,omitempty"`
	CardModel      string             `json:"card_model,omitempty"`
	CardCount      int                `json:"card_count,omitempty"`
	VRAMTotalGB    int                `json:"vram_total_gb,omitempty"`
	RAMTierGB      int                `json:"ram_tier_gb,omitempty"`
	CPUArch        string             `json:"cpu_arch,omitempty"`
	OSFamily       string             `json:"os_family,omitempty"`
	Backend        string             `json:"backend,omitempty"`
	BackendVersion string             `json:"backend_version,omitempty"`
	Setup          *SetupProfile      `json:"setup,omitempty"`
	DecodeTokS     *float64           `json:"decode_tok_s,omitempty"`
	PrefillTokS    *float64           `json:"prefill_tok_s,omitempty"`
	TTFTMs         *float64           `json:"ttft_ms,omitempty"`
	VRAMUsedMiB    *float64           `json:"vram_used_mib,omitempty"`
	RAMUsedMiB     *float64           `json:"ram_used_mib,omitempty"`
	QualityScore   *float64           `json:"quality_score,omitempty"`
	HonestyScore   *float64           `json:"honesty_score,omitempty"`
	Scores         map[string]float64 `json:"scores,omitempty"`
	HarnessVersion string             `json:"harness_version,omitempty"`
	ItemSetHash    string             `json:"item_set_hash,omitempty"`
	ScoreTrust     string             `json:"score_trust,omitempty"`
}

// Batch is the Gate 10 submission shape.
type Batch struct {
	BatchID             string `json:"batch_id"`
	SubmittedDay        string `json:"submitted_day"`
	CategoryListVersion string `json:"category_list_version"`
	Rows                []Row  `json:"rows"`
}

// Aggregate is one published group: the median of the values that survived
// the outlier check, the count of those values and the distinct batches that
// back them.
type Aggregate struct {
	SuiteVersion  string   `json:"suite_version"`
	Category      string   `json:"category"`
	Subtype       string   `json:"subtype"`
	HardwareClass string   `json:"hardware_class"`
	Median        float64  `json:"median"`
	Count         int      `json:"count"`
	Dropped       int      `json:"dropped"`
	Batches       []string `json:"batches"`
}

// IssueItem is one line of the unsigned issue.
type IssueItem struct {
	SuiteVersion  string  `json:"suite_version"`
	Category      string  `json:"category"`
	Subtype       string  `json:"subtype"`
	HardwareClass string  `json:"hardware_class"`
	Median        float64 `json:"median"`
	Count         int     `json:"count"`
	Batches       int     `json:"batches"`
}

// Issue is the unsigned recommendation file. Signatures is always empty: the
// collector holds no key and the project signs the file offline.
type Issue struct {
	FormatVersion string      `json:"format_version"`
	Domain        string      `json:"domain"`
	Kind          string      `json:"kind"`
	Items         []IssueItem `json:"items"`
	Signatures    []string    `json:"signatures"`
}

// Signed reports whether the issue carries a signature. It is always false
// for an issue built here; a signed issue is produced offline.
func (i Issue) Signed() bool { return len(i.Signatures) > 0 }

// Bytes renders the issue as JSON for the offline signing step.
func (i Issue) Bytes() ([]byte, error) {
	if err := recfile.Validate(recfile.File{}); false {
		_ = err
	}
	return json.Marshal(i)
}

// Collector holds the batches that passed validation, keyed by batch id.
type Collector struct {
	batches map[string]Batch
	order   []string
}

// New returns an empty collector.
func New() *Collector { return &Collector{batches: map[string]Batch{}} }

// Ingest validates a batch and stores it. A refused batch is not stored.
func (c *Collector) Ingest(b Batch) error {
	if err := ValidateBatch(b); err != nil {
		return err
	}
	if _, dup := c.batches[b.BatchID]; dup {
		return ErrDuplicateBatch
	}
	if c.batches == nil {
		c.batches = map[string]Batch{}
	}
	c.batches[b.BatchID] = b
	c.order = append(c.order, b.BatchID)
	return nil
}

// IngestRaw decodes and ingests one batch document.
func (c *Collector) IngestRaw(raw []byte) (Batch, error) {
	b, err := DecodeBatch(raw)
	if err != nil {
		return Batch{}, err
	}
	if err := c.Ingest(b); err != nil {
		return Batch{}, err
	}
	return b, nil
}

// Batches lists the stored batch ids in arrival order.
func (c *Collector) Batches() []string { return append([]string(nil), c.order...) }

// Len reports how many batches are stored.
func (c *Collector) Len() int { return len(c.order) }

// DecodeBatch parses a batch document, refusing unknown and forbidden fields.
func DecodeBatch(raw []byte) (Batch, error) {
	if err := checkBatchKeys(raw); err != nil {
		return Batch{}, err
	}
	var b Batch
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return Batch{}, fmt.Errorf("%w: %v", ErrBadField, err)
	}
	if dec.More() {
		return Batch{}, ErrBadJSON
	}
	return b, nil
}

// ValidateBatch applies every shape rule to an already decoded batch.
func ValidateBatch(b Batch) error {
	if strings.TrimSpace(b.BatchID) == "" {
		return ErrEmptyField
	}
	if strings.TrimSpace(b.CategoryListVersion) == "" {
		return ErrEmptyField
	}
	if err := checkDay(b.SubmittedDay); err != nil {
		return err
	}
	if len(b.Rows) < MinRows {
		return ErrTooFewRows
	}
	for i := range b.Rows {
		r := b.Rows[i]
		if strings.TrimSpace(r.SuiteVersion) == "" ||
			strings.TrimSpace(r.Category) == "" ||
			strings.TrimSpace(r.Subtype) == "" ||
			strings.TrimSpace(r.HardwareClass) == "" {
			return ErrEmptyField
		}
		if err := checkDay(r.Day); err != nil {
			return err
		}
		if math.IsNaN(r.Value) || math.IsInf(r.Value, 0) {
			return ErrBadValue
		}
		if err := validateRichRow(r); err != nil {
			return err
		}
	}
	return nil
}

// Aggregate groups the stored rows by suite version, category, subtype and
// hardware class, drops outliers and reports the median and count of what is
// left.
func (c *Collector) Aggregate() []Aggregate {
	type group struct {
		values  []float64
		batches map[string]bool
	}
	groups := map[string]*group{}
	var order []string
	for _, id := range c.order {
		b := c.batches[id]
		for _, r := range b.Rows {
			key := strings.Join([]string{r.SuiteVersion, r.Category, r.Subtype, r.HardwareClass}, "\x00")
			g := groups[key]
			if g == nil {
				g = &group{batches: map[string]bool{}}
				groups[key] = g
				order = append(order, key)
			}
			g.values = append(g.values, r.Value)
			g.batches[id] = true
		}
	}
	out := make([]Aggregate, 0, len(order))
	for _, key := range order {
		g := groups[key]
		parts := strings.Split(key, "\x00")
		kept, dropped := dropOutliers(g.values)
		var batches []string
		for id := range g.batches {
			batches = append(batches, id)
		}
		sort.Strings(batches)
		out = append(out, Aggregate{
			SuiteVersion:  parts[0],
			Category:      parts[1],
			Subtype:       parts[2],
			HardwareClass: parts[3],
			Median:        Median(kept),
			Count:         len(kept),
			Dropped:       dropped,
			Batches:       batches,
		})
	}
	return out
}

// Publish returns only the aggregates that pass the Sybil check: a category
// value is published only when it is backed by at least MinBatches distinct
// batches.
func (c *Collector) Publish() []Aggregate {
	var out []Aggregate
	for _, a := range c.Aggregate() {
		if len(a.Batches) >= MinBatches {
			out = append(out, a)
		}
	}
	return out
}

// BuildIssue builds the unsigned recommendation file. kind must be a kind the
// recommendation file format knows. Every item must already have passed the
// Sybil check.
func BuildIssue(kind string, agg []Aggregate) (Issue, error) {
	if !recfile.KnownKind(kind) {
		return Issue{}, fmt.Errorf("%w: %q", ErrUnknownKind, kind)
	}
	if len(agg) == 0 {
		return Issue{}, ErrNoItems
	}
	items := make([]IssueItem, 0, len(agg))
	for _, a := range agg {
		if len(a.Batches) < MinBatches {
			return Issue{}, ErrSybil
		}
		if math.IsNaN(a.Median) || math.IsInf(a.Median, 0) {
			return Issue{}, ErrBadValue
		}
		if a.Count <= 0 {
			return Issue{}, ErrNoItems
		}
		items = append(items, IssueItem{
			SuiteVersion:  a.SuiteVersion,
			Category:      a.Category,
			Subtype:       a.Subtype,
			HardwareClass: a.HardwareClass,
			Median:        a.Median,
			Count:         a.Count,
			Batches:       len(a.Batches),
		})
	}
	return Issue{
		FormatVersion: recfile.FormatVersion,
		Domain:        recfile.Domain,
		Kind:          kind,
		Items:         items,
		Signatures:    nil,
	}, nil
}

// Median returns the median of values, or 0 for an empty slice.
func Median(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	s := append([]float64(nil), values...)
	sort.Float64s(s)
	mid := len(s) / 2
	if len(s)%2 == 1 {
		return s[mid]
	}
	return (s[mid-1] + s[mid]) / 2
}

// dropOutliers removes values further than OutlierMADFactor median absolute
// deviations from the median. When the median absolute deviation is zero only
// values equal to the median survive.
func dropOutliers(values []float64) ([]float64, int) {
	if len(values) == 0 {
		return nil, 0
	}
	med := Median(values)
	s := append([]float64(nil), values...)
	sort.Float64s(s)
	devs := make([]float64, len(s))
	for i, v := range s {
		devs[i] = math.Abs(v - med)
	}
	mad := Median(devs)
	limit := OutlierMADFactor * mad
	var kept []float64
	for _, v := range s {
		d := math.Abs(v - med)
		if mad == 0 {
			if d == 0 {
				kept = append(kept, v)
			}
			continue
		}
		if d <= limit {
			kept = append(kept, v)
		}
	}
	return kept, len(s) - len(kept)
}

func scanKeys(raw []byte) ([]string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, ErrBadJSON
	}
	d, ok := tok.(json.Delim)
	if !ok || d != '{' {
		return nil, ErrBadJSON
	}
	var keys []string
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, ErrBadJSON
		}
		name, ok := kt.(string)
		if !ok {
			return nil, ErrBadJSON
		}
		keys = append(keys, name)
		if err := collectValue(dec, &keys); err != nil {
			return nil, err
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, ErrBadJSON
	}
	return keys, nil
}

func collectValue(dec *json.Decoder, keys *[]string) error {
	tok, err := dec.Token()
	if err != nil {
		return ErrBadJSON
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return ErrBadJSON
			}
			name, ok := kt.(string)
			if !ok {
				return ErrBadJSON
			}
			*keys = append(*keys, name)
			if err := collectValue(dec, keys); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
	case '[':
		for dec.More() {
			if err := collectValue(dec, keys); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
	}
	return nil
}

func checkDay(s string) error {
	if len(s) != 10 || s[4] != '-' || s[7] != '-' {
		return ErrFineTimestamp
	}
	for _, i := range []int{0, 1, 2, 3, 5, 6, 8, 9} {
		if s[i] < '0' || s[i] > '9' {
			return ErrFineTimestamp
		}
	}
	y, _ := strconv.Atoi(s[0:4])
	mo, _ := strconv.Atoi(s[5:7])
	da, _ := strconv.Atoi(s[8:10])
	if y < 1 || mo < 1 || mo > 12 {
		return ErrFineTimestamp
	}
	if da < 1 || da > daysInMonth(y, mo) {
		return ErrFineTimestamp
	}
	return nil
}

func daysInMonth(y, m int) int {
	switch m {
	case 1, 3, 5, 7, 8, 10, 12:
		return 31
	case 4, 6, 9, 11:
		return 30
	}
	if (y%4 == 0 && y%100 != 0) || y%400 == 0 {
		return 29
	}
	return 28
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
