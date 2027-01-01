package community

import (
	"errors"
	"math"
	"sort"
	"strings"
)

// Scout tip intake. A tip arrives as untrusted plain text and is marked
// Unproven. It becomes an offer only after a local idle-time test result is
// attached. Unproven tips are never applied, even under Maximum optimization.
var (
	ErrEmptyTipID      = errors.New("community: a scout tip needs an id")
	ErrEmptyTipText    = errors.New("community: a scout tip needs text")
	ErrDuplicateTip    = errors.New("community: a scout tip with that id is already held")
	ErrUnknownTip      = errors.New("community: no scout tip with that id")
	ErrTestFailed      = errors.New("community: the local idle-time test did not pass")
	ErrNoIdleTime      = errors.New("community: the local idle-time test measured no idle time")
	ErrUnprovenTip     = errors.New("community: an unproven scout tip is never applied")
	ErrBadTestEvidence = errors.New("community: before-and-after test evidence contains a non-finite score")
)

// MaxTipTextLen caps the stored tip text so one tip cannot fill memory.
const MaxTipTextLen = 512

// TipStatus is where a tip sits on the way to becoming an offer.
type TipStatus string

const (
	// StatusUnproven is the only status a freshly intaked tip has.
	StatusUnproven TipStatus = "unproven"
	// StatusOffer is reached only after a passing local idle-time test.
	StatusOffer TipStatus = "offer"
)

// Tip is one scout suggestion. Text is untrusted plain text and is sanitized
// on intake; it is never treated as markup or as a command.
type Tip struct {
	ID   string
	Text string
}

// Verification states for structured before-and-after local test evidence.
const (
	EvidenceUnproven = "unproven"
	EvidenceVerified = "verified"
	EvidenceFailed   = "failed"
)

// BeforeAfterEvidence records structured local before-and-after test metrics
// and a short plain-English rationale explaining why a tip or lesson helped.
type BeforeAfterEvidence struct {
	BaselineScore     float64            `json:"baseline_score"`
	CandidateScore    float64            `json:"candidate_score"`
	Delta             float64            `json:"delta"`
	BaselineMetrics   map[string]float64 `json:"baseline_metrics,omitempty"`
	CandidateMetrics  map[string]float64 `json:"candidate_metrics,omitempty"`
	Rationale         string             `json:"rationale,omitempty"`
	TestedAtMs        int64              `json:"tested_at_ms,omitempty"`
	HarnessVersion    string             `json:"harness_version,omitempty"`
	SetupProfileLabel string             `json:"setup_profile_label,omitempty"`
	SetupProfileHash  string             `json:"setup_profile_hash,omitempty"`
	VerificationState string             `json:"verification_state"`
}

// TipRecord pairs a sanitized Tip with its current verification status and any
// attached local before-and-after test evidence.
type TipRecord struct {
	Tip      Tip                  `json:"tip"`
	Status   TipStatus            `json:"status"`
	Evidence *BeforeAfterEvidence `json:"evidence,omitempty"`
}

// SanitizeEvidence validates finite numbers, sanitizes plain-text fields, and
// computes Delta when omitted.
func SanitizeEvidence(in BeforeAfterEvidence, state string) (BeforeAfterEvidence, error) {
	if math.IsNaN(in.BaselineScore) || math.IsInf(in.BaselineScore, 0) ||
		math.IsNaN(in.CandidateScore) || math.IsInf(in.CandidateScore, 0) ||
		math.IsNaN(in.Delta) || math.IsInf(in.Delta, 0) {
		return BeforeAfterEvidence{}, ErrBadTestEvidence
	}
	baseM, err := cloneFiniteMetrics(in.BaselineMetrics)
	if err != nil {
		return BeforeAfterEvidence{}, err
	}
	candM, err := cloneFiniteMetrics(in.CandidateMetrics)
	if err != nil {
		return BeforeAfterEvidence{}, err
	}
	delta := in.Delta
	if delta == 0 && in.CandidateScore != in.BaselineScore {
		delta = math.Round((in.CandidateScore-in.BaselineScore)*10000) / 10000
	}
	if state == "" {
		state = EvidenceUnproven
	}
	return BeforeAfterEvidence{
		BaselineScore:     in.BaselineScore,
		CandidateScore:    in.CandidateScore,
		Delta:             delta,
		BaselineMetrics:   baseM,
		CandidateMetrics:  candM,
		Rationale:         SanitizeTipText(in.Rationale),
		TestedAtMs:        in.TestedAtMs,
		HarnessVersion:    SanitizeTipText(in.HarnessVersion),
		SetupProfileLabel: SanitizeTipText(in.SetupProfileLabel),
		SetupProfileHash:  SanitizeTipText(in.SetupProfileHash),
		VerificationState: state,
	}, nil
}

func cloneFiniteMetrics(m map[string]float64) (map[string]float64, error) {
	if len(m) == 0 {
		return nil, nil
	}
	out := make(map[string]float64, len(m))
	for k, v := range m {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, ErrBadTestEvidence
		}
		nk := SanitizeTipText(k)
		if nk == "" {
			continue
		}
		out[nk] = v
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// TestResult is the outcome of a local idle-time test run on this node.
// Only a passing result with measured idle time promotes a tip.
type TestResult struct {
	TipID    string
	IdleMs   int64
	Passed   bool
	Evidence *BeforeAfterEvidence
}

// Intake holds the scout tips this node has taken in and their status.
type Intake struct {
	tips     map[string]Tip
	status   map[string]TipStatus
	evidence map[string]BeforeAfterEvidence
}

// NewIntake returns an empty intake.
func NewIntake() *Intake {
	return &Intake{
		tips:     map[string]Tip{},
		status:   map[string]TipStatus{},
		evidence: map[string]BeforeAfterEvidence{},
	}
}

// IntakeTip stores a tip as Unproven. The id must be non-empty and the text
// must survive sanitizing. Intaking never makes a tip an offer.
func (in *Intake) IntakeTip(tip Tip) error {
	id := strings.TrimSpace(tip.ID)
	if id == "" {
		return ErrEmptyTipID
	}
	text := SanitizeTipText(tip.Text)
	if text == "" {
		return ErrEmptyTipText
	}
	if _, dup := in.tips[id]; dup {
		return ErrDuplicateTip
	}
	in.tips[id] = Tip{ID: id, Text: text}
	in.status[id] = StatusUnproven
	return nil
}

// AttachTest records a local idle-time test result. The tip must be known,
// the test must have passed and must have measured idle time. A passing
// result promotes the tip to an offer; nothing else does.
func (in *Intake) AttachTest(res TestResult) error {
	if _, ok := in.tips[res.TipID]; !ok {
		return ErrUnknownTip
	}
	if !res.Passed {
		if res.Evidence != nil {
			if ev, err := SanitizeEvidence(*res.Evidence, EvidenceFailed); err == nil {
				in.evidence[res.TipID] = ev
			}
		}
		return ErrTestFailed
	}
	if res.IdleMs <= 0 {
		return ErrNoIdleTime
	}
	if res.Evidence != nil {
		ev, err := SanitizeEvidence(*res.Evidence, EvidenceVerified)
		if err != nil {
			return err
		}
		in.evidence[res.TipID] = ev
	}
	in.status[res.TipID] = StatusOffer
	return nil
}

// Evidence returns any local before-and-after test evidence attached to a tip.
func (in *Intake) Evidence(id string) (BeforeAfterEvidence, bool) {
	ev, ok := in.evidence[id]
	if !ok {
		return BeforeAfterEvidence{}, false
	}
	cp := ev
	if ev.BaselineMetrics != nil {
		cp.BaselineMetrics = make(map[string]float64, len(ev.BaselineMetrics))
		for k, v := range ev.BaselineMetrics {
			cp.BaselineMetrics[k] = v
		}
	}
	if ev.CandidateMetrics != nil {
		cp.CandidateMetrics = make(map[string]float64, len(ev.CandidateMetrics))
		for k, v := range ev.CandidateMetrics {
			cp.CandidateMetrics[k] = v
		}
	}
	return cp, true
}

// Records returns all held tips with their verification status and evidence.
func (in *Intake) Records() []TipRecord {
	ids := make([]string, 0, len(in.tips))
	for id := range in.tips {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]TipRecord, 0, len(ids))
	for _, id := range ids {
		rec := TipRecord{
			Tip:    in.tips[id],
			Status: in.status[id],
		}
		if ev, ok := in.Evidence(id); ok {
			rec.Evidence = &ev
		}
		out = append(out, rec)
	}
	return out
}

// Status reports the current status of a tip.
func (in *Intake) Status(id string) (TipStatus, bool) {
	st, ok := in.status[id]
	return st, ok
}

// Offers returns the tips that have passed a local idle-time test.
func (in *Intake) Offers() []Tip {
	var out []Tip
	for id, st := range in.status {
		if st == StatusOffer {
			out = append(out, in.tips[id])
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Apply applies a tip. An unproven tip is refused even when
// maxOptimization is set: only a signed local test result lifts that.
func (in *Intake) Apply(id string, maxOptimization bool) error {
	st, ok := in.status[id]
	if !ok {
		return ErrUnknownTip
	}
	if st != StatusOffer {
		return ErrUnprovenTip
	}
	return nil
}

// SanitizeTipText reduces untrusted tip text to plain text: escape sequences
// are dropped whole, other control characters are dropped, whitespace runs
// collapse to single spaces and the result is capped at MaxTipTextLen runes.
// It never returns a control character. The result is still untrusted text:
// a caller shows it as plain text, never as markup or a command.
func SanitizeTipText(text string) string {
	runes := []rune(text)
	var b strings.Builder
	pendingSpace := false
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case r == 0x1b:
			// skipEscape returns the index just past the sequence; the loop
			// increment would skip one more rune.
			i = skipEscape(runes, i) - 1
			continue
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			if b.Len() > 0 {
				pendingSpace = true
			}
		case r < 0x20 || r == 0x7f:
			// drop control characters
		default:
			if pendingSpace {
				b.WriteByte(' ')
				pendingSpace = false
			}
			b.WriteRune(r)
		}
	}
	out := []rune(b.String())
	if len(out) > MaxTipTextLen {
		out = out[:MaxTipTextLen]
	}
	return string(out)
}

// skipEscape returns the index just past an escape sequence that starts at
// runes[start]. A CSI sequence (ESC '[' parameter bytes, intermediate bytes,
// one final byte) and an OSC sequence (ESC ']' payload up to BEL or a string
// terminator) are skipped whole; any other escape drops the ESC and the single
// byte that follows it. Dropping is the safe direction: an untrusted tip cannot
// keep a terminal control sequence, or the payload inside one, in stored text.
func skipEscape(runes []rune, start int) int {
	j := start + 1
	if j >= len(runes) {
		return j
	}
	switch runes[j] {
	case '[':
		j++
		for j < len(runes) {
			c := runes[j]
			if (c >= 0x30 && c <= 0x3f) || (c >= 0x20 && c <= 0x2f) {
				j++
				continue
			}
			break
		}
		if j < len(runes) && runes[j] >= 0x40 && runes[j] <= 0x7e {
			j++
		}
		return j
	case ']':
		j++
		for j < len(runes) {
			c := runes[j]
			if c == 0x07 {
				return j + 1
			}
			if c == 0x1b {
				if j+1 < len(runes) && runes[j+1] == '\\' {
					return j + 2
				}
				return j
			}
			j++
		}
		return j
	default:
		return j + 1
	}
}
