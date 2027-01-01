package community

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// MaxOptAllowlistVersion names the settings tuning allowlist proposed here (O25).
const MaxOptAllowlistVersion = "1"

var (
	ErrMaxOptUnsigned        = errors.New("community: maximum optimization needs a passkey-signed admin enable")
	ErrMaxOptNotAdmin        = errors.New("community: maximum optimization needs an admin principal")
	ErrMaxOptNotEnabled      = errors.New("community: maximum optimization is not enabled")
	ErrMaxOptInactive        = errors.New("community: maximum optimization is inactive below the contributing level")
	ErrMaxOptModel           = errors.New("community: model changes are never auto-applied")
	ErrMaxOptNotVerified     = errors.New("community: a tweak is applied only when it is verified")
	ErrMaxOptWidens          = errors.New("community: maximum optimization never widens permissions, caps or cloud")
	ErrMaxOptNotAllowlisted  = errors.New("community: a tweak is applied only from the settings tuning allowlist")
	ErrMaxOptABKey           = errors.New("community: the A/B result names a different tweak")
	ErrMaxOptNoABWin         = errors.New("community: a tweak is applied only after it won a local idle-time A/B test")
	ErrMaxOptOutsideLimits   = errors.New("community: a tweak sits outside the admin limits")
	ErrMaxOptEmptyKey        = errors.New("community: a tweak names no setting")
	ErrMaxOptNothingToRevert = errors.New("community: there is nothing to revert")
)

// maxOptAllowlist is the proposed default allowlist (O25): settings tuning only.
var maxOptAllowlist = []string{
	"settings.style_weight",
	"settings.speed_mode",
	"settings.category_order",
	"settings.cache_warm",
	"settings.idle_batch_size",
}

// maxOptWidenPrefixes are the key families maximum optimization may never touch.
var maxOptWidenPrefixes = []string{"permissions.", "caps.", "cloud.", "grants.", "quota."}

// MaxOptAllowlist returns a copy of the settings tuning allowlist.
func MaxOptAllowlist() []string { return append([]string(nil), maxOptAllowlist...) }

// MaxOptAllowlisted reports whether key is on the settings tuning allowlist.
func MaxOptAllowlisted(key string) bool {
	for _, k := range maxOptAllowlist {
		if k == key {
			return true
		}
	}
	return false
}

// MaxOptWidens reports whether key belongs to a family maximum optimization
// may never change: permissions, caps, cloud, grants or quota.
func MaxOptWidens(key string) bool {
	for _, p := range maxOptWidenPrefixes {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return false
}

// MaxOptContributing reports whether a level contributes (O24).
func MaxOptContributing(level int) bool { return level >= LevelRoundedNumbers }

// Tweak is one proposed local change.
type Tweak struct {
	Key      string
	Value    string
	Verified bool
	Model    bool
}

// ABResult is the outcome of a local idle-time A/B test.
type ABResult struct {
	Key      string
	Won      bool
	IdleOnly bool
}

// Limits are the admin limits. Default deny: an empty Limits allows nothing.
type Limits struct {
	Allowed map[string]bool
}

// Allows reports whether the admin limits permit key.
func (l Limits) Allows(key string) bool { return l.Allowed[key] }

// MaxOptStatus is the state maximum optimization is judged against.
type MaxOptStatus struct {
	Enabled bool
	Level   int
}

// Active reports whether maximum optimization may act at all.
func (s MaxOptStatus) Active() bool { return s.Enabled && MaxOptContributing(s.Level) }

// AutoApplyRecord is the log line for one auto-apply, with the previous value.
type AutoApplyRecord struct {
	ID          string
	Key         string
	Previous    string
	HadPrevious bool
	Value       string
}

// ModelApproval is one entry on the daily approval list. Model changes are
// never auto-applied; they wait here for a signed admin decision.
type ModelApproval struct {
	Key    string
	Value  string
	Reason string
}

// MaxOpt is the Maximum optimization switch and its auto-apply gate.
type MaxOpt struct {
	mu      sync.Mutex
	enabled bool
	admin   string
	level   int
	values  map[string]string
	applied []AutoApplyRecord
	pending []ModelApproval
}

// NewMaxOpt returns a Maximum optimization switch for a household level.
func NewMaxOpt(level int) *MaxOpt {
	return &MaxOpt{level: level, values: map[string]string{}}
}

// SetLevel moves the switch to another household level.
func (m *MaxOpt) SetLevel(level int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.level = level
}

// Enable turns maximum optimization on. It needs a standing passkey-signed
// admin enable; nothing else may turn it on, and no timer may.
func (m *MaxOpt) Enable(admin string, signed bool) error {
	if !signed {
		return ErrMaxOptUnsigned
	}
	if admin == "" {
		return ErrMaxOptNotAdmin
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enabled = true
	m.admin = admin
	return nil
}

// Revoke takes the power away. It needs no signature: a clock, an agent or the
// server may only ever take power away, never give it back.
func (m *MaxOpt) Revoke() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enabled = false
	m.admin = ""
}

// Admin returns the principal whose signed enable is standing, if any.
func (m *MaxOpt) Admin() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.admin
}

// Status reports the state maximum optimization is judged against.
func (m *MaxOpt) Status() MaxOptStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return MaxOptStatus{Enabled: m.enabled, Level: m.level}
}

// Active reports whether maximum optimization may act.
func (m *MaxOpt) Active() bool { return m.Status().Active() }

// SetValue seeds or replaces a local setting value outside the auto-apply path.
func (m *MaxOpt) SetValue(key, value string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.values[key] = value
}

// Value returns the current local value of key.
func (m *MaxOpt) Value(key string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.values[key]
	return v, ok
}

// CheckAutoApply is the pure refusal rule. It returns the first reason the
// tweak may not be applied.
func CheckAutoApply(t Tweak, ab ABResult, lim Limits, st MaxOptStatus) error {
	if t.Model {
		return ErrMaxOptModel
	}
	if t.Key == "" {
		return ErrMaxOptEmptyKey
	}
	if !st.Enabled {
		return ErrMaxOptNotEnabled
	}
	if !st.Active() {
		return ErrMaxOptInactive
	}
	if !t.Verified {
		return ErrMaxOptNotVerified
	}
	if MaxOptWidens(t.Key) {
		return ErrMaxOptWidens
	}
	if !MaxOptAllowlisted(t.Key) {
		return ErrMaxOptNotAllowlisted
	}
	if ab.Key != t.Key {
		return ErrMaxOptABKey
	}
	if !ab.Won || !ab.IdleOnly {
		return ErrMaxOptNoABWin
	}
	if !lim.Allows(t.Key) {
		return ErrMaxOptOutsideLimits
	}
	return nil
}

// AutoApply applies a tweak only when it is verified, on the settings tuning
// allowlist, won a local idle-time A/B test and sits inside the admin limits.
// It never widens permissions, caps or cloud. Model changes are never applied:
// they go on the daily approval list.
func (m *MaxOpt) AutoApply(t Tweak, ab ABResult, lim Limits) (AutoApplyRecord, error) {
	if t.Model {
		m.queueModel(t)
		return AutoApplyRecord{}, ErrMaxOptModel
	}
	if err := CheckAutoApply(t, ab, lim, m.Status()); err != nil {
		return AutoApplyRecord{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	prev, had := m.values[t.Key]
	m.values[t.Key] = t.Value
	rec := AutoApplyRecord{
		ID:          fmt.Sprintf("%s#%d", t.Key, len(m.applied)+1),
		Key:         t.Key,
		Previous:    prev,
		HadPrevious: had,
		Value:       t.Value,
	}
	m.applied = append(m.applied, rec)
	return rec, nil
}

// Revert puts one auto-apply back the way it was, in one call.
func (m *MaxOpt) Revert(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.applied) - 1; i >= 0; i-- {
		if m.applied[i].ID != id {
			continue
		}
		rec := m.applied[i]
		if rec.HadPrevious {
			m.values[rec.Key] = rec.Previous
		} else {
			delete(m.values, rec.Key)
		}
		m.applied = append(m.applied[:i], m.applied[i+1:]...)
		return nil
	}
	return ErrMaxOptNothingToRevert
}

// Applied returns the auto-apply log, oldest first.
func (m *MaxOpt) Applied() []AutoApplyRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]AutoApplyRecord(nil), m.applied...)
}

func (m *MaxOpt) queueModel(t Tweak) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pending = append(m.pending, ModelApproval{
		Key:    t.Key,
		Value:  t.Value,
		Reason: "model change",
	})
}

// ApprovalList returns the daily approval list, sorted by key.
func (m *MaxOpt) ApprovalList() []ModelApproval {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := append([]ModelApproval(nil), m.pending...)
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}
