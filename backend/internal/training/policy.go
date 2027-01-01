// Package training implements the local, opt-in SkeinWorks Training Suite:
// downtime-scheduled LoRA training policy, opt-in task dataset curation with
// user-defined anonymization and hard-blocked secret scrubbing, retention and
// storage-cap curation, external trainer preflight & process adapter (never
// bundling weights or AGPL code), and a versioned LoRA adapter registry with
// Benchmark Lab + Honesty Battery promotion gating, rollback, and community
// release bundle export.
package training

import (
	"errors"
	"math"
	"path/filepath"
	"strings"
	"time"
)

const (
	// ActivationModeManualReview is the default: passed adapters enter
	// awaiting_review and present a side-by-side Benchmark Lab + Honesty
	// comparison card with an Ask Advisor hook before the user activates them.
	ActivationModeManualReview = "manual_review"
	// ActivationModeAutoPromote is opt-in: adapters that beat or match baseline
	// on Benchmark Lab and pass the Honesty Battery with zero confirmed vetoes
	// activate automatically while retaining one-click rollback.
	ActivationModeAutoPromote = "auto_promote_on_pass"

	// Anonymization levels (hard-blocked secrets are ALWAYS dropped at every level).
	AnonymizationStrict           = "strict"
	AnonymizationBalanced         = "balanced"
	AnonymizationLocalOnlyMinimal = "local_only_minimal"
	// AnonymizationOff keeps the text as written. Passwords and API keys are
	// still stripped unless StripSecrets is explicitly turned off.
	AnonymizationOff = "off"

	// Post-training retention modes.
	RetentionPurgeAfterRun = "purge_after_run"
	RetentionExpireDays    = "expire_days"
	RetentionKeepLocal     = "keep_local"
	// RetentionUntilCap keeps data until the storage cap is reached, then applies OverflowMode.
	RetentionUntilCap = "until_cap"

	// When to train.
	TrainWhenIdle      = "idle"
	TrainWhenScheduled = "scheduled"
	TrainWhenBoth      = "both"

	// Storage cap overflow modes.
	OverflowDropOldest       = "drop_oldest"
	OverflowRankByUsefulness = "rank_by_usefulness"
)

// DowntimeWindow defines an allowed local-time hour range for background
// training runs. StartHour == EndHour means all hours are allowed when enabled.
type DowntimeWindow struct {
	StartHour   int   `json:"start_hour"`
	EndHour     int   `json:"end_hour"`
	StartMinute int   `json:"start_minute,omitempty"`
	EndMinute   int   `json:"end_minute,omitempty"`
	DaysOfWeek  []int `json:"days_of_week,omitempty"` // 0=Sun..6=Sat; empty means every day
}

// Policy holds all user-controlled Training Suite settings (off by default).
type Policy struct {
	Enabled             bool             `json:"enabled"`
	OptInNewTasksOnly   bool             `json:"opt_in_new_tasks_only"`
	ActivationMode      string           `json:"activation_mode"`
	DowntimeWindows     []DowntimeWindow `json:"downtime_windows"`
	IdleOnly            bool             `json:"idle_only"`
	MaxVRAMGB           int              `json:"max_vram_gb"`
	MaxRAMGB            int              `json:"max_ram_gb"`
	MaxRunDurationMin   int              `json:"max_run_duration_min"`
	ExternalTrainerPath string           `json:"external_trainer_path"`
	MinExamplesPerModel int              `json:"min_examples_per_model"`
	ExcludeModels       []string         `json:"exclude_models,omitempty"`
	PinModels           []string         `json:"pin_models,omitempty"`

	// User-defined data scope (empty opted_in_* = opt-in controlled by Enabled;
	// non-empty restricts capture/export to those categories/bots).
	OptedInCategories []string `json:"opted_in_categories,omitempty"`
	OptedInBots       []string `json:"opted_in_bots,omitempty"`
	ExcludeBots       []string `json:"exclude_bots,omitempty"`

	// User-defined anonymization level ("strict" | "balanced" | "local_only_minimal").
	AnonymizationLevel string `json:"anonymization_level"`
	// StripSecrets: when anonymization is Off, still drop passwords and API keys (default true).
	StripSecrets *bool `json:"strip_secrets,omitempty"`
	// TrainWhen: "idle" (automatic idle detection), "scheduled", or "both".
	TrainWhen string `json:"train_when,omitempty"`
	// StorageDir is the folder training data is kept in (empty = default).
	StorageDir string `json:"storage_dir,omitempty"`

	// Post-training retention ("purge_after_run" | "expire_days" | "keep_local").
	RetentionMode string `json:"retention_mode"`
	RetentionDays int    `json:"retention_days"`

	// Storage cap ("overflow" mode): 0 = unlimited, >0 = GB cap.
	StorageCapGB float64 `json:"storage_cap_gb"`
	OverflowMode string  `json:"overflow_mode"`
}

// PolicyPatch updates only the fields provided in an API request.
type PolicyPatch struct {
	Enabled             *bool             `json:"enabled,omitempty"`
	OptInNewTasksOnly   *bool             `json:"opt_in_new_tasks_only,omitempty"`
	ActivationMode      *string           `json:"activation_mode,omitempty"`
	DowntimeWindows     *[]DowntimeWindow `json:"downtime_windows,omitempty"`
	IdleOnly            *bool             `json:"idle_only,omitempty"`
	MaxVRAMGB           *int              `json:"max_vram_gb,omitempty"`
	MaxRAMGB            *int              `json:"max_ram_gb,omitempty"`
	MaxRunDurationMin   *int              `json:"max_run_duration_min,omitempty"`
	ExternalTrainerPath *string           `json:"external_trainer_path,omitempty"`
	MinExamplesPerModel *int              `json:"min_examples_per_model,omitempty"`
	ExcludeModels       *[]string         `json:"exclude_models,omitempty"`
	PinModels           *[]string         `json:"pin_models,omitempty"`
	OptedInCategories   *[]string         `json:"opted_in_categories,omitempty"`
	OptedInBots         *[]string         `json:"opted_in_bots,omitempty"`
	ExcludeBots         *[]string         `json:"exclude_bots,omitempty"`
	AnonymizationLevel  *string           `json:"anonymization_level,omitempty"`
	StripSecrets        *bool             `json:"strip_secrets,omitempty"`
	TrainWhen           *string           `json:"train_when,omitempty"`
	RetentionMode       *string           `json:"retention_mode,omitempty"`
	RetentionDays       *int              `json:"retention_days,omitempty"`
	StorageCapGB        *float64          `json:"storage_cap_gb,omitempty"`
	OverflowMode        *string           `json:"overflow_mode,omitempty"`
}

// DefaultPolicy returns the safe, off-by-default Training Suite policy.
func DefaultPolicy() Policy {
	return Policy{
		Enabled:           false,
		OptInNewTasksOnly: true,
		ActivationMode:    ActivationModeManualReview,
		DowntimeWindows: []DowntimeWindow{
			{StartHour: 1, EndHour: 5},
		},
		IdleOnly:            true,
		MaxVRAMGB:           8,
		MaxRAMGB:            32,
		MaxRunDurationMin:   60,
		ExternalTrainerPath: "",
		MinExamplesPerModel: 25,
		AnonymizationLevel:  AnonymizationStrict,
		RetentionMode:       RetentionKeepLocal,
		RetentionDays:       30,
		StorageCapGB:        2.0,
		OverflowMode:        OverflowRankByUsefulness,
	}
}

// NormalizeDefaults fills newly added policy fields when loading an older policy.json.
func (p *Policy) NormalizeDefaults() {
	if strings.TrimSpace(p.ActivationMode) == "" {
		p.ActivationMode = ActivationModeManualReview
	}
	if strings.TrimSpace(p.AnonymizationLevel) == "" {
		p.AnonymizationLevel = AnonymizationStrict
	}
	if strings.TrimSpace(p.RetentionMode) == "" {
		p.RetentionMode = RetentionKeepLocal
	}
	if p.RetentionDays <= 0 {
		p.RetentionDays = 30
	}
	if strings.TrimSpace(p.OverflowMode) == "" {
		p.OverflowMode = OverflowRankByUsefulness
	}
}

// Validate checks every policy field and fails closed on invalid inputs.
func (p Policy) Validate() error {
	switch p.ActivationMode {
	case ActivationModeManualReview, ActivationModeAutoPromote:
	default:
		return errors.New("bad_activation_mode")
	}
	switch p.AnonymizationLevel {
	case AnonymizationStrict, AnonymizationBalanced, AnonymizationLocalOnlyMinimal, AnonymizationOff:
	default:
		return errors.New("bad_anonymization_level")
	}
	switch p.RetentionMode {
	case RetentionPurgeAfterRun, RetentionExpireDays, RetentionKeepLocal, RetentionUntilCap:
	default:
		return errors.New("bad_retention_mode")
	}
	if p.RetentionDays < 1 || p.RetentionDays > 3650 {
		return errors.New("bad_retention_days")
	}
	if math.IsNaN(p.StorageCapGB) || math.IsInf(p.StorageCapGB, 0) || p.StorageCapGB < 0 || p.StorageCapGB > 10000 {
		return errors.New("bad_storage_cap_gb")
	}
	switch p.TrainWhen {
	case "", TrainWhenIdle, TrainWhenScheduled, TrainWhenBoth:
	default:
		return errors.New("bad_train_when")
	}
	switch p.OverflowMode {
	case OverflowDropOldest, OverflowRankByUsefulness:
	default:
		return errors.New("bad_overflow_mode")
	}
	if len(p.OptedInCategories) > 64 || len(p.OptedInBots) > 64 || len(p.ExcludeBots) > 64 {
		return errors.New("too_many_scope_entries")
	}
	if len(p.DowntimeWindows) > 14 {
		return errors.New("too_many_downtime_windows")
	}
	for _, w := range p.DowntimeWindows {
		if w.StartHour < 0 || w.StartHour > 23 || w.EndHour < 0 || w.EndHour > 23 {
			return errors.New("bad_downtime_window_hour")
		}
		if w.StartMinute < 0 || w.StartMinute > 59 || w.EndMinute < 0 || w.EndMinute > 59 {
			return errors.New("bad_downtime_window_minute")
		}
		for _, d := range w.DaysOfWeek {
			if d < 0 || d > 6 {
				return errors.New("bad_downtime_window_day")
			}
		}
	}
	if p.MaxVRAMGB < 1 || p.MaxVRAMGB > 512 {
		return errors.New("bad_max_vram_gb")
	}
	if p.MaxRAMGB < 4 || p.MaxRAMGB > 4096 {
		return errors.New("bad_max_ram_gb")
	}
	if p.MaxRunDurationMin < 5 || p.MaxRunDurationMin > 1440 {
		return errors.New("bad_max_run_duration_min")
	}
	if p.MinExamplesPerModel < 1 || p.MinExamplesPerModel > 100000 {
		return errors.New("bad_min_examples_per_model")
	}
	if tp := strings.TrimSpace(p.ExternalTrainerPath); tp != "" {
		if !filepath.IsAbs(tp) || strings.ContainsAny(tp, "\x00\n\r") {
			return errors.New("bad_external_trainer_path")
		}
	}
	return nil
}

// ApplyPatch returns a copy of p with the non-nil fields from patch applied.
func (p Policy) ApplyPatch(patch PolicyPatch) Policy {
	next := p
	if patch.Enabled != nil {
		next.Enabled = *patch.Enabled
	}
	if patch.OptInNewTasksOnly != nil {
		next.OptInNewTasksOnly = *patch.OptInNewTasksOnly
	}
	if patch.ActivationMode != nil {
		next.ActivationMode = strings.TrimSpace(*patch.ActivationMode)
	}
	if patch.DowntimeWindows != nil {
		next.DowntimeWindows = append([]DowntimeWindow(nil), (*patch.DowntimeWindows)...)
	}
	if patch.IdleOnly != nil {
		next.IdleOnly = *patch.IdleOnly
	}
	if patch.MaxVRAMGB != nil {
		next.MaxVRAMGB = *patch.MaxVRAMGB
	}
	if patch.MaxRAMGB != nil {
		next.MaxRAMGB = *patch.MaxRAMGB
	}
	if patch.MaxRunDurationMin != nil {
		next.MaxRunDurationMin = *patch.MaxRunDurationMin
	}
	if patch.ExternalTrainerPath != nil {
		next.ExternalTrainerPath = strings.TrimSpace(*patch.ExternalTrainerPath)
	}
	if patch.MinExamplesPerModel != nil {
		next.MinExamplesPerModel = *patch.MinExamplesPerModel
	}
	if patch.ExcludeModels != nil {
		next.ExcludeModels = cleanStringList(*patch.ExcludeModels)
	}
	if patch.PinModels != nil {
		next.PinModels = cleanStringList(*patch.PinModels)
	}
	if patch.OptedInCategories != nil {
		next.OptedInCategories = cleanLowerStringList(*patch.OptedInCategories)
	}
	if patch.OptedInBots != nil {
		next.OptedInBots = cleanStringList(*patch.OptedInBots)
	}
	if patch.ExcludeBots != nil {
		next.ExcludeBots = cleanStringList(*patch.ExcludeBots)
	}
	if patch.AnonymizationLevel != nil {
		next.AnonymizationLevel = strings.TrimSpace(*patch.AnonymizationLevel)
	}
	if patch.StripSecrets != nil {
		v := *patch.StripSecrets
		next.StripSecrets = &v
	}
	if patch.TrainWhen != nil {
		next.TrainWhen = strings.TrimSpace(*patch.TrainWhen)
	}
	if patch.RetentionMode != nil {
		next.RetentionMode = strings.TrimSpace(*patch.RetentionMode)
	}
	if patch.RetentionDays != nil {
		next.RetentionDays = *patch.RetentionDays
	}
	if patch.StorageCapGB != nil {
		next.StorageCapGB = *patch.StorageCapGB
	}
	if patch.OverflowMode != nil {
		next.OverflowMode = strings.TrimSpace(*patch.OverflowMode)
	}
	return next
}

// AllowsTask reports whether a task with the given model, bot, and category is
// within the user's configured data scope.
func (p Policy) AllowsTask(model, bot, category string) bool {
	m := strings.TrimSpace(model)
	b := strings.TrimSpace(bot)
	c := strings.ToLower(strings.TrimSpace(category))
	if c == "" {
		c = "general"
	}
	for _, ex := range p.ExcludeModels {
		if strings.EqualFold(ex, m) {
			return false
		}
	}
	if b != "" {
		for _, ex := range p.ExcludeBots {
			if strings.EqualFold(ex, b) {
				return false
			}
		}
	}
	if len(p.OptedInBots) > 0 {
		if b == "" {
			return false
		}
		matched := false
		for _, allow := range p.OptedInBots {
			if strings.EqualFold(allow, b) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(p.OptedInCategories) > 0 {
		matched := false
		for _, allow := range p.OptedInCategories {
			if strings.EqualFold(allow, c) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// IsInDowntimeWindow reports whether t falls inside any configured window.
func (p Policy) IsInDowntimeWindow(t time.Time) bool {
	if len(p.DowntimeWindows) == 0 {
		return false
	}
	h := t.Hour()
	wd := int(t.Weekday())
	for _, w := range p.DowntimeWindows {
		if len(w.DaysOfWeek) > 0 {
			dayMatch := false
			for _, d := range w.DaysOfWeek {
				if d == wd {
					dayMatch = true
					break
				}
			}
			if !dayMatch {
				continue
			}
		}
		start := w.StartHour*60 + w.StartMinute
		end := w.EndHour*60 + w.EndMinute
		cur := h*60 + t.Minute()
		if start == end {
			return true
		}
		if start < end {
			if cur >= start && cur < end {
				return true
			}
		} else { // overnight window, e.g. 22:30 to 05:15
			if cur >= start || cur < end {
				return true
			}
		}
	}
	return false
}

func cleanStringList(xs []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(xs))
	for _, s := range xs {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func cleanLowerStringList(xs []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(xs))
	for _, s := range xs {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// StripSecretsEnabled reports whether passwords and API keys are stripped.
// It is always true unless anonymization is Off and the user turned it off.
func (p Policy) StripSecretsEnabled() bool {
	if p.AnonymizationLevel != AnonymizationOff {
		return true
	}
	return p.StripSecrets == nil || *p.StripSecrets
}

// EffectiveTrainWhen returns the when-to-train mode, derived from the older
// idle_only flag when the newer field is unset.
func (p Policy) EffectiveTrainWhen() string {
	switch p.TrainWhen {
	case TrainWhenIdle, TrainWhenScheduled, TrainWhenBoth:
		return p.TrainWhen
	}
	if p.IdleOnly {
		return TrainWhenIdle
	}
	return TrainWhenScheduled
}

// ShouldTrainNow reports whether background training may start now.
func (p Policy) ShouldTrainNow(t time.Time, machineIdle bool) bool {
	if !p.Enabled {
		return false
	}
	switch p.EffectiveTrainWhen() {
	case TrainWhenScheduled:
		return p.IsInDowntimeWindow(t)
	case TrainWhenBoth:
		return machineIdle && p.IsInDowntimeWindow(t)
	default:
		return machineIdle
	}
}
