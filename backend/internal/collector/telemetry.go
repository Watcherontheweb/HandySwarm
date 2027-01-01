package collector

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
)

// Rich optional telemetry (strictly de-identified). Every field below is
// optional so legacy Gate 10 batches keep validating exactly as before.

const (
	// MaxLabelLen bounds every telemetry label (model, quant, card, backend...).
	MaxLabelLen = 64
	// MaxFlagLen bounds one extra_flags token.
	MaxFlagLen = 48
	// MaxExtraFlags bounds the extra_flags list of one setup profile.
	MaxExtraFlags = 16
	// MaxScoreDims bounds the number of score dimensions on one row.
	MaxScoreDims = 32
	// MaxCardCount bounds card_count.
	MaxCardCount = 64
	// MaxMemoryGB bounds rounded VRAM/RAM totals.
	MaxMemoryGB = 8192
	// MaxSetupInt bounds integer setup parameters.
	MaxSetupInt = 1 << 24
)

var (
	// ErrBadTelemetry refuses a rich telemetry field that fails its label,
	// range or shape rule.
	ErrBadTelemetry = errors.New("collector: a telemetry field is invalid")
)

var (
	labelRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+:-]*$`)
	scoreKeyRe = regexp.MustCompile(`^[a-z0-9_]{2,40}$`)
	flagRe     = regexp.MustCompile(`^[-A-Za-z0-9_][A-Za-z0-9._+=:-]*$`)
	hashRe     = regexp.MustCompile(`^(sha256:)?[0-9a-f]{64}$`)
)

// richRowKeys are the optional telemetry keys a row may carry.
var richRowKeys = map[string]bool{
	"model_id": true, "quant": true,
	"card_model": true, "card_count": true, "vram_total_gb": true, "ram_tier_gb": true,
	"cpu_arch": true, "os_family": true,
	"backend": true, "backend_version": true,
	"setup": true, "scores": true,
	"decode_tok_s": true, "prefill_tok_s": true, "ttft_ms": true,
	"vram_used_mib": true, "ram_used_mib": true,
	"quality_score": true, "honesty_score": true,
	"harness_version": true, "item_set_hash": true, "score_trust": true,
}

// setupKeys are the only keys allowed inside a row's nested setup object.
var setupKeys = map[string]bool{
	"context_len": true, "kv_quant": true, "flash_attn": true,
	"mtp_draft_tokens": true, "gpu_layers": true, "batch_size": true,
	"ubatch_size": true, "spec_type": true, "moe_cache_mib": true,
	"threads_tier": true, "np_slots": true, "extra_flags": true,
	"profile_label": true, "profile_hash": true,
}

// coreMetricNames are the fixed hardware/speed metrics besides value.
var coreMetricNames = []string{
	"decode_tok_s", "prefill_tok_s", "ttft_ms", "vram_used_mib", "ram_used_mib",
}

var allowedCPUArch = map[string]bool{"x86_64": true, "arm64": true}
var allowedOSFamily = map[string]bool{"linux": true, "windows": true, "macos": true}
var allowedScoreTrust = map[string]bool{"self_reported": true, "attested": true}

const (
	ScoreTrustSelfReported = "self_reported"
	ScoreTrustAttested     = "attested"
)

// HonestyProvenanceStatus classifies a community honesty row as "attested" only
// when it binds suite_version, harness_version, and item_set_hash (and is not
// explicitly tagged self_reported); otherwise it is treated as "self_reported".
func HonestyProvenanceStatus(r Row) string {
	if r.ScoreTrust == ScoreTrustSelfReported {
		return ScoreTrustSelfReported
	}
	if strings.TrimSpace(r.SuiteVersion) != "" && strings.TrimSpace(r.HarnessVersion) != "" && strings.TrimSpace(r.ItemSetHash) != "" {
		return ScoreTrustAttested
	}
	return ScoreTrustSelfReported
}

// SetupProfile is a strictly allowlisted, non-identifying set of runtime
// tuning parameters. It never carries paths, hosts or secrets.
type SetupProfile struct {
	ContextLen     *int     `json:"context_len,omitempty"`
	KVQuant        string   `json:"kv_quant,omitempty"`
	FlashAttn      *bool    `json:"flash_attn,omitempty"`
	MTPDraftTokens *int     `json:"mtp_draft_tokens,omitempty"`
	GPULayers      *int     `json:"gpu_layers,omitempty"`
	BatchSize      *int     `json:"batch_size,omitempty"`
	UBatchSize     *int     `json:"ubatch_size,omitempty"`
	SpecType       string   `json:"spec_type,omitempty"`
	MoECacheMiB    *int     `json:"moe_cache_mib,omitempty"`
	ThreadsTier    string   `json:"threads_tier,omitempty"`
	NPSlots        *int     `json:"np_slots,omitempty"`
	ExtraFlags     []string `json:"extra_flags,omitempty"`
	ProfileLabel   string   `json:"profile_label,omitempty"`
	// ProfileHash is a LOCAL-ONLY digest of normalized setup descriptors, which
	// may include prompt, instruction, or skill text. It is never serialized:
	// prompt/skill text must not leave the node, not even hashed. It may be
	// used in memory for local comparisons only.
	ProfileHash string `json:"-"`
}

func isForbiddenName(k string) bool { return contains(forbiddenFields, strings.ToLower(k)) }

// checkLabel validates an optional label: empty is allowed (absent), otherwise
// a short token of safe characters that cannot be a path, URL or address.
func checkLabel(field, v string) error {
	if v == "" {
		return nil
	}
	if len(v) > MaxLabelLen || !labelRe.MatchString(v) || strings.Contains(v, "..") {
		return fmt.Errorf("%w: %s", ErrBadTelemetry, field)
	}
	return nil
}

func checkRangeInt(field string, v, lo, hi int) error {
	if v < lo || v > hi {
		return fmt.Errorf("%w: %s out of range", ErrBadTelemetry, field)
	}
	return nil
}

func checkOptInt(field string, v *int) error {
	if v == nil {
		return nil
	}
	return checkRangeInt(field, *v, 0, MaxSetupInt)
}

// ValidateSetupProfile applies every setup rule.
func ValidateSetupProfile(p *SetupProfile) error {
	if p == nil {
		return nil
	}
	for _, c := range []struct {
		f string
		v *int
	}{
		{"context_len", p.ContextLen}, {"mtp_draft_tokens", p.MTPDraftTokens},
		{"gpu_layers", p.GPULayers}, {"batch_size", p.BatchSize},
		{"ubatch_size", p.UBatchSize}, {"moe_cache_mib", p.MoECacheMiB},
		{"np_slots", p.NPSlots},
	} {
		if err := checkOptInt(c.f, c.v); err != nil {
			return err
		}
	}
	for _, c := range []struct{ f, v string }{
		{"kv_quant", p.KVQuant}, {"spec_type", p.SpecType}, {"threads_tier", p.ThreadsTier}, {"profile_label", p.ProfileLabel},
	} {
		if err := checkLabel(c.f, c.v); err != nil {
			return err
		}
	}
	if err := ValidateSetupProfileHash(p.ProfileHash); err != nil {
		return err
	}
	if len(p.ExtraFlags) > MaxExtraFlags {
		return fmt.Errorf("%w: too many extra_flags", ErrBadTelemetry)
	}
	for _, f := range p.ExtraFlags {
		if f == "" || len(f) > MaxFlagLen || !flagRe.MatchString(f) || strings.Contains(f, "..") {
			return fmt.Errorf("%w: extra_flags entry", ErrBadTelemetry)
		}
	}
	return nil
}

// ValidateSetupProfileLabel validates an optional de-identified setup profile
// label (short safe token; never a filesystem path, URL, or secret).
func ValidateSetupProfileLabel(label string) error {
	return checkLabel("profile_label", label)
}

// ValidateSetupProfileHash validates an optional deterministic SHA-256 digest
// of normalized setup descriptors ("sha256:<64hex>" or "<64hex>").
func ValidateSetupProfileHash(hash string) error {
	if hash == "" {
		return nil
	}
	if !hashRe.MatchString(hash) {
		return fmt.Errorf("%w: profile_hash", ErrBadTelemetry)
	}
	return nil
}

// ComputeSetupProfileHash returns a deterministic "sha256:<64hex>" digest over
// a normalized setup profile label and sorted logical descriptor entries
// (e.g. instructions, memory, skills, tool_notes, enforced_hooks). Callers
// must pass logical descriptor names and contents, never raw host paths or
// secrets.
func ComputeSetupProfileHash(label string, descriptors map[string]string) string {
	h := sha256.New()
	h.Write([]byte("skein-harness-profile-v1|"))
	normLabel := strings.TrimSpace(label)
	h.Write([]byte(normLabel))
	h.Write([]byte{'\n'})
	keys := make([]string, 0, len(descriptors))
	for k := range descriptors {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		nk := strings.TrimSpace(k)
		nv := strings.ReplaceAll(strings.TrimSpace(descriptors[k]), "\r\n", "\n")
		h.Write([]byte(nk))
		h.Write([]byte{'='})
		h.Write([]byte(nv))
		h.Write([]byte{'\x00'})
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// SetupIsEmpty reports whether a setup carries no parameter at all.
func SetupIsEmpty(p *SetupProfile) bool {
	if p == nil {
		return true
	}
	raw, err := CanonicalJSON(p)
	return err != nil || string(raw) == "{}"
}

func checkMetric(field string, v *float64) error {
	if v == nil {
		return nil
	}
	if math.IsNaN(*v) || math.IsInf(*v, 0) || *v < 0 {
		return fmt.Errorf("%w: %s", ErrBadTelemetry, field)
	}
	return nil
}

// ValidateScoreKey checks one scores-map dimension name.
func ValidateScoreKey(k string) error {
	if !scoreKeyRe.MatchString(k) || isForbiddenName(k) {
		return fmt.Errorf("%w: score dimension name", ErrBadTelemetry)
	}
	return nil
}

// RowScores returns the row's score dimensions with the optional
// quality_score / honesty_score aliases folded into "quality" / "honesty".
// An explicit scores entry wins over its alias.
func RowScores(r Row) map[string]float64 {
	out := make(map[string]float64, len(r.Scores)+2)
	if r.QualityScore != nil {
		out["quality"] = *r.QualityScore
	}
	if r.HonestyScore != nil {
		out["honesty"] = *r.HonestyScore
	}
	for k, v := range r.Scores {
		out[k] = v
	}
	return out
}

// validateRichRow applies every rich telemetry rule to one row.
func validateRichRow(r Row) error {
	for _, c := range []struct{ f, v string }{
		{"model_id", r.ModelID}, {"quant", r.Quant}, {"card_model", r.CardModel},
		{"backend", r.Backend}, {"backend_version", r.BackendVersion},
		{"harness_version", r.HarnessVersion}, {"item_set_hash", r.ItemSetHash},
	} {
		if err := checkLabel(c.f, c.v); err != nil {
			return err
		}
	}
	if err := checkRangeInt("card_count", r.CardCount, 0, MaxCardCount); err != nil {
		return err
	}
	if err := checkRangeInt("vram_total_gb", r.VRAMTotalGB, 0, MaxMemoryGB); err != nil {
		return err
	}
	if err := checkRangeInt("ram_tier_gb", r.RAMTierGB, 0, MaxMemoryGB); err != nil {
		return err
	}
	if r.CPUArch != "" && !allowedCPUArch[r.CPUArch] {
		return fmt.Errorf("%w: cpu_arch", ErrBadTelemetry)
	}
	if r.OSFamily != "" && !allowedOSFamily[r.OSFamily] {
		return fmt.Errorf("%w: os_family", ErrBadTelemetry)
	}
	if r.ScoreTrust != "" && !allowedScoreTrust[r.ScoreTrust] {
		return fmt.Errorf("%w: score_trust", ErrBadTelemetry)
	}
	if err := ValidateSetupProfile(r.Setup); err != nil {
		return err
	}
	for _, c := range []struct {
		f string
		v *float64
	}{
		{"decode_tok_s", r.DecodeTokS}, {"prefill_tok_s", r.PrefillTokS}, {"ttft_ms", r.TTFTMs},
		{"vram_used_mib", r.VRAMUsedMiB}, {"ram_used_mib", r.RAMUsedMiB},
		{"quality_score", r.QualityScore}, {"honesty_score", r.HonestyScore},
	} {
		if err := checkMetric(c.f, c.v); err != nil {
			return err
		}
	}
	if len(r.Scores) > MaxScoreDims {
		return fmt.Errorf("%w: too many score dimensions", ErrBadTelemetry)
	}
	for k, v := range r.Scores {
		if err := ValidateScoreKey(k); err != nil {
			return err
		}
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("%w: score value", ErrBadTelemetry)
		}
	}
	return nil
}

// checkBatchKeys walks a batch document structurally. Forbidden names are
// refused at any depth. Unknown names are refused everywhere except inside a
// row's scores map, where dimension names are validated by ValidateScoreKey.
func checkBatchKeys(raw []byte) error {
	top, err := decodeObject(raw)
	if err != nil {
		return ErrBadJSON
	}
	for k, v := range top {
		if isForbiddenName(k) {
			return fmt.Errorf("%w: %q", ErrForbiddenField, k)
		}
		if !batchKeys[k] {
			return fmt.Errorf("%w: %q", ErrUnknownField, k)
		}
		if k != "rows" {
			if err := forbidDeep(v); err != nil {
				return err
			}
			continue
		}
		var rows []json.RawMessage
		if err := json.Unmarshal(v, &rows); err != nil {
			// Let the typed decoder report the shape error, but still scan.
			if err := forbidAndAllowDeep(v, nil); err != nil {
				return err
			}
			continue
		}
		for _, rr := range rows {
			if err := checkRowKeys(rr); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkRowKeys(raw json.RawMessage) error {
	row, err := decodeObject(raw)
	if err != nil {
		return forbidAndAllowDeep(raw, rowKeys)
	}
	for k, v := range row {
		if isForbiddenName(k) {
			return fmt.Errorf("%w: %q", ErrForbiddenField, k)
		}
		if !rowKeys[k] && !richRowKeys[k] {
			return fmt.Errorf("%w: %q", ErrUnknownField, k)
		}
		switch k {
		case "setup":
			if err := checkSetupKeys(v); err != nil {
				return err
			}
		case "scores":
			if err := checkScoresKeys(v); err != nil {
				return err
			}
		default:
			if err := forbidDeep(v); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkSetupKeys(raw json.RawMessage) error {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	obj, err := decodeObject(raw)
	if err != nil {
		return forbidAndAllowDeep(raw, setupKeys)
	}
	for k, v := range obj {
		if isForbiddenName(k) {
			return fmt.Errorf("%w: %q", ErrForbiddenField, k)
		}
		if !setupKeys[k] {
			return fmt.Errorf("%w: %q", ErrUnknownField, k)
		}
		if err := forbidDeep(v); err != nil {
			return err
		}
	}
	return nil
}

func checkScoresKeys(raw json.RawMessage) error {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	obj, err := decodeObject(raw)
	if err != nil {
		return forbidDeep(raw)
	}
	if len(obj) > MaxScoreDims {
		return fmt.Errorf("%w: too many score dimensions", ErrBadTelemetry)
	}
	for k, v := range obj {
		if isForbiddenName(k) {
			return fmt.Errorf("%w: %q", ErrForbiddenField, k)
		}
		if err := ValidateScoreKey(k); err != nil {
			return err
		}
		// Score values must be plain numbers; nested objects are refused.
		t := bytes.TrimSpace(v)
		if len(t) == 0 || t[0] == '{' || t[0] == '[' {
			return fmt.Errorf("%w: score value must be a number", ErrBadTelemetry)
		}
	}
	return nil
}

func decodeObject(raw []byte) (map[string]json.RawMessage, error) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || t[0] != '{' {
		return nil, ErrBadJSON
	}
	var m map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(t))
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, ErrBadJSON
	}
	return m, nil
}

// forbidDeep refuses any forbidden key anywhere inside v.
func forbidDeep(raw json.RawMessage) error {
	return walkKeys(raw, func(k string) error {
		if isForbiddenName(k) {
			return fmt.Errorf("%w: %q", ErrForbiddenField, k)
		}
		return nil
	})
}

// forbidAndAllowDeep refuses forbidden keys and, when allowed is non-nil,
// keys outside allowed.
func forbidAndAllowDeep(raw json.RawMessage, allowed map[string]bool) error {
	return walkKeys(raw, func(k string) error {
		if isForbiddenName(k) {
			return fmt.Errorf("%w: %q", ErrForbiddenField, k)
		}
		if allowed != nil && !allowed[k] && !batchKeys[k] && !richRowKeys[k] {
			return fmt.Errorf("%w: %q", ErrUnknownField, k)
		}
		return nil
	})
}

func walkKeys(raw json.RawMessage, fn func(string) error) error {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil // typed decoder reports malformed JSON
	}
	var walk func(any) error
	walk = func(x any) error {
		switch t := x.(type) {
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if err := fn(k); err != nil {
					return err
				}
				if err := walk(t[k]); err != nil {
					return err
				}
			}
		case []any:
			for _, e := range t {
				if err := walk(e); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(v)
}
