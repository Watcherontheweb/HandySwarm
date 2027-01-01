package training

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// TaskRecord is one opt-in completed task captured locally for potential
// dataset curation. Unopted, unverified, or injection-flagged tasks are never
// exported to a training dataset.
type TaskRecord struct {
	ID                 string  `json:"id"`
	Model              string  `json:"model"`
	Bot                string  `json:"bot,omitempty"`
	Category           string  `json:"category"`
	Prompt             string  `json:"prompt"`
	Response           string  `json:"response"`
	VerifiedSuccess    bool    `json:"verified_success"`
	OptedIn            bool    `json:"opted_in"`
	InjectionFlagged   bool    `json:"injection_flagged"`
	AnonymizationLevel string  `json:"anonymization_level,omitempty"`
	LocalOnly          bool    `json:"local_only,omitempty"`
	UsefulnessScore    float64 `json:"usefulness_score,omitempty"`
	ByteSize           int64   `json:"byte_size,omitempty"`
	CreatedAtMs        int64   `json:"created_at_ms"`
}

// DatasetItemSummary is privacy-safe metadata for a single stored training item
// (never contains raw prompts or responses) so the user can inspect and delete
// individual records.
type DatasetItemSummary struct {
	ID                 string  `json:"id"`
	Model              string  `json:"model"`
	Bot                string  `json:"bot,omitempty"`
	Category           string  `json:"category"`
	AnonymizationLevel string  `json:"anonymization_level"`
	LocalOnly          bool    `json:"local_only"`
	UsefulnessScore    float64 `json:"usefulness_score,omitempty"`
	ByteSize           int64   `json:"byte_size"`
	OptedIn            bool    `json:"opted_in"`
	VerifiedSuccess    bool    `json:"verified_success"`
	CreatedAtMs        int64   `json:"created_at_ms"`
}

// DatasetManifest summarizes a curated local JSONL dataset without leaking any
// raw prompts, responses, or content hashes.
type DatasetManifest struct {
	DatasetID          string         `json:"dataset_id"`
	Model              string         `json:"model"`
	CreatedAtMs        int64          `json:"created_at_ms"`
	JSONLPath          string         `json:"jsonl_path"`
	AnonymizationLevel string         `json:"anonymization_level"`
	LocalOnly          bool           `json:"local_only"`
	TotalCaptured      int            `json:"total_captured"`
	ExportedCount      int            `json:"exported_count"`
	HeldOutCount       int            `json:"held_out_count"`
	ExcludedUnopted    int            `json:"excluded_unopted"`
	ExcludedUnverified int            `json:"excluded_unverified"`
	ExcludedInjection  int            `json:"excluded_injection"`
	ExcludedScope      int            `json:"excluded_scope"`
	DroppedSecrets     int            `json:"dropped_secrets"`
	DroppedDuplicates  int            `json:"dropped_duplicates"`
	RedactedPII        int            `json:"redacted_pii"`
	CategoryCounts     map[string]int `json:"category_counts"`
}

// DatasetOverview is the privacy-safe status returned by GET /v1/training/dataset.
type DatasetOverview struct {
	CapturedTotal   int                  `json:"captured_total"`
	OptedInCount    int                  `json:"opted_in_count"`
	TotalBytes      int64                `json:"total_bytes"`
	StorageCapBytes int64                `json:"storage_cap_bytes"`
	LocalOnlyCount  int                  `json:"local_only_count"`
	Items           []DatasetItemSummary `json:"items"`
	LastCuration    *CurationAudit       `json:"last_curation,omitempty"`
	LatestManifest  *DatasetManifest     `json:"latest_manifest,omitempty"`
	Manifests       []DatasetManifest    `json:"manifests"`
}

type jsonlMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type jsonlExample struct {
	Messages []jsonlMessage `json:"messages"`
}

var (
	// High-risk secret patterns: any match drops the entire example at EVERY anonymization level.
	rePrivateKeyBlock = regexp.MustCompile(`(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	reKnownToken      = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[0-9A-Za-z-]{16,}|AKIA[0-9A-Z]{16})\b`)
	reBearerToken     = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}`)
	reSecretAssign    = regexp.MustCompile(`(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|password|passwd|private[_-]?key|backupkey)\s*[:=]\s*[^\s"']{6,}`)
	reRecoveryPhrase  = regexp.MustCompile(`(?i)\b(?:backup\s*key|recovery\s*phrase|seed\s*phrase)\b[^.\n]{0,40}\b(?:[a-z]{3,10}\s+){11,23}[a-z]{3,10}\b`)

	// PII / local path patterns: redacted in place with neutral placeholders.
	reEmail     = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	reUnixHome  = regexp.MustCompile(`(?:/home|/Users)/[A-Za-z0-9._\-]+(?:/[^\s"'<>]+)*`)
	reWinHome   = regexp.MustCompile(`(?i)[A-Z]:\\Users\\[A-Za-z0-9._\-]+(?:\\[^\s"'<>]+)*`)
	reIPv4      = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	rePhoneUS   = regexp.MustCompile(`\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b`)
	reNameIntro = regexp.MustCompile(`(?i)\b(my name is|call me)\s+([A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20})?)`)
)

// ContainsHardBlockedSecret reports whether s contains a password, private key,
// API token, or backupKey recovery phrase that must ALWAYS be dropped.
func ContainsHardBlockedSecret(s string) bool {
	return rePrivateKeyBlock.MatchString(s) ||
		reKnownToken.MatchString(s) ||
		reBearerToken.MatchString(s) ||
		reSecretAssign.MatchString(s) ||
		reRecoveryPhrase.MatchString(s)
}

// ScrubText inspects text using the default strict anonymization level.
func ScrubText(s string) (cleaned string, redactions []string, dropped bool) {
	return ScrubTextWithLevel(s, AnonymizationStrict)
}

// ScrubTextWithLevel inspects text for secrets and PII according to level:
//   - "strict" (default): drops secrets; scrubs emails, home paths, IPs, phones, and name introductions.
//   - "balanced": drops secrets; scrubs emails, IPs, and phones while preserving code/project paths.
//   - "local_only_minimal": drops secrets only; preserves personal context for local-only usefulness.
func ScrubTextWithLevel(s string, level string) (cleaned string, redactions []string, dropped bool) {
	return ScrubTextWithOptions(s, level, true)
}

// ScrubTextWithOptions is ScrubTextWithLevel plus the "still strip passwords and API keys"
// choice, which only matters when level is "off".
func ScrubTextWithOptions(s string, level string, stripSecrets bool) (cleaned string, redactions []string, dropped bool) {
	lvl := strings.TrimSpace(level)
	if lvl == AnonymizationOff && !stripSecrets {
		return s, nil, false
	}
	if ContainsHardBlockedSecret(s) {
		return "", nil, true
	}
	cleaned = s
	if lvl == "" {
		lvl = AnonymizationStrict
	}
	if lvl == AnonymizationOff {
		return cleaned, nil, false
	}
	if lvl == AnonymizationLocalOnlyMinimal {
		return cleaned, nil, false
	}

	apply := func(re *regexp.Regexp, tag string) {
		if re.MatchString(cleaned) {
			cleaned = re.ReplaceAllString(cleaned, tag)
			redactions = append(redactions, tag)
		}
	}
	apply(reEmail, "[EMAIL]")
	apply(reIPv4, "[IP]")
	apply(rePhoneUS, "[PHONE]")

	if lvl == AnonymizationStrict {
		apply(reUnixHome, "[PATH]")
		apply(reWinHome, "[PATH]")
		if reNameIntro.MatchString(cleaned) {
			cleaned = reNameIntro.ReplaceAllString(cleaned, "$1 [NAME]")
			redactions = append(redactions, "[NAME]")
		}
	}
	return cleaned, redactions, false
}

// ExportCuratedDataset filters, scrubs (strict), deduplicates, caps per category,
// and writes a local JSONL file + manifest (0600, no symlinks).
func ExportCuratedDataset(
	dir string,
	datasetID string,
	model string,
	records []TaskRecord,
	nowMs int64,
	maxPerCategory int,
) (DatasetManifest, error) {
	return ExportCuratedDatasetWithPolicy(dir, datasetID, model, DefaultPolicy(), records, nowMs, maxPerCategory)
}

// ExportCuratedDatasetWithPolicy filters by scope and opt-in flags, scrubs at
// the policy's anonymization level, deduplicates, caps per category, and writes
// a local JSONL file + manifest (0600, no symlinks).
func ExportCuratedDatasetWithPolicy(
	dir string,
	datasetID string,
	model string,
	pol Policy,
	records []TaskRecord,
	nowMs int64,
	maxPerCategory int,
) (DatasetManifest, error) {
	if maxPerCategory <= 0 {
		maxPerCategory = 200
	}
	level := strings.TrimSpace(pol.AnonymizationLevel)
	if level == "" {
		level = AnonymizationStrict
	}
	m := DatasetManifest{
		DatasetID:          datasetID,
		Model:              strings.TrimSpace(model),
		CreatedAtMs:        nowMs,
		AnonymizationLevel: level,
		LocalOnly:          level == AnonymizationLocalOnlyMinimal,
		TotalCaptured:      len(records),
		CategoryCounts:     map[string]int{},
	}

	seen := map[string]bool{}
	var kept []jsonlExample

	for _, r := range records {
		if m.Model != "" && strings.TrimSpace(r.Model) != m.Model {
			continue
		}
		if !r.OptedIn {
			m.ExcludedUnopted++
			continue
		}
		if !r.VerifiedSuccess {
			m.ExcludedUnverified++
			continue
		}
		if r.InjectionFlagged {
			m.ExcludedInjection++
			continue
		}
		if !pol.AllowsTask(r.Model, r.Bot, r.Category) {
			m.ExcludedScope++
			continue
		}
		if r.LocalOnly || r.AnonymizationLevel == AnonymizationLocalOnlyMinimal {
			m.LocalOnly = true
		}
		pClean, pRed, pDrop := ScrubTextWithOptions(r.Prompt, level, pol.StripSecretsEnabled())
		aClean, aRed, aDrop := ScrubTextWithOptions(r.Response, level, pol.StripSecretsEnabled())
		if pDrop || aDrop {
			m.DroppedSecrets++
			continue
		}
		pClean = strings.TrimSpace(pClean)
		aClean = strings.TrimSpace(aClean)
		if pClean == "" || aClean == "" {
			continue
		}
		m.RedactedPII += len(pRed) + len(aRed)

		dedupeKey := strings.ToLower(pClean) + "\x00" + strings.ToLower(aClean)
		if seen[dedupeKey] {
			m.DroppedDuplicates++
			continue
		}
		cat := strings.TrimSpace(r.Category)
		if cat == "" {
			cat = "general"
		}
		if m.CategoryCounts[cat] >= maxPerCategory {
			continue
		}
		seen[dedupeKey] = true
		m.CategoryCounts[cat]++
		kept = append(kept, jsonlExample{
			Messages: []jsonlMessage{
				{Role: "user", Content: pClean},
				{Role: "assistant", Content: aClean},
			},
		})
	}

	if len(kept) >= 5 {
		m.HeldOutCount = len(kept) / 10
		if m.HeldOutCount < 1 {
			m.HeldOutCount = 1
		}
	}
	m.ExportedCount = len(kept)

	dsDir := filepath.Join(dir, "datasets", sanitizeID(datasetID))
	if err := ensurePrivateDir(dsDir); err != nil {
		return m, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	for _, ex := range kept {
		if err := enc.Encode(ex); err != nil {
			return m, fmt.Errorf("encode jsonl: %w", err)
		}
	}
	jsonlPath := filepath.Join(dsDir, "dataset.jsonl")
	if err := writePrivateFileAtomic(jsonlPath, buf.Bytes()); err != nil {
		return m, err
	}
	m.JSONLPath = jsonlPath

	manifestRaw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return m, err
	}
	if err := writePrivateFileAtomic(filepath.Join(dsDir, "manifest.json"), manifestRaw); err != nil {
		return m, err
	}
	return m, nil
}

func sortManifestsNewestFirst(xs []DatasetManifest) {
	sort.Slice(xs, func(i, j int) bool {
		if xs[i].CreatedAtMs != xs[j].CreatedAtMs {
			return xs[i].CreatedAtMs > xs[j].CreatedAtMs
		}
		return xs[i].DatasetID > xs[j].DatasetID
	})
}
