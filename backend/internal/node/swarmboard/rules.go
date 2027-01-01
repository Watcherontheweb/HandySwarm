package swarmboard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// TeamRulesConfig holds strict per-project team protocol rules.
// Unknown fields or unknown markdown section headings fail fast so typos
// never silently fall back to permissive behavior.
type TeamRulesConfig struct {
	Version              string       `json:"version"`
	DefaultMode          BoardMode    `json:"default_mode"`
	RequireEarlyPlan     bool         `json:"require_early_plan"`
	RequireIndependent   bool         `json:"require_independent_check"`
	RequireErrorToRevise bool         `json:"require_error_to_revise"`
	RejectBandwagonVotes bool         `json:"reject_bandwagon_votes"`
	RequireVerifierGate  bool         `json:"require_verifier_gate"`
	Sections             RuleSections `json:"sections"`
}

// RuleSections holds named clean-room prompt guidance sections.
type RuleSections struct {
	PlanFirst      string `json:"plan_first"`
	EvidenceOnly   string `json:"evidence_only"`
	AntiSycophancy string `json:"anti_sycophancy"`
	Verification   string `json:"verification"`
	StopRules      string `json:"stop_rules"`
}

var allowedMarkdownSections = map[string]bool{
	"plan_first":      true,
	"evidence_only":   true,
	"anti_sycophancy": true,
	"verification":    true,
	"stop_rules":      true,
}

// DefaultTeamRules returns the clean-room default anti-sycophancy and
// evidence-only team rules.
func DefaultTeamRules() TeamRulesConfig {
	return TeamRulesConfig{
		Version:              "v1",
		DefaultMode:          ModeEvidenceOnly,
		RequireEarlyPlan:     true,
		RequireIndependent:   true,
		RequireErrorToRevise: true,
		RejectBandwagonVotes: true,
		RequireVerifierGate:  true,
		Sections: RuleSections{
			PlanFirst:      "Post a brief plan early stating what you will check or build before spending large token budgets.",
			EvidenceOnly:   "Post verifiable claims with a check method or local artifact. Do not post bare opinions, votes, or +1 agreements.",
			AntiSycophancy: "Verify a teammate claim using a different method before marking it verified, or mark it not_checked. Only revise a prior position when citing a specific named error, never because another reply sounds more confident.",
			Verification:   "A designated verifier distinct from the author must run an independent check and sign off before the session can close as completed.",
			StopRules:      "Stay idle at zero tokens until mentioned or new relevant evidence lands. Stop cleanly when all members are idle or the token/round budget is exhausted.",
		},
	}
}

// ParseTeamRulesJSON strictly decodes a JSON rules override, rejecting any
// unknown fields or trailing garbage.
func ParseTeamRulesJSON(raw []byte) (TeamRulesConfig, error) {
	cfg := DefaultTeamRules()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return TeamRulesConfig{}, fmt.Errorf("swarmboard: invalid team rules JSON: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return TeamRulesConfig{}, errors.New("swarmboard: trailing data after team rules JSON")
	}
	if err := cfg.Validate(); err != nil {
		return TeamRulesConfig{}, err
	}
	return cfg, nil
}

// ParseTeamRulesMarkdown parses a SWARM.md-style per-project rules file split
// into named "## <section>" headings. Unknown section headings fail fast.
func ParseTeamRulesMarkdown(md string) (TeamRulesConfig, error) {
	cfg := DefaultTeamRules()
	lines := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")
	current := ""
	buffers := map[string][]string{}
	for idx, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "## ") {
			sec := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(trimmed, "## ")))
			if !allowedMarkdownSections[sec] {
				return TeamRulesConfig{}, fmt.Errorf("swarmboard: unknown rules section %q on line %d", sec, idx+1)
			}
			current = sec
			continue
		}
		if current == "" {
			if trimmed == "" || strings.HasPrefix(trimmed, "# ") {
				continue
			}
			return TeamRulesConfig{}, fmt.Errorf("swarmboard: content outside named section on line %d", idx+1)
		}
		buffers[current] = append(buffers[current], line)
	}
	if s := strings.TrimSpace(strings.Join(buffers["plan_first"], "\n")); s != "" {
		cfg.Sections.PlanFirst = s
	}
	if s := strings.TrimSpace(strings.Join(buffers["evidence_only"], "\n")); s != "" {
		cfg.Sections.EvidenceOnly = s
	}
	if s := strings.TrimSpace(strings.Join(buffers["anti_sycophancy"], "\n")); s != "" {
		cfg.Sections.AntiSycophancy = s
	}
	if s := strings.TrimSpace(strings.Join(buffers["verification"], "\n")); s != "" {
		cfg.Sections.Verification = s
	}
	if s := strings.TrimSpace(strings.Join(buffers["stop_rules"], "\n")); s != "" {
		cfg.Sections.StopRules = s
	}
	if err := cfg.Validate(); err != nil {
		return TeamRulesConfig{}, err
	}
	return cfg, nil
}

// Validate verifies required fields and enum values on TeamRulesConfig.
func (c TeamRulesConfig) Validate() error {
	if c.DefaultMode != ModeEvidenceOnly && c.DefaultMode != ModeStructured {
		return fmt.Errorf("swarmboard: unsupported default_mode %q", c.DefaultMode)
	}
	if strings.TrimSpace(c.Sections.PlanFirst) == "" ||
		strings.TrimSpace(c.Sections.EvidenceOnly) == "" ||
		strings.TrimSpace(c.Sections.AntiSycophancy) == "" ||
		strings.TrimSpace(c.Sections.Verification) == "" ||
		strings.TrimSpace(c.Sections.StopRules) == "" {
		return errors.New("swarmboard: all five team rule sections must be non-empty")
	}
	return nil
}

// Digest returns a deterministic local SHA-256 hash of the active rules.
// This digest is for local run provenance only and is never transmitted off-node.
func (c TeamRulesConfig) Digest() string {
	raw, _ := json.Marshal(c)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
