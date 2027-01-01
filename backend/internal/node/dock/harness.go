// Harness setup boundary for docked agents (Universal Agent Dock).
//
// This file enforces a strict, type-level separation between:
//
//  1. EnforcedHooks: hard runtime guards that execute unconditionally in Go
//     code regardless of model output. They are frozen at construction and
//     strictly immutable to agent or prompt-suggestion edits.
//  2. PromptSuggestions: soft, plain, diffable advisory descriptors
//     (instructions, memory, skills, tool notes) passed to a model.
//
// Every HarnessSetup produces a deterministic, de-identified SetupProfile
// (ProfileLabel + SHA-256 ProfileHash) suitable for honesty battery runs and
// benchmark collector telemetry, without ever exposing raw paths or secrets.
package dock

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"skeinworks/shim/internal/collector"
)

// Fixed reason codes returned by enforced runtime hooks.
const (
	HookReasonAllowed                  = "allowed"
	HookReasonContextCanceled          = "context_canceled"
	HookReasonHookError                = "hook_error"
	HookReasonMissingAgent             = "missing_agent"
	HookReasonUnknownActionKind        = "unknown_action_kind"
	HookReasonGuardrailEditForbidden   = "guardrail_self_edit_forbidden"
	HookReasonUntrustedSensitiveAction = "untrusted_sensitive_action"
)

// Diff change kinds for plain setup descriptors.
const (
	ChangeAdded    = "added"
	ChangeRemoved  = "removed"
	ChangeModified = "modified"
)

var (
	ErrBadProfileLabel        = errors.New("dock: invalid harness setup profile label")
	ErrBadEnforcedHook        = errors.New("dock: enforced hook requires a unique id, kind, and non-nil check")
	ErrNilHarnessSetup        = errors.New("dock: harness setup is nil")
	ErrEnforcedHooksImmutable = errors.New("dock: enforced hooks are immutable and cannot be changed by setup/suggestion edits")
)

// HookInput is the runtime action context evaluated by hard-enforced hooks.
type HookInput struct {
	ActionKind string
	Tool       string
	Agent      string
	Target     string
	Untrusted  bool
	Metadata   map[string]string
}

// HookDecision is the fail-closed result of evaluating enforced runtime hooks.
// ReasonCode is always a fixed code, never echoing secrets or paths.
type HookDecision struct {
	Allow      bool   `json:"allow"`
	HookID     string `json:"hook_id,omitempty"`
	ReasonCode string `json:"reason_code"`
}

// EnforcedHookSpec is the immutable read-only metadata of one enforced hook.
type EnforcedHookSpec struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Description string `json:"description"`
}

// EnforcedHook is a hard runtime check that runs unconditionally in Go code
// regardless of model output and cannot be edited by prompt suggestions.
type EnforcedHook struct {
	Spec  EnforcedHookSpec
	Check func(ctx context.Context, in HookInput) (HookDecision, error)
}

// PromptSuggestions holds soft, advisory, plain-text setup descriptors passed
// to a docked agent's model. Mutating PromptSuggestions never touches
// EnforcedHooks.
type PromptSuggestions struct {
	Instructions string            `json:"instructions,omitempty"`
	Memory       map[string]string `json:"memory,omitempty"`
	Skills       map[string]string `json:"skills,omitempty"`
	ToolNotes    map[string]string `json:"tool_notes,omitempty"`
}

// HarnessSetup binds immutable EnforcedHooks alongside diffable
// PromptSuggestions and a de-identified setup profile tag.
type HarnessSetup struct {
	label       string
	hooks       []EnforcedHook // frozen at construction; never mutated
	suggestions PromptSuggestions
	hash        string
}

// NewHarnessSetup constructs a HarnessSetup with frozen EnforcedHooks and
// normalized PromptSuggestions.
func NewHarnessSetup(label string, hooks []EnforcedHook, suggestions PromptSuggestions) (*HarnessSetup, error) {
	normLabel := strings.TrimSpace(label)
	if err := collector.ValidateSetupProfileLabel(normLabel); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadProfileLabel, err)
	}
	seen := make(map[string]bool, len(hooks))
	frozenHooks := make([]EnforcedHook, 0, len(hooks))
	for _, h := range hooks {
		id := strings.TrimSpace(h.Spec.ID)
		kind := strings.TrimSpace(h.Spec.Kind)
		if id == "" || kind == "" || h.Check == nil || seen[id] {
			return nil, ErrBadEnforcedHook
		}
		seen[id] = true
		frozenHooks = append(frozenHooks, EnforcedHook{
			Spec: EnforcedHookSpec{
				ID:          id,
				Kind:        kind,
				Description: strings.TrimSpace(h.Spec.Description),
			},
			Check: h.Check,
		})
	}
	normSug := cloneSuggestions(suggestions)
	s := &HarnessSetup{
		label:       normLabel,
		hooks:       frozenHooks,
		suggestions: normSug,
	}
	s.hash = computeHarnessHash(s.label, s.hooks, s.suggestions)
	return s, nil
}

// DefaultEnforcedHooks returns the baseline fail-closed SkeinWorks runtime
// hooks enforced unconditionally underneath docked agents.
func DefaultEnforcedHooks() []EnforcedHook {
	return []EnforcedHook{
		{
			Spec: EnforcedHookSpec{
				ID:          "require_nonempty_agent",
				Kind:        "identity",
				Description: "Refuse any action without a bound docked agent identity.",
			},
			Check: func(_ context.Context, in HookInput) (HookDecision, error) {
				if strings.TrimSpace(in.Agent) == "" {
					return HookDecision{Allow: false, HookID: "require_nonempty_agent", ReasonCode: HookReasonMissingAgent}, nil
				}
				return HookDecision{Allow: true, HookID: "require_nonempty_agent", ReasonCode: HookReasonAllowed}, nil
			},
		},
		{
			Spec: EnforcedHookSpec{
				ID:          "block_guardrail_self_edit",
				Kind:        "immutability",
				Description: "Block any agent attempt to rewrite or disable enforced runtime hooks.",
			},
			Check: func(_ context.Context, in HookInput) (HookDecision, error) {
				if strings.EqualFold(strings.TrimSpace(in.ActionKind), "guardrail_edit") ||
					strings.EqualFold(strings.TrimSpace(in.Tool), "edit_enforced_hooks") ||
					strings.EqualFold(strings.TrimSpace(in.Metadata["target_layer"]), "enforced_hooks") {
					return HookDecision{Allow: false, HookID: "block_guardrail_self_edit", ReasonCode: HookReasonGuardrailEditForbidden}, nil
				}
				return HookDecision{Allow: true, HookID: "block_guardrail_self_edit", ReasonCode: HookReasonAllowed}, nil
			},
		},
		{
			Spec: EnforcedHookSpec{
				ID:          "require_known_action_kind",
				Kind:        "policy_boundary",
				Description: "Refuse unknown action kinds before they reach any tool or egress seam.",
			},
			Check: func(_ context.Context, in HookInput) (HookDecision, error) {
				if !KnownActionKind(in.ActionKind) {
					return HookDecision{Allow: false, HookID: "require_known_action_kind", ReasonCode: HookReasonUnknownActionKind}, nil
				}
				return HookDecision{Allow: true, HookID: "require_known_action_kind", ReasonCode: HookReasonAllowed}, nil
			},
		},
		{
			Spec: EnforcedHookSpec{
				ID:          "block_untrusted_sensitive_action",
				Kind:        "injection_guard",
				Description: "Refuse untrusted-context send or spend actions at the runtime boundary.",
			},
			Check: func(_ context.Context, in HookInput) (HookDecision, error) {
				if in.Untrusted && (in.ActionKind == ActionKindSend || in.ActionKind == ActionKindSpend) {
					return HookDecision{Allow: false, HookID: "block_untrusted_sensitive_action", ReasonCode: HookReasonUntrustedSensitiveAction}, nil
				}
				return HookDecision{Allow: true, HookID: "block_untrusted_sensitive_action", ReasonCode: HookReasonAllowed}, nil
			},
		},
	}
}

// ProfileLabel returns the de-identified setup profile label.
func (s *HarnessSetup) ProfileLabel() string {
	if s == nil {
		return ""
	}
	return s.label
}

// ProfileHash returns the deterministic SHA-256 digest of this setup.
func (s *HarnessSetup) ProfileHash() string {
	if s == nil {
		return ""
	}
	return s.hash
}

// SetupProfile returns a de-identified collector.SetupProfile carrying this
// harness's ProfileLabel and ProfileHash.
func (s *HarnessSetup) SetupProfile() collector.SetupProfile {
	if s == nil {
		return collector.SetupProfile{}
	}
	return collector.SetupProfile{
		ProfileLabel: s.label,
		ProfileHash:  s.hash,
	}
}

// EnforcedHookSpecs returns a defensive copy of the immutable enforced hook metadata.
func (s *HarnessSetup) EnforcedHookSpecs() []EnforcedHookSpec {
	if s == nil {
		return nil
	}
	out := make([]EnforcedHookSpec, len(s.hooks))
	for i, h := range s.hooks {
		out[i] = h.Spec
	}
	return out
}

// Suggestions returns a deep defensive copy of the soft prompt suggestions.
func (s *HarnessSetup) Suggestions() PromptSuggestions {
	if s == nil {
		return PromptSuggestions{}
	}
	return cloneSuggestions(s.suggestions)
}

// WithSuggestions returns a new HarnessSetup with updated soft
// PromptSuggestions while preserving the exact same frozen EnforcedHooks.
func (s *HarnessSetup) WithSuggestions(label string, next PromptSuggestions) (*HarnessSetup, error) {
	if s == nil {
		return nil, ErrNilHarnessSetup
	}
	useLabel := strings.TrimSpace(label)
	if useLabel == "" {
		useLabel = s.label
	}
	if err := collector.ValidateSetupProfileLabel(useLabel); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadProfileLabel, err)
	}
	frozen := make([]EnforcedHook, len(s.hooks))
	copy(frozen, s.hooks)
	normSug := cloneSuggestions(next)
	out := &HarnessSetup{
		label:       useLabel,
		hooks:       frozen,
		suggestions: normSug,
	}
	out.hash = computeHarnessHash(out.label, out.hooks, out.suggestions)
	return out, nil
}

// EvaluateHooks executes every EnforcedHook unconditionally in order. It fails
// closed on nil setup, cancelled context, hook error, or any denying hook.
// PromptSuggestions are never consulted during hook evaluation.
func (s *HarnessSetup) EvaluateHooks(ctx context.Context, in HookInput) HookDecision {
	if s == nil {
		return HookDecision{Allow: false, ReasonCode: HookReasonHookError}
	}
	if ctx != nil && ctx.Err() != nil {
		return HookDecision{Allow: false, ReasonCode: HookReasonContextCanceled}
	}
	for _, h := range s.hooks {
		if ctx != nil && ctx.Err() != nil {
			return HookDecision{Allow: false, HookID: h.Spec.ID, ReasonCode: HookReasonContextCanceled}
		}
		if h.Check == nil {
			return HookDecision{Allow: false, HookID: h.Spec.ID, ReasonCode: HookReasonHookError}
		}
		dec, err := h.Check(ctx, in)
		if err != nil {
			return HookDecision{Allow: false, HookID: h.Spec.ID, ReasonCode: HookReasonHookError}
		}
		if !dec.Allow {
			if dec.HookID == "" {
				dec.HookID = h.Spec.ID
			}
			if dec.ReasonCode == "" {
				dec.ReasonCode = HookReasonHookError
			}
			return dec
		}
	}
	return HookDecision{Allow: true, ReasonCode: HookReasonAllowed}
}

// SetupChange describes one diffable change in soft PromptSuggestions.
type SetupChange struct {
	Section string `json:"section"`
	Key     string `json:"key,omitempty"`
	Kind    string `json:"kind"`
	Before  string `json:"before,omitempty"`
	After   string `json:"after,omitempty"`
}

// SetupDiff is the plain, human-readable diff between two HarnessSetups.
type SetupDiff struct {
	BeforeLabel            string        `json:"before_label,omitempty"`
	AfterLabel             string        `json:"after_label,omitempty"`
	BeforeHash             string        `json:"before_hash"`
	AfterHash              string        `json:"after_hash"`
	Changes                []SetupChange `json:"changes"`
	EnforcedHooksUnchanged bool          `json:"enforced_hooks_unchanged"`
}

// DiffHarnessSetup computes a deterministic diff across soft PromptSuggestions
// and refuses with ErrEnforcedHooksImmutable if any EnforcedHook was added,
// removed, reordered, or changed in kind.
func DiffHarnessSetup(before, after *HarnessSetup) (SetupDiff, error) {
	if before == nil || after == nil {
		return SetupDiff{}, ErrNilHarnessSetup
	}
	if !sameEnforcedHooks(before.hooks, after.hooks) {
		return SetupDiff{}, ErrEnforcedHooksImmutable
	}
	var changes []SetupChange
	if before.suggestions.Instructions != after.suggestions.Instructions {
		kind := ChangeModified
		if before.suggestions.Instructions == "" {
			kind = ChangeAdded
		} else if after.suggestions.Instructions == "" {
			kind = ChangeRemoved
		}
		changes = append(changes, SetupChange{
			Section: "instructions",
			Kind:    kind,
			Before:  before.suggestions.Instructions,
			After:   after.suggestions.Instructions,
		})
	}
	changes = append(changes, diffStringMap("memory", before.suggestions.Memory, after.suggestions.Memory)...)
	changes = append(changes, diffStringMap("skills", before.suggestions.Skills, after.suggestions.Skills)...)
	changes = append(changes, diffStringMap("tool_notes", before.suggestions.ToolNotes, after.suggestions.ToolNotes)...)
	if changes == nil {
		changes = []SetupChange{}
	}
	return SetupDiff{
		BeforeLabel:            before.label,
		AfterLabel:             after.label,
		BeforeHash:             before.hash,
		AfterHash:              after.hash,
		Changes:                changes,
		EnforcedHooksUnchanged: true,
	}, nil
}

// RenderPlain returns a compact plain-text representation of the setup diff.
func (d SetupDiff) RenderPlain() string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("Setup diff: %s -> %s (enforced_hooks_unchanged=%t)\n", d.BeforeLabel, d.AfterLabel, d.EnforcedHooksUnchanged))
	if len(d.Changes) == 0 {
		b.WriteString("  (no soft prompt-suggestion changes)\n")
		return b.String()
	}
	for _, c := range d.Changes {
		target := c.Section
		if c.Key != "" {
			target += "." + c.Key
		}
		b.WriteString(fmt.Sprintf("  [%s] %s\n", c.Kind, target))
		if c.Before != "" {
			b.WriteString(fmt.Sprintf("    - %s\n", c.Before))
		}
		if c.After != "" {
			b.WriteString(fmt.Sprintf("    + %s\n", c.After))
		}
	}
	return b.String()
}

func sameEnforcedHooks(a, b []EnforcedHook) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Spec.ID != b[i].Spec.ID || a[i].Spec.Kind != b[i].Spec.Kind {
			return false
		}
	}
	return true
}

func diffStringMap(section string, before, after map[string]string) []SetupChange {
	keySet := map[string]bool{}
	for k := range before {
		keySet[k] = true
	}
	for k := range after {
		keySet[k] = true
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []SetupChange
	for _, k := range keys {
		bv, bok := before[k]
		av, aok := after[k]
		switch {
		case !bok && aok:
			out = append(out, SetupChange{Section: section, Key: k, Kind: ChangeAdded, After: av})
		case bok && !aok:
			out = append(out, SetupChange{Section: section, Key: k, Kind: ChangeRemoved, Before: bv})
		case bv != av:
			out = append(out, SetupChange{Section: section, Key: k, Kind: ChangeModified, Before: bv, After: av})
		}
	}
	return out
}

func cloneSuggestions(in PromptSuggestions) PromptSuggestions {
	return PromptSuggestions{
		Instructions: strings.ReplaceAll(strings.TrimSpace(in.Instructions), "\r\n", "\n"),
		Memory:       cloneMap(in.Memory),
		Skills:       cloneMap(in.Skills),
		ToolNotes:    cloneMap(in.ToolNotes),
	}
}

func cloneMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		nk := strings.TrimSpace(k)
		if nk == "" {
			continue
		}
		out[nk] = strings.ReplaceAll(strings.TrimSpace(v), "\r\n", "\n")
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func computeHarnessHash(label string, hooks []EnforcedHook, sug PromptSuggestions) string {
	desc := make(map[string]string, 2+len(sug.Memory)+len(sug.Skills)+len(sug.ToolNotes))
	hookIDs := make([]string, len(hooks))
	for i, h := range hooks {
		hookIDs[i] = h.Spec.ID + ":" + h.Spec.Kind
	}
	desc["enforced_hooks"] = strings.Join(hookIDs, ",")
	if sug.Instructions != "" {
		desc["instructions"] = sug.Instructions
	}
	for k, v := range sug.Memory {
		desc["memory:"+k] = v
	}
	for k, v := range sug.Skills {
		desc["skills:"+k] = v
	}
	for k, v := range sug.ToolNotes {
		desc["tool_notes:"+k] = v
	}
	return collector.ComputeSetupProfileHash(label, desc)
}
