// Package approvalctx builds plain-language approval cards from fixed templates.
// Card text never trusts agent-influenced strings: they are escaped as plain
// text, truncated with a show-all marker, and bidirectional controls are
// flagged. Deny is always offered and needs no passkey. Nothing on a card is
// approved by a timer, an agent, a model or the server.
package approvalctx

import (
	"errors"
	"fmt"
	"strings"
)

// Fixed reason codes for escalation. A card may only carry these codes; an
// unknown code is refused so escalation reasons cannot be invented by an
// agent or a model.
const (
	ReasonScopeWidened    = "scope_widened"
	ReasonHardGate        = "hard_gate"
	ReasonUnknownTarget   = "unknown_target"
	ReasonTaintedContext  = "tainted_context"
	ReasonOutsideTask     = "outside_task"
	ReasonSensitiveChange = "sensitive_change"
)

// ReasonCodes lists the fixed escalation reason codes.
func ReasonCodes() []string {
	return []string{
		ReasonScopeWidened,
		ReasonHardGate,
		ReasonUnknownTarget,
		ReasonTaintedContext,
		ReasonOutsideTask,
		ReasonSensitiveChange,
	}
}

// KnownReasonCode reports whether code is one of the fixed codes.
func KnownReasonCode(code string) bool {
	for _, c := range ReasonCodes() {
		if c == code {
			return true
		}
	}
	return false
}

// Fixed card templates. The sentence on what will happen and whether it can
// be undone is chosen from these two; the rest of the card is rendered from
// the same fixed shapes.
const (
	cardTemplateUndoable      = "%s. This can be undone afterwards."
	cardTemplateNotUndoable   = "%s. This cannot be undone."
	cardTemplateScope         = "Scope: %s."
	cardTemplateAskedBy       = "Asked by: %s."
	cardTemplateReason        = "Reason: %s."
	cardTemplateVerdict       = "Verdict: %s. %s"
	cardTemplateModelReason   = "Model reason: %s"
	cardTemplateBidiNotice    = "Note: this card contained bidirectional text controls; they are flagged and shown as plain text."
	cardTemplateOption        = "Option: %s"
	cardTemplateDirection     = " (scope: this %s: %s)"
	cardTemplateSetupDiffHead = "Proposed setup diff:"
	cardTemplateSetupDiffLine = "  [%s] %s: %s -> %s"
	cardTemplateSetupEvidence = "Before/after evidence (%s): baseline=%.4f -> candidate=%.4f (delta=%+.4f)"
	cardTemplateSetupReason   = "Evidence rationale: %s"
)

// Limits for agent-influenced text.
const (
	MaxAgentTextLen     = 240
	ShowAllMarker       = " [show all]"
	BidiMarker          = "[bidi-control]"
	MaxSetupDiffEntries = 16
)

// Option identifiers.
const (
	OptionApprove   = "approve"
	OptionDeny      = "deny"
	OptionDirection = "approve_direction"
)

// Fixed option labels.
const (
	cardLabelApprove   = "Approve"
	cardLabelDeny      = "Deny"
	cardLabelDirection = "Approve this direction"
)

// Direction scope kinds shown by the approve-this-direction option.
const (
	DirectionScopeTask    = "task"
	DirectionScopeProject = "project"
)

// IsBidiControl reports whether r is a bidirectional text control character.
func IsBidiControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

// HasBidiControls reports whether s contains any bidirectional control.
func HasBidiControls(s string) bool {
	for _, r := range s {
		if IsBidiControl(r) {
			return true
		}
	}
	return false
}

// EscapePlainText renders s as plain text: markup characters are escaped and
// bidirectional controls are replaced with a visible marker so they cannot
// reorder the card.
func EscapePlainText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '&':
			b.WriteString("&amp;")
		case '"':
			b.WriteString("&quot;")
		case '\'':
			b.WriteString("&#39;")
		default:
			if IsBidiControl(r) {
				b.WriteString(BidiMarker)
				continue
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}

// TruncateAgentText truncates s to MaxAgentTextLen runes and reports whether
// it was truncated. The caller appends ShowAllMarker when truncated so the
// user can ask to see all of it.
func TruncateAgentText(s string) (string, bool) {
	runes := []rune(s)
	if len(runes) <= MaxAgentTextLen {
		return s, false
	}
	return string(runes[:MaxAgentTextLen]), true
}

// DirectionOptionScope is the scope choice shown by the approve-this-direction
// option.
type DirectionOptionScope struct {
	Kind string
	ID   string
}

// CardOption is one decision offered on the card. Deny is always offered and
// never needs a passkey; every lifting option needs a passkey.
type CardOption struct {
	ID           string
	Label        string
	Deny         bool
	NeedsPasskey bool
	HasDirection bool
	Direction    DirectionOptionScope
}

// SetupEditDiffEntry is one escaped, plain-text setup diff line shown on an
// approval card when an agent proposes a soft setup/skill/memory edit.
type SetupEditDiffEntry struct {
	Section string `json:"section"`
	Key     string `json:"key,omitempty"`
	Kind    string `json:"kind"`
	Before  string `json:"before,omitempty"`
	After   string `json:"after,omitempty"`
}

// SetupEditEvidence is optional before-and-after local test evidence attached
// to a setup-change approval card for human/council review. Evidence is
// informational only and never auto-approves a card.
type SetupEditEvidence struct {
	BaselineScore     float64 `json:"baseline_score"`
	CandidateScore    float64 `json:"candidate_score"`
	Delta             float64 `json:"delta"`
	VerificationState string  `json:"verification_state,omitempty"`
	Rationale         string  `json:"rationale,omitempty"`
	SetupProfileLabel string  `json:"setup_profile_label,omitempty"`
	SetupProfileHash  string  `json:"setup_profile_hash,omitempty"`
}

// Card is a built approval card.
type Card struct {
	ID            string
	What          string
	Scope         string
	RequestedBy   string
	ReasonCode    string
	ModelReason   string
	Verdict       string
	VerdictReason string
	BidiFlagged   bool
	Truncated     bool
	SetupDiff     []SetupEditDiffEntry
	SetupEvidence *SetupEditEvidence
	Options       []CardOption
}

// CardInput is the data a card is built from. ModelReason and JudgeReason are
// agent-influenced and are escaped, truncated and bidi-checked.
type CardInput struct {
	ID            string
	Action        string
	Undoable      bool
	Scope         string
	Agent         string
	ReasonCode    string
	ModelReason   string
	JudgeVerdict  string
	JudgeReason   string
	TaskID        string
	SetupDiff     []SetupEditDiffEntry
	SetupEvidence *SetupEditEvidence
}

// Refusals of BuildCard. Error strings are static and never echo input.
var (
	ErrEmptyAction       = errors.New("approvalctx: the card needs a plain statement of what will happen")
	ErrEmptyAgent        = errors.New("approvalctx: the card must name the agent that asked")
	ErrEmptyScope        = errors.New("approvalctx: the card must state the scope")
	ErrUnknownReasonCode = errors.New("approvalctx: the reason code is not one of the fixed codes")
)

// BuildCard renders a card from fixed templates. It refuses an empty action,
// an empty agent, an empty scope and any reason code outside the fixed set.
func BuildCard(in CardInput) (Card, error) {
	if strings.TrimSpace(in.Action) == "" {
		return Card{}, ErrEmptyAction
	}
	if strings.TrimSpace(in.Agent) == "" {
		return Card{}, ErrEmptyAgent
	}
	if strings.TrimSpace(in.Scope) == "" {
		return Card{}, ErrEmptyScope
	}
	if !KnownReasonCode(in.ReasonCode) {
		return Card{}, ErrUnknownReasonCode
	}

	card := Card{
		ID:          in.ID,
		Scope:       EscapePlainText(in.Scope),
		RequestedBy: EscapePlainText(in.Agent),
		ReasonCode:  in.ReasonCode,
		BidiFlagged: HasBidiControls(in.Action) || HasBidiControls(in.ModelReason) || HasBidiControls(in.JudgeReason),
	}

	action := EscapePlainText(in.Action)
	if in.Undoable {
		card.What = fmt.Sprintf(cardTemplateUndoable, action)
	} else {
		card.What = fmt.Sprintf(cardTemplateNotUndoable, action)
	}

	if strings.TrimSpace(in.ModelReason) != "" {
		text, truncated := TruncateAgentText(EscapePlainText(in.ModelReason))
		if truncated {
			text += ShowAllMarker
		}
		card.ModelReason = text
		card.Truncated = truncated
	}

	if strings.TrimSpace(in.JudgeVerdict) != "" {
		card.Verdict = EscapePlainText(in.JudgeVerdict)
		card.VerdictReason = EscapePlainText(in.JudgeReason)
	}

	if len(in.SetupDiff) > 0 {
		limit := len(in.SetupDiff)
		if limit > MaxSetupDiffEntries {
			limit = MaxSetupDiffEntries
			card.Truncated = true
		}
		card.SetupDiff = make([]SetupEditDiffEntry, 0, limit)
		for _, e := range in.SetupDiff[:limit] {
			if HasBidiControls(e.Section) || HasBidiControls(e.Key) || HasBidiControls(e.Kind) ||
				HasBidiControls(e.Before) || HasBidiControls(e.After) {
				card.BidiFlagged = true
			}
			bef, bt1 := TruncateAgentText(EscapePlainText(e.Before))
			if bt1 {
				bef += ShowAllMarker
				card.Truncated = true
			}
			aft, bt2 := TruncateAgentText(EscapePlainText(e.After))
			if bt2 {
				aft += ShowAllMarker
				card.Truncated = true
			}
			card.SetupDiff = append(card.SetupDiff, SetupEditDiffEntry{
				Section: EscapePlainText(e.Section),
				Key:     EscapePlainText(e.Key),
				Kind:    EscapePlainText(e.Kind),
				Before:  bef,
				After:   aft,
			})
		}
	}

	if in.SetupEvidence != nil {
		ev := *in.SetupEvidence
		if HasBidiControls(ev.Rationale) || HasBidiControls(ev.VerificationState) ||
			HasBidiControls(ev.SetupProfileLabel) || HasBidiControls(ev.SetupProfileHash) {
			card.BidiFlagged = true
		}
		rat, rt := TruncateAgentText(EscapePlainText(ev.Rationale))
		if rt {
			rat += ShowAllMarker
			card.Truncated = true
		}
		state := EscapePlainText(strings.TrimSpace(ev.VerificationState))
		if state == "" {
			state = "unproven"
		}
		card.SetupEvidence = &SetupEditEvidence{
			BaselineScore:     ev.BaselineScore,
			CandidateScore:    ev.CandidateScore,
			Delta:             ev.Delta,
			VerificationState: state,
			Rationale:         rat,
			SetupProfileLabel: EscapePlainText(ev.SetupProfileLabel),
			SetupProfileHash:  EscapePlainText(ev.SetupProfileHash),
		}
	}

	card.Options = []CardOption{
		{ID: OptionApprove, Label: cardLabelApprove, NeedsPasskey: true},
		{ID: OptionDeny, Label: cardLabelDeny, Deny: true},
	}
	if strings.TrimSpace(in.TaskID) != "" {
		card.Options = append(card.Options, CardOption{
			ID:           OptionDirection,
			Label:        cardLabelDirection,
			NeedsPasskey: true,
			HasDirection: true,
			Direction:    DirectionOptionScope{Kind: DirectionScopeTask, ID: in.TaskID},
		})
	}
	return card, nil
}

// Text renders the full card text for display.
func (c Card) Text() string {
	var b strings.Builder
	b.WriteString(c.What)
	b.WriteByte('\n')
	b.WriteString(fmt.Sprintf(cardTemplateScope, c.Scope))
	b.WriteByte('\n')
	b.WriteString(fmt.Sprintf(cardTemplateAskedBy, c.RequestedBy))
	b.WriteByte('\n')
	b.WriteString(fmt.Sprintf(cardTemplateReason, c.ReasonCode))
	b.WriteByte('\n')
	if c.ModelReason != "" {
		b.WriteString(fmt.Sprintf(cardTemplateModelReason, c.ModelReason))
		b.WriteByte('\n')
	}
	if c.Verdict != "" {
		b.WriteString(fmt.Sprintf(cardTemplateVerdict, c.Verdict, c.VerdictReason))
		b.WriteByte('\n')
	}
	if len(c.SetupDiff) > 0 {
		b.WriteString(cardTemplateSetupDiffHead)
		b.WriteByte('\n')
		for _, e := range c.SetupDiff {
			target := e.Section
			if e.Key != "" {
				target += "." + e.Key
			}
			b.WriteString(fmt.Sprintf(cardTemplateSetupDiffLine, e.Kind, target, e.Before, e.After))
			b.WriteByte('\n')
		}
	}
	if c.SetupEvidence != nil {
		b.WriteString(fmt.Sprintf(cardTemplateSetupEvidence,
			c.SetupEvidence.VerificationState,
			c.SetupEvidence.BaselineScore,
			c.SetupEvidence.CandidateScore,
			c.SetupEvidence.Delta))
		b.WriteByte('\n')
		if c.SetupEvidence.Rationale != "" {
			b.WriteString(fmt.Sprintf(cardTemplateSetupReason, c.SetupEvidence.Rationale))
			b.WriteByte('\n')
		}
	}
	if c.BidiFlagged {
		b.WriteString(cardTemplateBidiNotice)
		b.WriteByte('\n')
	}
	for _, o := range c.Options {
		b.WriteString(fmt.Sprintf(cardTemplateOption, o.Label))
		if o.Deny {
			b.WriteString(" (no passkey needed)")
		}
		if o.HasDirection {
			b.WriteString(fmt.Sprintf(cardTemplateDirection, o.Direction.Kind, o.Direction.ID))
		}
		b.WriteByte('\n')
	}
	return b.String()
}
