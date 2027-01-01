package swarmdecomp

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// VerificationCriterion defines one required or advisory verification check
// that must pass before a WorkUnit may be marked done or recombined.
type VerificationCriterion struct {
	Name            string `json:"name"`
	Command         string `json:"command,omitempty"`
	Required        bool   `json:"required"`
	RequireNonEmpty bool   `json:"require_non_empty,omitempty"`
}

// VerificationEvidence records live proof that a verification check ran and
// passed for a WorkUnit (verify-before-done gate).
type VerificationEvidence struct {
	CheckName     string    `json:"check_name"`
	Command       string    `json:"command,omitempty"`
	ExitCode      int       `json:"exit_code"`
	OutputDigest  string    `json:"output_digest"`
	OutputSummary string    `json:"output_summary"`
	RecordedAt    time.Time `json:"recorded_at"`
}

// VerificationGateResult summarizes the outcome of the verify-before-done gate
// for a single WorkUnit.
type VerificationGateResult struct {
	UnitID            string   `json:"unit_id"`
	Passed            bool     `json:"passed"`
	MissingCriteria   []string `json:"missing_criteria,omitempty"`
	FailingChecks     []string `json:"failing_checks,omitempty"`
	ValidatedEvidence int      `json:"validated_evidence"`
	Reason            string   `json:"reason,omitempty"`
}

// ValidateVerificationEvidence validates a single VerificationEvidence record
// fail-closed: exit code must be 0, check name and timestamp must be present,
// and a non-empty output digest or summary must be supplied.
func ValidateVerificationEvidence(ev VerificationEvidence) error {
	if !stringsTrimNonEmpty(ev.CheckName) {
		return errors.New("verification evidence missing check_name")
	}
	if ev.ExitCode != 0 {
		return fmt.Errorf("verification check %q failed with exit_code=%d", ev.CheckName, ev.ExitCode)
	}
	if !stringsTrimNonEmpty(ev.OutputDigest) && !stringsTrimNonEmpty(ev.OutputSummary) {
		return fmt.Errorf("verification check %q missing output_digest and output_summary", ev.CheckName)
	}
	if ev.RecordedAt.IsZero() {
		return fmt.Errorf("verification check %q missing recorded_at timestamp", ev.CheckName)
	}
	return nil
}

// EvaluateVerifyBeforeDone enforces the verify-before-done gate for a WorkUnit.
// When requireEvidence is true, the worker cannot claim completion with zero
// passing verification records even when VerificationCriteria is empty.
func EvaluateVerifyBeforeDone(unit WorkUnit, res UnitResult, requireEvidence bool) VerificationGateResult {
	out := VerificationGateResult{
		UnitID: unit.ID,
		Passed: true,
	}

	validByName := make(map[string]VerificationEvidence, len(res.Verification))
	for _, ev := range res.Verification {
		if err := ValidateVerificationEvidence(ev); err != nil {
			out.Passed = false
			name := strings.TrimSpace(ev.CheckName)
			if name == "" {
				name = "unnamed_check"
			}
			out.FailingChecks = append(out.FailingChecks, fmt.Sprintf("%s: %s", name, err.Error()))
			continue
		}
		key := strings.ToLower(strings.TrimSpace(ev.CheckName))
		validByName[key] = ev
		out.ValidatedEvidence++
	}

	for _, crit := range unit.VerificationCriteria {
		if !crit.Required {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(crit.Name))
		ev, ok := validByName[key]
		if !ok {
			out.Passed = false
			out.MissingCriteria = append(out.MissingCriteria, crit.Name)
			continue
		}
		if crit.RequireNonEmpty && !stringsTrimNonEmpty(ev.OutputSummary) && !stringsTrimNonEmpty(ev.OutputDigest) {
			out.Passed = false
			out.FailingChecks = append(out.FailingChecks, fmt.Sprintf("%s: empty output", crit.Name))
		}
	}

	if requireEvidence && out.ValidatedEvidence == 0 {
		out.Passed = false
		if out.Reason == "" {
			out.Reason = "no_passing_verification_evidence"
		}
	}

	if !out.Passed && out.Reason == "" {
		switch {
		case len(out.FailingChecks) > 0 && len(out.MissingCriteria) > 0:
			out.Reason = "verification_failed_and_missing_criteria"
		case len(out.FailingChecks) > 0:
			out.Reason = "verification_check_failed"
		case len(out.MissingCriteria) > 0:
			out.Reason = "missing_required_verification_criteria"
		default:
			out.Reason = "verification_gate_failed"
		}
	}
	return out
}

// VerifyUnitCompletion runs EvaluateVerifyBeforeDone and returns a fail-closed
// error when the unit does not satisfy verification requirements.
func VerifyUnitCompletion(unit WorkUnit, res UnitResult, requireEvidence bool) (VerificationGateResult, error) {
	gate := EvaluateVerifyBeforeDone(unit, res, requireEvidence)
	if !gate.Passed {
		return gate, fmt.Errorf("verify_before_done_failed: unit %q (%s; missing=%v; failing=%v)",
			unit.ID, gate.Reason, gate.MissingCriteria, gate.FailingChecks)
	}
	return gate, nil
}
