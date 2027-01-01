package swarmdecomp

import (
	"fmt"
	"strings"
)

// ReviewSeverity classifies issues discovered during the two-part pre-recombine
// review gate. Critical issues always block completion/recombination.
type ReviewSeverity string

const (
	SeverityCritical ReviewSeverity = "critical"
	SeverityMajor    ReviewSeverity = "major"
	SeverityMinor    ReviewSeverity = "minor"
)

// ReviewIssue records one structured finding from either the Spec Compliance or
// Quality & Verification review stage.
type ReviewIssue struct {
	Stage    string         `json:"stage"`
	Severity ReviewSeverity `json:"severity"`
	Code     string         `json:"code"`
	Message  string         `json:"message"`
}

// ReviewStageResult summarizes one stage of the two-part pre-recombine review.
type ReviewStageResult struct {
	Passed bool          `json:"passed"`
	Issues []ReviewIssue `json:"issues,omitempty"`
}

// PreRecombineReviewReport is the structured two-stage review outcome for one
// WorkUnit prior to recombination or closure.
type PreRecombineReviewReport struct {
	UnitID              string                 `json:"unit_id"`
	SpecCompliance      ReviewStageResult      `json:"spec_compliance"`
	QualityVerification ReviewStageResult      `json:"quality_verification"`
	VerificationGate    VerificationGateResult `json:"verification_gate"`
	Passed              bool                   `json:"passed"`
	BlockedByCritical   bool                   `json:"blocked_by_critical"`
	Issues              []ReviewIssue          `json:"issues,omitempty"`
}

// PlanReviewReport aggregates PreRecombineReviewReports across every unit in a
// DecompositionPlan.
type PlanReviewReport struct {
	JobID             string                     `json:"job_id"`
	Passed            bool                       `json:"passed"`
	BlockedByCritical bool                       `json:"blocked_by_critical"`
	UnitReports       []PreRecombineReviewReport `json:"unit_reports"`
}

// ReviewGateOptions configures the two-part pre-recombine review gate.
type ReviewGateOptions struct {
	// RequireVerificationEvidence enforces that every unit presents at least
	// one passing VerificationEvidence record (proposed default: true when
	// invoking the explicit review gate).
	RequireVerificationEvidence bool
	// RequiredOutputMarkers optionally lists substrings that must appear in the
	// unit output to satisfy spec compliance.
	RequiredOutputMarkers map[string][]string
	// FailOnMajor blocks recombination on major issues in addition to critical.
	FailOnMajor bool
}

// RunPreRecombineReview executes the two-part pre-recombine check for a single
// WorkUnit:
//  1. Spec Compliance (contract symbols, non-empty output, required markers)
//  2. Quality & Verification (truncation/error detectors + verify-before-done)
func RunPreRecombineReview(
	plan DecompositionPlan,
	unit WorkUnit,
	res UnitResult,
	opts ReviewGateOptions,
) PreRecombineReviewReport {
	rep := PreRecombineReviewReport{
		UnitID:              unit.ID,
		SpecCompliance:      ReviewStageResult{Passed: true},
		QualityVerification: ReviewStageResult{Passed: true},
		Passed:              true,
	}

	// Stage 1: Spec Compliance
	if !stringsTrimNonEmpty(res.Content) {
		addStageIssue(&rep.SpecCompliance, ReviewIssue{
			Stage:    "spec_compliance",
			Severity: SeverityCritical,
			Code:     "empty_unit_output",
			Message:  fmt.Sprintf("unit %q produced empty output", unit.ID),
		}, opts.FailOnMajor)
	}
	if symbols := extractContractSymbols(unit.SharedContract); len(symbols) > 0 && stringsTrimNonEmpty(res.Content) {
		missingSyms := 0
		for _, sym := range symbols {
			if !strings.Contains(res.Content, sym) {
				missingSyms++
			}
		}
		if missingSyms == len(symbols) && len(symbols) > 0 {
			addStageIssue(&rep.SpecCompliance, ReviewIssue{
				Stage:    "spec_compliance",
				Severity: SeverityMajor,
				Code:     "contract_symbols_unreferenced",
				Message:  fmt.Sprintf("unit %q output references none of the %d shared-contract symbols", unit.ID, len(symbols)),
			}, opts.FailOnMajor)
		}
	}
	if markers := opts.RequiredOutputMarkers[unit.ID]; len(markers) > 0 {
		for _, m := range markers {
			if !strings.Contains(res.Content, m) {
				addStageIssue(&rep.SpecCompliance, ReviewIssue{
					Stage:    "spec_compliance",
					Severity: SeverityCritical,
					Code:     "missing_required_output_marker",
					Message:  fmt.Sprintf("unit %q output missing required marker %q", unit.ID, m),
				}, opts.FailOnMajor)
			}
		}
	}

	// Stage 2: Quality & Verification
	if strings.EqualFold(strings.TrimSpace(res.FinishReason), "error") {
		addStageIssue(&rep.QualityVerification, ReviewIssue{
			Stage:    "quality_verification",
			Severity: SeverityCritical,
			Code:     "unit_execution_error",
			Message:  fmt.Sprintf("unit %q finished with error status", unit.ID),
		}, opts.FailOnMajor)
	}
	if truncReason := detectTruncation(res, plan.TaskClass); truncReason != "" {
		addStageIssue(&rep.QualityVerification, ReviewIssue{
			Stage:    "quality_verification",
			Severity: SeverityCritical,
			Code:     "output_truncated",
			Message:  fmt.Sprintf("unit %q output appears truncated (%s)", unit.ID, truncReason),
		}, opts.FailOnMajor)
	}

	gate := EvaluateVerifyBeforeDone(unit, res, opts.RequireVerificationEvidence)
	rep.VerificationGate = gate
	if !gate.Passed {
		addStageIssue(&rep.QualityVerification, ReviewIssue{
			Stage:    "quality_verification",
			Severity: SeverityCritical,
			Code:     "verify_before_done_failed",
			Message:  fmt.Sprintf("unit %q failed verify-before-done (%s; missing=%v; failing=%v)", unit.ID, gate.Reason, gate.MissingCriteria, gate.FailingChecks),
		}, opts.FailOnMajor)
	}

	rep.Issues = append(rep.Issues, rep.SpecCompliance.Issues...)
	rep.Issues = append(rep.Issues, rep.QualityVerification.Issues...)
	for _, iss := range rep.Issues {
		if iss.Severity == SeverityCritical {
			rep.BlockedByCritical = true
		}
	}
	rep.Passed = rep.SpecCompliance.Passed && rep.QualityVerification.Passed && !rep.BlockedByCritical
	return rep
}

func addStageIssue(stage *ReviewStageResult, iss ReviewIssue, failOnMajor bool) {
	stage.Issues = append(stage.Issues, iss)
	if iss.Severity == SeverityCritical || (failOnMajor && iss.Severity == SeverityMajor) {
		stage.Passed = false
	}
}

// RunPlanPreRecombineReview executes the two-part pre-recombine review across
// all units in plan, failing closed if any unit is missing or blocked.
func RunPlanPreRecombineReview(
	plan DecompositionPlan,
	results []UnitResult,
	opts ReviewGateOptions,
) (PlanReviewReport, error) {
	byID := make(map[string]UnitResult, len(results))
	for _, r := range results {
		byID[r.UnitID] = r
	}
	out := PlanReviewReport{
		JobID:       plan.JobID,
		Passed:      true,
		UnitReports: make([]PreRecombineReviewReport, 0, len(plan.Units)),
	}
	for _, u := range plan.Units {
		res, ok := byID[u.ID]
		if !ok {
			rep := PreRecombineReviewReport{
				UnitID: u.ID,
				SpecCompliance: ReviewStageResult{
					Passed: false,
					Issues: []ReviewIssue{{
						Stage:    "spec_compliance",
						Severity: SeverityCritical,
						Code:     "missing_unit_result",
						Message:  fmt.Sprintf("no result supplied for unit %q", u.ID),
					}},
				},
				QualityVerification: ReviewStageResult{Passed: false},
				Passed:              false,
				BlockedByCritical:   true,
			}
			rep.Issues = append(rep.Issues, rep.SpecCompliance.Issues...)
			out.UnitReports = append(out.UnitReports, rep)
			out.Passed = false
			out.BlockedByCritical = true
			continue
		}
		rep := RunPreRecombineReview(plan, u, res, opts)
		out.UnitReports = append(out.UnitReports, rep)
		if !rep.Passed {
			out.Passed = false
		}
		if rep.BlockedByCritical {
			out.BlockedByCritical = true
		}
	}
	if !out.Passed {
		return out, fmt.Errorf("pre_recombine_review_blocked: job %q failed two-part review", plan.JobID)
	}
	return out, nil
}
