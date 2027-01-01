package swarmboard

import (
	"errors"
	"fmt"
	"strings"
)

// ValidationError is returned when a board post violates evidence-only or
// anti-sycophancy protocol rules.
type ValidationError struct {
	Code    string
	Message string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

var bandwagonPhrases = []string{
	"i agree",
	"agreed",
	"+1",
	"looks good",
	"lgtm",
	"sounds good",
	"sounds right",
	"makes sense",
	"everyone agrees",
	"we all agree",
	"consensus",
	"same here",
	"i concur",
	"me too",
	"i vote",
	"my vote",
	"vote for",
	"in my opinion",
	"i think we should",
	"i recommend",
	"let's go with",
	"seems confident",
}

func hasArtifact(a *EvidenceArtifact) bool {
	return a != nil && strings.TrimSpace(a.Kind) != "" && strings.TrimSpace(a.Summary) != ""
}

func hasMethodOrArtifact(req PostRequest) bool {
	return strings.TrimSpace(req.Method) != "" || hasArtifact(req.Artifact)
}

func containsBandwagonOrOpinion(claim string) (string, bool) {
	lower := strings.ToLower(strings.TrimSpace(claim))
	for _, phrase := range bandwagonPhrases {
		if strings.Contains(lower, phrase) {
			return phrase, true
		}
	}
	return "", false
}

// ValidatePost enforces evidence-only board rules and anti-sycophancy checks.
func ValidatePost(mode BoardMode, rules TeamRulesConfig, req PostRequest) error {
	if strings.TrimSpace(req.AuthorID) == "" {
		return &ValidationError{Code: "author_required", Message: "author_id is required"}
	}
	claim := strings.TrimSpace(req.Claim)
	if claim == "" {
		return &ValidationError{Code: "claim_required", Message: "post claim cannot be empty"}
	}
	switch req.Kind {
	case KindPlan, KindEvidence, KindChallenge, KindRevision, KindVerification:
	default:
		return &ValidationError{Code: "invalid_post_kind", Message: fmt.Sprintf("unsupported post kind %q", req.Kind)}
	}

	status := req.CheckStatus
	if status == "" {
		status = CheckNotChecked
	}
	switch status {
	case CheckVerified, CheckIndependent, CheckNotChecked, CheckFailed:
	default:
		return &ValidationError{Code: "invalid_check_status", Message: fmt.Sprintf("unsupported check_status %q", status)}
	}

	// Anti-sycophancy: never allow bare bandwagon/opinion/vote posts without verification backing.
	if phrase, hit := containsBandwagonOrOpinion(claim); hit {
		if mode == ModeEvidenceOnly {
			return &ValidationError{
				Code:    "opinion_or_vote_rejected",
				Message: fmt.Sprintf("evidence-only board rejects opinion/vote phrasing (%q); post verifiable facts and check artifacts instead", phrase),
			}
		}
		if rules.RejectBandwagonVotes && !hasMethodOrArtifact(req) {
			return &ValidationError{
				Code:    "bandwagon_rejected",
				Message: fmt.Sprintf("bandwagon phrasing (%q) requires an independent check method or evidence artifact", phrase),
			}
		}
	}

	// Anti-sycophancy: claiming verified/independent_check requires an actual method or artifact.
	if rules.RequireIndependent && (status == CheckVerified || status == CheckIndependent) && !hasMethodOrArtifact(req) {
		return &ValidationError{
			Code:    "verification_method_required",
			Message: "marking a post verified or independent_check requires a check method or artifact; otherwise mark check_status as not_checked",
		}
	}

	// Anti-sycophancy: revising a prior position requires citing a specific named error.
	if rules.RequireErrorToRevise && req.Kind == KindRevision && strings.TrimSpace(req.CitedError) == "" {
		return &ValidationError{
			Code:    "cited_error_required",
			Message: "revision posts must cite a specific error (cited_error); never flip based on confidence tone",
		}
	}

	// Evidence-only mode: evidence and verification posts MUST carry structured backing.
	if mode == ModeEvidenceOnly {
		if req.Kind == KindEvidence || req.Kind == KindVerification {
			if !hasMethodOrArtifact(req) {
				return &ValidationError{
					Code:    "evidence_required",
					Message: "evidence_only mode requires a verification method or structured artifact (kind + summary)",
				}
			}
		}
		if req.Kind == KindChallenge && strings.TrimSpace(req.CitedError) == "" && !hasMethodOrArtifact(req) {
			return &ValidationError{
				Code:    "challenge_evidence_required",
				Message: "challenge posts in evidence_only mode must cite a specific error or provide a check method/artifact",
			}
		}
	}

	if req.TokensUsed < 0 {
		return errors.New("tokens_used cannot be negative")
	}
	return nil
}
