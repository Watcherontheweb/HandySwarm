package swarmboard

import (
	"strings"
	"testing"
	"time"
)

func boolPtr(v bool) *bool { return &v }

func TestPlanApproveEvidenceOnlyAndVerifierSignOff(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	now := time.Date(2026, 12, 18, 17, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return now })

	sess, err := st.CreatePlan(PlanRequest{
		Goal:        "Audit parser edge cases",
		Mode:        ModeEvidenceOnly,
		TokenBudget: 5000,
		RoundBudget: 10,
	})
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	if sess.Status != StatusPendingApproval {
		t.Fatalf("expected pending_approval, got %s", sess.Status)
	}

	if _, _, err := st.Post(sess.ID, PostRequest{AuthorID: "worker-1", Kind: KindPlan, Claim: "Starting"}); err == nil {
		t.Fatal("expected post before approval to fail")
	}

	active, tokens, err := st.ApproveSession(sess.ID)
	if err != nil {
		t.Fatalf("ApproveSession: %v", err)
	}
	if active.Status != StatusActive || len(tokens) != 3 {
		t.Fatalf("expected active with 3 tokens, got %s (%d tokens)", active.Status, len(tokens))
	}

	var workerTok, verifierTok string
	for _, tok := range tokens {
		if tok.Role == RoleWorker {
			workerTok = tok.Token
		}
		if tok.Role == RoleVerifier {
			verifierTok = tok.Token
		}
	}
	if _, _, err := st.VerifyAgentToken(workerTok, sess.ID, ScopeBoardVerify); err == nil {
		t.Fatal("worker token must not have board:verify scope")
	}
	if agentID, role, err := st.VerifyAgentToken(verifierTok, sess.ID, ScopeBoardVerify); err != nil || role != RoleVerifier || agentID == "" {
		t.Fatalf("verifier token verify failed: agent=%q role=%q err=%v", agentID, role, err)
	}

	if _, _, err := st.Post(sess.ID, PostRequest{
		AuthorID: "worker-1",
		Kind:     KindEvidence,
		Claim:    "I agree, +1 looks good to me",
	}); err == nil || !strings.Contains(err.Error(), "opinion_or_vote_rejected") {
		t.Fatalf("expected opinion_or_vote_rejected, got %v", err)
	}

	if _, _, err := st.Post(sess.ID, PostRequest{
		AuthorID: "worker-1",
		Kind:     KindRevision,
		Claim:    "Switching to alternative output format",
		Method:   "re-read prompt",
	}); err == nil || !strings.Contains(err.Error(), "cited_error_required") {
		t.Fatalf("expected cited_error_required, got %v", err)
	}

	post, _, err := st.Post(sess.ID, PostRequest{
		AuthorID:    "worker-1",
		Kind:        KindEvidence,
		Claim:       "Empty input returns EOF instead of panic",
		Method:      "go test ./parser -run TestEmpty",
		CheckStatus: CheckVerified,
		Artifact: &EvidenceArtifact{
			Kind:    "test_output",
			Summary: "PASS TestEmpty (0.01s)",
			Ref:     "parser_test.go:42",
			Passed:  boolPtr(true),
		},
		Mentions:   []string{"@verifier-1"},
		TokensUsed: 420,
	})
	if err != nil || post.Seq != 1 {
		t.Fatalf("valid Post failed: post=%+v err=%v", post, err)
	}

	read1, err := st.ReadUnread(sess.ID, "verifier-1")
	if err != nil || !read1.ShouldWake || !read1.Mentioned || len(read1.Posts) != 1 || read1.NewCursor != 1 {
		t.Fatalf("unexpected first ReadUnread: %+v err=%v", read1, err)
	}
	read2, err := st.ReadUnread(sess.ID, "verifier-1")
	if err != nil || read2.ShouldWake || len(read2.Posts) != 0 {
		t.Fatalf("second ReadUnread should be zero-token idle: %+v err=%v", read2, err)
	}

	if _, err := st.CompleteSession(sess.ID); err == nil || !strings.Contains(err.Error(), "verifier_signoff_required") {
		t.Fatalf("expected verifier_signoff_required, got %v", err)
	}

	if _, err := st.SignOff(sess.ID, SignOffRequest{
		VerifierID: "worker-1",
		Approved:   true,
		Summary:    "self check",
		Artifact:   &EvidenceArtifact{Kind: "test_output", Summary: "ok"},
	}); err == nil {
		t.Fatal("expected worker sign-off to fail")
	}

	if _, err := st.SignOff(sess.ID, SignOffRequest{
		VerifierID: "verifier-1",
		Approved:   true,
		Summary:    "Independently re-ran parser tests in sandbox",
		Artifact:   &EvidenceArtifact{Kind: "sandbox_run", Summary: "go test ./parser: PASS", Passed: boolPtr(true)},
	}); err != nil {
		t.Fatalf("SignOff failed: %v", err)
	}
	done, err := st.CompleteSession(sess.ID)
	if err != nil || done.Status != StatusCompleted {
		t.Fatalf("CompleteSession failed: sess=%+v err=%v", done, err)
	}

	st2, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	reloaded, ok := st2.GetSession(sess.ID)
	if !ok || reloaded.Status != StatusCompleted || !reloaded.SignOff.Approved {
		t.Fatalf("reloaded session mismatch: ok=%v sess=%+v", ok, reloaded)
	}
}

func TestAutoStopGuardIdleAndBudget(t *testing.T) {
	st, _ := OpenStore("")
	now := time.Date(2026, 12, 18, 17, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return now })

	sess, _ := st.CreatePlan(PlanRequest{Goal: "Idle test", IdleTimeoutSec: 60, TokenBudget: 1000})
	_, _, _ = st.ApproveSession(sess.ID)

	now = now.Add(35 * time.Second)
	s1, _ := st.GetSession(sess.ID)
	if s1.Status != StatusActive || !s1.Members[0].Stalled {
		t.Fatalf("expected active + stalled at 35s, got status=%s stalled=%v", s1.Status, s1.Members[0].Stalled)
	}

	now = now.Add(30 * time.Second)
	s2, _ := st.GetSession(sess.ID)
	if s2.Status != StatusStopped || s2.StopReason != "all_members_idle" {
		t.Fatalf("expected stopped/all_members_idle, got %s/%s", s2.Status, s2.StopReason)
	}
}

func TestStrictTeamRulesLoaders(t *testing.T) {
	if _, err := ParseTeamRulesJSON([]byte(`{"default_mode":"evidence_only","unknown_typo":true}`)); err == nil {
		t.Fatal("expected unknown JSON field to fail")
	}
	if _, err := ParseTeamRulesMarkdown("## plan_first\nShort plan\n## bogus_section\nNope"); err == nil {
		t.Fatal("expected unknown markdown section to fail")
	}
	cfg, err := ParseTeamRulesMarkdown("# Project Rules\n## plan_first\nKeep plans under 3 lines.\n## evidence_only\nCite local test output.")
	if err != nil {
		t.Fatalf("valid markdown failed: %v", err)
	}
	if cfg.Digest() == "" || cfg.Digest() == DefaultTeamRules().Digest() {
		t.Fatalf("expected distinct non-empty digest, got %q", cfg.Digest())
	}
}
