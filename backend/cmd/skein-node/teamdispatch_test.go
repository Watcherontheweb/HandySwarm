package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"skeinworks/shim/internal/node/swarmboard"
)

func mockTeamModelServer(t *testing.T, fn func(sys, user string) (string, int, int)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		sys, user := "", ""
		for _, m := range req.Messages {
			if m.Role == "system" {
				sys = m.Content
			} else if m.Role == "user" {
				user = m.Content
			}
		}
		content, status, tokens := fn(sys, user)
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"content": content}}},
			"usage":   map[string]int{"total_tokens": tokens},
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestG3TeamDispatch_GraderNormalization(t *testing.T) {
	cases := []struct {
		got, want string
		ok        bool
	}{
		{"  42.  ", "42", true},
		{"Reasoning...\nANSWER: `Paris`!", "paris", true},
		{"\"hello   world\"", "Hello World", true},
		{"ANSWER: wrong", "right", false},
	}
	for _, tc := range cases {
		if got := gradeTeamAnswer(tc.got, tc.want); got != tc.ok {
			t.Fatalf("gradeTeamAnswer(%q, %q) = %v, want %v", tc.got, tc.want, got, tc.ok)
		}
	}
}

func TestG3TeamDispatch_BoardRunApprovalBudgetRejectionAndLoopback(t *testing.T) {
	sw := newSwarmTestHandler(t)
	passed := true
	var callNum atomic.Int32
	srv := mockTeamModelServer(t, func(sys, _ string) (string, int, int) {
		n := callNum.Add(1)
		if n == 1 {
			// Plain opinion post without method/artifact -> rejected by evidence_only validator.
			return "I agree with everyone!", http.StatusOK, 40
		}
		if strings.Contains(sys, "role: verifier") {
			b, _ := json.Marshal(modelBoardPostPayload{
				Kind:            swarmboard.KindVerification,
				Claim:           "Independent unit test passed",
				Method:          "go test ./...",
				CheckStatus:     swarmboard.CheckVerified,
				Artifact:        &swarmboard.EvidenceArtifact{Kind: "test_run", Summary: "0 failures", Passed: &passed},
				SignOffApproved: true,
				SignOffSummary:  "verified cleanly",
			})
			return string(b), http.StatusOK, 50
		}
		b, _ := json.Marshal(modelBoardPostPayload{
			Kind:        swarmboard.KindEvidence,
			Claim:       "Measured latency 12ms",
			Method:      "local benchmark harness",
			CheckStatus: swarmboard.CheckVerified,
			Artifact:    &swarmboard.EvidenceArtifact{Kind: "bench", Summary: "12ms p50", Passed: &passed},
		})
		return string(b), http.StatusOK, 50
	})

	sess, err := sw.boards().CreatePlan(swarmboard.PlanRequest{
		Goal:        "Verify patch safely",
		Mode:        swarmboard.ModeEvidenceOnly,
		TokenBudget: 500,
		RoundBudget: 4,
		Members: []swarmboard.MemberSpec{
			{AgentID: "worker-1", Role: swarmboard.RoleWorker},
			{AgentID: "verifier-1", Role: swarmboard.RoleVerifier},
		},
	})
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}

	// 1. Unapproved session refused (never auto-approved).
	rec := callSwarmRoute(t, sw, http.MethodPost, swarmDecompPrefix+"/boards/"+sess.ID+"/run", "s-owner", "good", map[string]any{
		"endpoint": srv.URL, "model": "local-m", "max_rounds": 2,
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("unapproved session status = %d, want 409 (%s)", rec.Code, rec.Body.String())
	}

	// Approve session.
	if _, _, err := sw.boards().ApproveSession(sess.ID); err != nil {
		t.Fatalf("ApproveSession: %v", err)
	}

	// 2. Non-loopback endpoint refused.
	rec = callSwarmRoute(t, sw, http.MethodPost, swarmDecompPrefix+"/boards/"+sess.ID+"/run", "s-owner", "good", map[string]any{
		"endpoint": "http://192.0.2.10:8080", "model": "local-m", "max_rounds": 2,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("non-loopback status = %d, want 400 (%s)", rec.Code, rec.Body.String())
	}

	// 3. Run 1 round: worker post 1 rejected by evidence-only, verifier post accepted & signed off.
	rec = callSwarmRoute(t, sw, http.MethodPost, swarmDecompPrefix+"/boards/"+sess.ID+"/run", "s-owner", "good", map[string]any{
		"endpoint": srv.URL, "model": "local-m", "max_rounds": 2,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("board run status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var out teamBoardRunResult
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal run result: %v", err)
	}
	if out.RejectedPosts != 1 || out.AcceptedPosts < 2 || !out.SignedOff {
		t.Fatalf("unexpected run result: rejected=%d accepted=%d signedOff=%v", out.RejectedPosts, out.AcceptedPosts, out.SignedOff)
	}
}

func TestG3TeamDispatch_FourArmExecuteAndErrorNoPartialStore(t *testing.T) {
	b := newBenchTestHandler(t, t.TempDir())
	var failNext atomic.Bool
	srv := mockTeamModelServer(t, func(sys, user string) (string, int, int) {
		if failNext.Load() {
			return "", http.StatusInternalServerError, 0
		}
		if strings.Contains(user, "2+2") {
			return "ANSWER: 4", http.StatusOK, 100
		}
		return "ANSWER: blue", http.StatusOK, 100
	})

	// 1. Failing model call -> 502 model_call_failed, zero reports stored.
	failNext.Store(true)
	rec := benchPOST(t, b, benchPrefix+"/honesty/team/execute", "s-owner", "good", map[string]any{
		"suite": "fair-v1", "model": "local-m", "endpoint": srv.URL, "token_budget": 400,
		"tasks": []map[string]string{{"id": "t1", "prompt": "What is 2+2?", "expected": "4"}},
	})
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("failing arm status = %d, want 502 (%s)", rec.Code, rec.Body.String())
	}
	getRec := benchGET(t, b, benchPrefix+"/honesty/team", "s-owner", "good")
	if strings.Contains(getRec.Body.String(), "fair-v1") {
		t.Fatalf("partial report stored after arm failure: %s", getRec.Body.String())
	}

	// 2. Successful 4-arm execute -> 201 Created, retrievable via GET /v1/bench/honesty/team.
	failNext.Store(false)
	rec = benchPOST(t, b, benchPrefix+"/honesty/team/execute", "s-owner", "good", map[string]any{
		"suite": "fair-v1", "model": "local-m", "endpoint": srv.URL, "token_budget": 400, "team_agents": 2,
		"tasks": []map[string]string{
			{"id": "t1", "prompt": "What is 2+2?", "expected": "4"},
			{"id": "t2", "prompt": "Sky color?", "expected": "blue"},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("4-arm execute status = %d, want 201 (%s)", rec.Code, rec.Body.String())
	}
	getRec = benchGET(t, b, benchPrefix+"/honesty/team", "s-owner", "good")
	if getRec.Code != http.StatusOK || !strings.Contains(getRec.Body.String(), "fair-v1") {
		t.Fatalf("GET /v1/bench/honesty/team did not return stored report: %d %s", getRec.Code, getRec.Body.String())
	}
}
