package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"skeinworks/shim/internal/node/swarmboard"
)

func TestBoardWire_PlanApproveScopedTokensAndVerifierGate(t *testing.T) {
	dir := t.TempDir()
	sw := newSwarmTestHandler(t)
	sw.boardDir = dir

	// Unauthenticated GET must fail.
	if rec := callSwarmGet(sw, "/v1/swarm/boards", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET = %d, want 401", rec.Code)
	}

	// Create a plan-then-approve team session.
	rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/boards/plan", "s-adult", "good", map[string]any{
		"goal":         "Verify config loader",
		"mode":         "evidence_only",
		"token_budget": 4000,
		"round_budget": 8,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("plan POST = %d %s", rec.Code, rec.Body.String())
	}
	sessMap := decodeMap(t, rec.Body.Bytes())["session"].(map[string]any)
	sessID := sessMap["id"].(string)
	if sessMap["status"] != string(swarmboard.StatusPendingApproval) {
		t.Fatalf("expected pending_approval, got %v", sessMap["status"])
	}

	// Non-admin cannot approve.
	if rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/boards/"+sessID+"/approve", "s-adult", "good", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Fatalf("adult approve = %d, want 403", rec.Code)
	}

	// Owner approves and receives one-time scoped agent tokens.
	rec = callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/boards/"+sessID+"/approve", "s-owner", "good", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("owner approve = %d %s", rec.Code, rec.Body.String())
	}
	approveBody := decodeMap(t, rec.Body.Bytes())
	toks := approveBody["agent_tokens"].([]any)
	var workerTok, verifierTok string
	for _, raw := range toks {
		m := raw.(map[string]any)
		if m["role"] == "worker" {
			workerTok = m["token"].(string)
		}
		if m["role"] == "verifier" {
			verifierTok = m["token"].(string)
		}
	}
	if workerTok == "" || verifierTok == "" {
		t.Fatalf("missing scoped tokens: worker=%q verifier=%q", workerTok, verifierTok)
	}

	// Worker uses its scoped board token to post evidence.
	postPayload, _ := json.Marshal(map[string]any{
		"kind":         "evidence",
		"claim":        "Config loader rejects unknown keys",
		"method":       "go test ./config",
		"check_status": "verified",
		"artifact":     map[string]any{"kind": "test_output", "summary": "PASS TestUnknownKey"},
		"mentions":     []string{"verifier-1"},
		"tokens_used":  250,
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/swarm/boards/"+sessID+"/post", bytes.NewReader(postPayload))
	req.Header.Set("Authorization", "Bearer "+workerTok)
	postRec := httptest.NewRecorder()
	sw.ServeHTTP(postRec, req)
	if postRec.Code != http.StatusCreated {
		t.Fatalf("scoped worker post = %d %s", postRec.Code, postRec.Body.String())
	}

	// Worker token must NOT be able to sign off (403).
	signPayload, _ := json.Marshal(map[string]any{"approved": true, "summary": "ok", "artifact": map[string]any{"kind": "sandbox_run", "summary": "PASS"}})
	req = httptest.NewRequest(http.MethodPost, "/v1/swarm/boards/"+sessID+"/signoff", bytes.NewReader(signPayload))
	req.Header.Set("Authorization", "Bearer "+workerTok)
	badSignRec := httptest.NewRecorder()
	sw.ServeHTTP(badSignRec, req)
	if badSignRec.Code != http.StatusForbidden {
		t.Fatalf("worker signoff = %d, want 403", badSignRec.Code)
	}

	// Verifier token reads unread posts and wakes on mention.
	req = httptest.NewRequest(http.MethodPost, "/v1/swarm/boards/"+sessID+"/read", nil)
	req.Header.Set("Authorization", "Bearer "+verifierTok)
	readRec := httptest.NewRecorder()
	sw.ServeHTTP(readRec, req)
	if readRec.Code != http.StatusOK {
		t.Fatalf("verifier read = %d %s", readRec.Code, readRec.Body.String())
	}
	readBody := decodeMap(t, readRec.Body.Bytes())
	if readBody["should_wake"] != true || readBody["mentioned"] != true {
		t.Fatalf("expected wake+mention, got %v", readBody)
	}

	// Verifier signs off with scoped token, then session completes.
	req = httptest.NewRequest(http.MethodPost, "/v1/swarm/boards/"+sessID+"/signoff", bytes.NewReader(signPayload))
	req.Header.Set("Authorization", "Bearer "+verifierTok)
	signRec := httptest.NewRecorder()
	sw.ServeHTTP(signRec, req)
	if signRec.Code != http.StatusOK {
		t.Fatalf("verifier signoff = %d %s", signRec.Code, signRec.Body.String())
	}
	compRec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/boards/"+sessID+"/complete", "s-owner", "good", map[string]any{})
	if compRec.Code != http.StatusOK {
		t.Fatalf("complete = %d %s", compRec.Code, compRec.Body.String())
	}

	// Strict rules validation route rejects unknown markdown sections.
	badRules := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/boards/rules/validate", "s-owner", "good", map[string]any{
		"format":  "markdown",
		"content": "## unknown_heading\nbad",
	})
	if badRules.Code != http.StatusBadRequest {
		t.Fatalf("unknown rules section = %d, want 400", badRules.Code)
	}

	// GUI bridge GET lists the completed session.
	listReq := httptest.NewRequest(http.MethodGet, "/v1/swarm/boards", nil)
	listReq = listReq.WithContext(withGUIBridgePrincipal(context.Background(), "owner-1"))
	listRec := httptest.NewRecorder()
	sw.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/swarm/boards = %d %s", listRec.Code, listRec.Body.String())
	}
}

func TestBenchWire_FairTeamBenchmarkRoutes(t *testing.T) {
	dir := t.TempDir()
	bw := newBenchTestHandler(t, dir)

	// Unauth GET must fail.
	if rec := benchGET(t, bw, "/v1/bench/honesty/team", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET = %d, want 401", rec.Code)
	}

	// Admin POST evaluates and persists a 4-arm Fair Team Benchmark.
	rec := benchPOST(t, bw, "/v1/bench/honesty/team", "s-owner", "good", map[string]any{
		"suite":      "verification-v1",
		"model":      "local-9b",
		"board_mode": "evidence_only",
		"team": map[string]any{
			"label": "team-4", "agents": 4, "score": 0.86, "total_tokens": 12000, "latency_ms": 31000, "tasks": 30,
		},
		"single_matched_budget": map[string]any{
			"label": "solo-12k", "agents": 1, "score": 0.74, "total_tokens": 11900, "latency_ms": 74000, "tasks": 30,
		},
		"independent_parallel": map[string]any{
			"label": "indep-4", "agents": 4, "score": 0.77, "total_tokens": 12000, "latency_ms": 30000, "tasks": 30,
		},
		"blind_board_control": map[string]any{
			"label": "blind-4", "agents": 4, "score": 0.76, "total_tokens": 12050, "latency_ms": 30500, "tasks": 30,
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/bench/honesty/team = %d %s", rec.Code, rec.Body.String())
	}
	rep := decodeMap(t, rec.Body.Bytes())["report"].(map[string]any)
	if rep["verdict"] != "team_justified" || rep["budget_matched"] != true {
		t.Fatalf("unexpected verdict: %v", rep)
	}

	// Reload from disk and verify GET returns latest report.
	bw2 := newBenchTestHandler(t, dir)
	getRec := benchGET(t, bw2, "/v1/bench/honesty/team", "s-owner", "good")
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/bench/honesty/team = %d %s", getRec.Code, getRec.Body.String())
	}
	body := decodeMap(t, getRec.Body.Bytes())
	latest, ok := body["latest"].(map[string]any)
	if !ok || latest["verdict"] != "team_justified" {
		t.Fatalf("reloaded latest mismatch: %v", body)
	}
}

func TestSwarmWiringBoardsConcurrentInit(t *testing.T) {
	s := &swarmWiring{boardDir: t.TempDir()}
	const workers = 16
	stores := make([]*swarmboard.Store, workers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			stores[idx] = s.boards()
		}(i)
	}
	close(start)
	wg.Wait()
	if stores[0] == nil {
		t.Fatal("boards() returned nil")
	}
	for i := 1; i < workers; i++ {
		if stores[i] != stores[0] {
			t.Fatalf("worker %d got distinct store instance (%p != %p)", i, stores[i], stores[0])
		}
	}
}
