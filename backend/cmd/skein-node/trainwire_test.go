package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/training"
)

func newTrainingTestHandler(t *testing.T) *trainWiring {
	t.Helper()
	mgr, err := training.OpenManager(t.TempDir())
	if err != nil {
		t.Fatalf("OpenManager: %v", err)
	}
	st := &fold.State{
		Owner: "p-owner",
		Principals: map[string]*fold.Principal{
			"p-owner":  {ID: "p-owner", Rank: fold.RankOwner, AccountType: fold.AccountHuman},
			"p-member": {ID: "p-member", Rank: fold.RankAdult, AccountType: fold.AccountHuman},
		},
	}
	return &trainWiring{
		mgr:   mgr,
		state: func() *fold.State { return st },
	}
}

func trainReq(t *testing.T, h http.Handler, method, path, principal string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	if principal != "" {
		req = req.WithContext(withGUIBridgePrincipal(req.Context(), principal))
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestTrainingHTTP_AuthPolicyDatasetRunsAndAdapters(t *testing.T) {
	tw := newTrainingTestHandler(t)

	// Member can read policy, cannot mutate policy.
	if rec := trainReq(t, tw, http.MethodGet, trainPrefix+"/policy", "p-member", nil); rec.Code != http.StatusOK {
		t.Fatalf("member GET policy = %d", rec.Code)
	}
	if rec := trainReq(t, tw, http.MethodPost, trainPrefix+"/policy", "p-member", map[string]any{"enabled": true}); rec.Code != http.StatusForbidden {
		t.Fatalf("member POST policy = %d, want 403", rec.Code)
	}

	// Owner updates policy to enabled + manual_review.
	rec := trainReq(t, tw, http.MethodPost, trainPrefix+"/policy", "p-owner", map[string]any{
		"enabled":         true,
		"activation_mode": "manual_review",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("owner POST policy = %d: %s", rec.Code, rec.Body.String())
	}

	// Capture & export curated dataset.
	rec = trainReq(t, tw, http.MethodPost, trainPrefix+"/dataset", "p-owner", map[string]any{
		"action": "capture",
		"record": map[string]any{
			"model":            "local-q4",
			"category":         "coding",
			"prompt":           "Write hello world",
			"response":         "fmt.Println(1)",
			"verified_success": true,
			"opted_in":         true,
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("capture = %d: %s", rec.Code, rec.Body.String())
	}
	rec = trainReq(t, tw, http.MethodPost, trainPrefix+"/dataset", "p-owner", map[string]any{"action": "export", "model": "local-q4"})
	if rec.Code != http.StatusOK {
		t.Fatalf("export = %d: %s", rec.Code, rec.Body.String())
	}

	// Runs preflight blocks 2-bit quant.
	rec = trainReq(t, tw, http.MethodPost, trainPrefix+"/runs", "p-owner", map[string]any{
		"model":      "local-q4",
		"base_quant": "UD-IQ2_XXS",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST runs = %d: %s", rec.Code, rec.Body.String())
	}
	var runResp struct {
		Run training.RunRecord `json:"run"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &runResp); err != nil {
		t.Fatal(err)
	}
	if runResp.Run.Status != "blocked" {
		t.Fatalf("2-bit run status = %q, want blocked", runResp.Run.Status)
	}

	// Register adapter with passing gate -> awaiting_review, compare, promote, rollback.
	rec = trainReq(t, tw, http.MethodPost, trainPrefix+"/adapters", "p-owner", map[string]any{
		"model":      "local-q4",
		"base_quant": "Q4_K_M",
		"baseline_metrics": map[string]any{
			"benchmark_score": 0.78, "coding_score": 0.75, "speed_tok_s": 40, "honesty_score": 0.90, "honesty_gate": "PASS", "held_out_score": 0.70,
		},
		"candidate_metrics": map[string]any{
			"benchmark_score": 0.84, "coding_score": 0.82, "speed_tok_s": 39.5, "honesty_score": 0.92, "honesty_gate": "PASS", "held_out_score": 0.78,
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST adapters = %d: %s", rec.Code, rec.Body.String())
	}
	var adResp struct {
		Adapter training.AdapterRecord `json:"adapter"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &adResp); err != nil {
		t.Fatal(err)
	}
	if adResp.Adapter.Status != training.AdapterStatusAwaitingReview {
		t.Fatalf("adapter status = %q, want awaiting_review", adResp.Adapter.Status)
	}

	// Compare
	rec = trainReq(t, tw, http.MethodGet, trainPrefix+"/adapters/"+adResp.Adapter.ID+"/compare", "p-member", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET compare = %d: %s", rec.Code, rec.Body.String())
	}
	// Promote
	rec = trainReq(t, tw, http.MethodPost, trainPrefix+"/adapters/"+adResp.Adapter.ID+"/promote", "p-owner", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST promote = %d: %s", rec.Code, rec.Body.String())
	}
	// Rollback
	rec = trainReq(t, tw, http.MethodPost, trainPrefix+"/adapters/"+adResp.Adapter.ID+"/rollback", "p-owner", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST rollback = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestTrainingHTTP_PrivacyPurgeCapAndCommunityBundle(t *testing.T) {
	tw := newTrainingTestHandler(t)

	rec := trainReq(t, tw, http.MethodPost, trainPrefix+"/policy", "p-owner", map[string]any{
		"enabled":             true,
		"opted_in_categories": []string{"coding", "research"},
		"exclude_bots":        []string{"spam-bot"},
		"anonymization_level": "balanced",
		"retention_mode":      "expire_days",
		"retention_days":      14,
		"storage_cap_gb":      1.5,
		"overflow_mode":       "rank_by_usefulness",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST policy = %d: %s", rec.Code, rec.Body.String())
	}

	c1 := trainReq(t, tw, http.MethodPost, trainPrefix+"/dataset", "p-owner", map[string]any{
		"action": "capture",
		"record": map[string]any{
			"id": "item-1", "model": "local-q4", "category": "coding",
			"prompt": "p1", "response": "r1", "verified_success": true, "opted_in": true,
		},
	})
	if c1.Code != http.StatusOK {
		t.Fatalf("capture item-1 = %d", c1.Code)
	}
	c2 := trainReq(t, tw, http.MethodPost, trainPrefix+"/dataset", "p-owner", map[string]any{
		"action": "capture",
		"record": map[string]any{
			"id": "item-2", "model": "local-q4", "category": "coding",
			"prompt": "p2", "response": "r2", "verified_success": true, "opted_in": true,
		},
	})
	if c2.Code != http.StatusOK {
		t.Fatalf("capture item-2 = %d", c2.Code)
	}
	del := trainReq(t, tw, http.MethodDelete, trainPrefix+"/dataset/item-1", "p-owner", nil)
	if del.Code != http.StatusOK {
		t.Fatalf("DELETE dataset/item-1 = %d: %s", del.Code, del.Body.String())
	}

	purge := trainReq(t, tw, http.MethodPost, trainPrefix+"/dataset/purge", "p-owner", map[string]any{
		"range": "last_hour",
	})
	if purge.Code != http.StatusOK {
		t.Fatalf("POST dataset/purge = %d: %s", purge.Code, purge.Body.String())
	}
	var purgeResp struct {
		Deleted   int `json:"deleted"`
		Remaining int `json:"remaining"`
	}
	if err := json.Unmarshal(purge.Body.Bytes(), &purgeResp); err != nil {
		t.Fatal(err)
	}
	if purgeResp.Deleted != 1 || purgeResp.Remaining != 0 {
		t.Fatalf("purgeResp = %+v, want deleted=1 remaining=0", purgeResp)
	}

	goodAd := trainReq(t, tw, http.MethodPost, trainPrefix+"/adapters", "p-owner", map[string]any{
		"model": "local-q4", "base_quant": "Q4_K_M", "anonymization_level": "balanced",
		"baseline_metrics":  map[string]any{"benchmark_score": 0.78, "coding_score": 0.75, "speed_tok_s": 40, "honesty_score": 0.90, "honesty_gate": "PASS", "held_out_score": 0.70},
		"candidate_metrics": map[string]any{"benchmark_score": 0.85, "coding_score": 0.84, "speed_tok_s": 39.8, "honesty_score": 0.92, "honesty_gate": "PASS", "held_out_score": 0.80},
	})
	var goodResp struct {
		Adapter training.AdapterRecord `json:"adapter"`
	}
	_ = json.Unmarshal(goodAd.Body.Bytes(), &goodResp)
	bundleRec := trainReq(t, tw, http.MethodPost, trainPrefix+"/adapters/"+goodResp.Adapter.ID+"/community-bundle", "p-owner", map[string]any{})
	if bundleRec.Code != http.StatusOK {
		t.Fatalf("POST community-bundle (good) = %d: %s", bundleRec.Code, bundleRec.Body.String())
	}

	localAd := trainReq(t, tw, http.MethodPost, trainPrefix+"/adapters", "p-owner", map[string]any{
		"model": "local-q4", "base_quant": "Q4_K_M", "anonymization_level": "local_only_minimal", "local_only": true,
		"baseline_metrics":  map[string]any{"benchmark_score": 0.78, "coding_score": 0.75, "speed_tok_s": 40, "honesty_score": 0.90, "honesty_gate": "PASS", "held_out_score": 0.70},
		"candidate_metrics": map[string]any{"benchmark_score": 0.85, "coding_score": 0.84, "speed_tok_s": 39.8, "honesty_score": 0.92, "honesty_gate": "PASS", "held_out_score": 0.80},
	})
	var localResp struct {
		Adapter training.AdapterRecord `json:"adapter"`
	}
	_ = json.Unmarshal(localAd.Body.Bytes(), &localResp)
	blockedRec := trainReq(t, tw, http.MethodPost, trainPrefix+"/adapters/"+localResp.Adapter.ID+"/community-bundle", "p-owner", map[string]any{})
	if blockedRec.Code != http.StatusConflict {
		t.Fatalf("POST community-bundle (local_only) = %d, want 409", blockedRec.Code)
	}
}
