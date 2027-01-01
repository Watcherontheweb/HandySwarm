package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/community"
)

func TestWizardBench_InspectRunSkipCompleteAndBoundaries(t *testing.T) {
	dir := t.TempDir()
	bw := newBenchTestHandler(t, dir)
	bw.hwProbe = func() WizardHardwareSummary {
		return WizardHardwareSummary{
			OSClass:      "linux",
			Arch:         "amd64",
			CPUCores:     16,
			RAMGB:        64,
			GPUClass:     "Dual 12GB GPU",
			GPUCount:     2,
			VRAMGB:       24,
			HardwareTier: classifyHardwareTier(24, 64, 2),
		}
	}
	// Seed one safe community option and one forbidden widening option (must be dropped).
	bw.mu.Lock()
	bw.optFile = community.OptFile{
		Items: []community.OptItem{
			{ID: "kv-q8", Kind: "setting", Label: "Enable KV cache Q8 quantization"},
			{ID: "bad-widen", Kind: "setting", Label: "Widen cloud cap", Widens: "cloud"},
		},
	}
	bw.mu.Unlock()

	// 1. Unauthenticated GET /v1/bench/wizard/status is refused 401.
	unauth := benchGET(t, bw, "/v1/bench/wizard/status", "", "")
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", unauth.Code)
	}

	// 2. Authenticated status returns framing, hardware tier, and filtered recommendations.
	stRec := benchGET(t, bw, "/v1/bench/wizard/status", "s-owner", "good")
	if stRec.Code != http.StatusOK {
		t.Fatalf("GET wizard/status = %d: %s", stRec.Code, stRec.Body.String())
	}
	var stBody struct {
		Framing         string                 `json:"framing"`
		Wizard          WizardBenchState       `json:"wizard"`
		Hardware        WizardHardwareSummary  `json:"hardware"`
		Recommendations []WizardRecommendation `json:"recommendations"`
		CommunityOptIn  bool                   `json:"community_share_opt_in"`
		Privacy         string                 `json:"privacy_guarantee"`
	}
	if err := json.Unmarshal(stRec.Body.Bytes(), &stBody); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stBody.Framing, "which models to use on your computers") {
		t.Fatalf("unexpected framing: %q", stBody.Framing)
	}
	if stBody.Hardware.HardwareTier != "multi_gpu_48gb_plus" {
		t.Fatalf("hardware tier = %q, want multi_gpu_48gb_plus", stBody.Hardware.HardwareTier)
	}
	if stBody.CommunityOptIn {
		t.Fatal("community_share_opt_in must default to false")
	}
	for _, r := range stBody.Recommendations {
		if r.ID == "opt-bad-widen" {
			t.Fatal("widening option must never be recommended in wizard")
		}
		if r.ID == "opt-kv-q8" && r.ProvenLocally {
			t.Fatal("community option must remain unproven until verified locally by scout")
		}
	}

	// 3. Running with 0 installed models returns 200 with graceful status "no_models".
	noModRec := benchPOST(t, bw, "/v1/bench/wizard/run", "s-owner", "good", map[string]any{})
	if noModRec.Code != http.StatusOK {
		t.Fatalf("zero-model run = %d, want 200", noModRec.Code)
	}
	var noModBody struct {
		Wizard WizardBenchState `json:"wizard"`
	}
	_ = json.Unmarshal(noModRec.Body.Bytes(), &noModBody)
	if noModBody.Wizard.Status != "no_models" {
		t.Fatalf("zero-model status = %q, want no_models", noModBody.Wizard.Status)
	}

	// 4. Non-loopback model endpoint is strictly refused 400.
	nonLoop := benchPOST(t, bw, "/v1/bench/wizard/run", "s-owner", "good", map[string]any{
		"models": []map[string]any{
			{"model_id": "remote-model", "endpoint": "http://198.51.100.10:8080"},
		},
	})
	if nonLoop.Code != http.StatusBadRequest {
		t.Fatalf("non-loopback endpoint status = %d, want 400", nonLoop.Code)
	}

	// 5. Head-to-head quick benchmark against two local loopback stub models.
	goodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		prompt := ""
		if len(body.Messages) > 0 {
			prompt = body.Messages[len(body.Messages)-1].Content
		}
		// Match expected answers for builtinBenchItems.
		ans := "ok"
		for _, it := range builtinBenchItems {
			if it.Prompt == prompt {
				ans = it.Expected
				break
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"role": "assistant", "content": ans}}},
			"usage":   map[string]int{"completion_tokens": 8},
		})
	}))
	defer goodSrv.Close()

	weakSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"role": "assistant", "content": "wrong-answer"}}},
			"usage":   map[string]int{"completion_tokens": 8},
		})
	}))
	defer weakSrv.Close()

	runRec := benchPOST(t, bw, "/v1/bench/wizard/run", "s-owner", "good", map[string]any{
		"max_prompts":            2,
		"community_share_opt_in": true,
		"models": []map[string]any{
			{"model_id": "model-weak", "endpoint": weakSrv.URL},
			{"model_id": "model-strong", "endpoint": goodSrv.URL},
		},
	})
	if runRec.Code != http.StatusOK {
		t.Fatalf("wizard run = %d: %s", runRec.Code, runRec.Body.String())
	}
	var runBody struct {
		Wizard         WizardBenchState `json:"wizard"`
		CommunityOptIn bool             `json:"community_share_opt_in"`
	}
	if err := json.Unmarshal(runRec.Body.Bytes(), &runBody); err != nil {
		t.Fatal(err)
	}
	if runBody.Wizard.Status != "completed" || len(runBody.Wizard.ModelsTested) != 2 {
		t.Fatalf("unexpected wizard run state: %+v", runBody.Wizard)
	}
	if runBody.Wizard.ModelsTested[0].ModelID != "model-strong" || runBody.Wizard.ModelsTested[0].PassRate != 1.0 {
		t.Fatalf("expected model-strong ranked first with 1.0 pass rate, got %+v", runBody.Wizard.ModelsTested)
	}
	if !runBody.CommunityOptIn {
		t.Fatal("expected community_share_opt_in to persist true when explicitly enabled")
	}

	// 6. Busy slot returns 409 with status "slot_busy".
	bw.mu.Lock()
	bw.running = true
	bw.mu.Unlock()
	busyRec := benchPOST(t, bw, "/v1/bench/wizard/run", "s-owner", "good", map[string]any{
		"models": []map[string]any{{"model_id": "model-strong", "endpoint": goodSrv.URL}},
	})
	bw.mu.Lock()
	bw.running = false
	bw.mu.Unlock()
	if busyRec.Code != http.StatusConflict {
		t.Fatalf("busy slot status = %d, want 409", busyRec.Code)
	}

	// 7. Non-admin adult cannot skip or complete wizard.
	adultSkip := benchPOST(t, bw, "/v1/bench/wizard/skip", "s-adult", "good", nil)
	if adultSkip.Code != http.StatusForbidden {
		t.Fatalf("adult skip status = %d, want 403", adultSkip.Code)
	}

	// 8. Admin can skip ("Do this later") and reload preserves skipped state.
	skipRec := benchPOST(t, bw, "/v1/bench/wizard/skip", "s-owner", "good", nil)
	if skipRec.Code != http.StatusOK {
		t.Fatalf("wizard skip status = %d, want 200", skipRec.Code)
	}
	reloaded := newBenchTestHandler(t, dir)
	if reloaded.wizard.Status != "skipped" || reloaded.wizard.SkippedAt == "" {
		t.Fatalf("reloaded wizard state = %+v, want skipped", reloaded.wizard)
	}

	// 9. Admin can complete wizard.
	compRec := benchPOST(t, bw, "/v1/bench/wizard/complete", "s-owner", "good", nil)
	if compRec.Code != http.StatusOK {
		t.Fatalf("wizard complete status = %d, want 200", compRec.Code)
	}
	reloaded2 := newBenchTestHandler(t, dir)
	if reloaded2.wizard.Status != "completed" || reloaded2.wizard.CompletedAt == "" {
		t.Fatalf("reloaded2 wizard state = %+v, want completed", reloaded2.wizard)
	}
}
