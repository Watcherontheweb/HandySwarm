package main

import (
	"encoding/json"

	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/training"
	"strings"
	"testing"
)

func setupDecode(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v: %s", err, rec.Body.String())
	}
	return out
}

func TestSetupWizard_TwoPathsReviewAndApplyWritesRealStores(t *testing.T) {
	root := t.TempDir()
	mw := newEngineTestWiring(t, filepath.Join(root, "models"))
	bw := newBenchTestHandler(t, filepath.Join(root, "bench"))
	mw.setupBench = bw
	if _, err := mw.engineStore.Update(engines.Patch{Endpoints: closedAllEndpoints(t)}); err != nil {
		t.Fatalf("engine patch: %v", err)
	}

	if rec := engineCall(mw, "", http.MethodGet, setupWizardPath, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth get = %d", rec.Code)
	}
	rec := engineCall(mw, "adult-1", http.MethodGet, setupWizardPath, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("get = %d %s", rec.Code, rec.Body.String())
	}
	view := setupDecode(t, rec)
	if paths, _ := view["paths"].([]any); len(paths) != 2 {
		t.Fatalf("want two paths, got %v", view["paths"])
	}
	if qs, _ := view["questions"].([]any); len(qs) != 6 {
		t.Fatalf("want six questions, got %d", len(qs))
	}
	if a, _ := view["assistant"].(map[string]any); a["mode"] != "builtin" {
		t.Fatalf("assistant = %v", view["assistant"])
	}

	// Non-admin cannot choose a path or apply.
	if rec := engineCall(mw, "adult-1", http.MethodPost, setupPathPath, `{"path":"ai"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin path = %d", rec.Code)
	}

	// Choose AI path, then switch to guided: answers carry over.
	rec = engineCall(mw, "owner-1", http.MethodPost, setupPathPath, `{"path":"ai"}`)
	if rec.Code != http.StatusOK || setupDecode(t, rec)["path"] != "ai" {
		t.Fatalf("choose ai = %d %s", rec.Code, rec.Body.String())
	}
	rec = engineCall(mw, "owner-1", http.MethodPost, setupPathPath, `{"path":"guided","answers":{"use_cases":["coding"],"frontman_style":"frontman_only"}}`)
	if rec.Code != http.StatusOK || setupDecode(t, rec)["path"] != "guided" {
		t.Fatalf("switch guided = %d %s", rec.Code, rec.Body.String())
	}
	if rec := engineCall(mw, "owner-1", http.MethodPost, setupPathPath, `{"path":"robot"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad path = %d", rec.Code)
	}

	answers := `{"use_cases":["coding","writing"],"engine_comfort":"pick","engine_id":"ollama","frontman_style":"frontman_only","memory_backend":"honcho_external","honcho_endpoint":"http://127.0.0.1:8000","privacy":"community_share","benchmarking":"later","training":"interested"}`

	// Interview falls back to the built-in assistant when no model is loaded.
	rec = engineCall(mw, "adult-1", http.MethodPost, setupInterviewPath, `{"step":"start"}`)
	if rec.Code != http.StatusOK || setupDecode(t, rec)["mode"] != "builtin" {
		t.Fatalf("interview = %d %s", rec.Code, rec.Body.String())
	}

	// Preview writes nothing.
	rec = engineCall(mw, "adult-1", http.MethodPost, setupPreviewPath, `{"answers":`+answers+`}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("preview = %d %s", rec.Code, rec.Body.String())
	}
	if rv, _ := setupDecode(t, rec)["review"].([]any); len(rv) != 7 {
		t.Fatalf("review lines = %v", setupDecode(t, rec)["review"])
	}
	if mw.engineStore.Selected() == "ollama" || mw.memoryStore.Get().Backend != "builtin" {
		t.Fatalf("preview must not write stores")
	}

	// Apply requires confirmation.
	if rec := engineCall(mw, "owner-1", http.MethodPost, setupApplyPath, `{"path":"guided","answers":`+answers+`}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("apply without confirm = %d", rec.Code)
	}
	if rec := engineCall(mw, "adult-1", http.MethodPost, setupApplyPath, `{"path":"guided","confirm":true}`); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin apply = %d", rec.Code)
	}
	// Bad Honcho address is refused before anything is written.
	if rec := engineCall(mw, "owner-1", http.MethodPost, setupApplyPath, `{"path":"guided","confirm":true,"answers":{"memory_backend":"honcho_external","honcho_endpoint":"http://example.com:8000"}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("public honcho = %d %s", rec.Code, rec.Body.String())
	}

	rec = engineCall(mw, "owner-1", http.MethodPost, setupApplyPath, `{"path":"guided","confirm":true,"answers":`+answers+`}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("apply = %d %s", rec.Code, rec.Body.String())
	}
	out := setupDecode(t, rec)
	if out["saved"] != true || out["completed"] != true || out["completed_path"] != "guided" {
		t.Fatalf("apply out = %s", rec.Body.String())
	}
	if mw.engineStore.Selected() != "ollama" {
		t.Fatalf("engine = %s", mw.engineStore.Selected())
	}
	fc := mw.frontmanStore.Get()
	if fc.Routing.AutoDelegate {
		t.Fatalf("frontman_only should disable auto delegate")
	}
	for _, s := range fc.Specialists {
		if s.Enabled {
			t.Fatalf("specialist %s still enabled", s.ID)
		}
	}
	if mw.memoryStore.Get().Backend != "honcho_external" {
		t.Fatalf("memory = %s", mw.memoryStore.Get().Backend)
	}
	share, status := bw.setupBenchSnapshot()
	if !share || status != "skipped" {
		t.Fatalf("bench share=%v status=%s", share, status)
	}
	for _, f := range []string{filepath.Join(root, "setup", "wizard.json"), filepath.Join(root, "engines"), filepath.Join(root, "frontman", "config.json"), filepath.Join(root, "memory", "config.json"), filepath.Join(root, "bench", "policy.json")} {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("expected persisted %s: %v", f, err)
		}
	}
	if info, err := os.Stat(filepath.Join(root, "setup", "wizard.json")); err == nil && info.Mode().Perm() != 0o600 {
		t.Fatalf("setup profile perm = %o", info.Mode().Perm())
	}

	// Reload from disk.
	mw2 := newEngineTestWiring(t, filepath.Join(root, "models"))
	if p := mw2.loadSetupProfile(); !p.Completed || p.CompletedPath != "guided" {
		t.Fatalf("reloaded profile = %+v", p)
	}
}

func TestSetupWizard_LocalModelAssistsInterviewAndFallsBack(t *testing.T) {
	root := t.TempDir()
	mw := newEngineTestWiring(t, filepath.Join(root, "models"))
	srv := fakeMagnitudeServer(t)
	if _, err := mw.engineStore.Update(engines.Patch{Selected: setupStr("magnitude"), Endpoints: map[string]string{"magnitude": srv.URL}}); err != nil {
		t.Fatalf("engine patch: %v", err)
	}
	rec := engineCall(mw, "adult-1", http.MethodGet, setupWizardPath, "")
	a, _ := setupDecode(t, rec)["assistant"].(map[string]any)
	if a["mode"] != "local_model" || a["engine"] != "magnitude" {
		t.Fatalf("assistant = %v", a)
	}
	rec = engineCall(mw, "adult-1", http.MethodPost, setupInterviewPath, `{"step":"use_cases","answers":{"use_cases":["coding"]}}`)
	out := setupDecode(t, rec)
	if out["mode"] != "local_model" || !strings.Contains(out["message"].(string), "magnitude says hi") {
		t.Fatalf("interview = %s", rec.Body.String())
	}

	// Engine gone: clean fallback to the built-in assistant.
	if _, err := mw.engineStore.Update(engines.Patch{Endpoints: closedAllEndpoints(t)}); err != nil {
		t.Fatalf("engine patch: %v", err)
	}
	mw.setupAssistantOff = false
	rec = engineCall(mw, "adult-1", http.MethodPost, setupInterviewPath, `{"step":"privacy"}`)
	out = setupDecode(t, rec)
	if out["mode"] == "local_model" || strings.TrimSpace(out["message"].(string)) == "" {
		t.Fatalf("fallback interview = %s", rec.Body.String())
	}
}

func setupStr(s string) *string { return &s }

// closedAllEndpoints points every catalog engine at a closed loopback port so
// the test does not depend on engines running on the host.
func closedAllEndpoints(t *testing.T) map[string]string {
	t.Helper()
	closed := closedLoopbackURL(t)
	out := map[string]string{}
	for _, e := range engines.Catalog() {
		out[e.ID] = closed
	}
	return out
}

func TestSetupWizard_ApplyUpdatesTrainingPolicyStore(t *testing.T) {
	root := t.TempDir()
	mw := newEngineTestWiring(t, filepath.Join(root, "models"))
	mgr, err := training.OpenManager(filepath.Join(root, "training"))
	if err != nil {
		t.Fatalf("OpenManager: %v", err)
	}
	mw.setupTrain = &trainWiring{mgr: mgr}
	if mgr.Policy().Enabled {
		t.Fatal("training policy should start disabled")
	}

	// Applying training="interested" enables Training Suite with safe new-tasks-only default.
	rec := engineCall(mw, "owner-1", http.MethodPost, setupApplyPath,
		`{"path":"ai","confirm":true,"answers":{"training":"interested"}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("apply interested = %d %s", rec.Code, rec.Body.String())
	}
	if !mgr.Policy().Enabled || !mgr.Policy().OptInNewTasksOnly {
		t.Fatalf("policy after interested = %+v, want Enabled=true OptInNewTasksOnly=true", mgr.Policy())
	}
	out := setupDecode(t, rec)
	foundTrain := false
	for _, p := range out["applied_parts"].([]any) {
		if p == "training" {
			foundTrain = true
		}
	}
	if !foundTrain {
		t.Fatalf("applied_parts = %v, want training included", out["applied_parts"])
	}

	// Applying training="skip" turns Training Suite back off.
	rec2 := engineCall(mw, "owner-1", http.MethodPost, setupApplyPath,
		`{"path":"guided","confirm":true,"answers":{"training":"skip"}}`)
	if rec2.Code != http.StatusOK {
		t.Fatalf("apply skip = %d %s", rec2.Code, rec2.Body.String())
	}
	if mgr.Policy().Enabled {
		t.Fatalf("policy after skip = %+v, want Enabled=false", mgr.Policy())
	}
}
