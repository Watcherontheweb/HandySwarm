package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/node/fold"
)

func newEngineTestWiring(t *testing.T, dir string) *modelWiring {
	t.Helper()
	st := g89State()
	mw, err := openModelWiring(modelConfig{
		Dir:   dir,
		State: func() *fold.State { return st },
		Sess:  &mwFakeSession{principals: map[string]string{}},
	})
	if err != nil {
		t.Fatalf("openModelWiring: %v", err)
	}
	return mw
}

func engineCall(mw *modelWiring, principal, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if principal != "" {
		req = req.WithContext(withGUIBridgePrincipal(req.Context(), principal))
	}
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)
	return rec
}

func fakeMagnitudeServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/models", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": []map[string]string{{"id": "magnitude-moe-test"}}})
	})
	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = json.NewEncoder(w).Encode(map[string]any{"object": "chat.completion", "model": body["model"],
			"choices": []map[string]any{{"message": map[string]string{"role": "assistant", "content": "magnitude says hi"}}}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func closedLoopbackURL(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return "http://" + addr
}

func decodeBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return m
}

func TestEngineWire_ListAuthAndCatalog(t *testing.T) {
	mw := newEngineTestWiring(t, t.TempDir())
	if rec := engineCall(mw, "", http.MethodGet, enginesPath, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list = %d", rec.Code)
	}
	rec := engineCall(mw, "owner-1", http.MethodGet, enginesPath, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d %s", rec.Code, rec.Body.String())
	}
	body := decodeBody(t, rec)
	if body["selected"] != "llama.cpp" {
		t.Fatalf("default selected = %v", body["selected"])
	}
	if !strings.Contains(rec.Body.String(), `"id":"magnitude"`) || !strings.Contains(rec.Body.String(), "http://127.0.0.1:10100") {
		t.Fatalf("magnitude not listed: %s", rec.Body.String())
	}
}

func TestEngineWire_ConfigValidationAndPersistence(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "models")
	mw := newEngineTestWiring(t, dir)

	if rec := engineCall(mw, "adult-1", http.MethodPost, enginesConfigPath, `{"selected":"magnitude"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin save = %d", rec.Code)
	}
	if rec := engineCall(mw, "owner-1", http.MethodPost, enginesConfigPath, `{"selected":"not-an-engine"}`); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unknown_engine") {
		t.Fatalf("unknown engine = %d %s", rec.Code, rec.Body.String())
	}
	if rec := engineCall(mw, "owner-1", http.MethodPost, enginesConfigPath, `{"endpoints":{"magnitude":"http://192.0.2.9:10100"}}`); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "bad_endpoint") {
		t.Fatalf("non-loopback = %d %s", rec.Code, rec.Body.String())
	}
	rec := engineCall(mw, "owner-1", http.MethodPost, enginesConfigPath, `{"selected":"Magnitude","endpoints":{"magnitude":"http://127.0.0.1:10177"}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("save = %d %s", rec.Code, rec.Body.String())
	}

	// Simulate a node restart by reopening the wiring on the same state dir.
	mw2 := newEngineTestWiring(t, dir)
	rec = engineCall(mw2, "owner-1", http.MethodGet, enginesConfigPath, "")
	body := decodeBody(t, rec)
	if body["selected"] != "magnitude" {
		t.Fatalf("selection not persisted: %s", rec.Body.String())
	}
	cfg := body["config"].(map[string]any)
	eps := cfg["endpoints"].(map[string]any)
	if eps["magnitude"] != "http://127.0.0.1:10177" {
		t.Fatalf("override not persisted: %s", rec.Body.String())
	}
}

func TestEngineWire_DiscoverModelsAndChatViaMagnitude(t *testing.T) {
	srv := fakeMagnitudeServer(t)
	mw := newEngineTestWiring(t, t.TempDir())
	// Point Magnitude at the fake server and llama.cpp at a closed port.
	body, _ := json.Marshal(map[string]any{"selected": "magnitude", "endpoints": map[string]string{"magnitude": srv.URL, "llama.cpp": closedLoopbackURL(t), "mlx": closedLoopbackURL(t), "gufo": closedLoopbackURL(t), "tensorfold": closedLoopbackURL(t)}})
	if rec := engineCall(mw, "owner-1", http.MethodPost, enginesConfigPath, string(body)); rec.Code != http.StatusOK {
		t.Fatalf("save = %d %s", rec.Code, rec.Body.String())
	}

	rec := engineCall(mw, "owner-1", http.MethodGet, enginesDiscoverPath, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("discover = %d", rec.Code)
	}
	var disc struct {
		Probes []engines.ProbeResult `json:"probes"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &disc)
	found := false
	for _, p := range disc.Probes {
		if p.Engine == "magnitude" && p.Reachable && len(p.Models) == 1 && p.Models[0] == "magnitude-moe-test" {
			found = true
		}
		if p.Engine == "llama.cpp" && p.Reachable {
			t.Fatalf("closed llama.cpp reported reachable")
		}
	}
	if !found {
		t.Fatalf("magnitude not discovered: %s", rec.Body.String())
	}

	// Model listing uses the selected engine when none is named.
	rec = engineCall(mw, "owner-1", http.MethodGet, enginesModelsPath, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "magnitude-moe-test") || !strings.Contains(rec.Body.String(), `"engine":"magnitude"`) {
		t.Fatalf("models = %d %s", rec.Code, rec.Body.String())
	}

	// Chat routes to the selected Magnitude engine.
	rec = engineCall(mw, "owner-1", http.MethodPost, enginesChatPath, `{"model":"magnitude-moe-test","messages":[{"role":"user","content":"hi"}]}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "magnitude says hi") || rec.Header().Get("X-Skein-Engine") != "magnitude" {
		t.Fatalf("chat = %d %s", rec.Code, rec.Body.String())
	}

	// Discovery for the Setup wizard / Benchmark Lab includes the Magnitude model.
	dm := mw.discoverEngineModels()
	if len(dm) != 1 || dm[0].ModelID != "magnitude-moe-test" || dm[0].Source != "engine:magnitude" || dm[0].Endpoint != srv.URL {
		t.Fatalf("discoverEngineModels = %+v", dm)
	}
	bw := &benchWiring{engineModels: mw.discoverEngineModels}
	merged := bw.mergeEngineModels(nil)
	bw.modelDiscovery = func() []WizardDiscoveredModel { return []WizardDiscoveredModel{{ModelID: "magnitude-moe-test"}} }
	if again := bw.mergeEngineModels([]WizardDiscoveredModel{{ModelID: "magnitude-moe-test"}}); len(again) != 1 {
		t.Fatalf("duplicate model not merged: %+v", again)
	}
	ok := false
	for _, m := range merged {
		if m.ModelID == "magnitude-moe-test" {
			ok = true
		}
	}
	if !ok {
		t.Fatalf("wizard discovery missing magnitude model: %+v", merged)
	}
}

func TestEngineWire_MagnitudeDownIsGraceful(t *testing.T) {
	mw := newEngineTestWiring(t, t.TempDir())
	down := closedLoopbackURL(t)
	body, _ := json.Marshal(map[string]any{"selected": "magnitude", "endpoints": map[string]string{"magnitude": down, "llama.cpp": closedLoopbackURL(t), "mlx": closedLoopbackURL(t), "gufo": closedLoopbackURL(t), "tensorfold": closedLoopbackURL(t)}})
	if rec := engineCall(mw, "owner-1", http.MethodPost, enginesConfigPath, string(body)); rec.Code != http.StatusOK {
		t.Fatalf("save = %d", rec.Code)
	}
	if rec := engineCall(mw, "owner-1", http.MethodGet, enginesDiscoverPath, ""); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"reachable":true`) {
		t.Fatalf("discover down = %d %s", rec.Code, rec.Body.String())
	}
	if rec := engineCall(mw, "owner-1", http.MethodGet, enginesModelsPath, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"reachable":false`) {
		t.Fatalf("models down = %d %s", rec.Code, rec.Body.String())
	}
	if rec := engineCall(mw, "owner-1", http.MethodPost, enginesChatPath, `{"model":"x","messages":[]}`); rec.Code != http.StatusBadGateway {
		t.Fatalf("chat down = %d %s", rec.Code, rec.Body.String())
	}
	if dm := mw.discoverEngineModels(); len(dm) != 0 {
		t.Fatalf("down engines discovered models: %+v", dm)
	}
}
