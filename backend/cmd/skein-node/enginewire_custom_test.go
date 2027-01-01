package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEngineWire_ExpandedCatalogAndCustomEngines(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "models")
	mw := newEngineTestWiring(t, dir)
	rec := engineCall(mw, "owner-1", http.MethodGet, enginesPath, "")
	var list struct {
		Engines []struct {
			ID     string `json:"id"`
			Source string `json:"source"`
		} `json:"engines"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list.Engines) != 15 {
		t.Fatalf("catalog size = %d: %s", len(list.Engines), rec.Body.String())
	}

	if rec := engineCall(mw, "adult-1", http.MethodPost, enginesCustomPath, `{"name":"Mine","endpoint":"http://127.0.0.1:9999"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin add = %d", rec.Code)
	}
	if rec := engineCall(mw, "owner-1", http.MethodPost, enginesCustomPath, `{"name":"Mine","endpoint":"http://192.0.2.3:9999"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("non-loopback add = %d %s", rec.Code, rec.Body.String())
	}
	if rec := engineCall(mw, "owner-1", http.MethodPost, enginesCustomPath, `{"name":"Mine","endpoint":"http://127.0.0.1:9999","api_path_prefix":"/openai/v1"}`); rec.Code != http.StatusOK {
		t.Fatalf("add = %d %s", rec.Code, rec.Body.String())
	}
	if rec := engineCall(mw, "owner-1", http.MethodPost, enginesCustomPath, `{"id":"mine","name":"Mine Edited","endpoint":"http://127.0.0.1:9998"}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Mine Edited") {
		t.Fatalf("edit = %d %s", rec.Code, rec.Body.String())
	}

	// custom engine with a path prefix: model list and chat use the prefix.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"id": "mine-model"}}})
		case "/v1/chat/completions":
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"mine reply"}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	body, _ := json.Marshal(map[string]any{"id": "mine", "name": "Mine", "endpoint": srv.URL})
	if rec := engineCall(mw, "owner-1", http.MethodPost, enginesCustomPath, string(body)); rec.Code != http.StatusOK {
		t.Fatalf("repoint = %d", rec.Code)
	}
	if rec := engineCall(mw, "owner-1", http.MethodPost, enginesConfigPath, `{"selected":"mine"}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"selected":"mine"`) {
		t.Fatalf("select custom = %d %s", rec.Code, rec.Body.String())
	}
	if rec := engineCall(mw, "owner-1", http.MethodGet, enginesModelsPath, ""); !strings.Contains(rec.Body.String(), "mine-model") {
		t.Fatalf("models via custom = %s", rec.Body.String())
	}
	if rec := engineCall(mw, "owner-1", http.MethodPost, enginesChatPath, `{"model":"mine-model","messages":[]}`); !strings.Contains(rec.Body.String(), "mine reply") || rec.Header().Get("X-Skein-Engine") != "mine" {
		t.Fatalf("chat via custom = %d %s", rec.Code, rec.Body.String())
	}

	// drop-in file
	dd := filepath.Join(root, "engines", "custom")
	if err := os.MkdirAll(dd, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dd, "drop.json"), []byte(`{"id":"dropped","name":"Dropped","endpoint":"http://127.0.0.1:9997"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// restart
	mw2 := newEngineTestWiring(t, dir)
	rec = engineCall(mw2, "owner-1", http.MethodGet, enginesPath, "")
	if !strings.Contains(rec.Body.String(), `"id":"mine"`) || !strings.Contains(rec.Body.String(), `"id":"dropped"`) || !strings.Contains(rec.Body.String(), `"selected":"mine"`) {
		t.Fatalf("after restart: %s", rec.Body.String())
	}
	rec = engineCall(mw2, "owner-1", http.MethodGet, enginesDiscoverPath, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"engine":"mine"`) {
		t.Fatalf("discover = %s", rec.Body.String())
	}

	if rec := engineCall(mw2, "owner-1", http.MethodPost, enginesCustomRmPath, `{"id":"mine"}`); rec.Code != http.StatusOK {
		t.Fatalf("remove = %d %s", rec.Code, rec.Body.String())
	}
	rec = engineCall(mw2, "owner-1", http.MethodGet, enginesPath, "")
	if strings.Contains(rec.Body.String(), `"id":"mine"`) || !strings.Contains(rec.Body.String(), `"selected":"llama.cpp"`) {
		t.Fatalf("after remove: %s", rec.Body.String())
	}
}
