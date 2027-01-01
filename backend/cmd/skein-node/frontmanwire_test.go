package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFrontmanWire_AuthConfigPersistAndRoutePreview(t *testing.T) {
	root := t.TempDir()
	mw := newEngineTestWiring(t, filepath.Join(root, "models"))

	if rec := engineCall(mw, "", http.MethodGet, frontmanConfigPath, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth get = %d", rec.Code)
	}
	rec := engineCall(mw, "adult-1", http.MethodGet, frontmanConfigPath, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"role":"frontman"`) {
		t.Fatalf("signed-in get = %d %s", rec.Code, rec.Body.String())
	}
	if rec := engineCall(mw, "adult-1", http.MethodPut, frontmanConfigPath, `{}`); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin put = %d", rec.Code)
	}

	patch := `{"frontman":{"engine_id":"ollama","model":"fast-4b"},"specialists":[{"id":"coding","label":"Coding Specialist","category":"coding","engine_id":"magnitude","model":"coder-32b","enabled":true},{"id":"research","label":"Research Specialist","category":"research","engine_id":"ollama","model":"research-32b","enabled":true},{"id":"reasoning","label":"Deep Reasoning Specialist","category":"reasoning","engine_id":"ollama","model":"reasoner-70b","enabled":true}]}`
	rec = engineCall(mw, "owner-1", http.MethodPut, frontmanConfigPath, patch)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"saved":true`) || !strings.Contains(rec.Body.String(), `"coder-32b"`) {
		t.Fatalf("admin put = %d %s", rec.Code, rec.Body.String())
	}

	info, err := os.Stat(filepath.Join(root, "frontman", "config.json"))
	if err != nil {
		t.Fatalf("stat frontman config: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("frontman config perm = %o, want 0600", perm)
	}

	rec = engineCall(mw, "adult-1", http.MethodPost, frontmanRoutePath, `{"prompt":"Please refactor this Go function and add a unit test"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("route preview = %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Decision struct {
			Handler   string `json:"handler"`
			Delegated bool   `json:"delegated"`
			Category  string `json:"category"`
			EngineID  string `json:"engine_id"`
			Model     string `json:"model"`
		} `json:"decision"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode route preview: %v", err)
	}
	if out.Decision.Handler != "specialist" || !out.Decision.Delegated || out.Decision.Category != "coding" || out.Decision.Model != "coder-32b" {
		t.Fatalf("unexpected route preview: %+v", out.Decision)
	}
}
