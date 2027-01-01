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

func TestMemoryWire_AuthConfigKeyRedactionAndTest(t *testing.T) {
	root := t.TempDir()
	mw := newEngineTestWiring(t, filepath.Join(root, "models"))

	if rec := engineCall(mw, "", http.MethodGet, memoryConfigPath, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated get = %d", rec.Code)
	}
	rec := engineCall(mw, "adult-1", http.MethodGet, memoryConfigPath, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "\"backend\":\"builtin\"") {
		t.Fatalf("signed-in get = %d %s", rec.Code, rec.Body.String())
	}
	if rec := engineCall(mw, "adult-1", http.MethodPut, memoryConfigPath, "{\"backend\":\"honcho_external\"}"); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin put = %d", rec.Code)
	}
	if rec := engineCall(mw, "", http.MethodPut, memoryConfigPath, "{}"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth put = %d", rec.Code)
	}
	if rec := engineCall(mw, "adult-1", http.MethodPost, memoryTestPath, "{}"); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin test = %d", rec.Code)
	}

	secret := "honcho-secret-xyz"
	body := "{\"backend\":\"honcho_external\",\"honcho\":{\"api_key\":\"" + secret + "\"}}"
	rec = engineCall(mw, "owner-1", http.MethodPut, memoryConfigPath, body)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), secret) || !strings.Contains(rec.Body.String(), "\"api_key_set\":true") {
		t.Fatalf("admin put = %d %s", rec.Code, rec.Body.String())
	}
	rec = engineCall(mw, "owner-1", http.MethodGet, memoryConfigPath, "")
	if strings.Contains(rec.Body.String(), secret) {
		t.Fatal("GET leaks key")
	}
	disk, err := os.ReadFile(filepath.Join(root, "memory", "config.json"))
	if err != nil || strings.Contains(string(disk), secret) {
		t.Fatalf("disk config %v %s", err, disk)
	}
	if _, err := os.Stat(filepath.Join(root, "memory", "honcho.key")); err != nil {
		t.Fatal("key file missing")
	}

	for _, bad := range []string{"http://example.com:8000", "https://127.0.0.1:8000", "http://u:p@127.0.0.1:8000", "http://127.0.0.1:8000;x"} {
		b, _ := json.Marshal(map[string]any{"honcho": map[string]any{"endpoint": bad}})
		if rec := engineCall(mw, "owner-1", http.MethodPut, memoryConfigPath, string(b)); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "bad_endpoint") {
			t.Errorf("bad endpoint %q = %d %s", bad, rec.Code, rec.Body.String())
		}
	}

	// Fake Honcho on loopback.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			_, _ = w.Write([]byte("{\"status\":\"ok\"}"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	b, _ := json.Marshal(map[string]any{"endpoint": srv.URL})
	rec = engineCall(mw, "owner-1", http.MethodPost, memoryTestPath, string(b))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "\"state\":\"connected\"") || strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("test connected = %d %s", rec.Code, rec.Body.String())
	}
	rec = engineCall(mw, "owner-1", http.MethodPost, memoryTestPath, "{\"endpoint\":\""+closedLoopbackURL(t)+"\"}")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "\"state\":\"fallback\"") {
		t.Fatalf("test offline = %d %s", rec.Code, rec.Body.String())
	}
	if rec := engineCall(mw, "owner-1", http.MethodPost, memoryTestPath, "{\"endpoint\":\"http://example.com\"}"); rec.Code != http.StatusBadRequest {
		t.Fatalf("test public endpoint = %d", rec.Code)
	}

	// Persisted across reopen.
	mw2 := newEngineTestWiring(t, filepath.Join(root, "models"))
	rec = engineCall(mw2, "owner-1", http.MethodGet, memoryConfigPath, "")
	if !strings.Contains(rec.Body.String(), "\"backend\":\"honcho_external\"") || !strings.Contains(rec.Body.String(), "\"api_key_set\":true") {
		t.Fatalf("reopen = %s", rec.Body.String())
	}
	rec = engineCall(mw2, "owner-1", http.MethodPut, memoryConfigPath, "{\"backend\":\"builtin\",\"honcho\":{\"clear_api_key\":true}}")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "\"api_key_set\":false") || !strings.Contains(rec.Body.String(), "\"state\":\"builtin\"") {
		t.Fatalf("back to builtin = %d %s", rec.Code, rec.Body.String())
	}
}
