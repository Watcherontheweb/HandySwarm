package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestLoopbackDocumentRedirectsToLocalhost(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<!doctype html><title>ok</title>"), 0644); err != nil {
		t.Fatal(err)
	}
	s := &Server{opt: Options{DistDir: dir}}
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19961/office?x=1", nil)
	req.Host = "127.0.0.1:19961"
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	s.static(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status %d", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "http://localhost:19961/office?x=1" {
		t.Fatalf("location %q", got)
	}

	api := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19961/api/auth/session", nil)
	api.Host = "127.0.0.1:19961"
	api.Header.Set("Accept", "text/html")
	apiRec := httptest.NewRecorder()
	s.static(apiRec, api)
	if apiRec.Code == http.StatusFound {
		t.Fatal("API request was redirected")
	}
}
