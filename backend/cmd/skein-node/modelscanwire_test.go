package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"
)

func TestManualModelAddress(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"8080", "http://127.0.0.1:8080"},
		{"localhost:1234", "http://127.0.0.1:1234"},
		{"http://127.0.0.1:8000/v1/models", "http://127.0.0.1:8000"},
	} {
		base, prefix, err := parseManualModelAddress(tc.in)
		if err != nil || base != tc.want || prefix != "/v1" {
			t.Errorf("%q: got %q %q %v", tc.in, base, prefix, err)
		}
	}
	for _, in := range []string{"", "0", "70000", "https://example.com", "http://8.8.8.8:80", "http://user:pass@127.0.0.1:8080", "ftp://127.0.0.1"} {
		if _, _, err := parseManualModelAddress(in); err == nil {
			t.Errorf("accepted invalid address %q", in)
		}
	}
}

func TestLocalModelScanFindsModelsAndIgnoresOtherWebApps(t *testing.T) {
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("{\"data\":[{\"id\":\"test-model\",\"owned_by\":\"llamacpp\"}]}"))
	}))
	defer model.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>another app</html>"))
	}))
	defer other.Close()
	port := func(s *httptest.Server) int {
		u, _ := url.Parse(s.URL)
		p, _ := strconv.Atoi(u.Port())
		return p
	}
	models, owners, ok := probeOpenAIModels(context.Background(), model.URL, "/v1", "", time.Second)
	if !ok || len(models) != 1 || models[0] != "test-model" {
		t.Fatalf("models=%v ok=%v", models, ok)
	}
	if name := detectedModelServerName(context.Background(), owners, model.URL, ""); name != "llama.cpp" {
		t.Errorf("name=%q", name)
	}
	if _, _, ok := probeOpenAIModels(context.Background(), other.URL, "/v1", "", time.Second); ok {
		t.Error("treated an unrelated web app as a model server")
	}
	isLocalTestScan = true // The test servers run inside this process.
	defer func() { isLocalTestScan = false }()

	s, _ := testLocalServers(t)
	found := s.f.m.scanLocalModels(context.Background(), []int{port(model), port(other)})
	seen := false
	for _, f := range found {
		if f.Endpoint == model.URL && len(f.Models) == 1 {
			seen = true
		}
		if f.Endpoint == other.URL {
			t.Error("scan included an unrelated web app")
		}
	}
	if !seen {
		t.Errorf("scan did not find the test server: %+v", found)
	}
}
