package engines

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCatalogHasMagnitude(t *testing.T) {
	var mag *Engine
	for _, e := range Catalog() {
		if e.ID == IDMagnitude {
			c := e
			mag = &c
		}
	}
	if mag == nil {
		t.Fatal("magnitude missing from catalog")
	}
	if mag.DefaultEndpoint != "http://127.0.0.1:10100" {
		t.Fatalf("default endpoint = %q", mag.DefaultEndpoint)
	}
	if mag.License != "Apache-2.0" || !strings.Contains(mag.Description, "NVMe") || mag.Bundled {
		t.Fatalf("bad magnitude metadata: %+v", *mag)
	}
	for _, s := range []string{"Magnitude", " magnitude ", "magnitude-serve"} {
		if NormalizeID(s) != IDMagnitude {
			t.Fatalf("NormalizeID(%q) = %q", s, NormalizeID(s))
		}
	}
}

func TestValidateLoopbackEndpoint(t *testing.T) {
	ok := []string{"", "http://127.0.0.1:10100", "http://localhost:10101/v1", "http://[::1]:10100"}
	for _, s := range ok {
		if err := ValidateLoopbackEndpoint(s); err != nil {
			t.Errorf("%q rejected: %v", s, err)
		}
	}
	bad := []string{"http://192.0.2.10:10100", "ftp://127.0.0.1:1", "http://user@127.0.0.1:1", "http://127.0.0.1:1/#x", "http://example.com"}
	for _, s := range bad {
		if err := ValidateLoopbackEndpoint(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestStorePersistsMagnitudeAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Get().Selected != IDLlamaCpp {
		t.Fatalf("default selected = %q", s.Get().Selected)
	}
	sel := "Magnitude"
	cfg, err := s.Update(Patch{Selected: &sel, Endpoints: map[string]string{"magnitude": "http://127.0.0.1:10155/"}})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Selected != IDMagnitude || cfg.EndpointFor(IDMagnitude) != "http://127.0.0.1:10155" {
		t.Fatalf("unexpected cfg %+v", cfg)
	}
	s2, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := s2.Get(); got.Selected != IDMagnitude || got.EndpointFor(IDMagnitude) != "http://127.0.0.1:10155" {
		t.Fatalf("not persisted: %+v", got)
	}
	if s2.Get().EndpointFor(IDLlamaCpp) != DefaultLlamaCppEndpoint {
		t.Fatal("llama.cpp default lost")
	}
	bad := "not-an-engine"
	if _, err := s2.Update(Patch{Selected: &bad}); err == nil {
		t.Fatal("unknown engine accepted")
	}
	if _, err := s2.Update(Patch{Endpoints: map[string]string{"magnitude": "http://192.0.2.5:10100"}}); err == nil {
		t.Fatal("non-loopback override accepted")
	}
	if s2.Get().Selected != IDMagnitude {
		t.Fatal("failed update changed config")
	}
	// clearing an override returns to the default
	if cfg, err := s2.Update(Patch{Endpoints: map[string]string{"magnitude": ""}}); err != nil || cfg.EndpointFor(IDMagnitude) != DefaultMagnitudeEndpoint {
		t.Fatalf("clear override: %+v %v", cfg, err)
	}
}

func fakeMagnitude(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/models", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": []map[string]string{{"id": "moe-big-a"}, {"id": "moe-big-b"}}})
	})
	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = json.NewEncoder(w).Encode(map[string]any{"object": "chat.completion", "model": body["model"],
			"choices": []map[string]any{{"message": map[string]string{"role": "assistant", "content": "hello from fake engine"}}}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestProbeAndListAndChat(t *testing.T) {
	srv := fakeMagnitude(t)
	pr := Probe(context.Background(), "magnitude", srv.URL)
	if !pr.Reachable || len(pr.Models) != 2 || pr.Models[0] != "moe-big-a" {
		t.Fatalf("probe = %+v", pr)
	}
	models, err := ListModels(context.Background(), srv.URL+"/v1", time.Second)
	if err != nil || len(models) != 2 {
		t.Fatalf("list with /v1 base: %v %v", models, err)
	}
	status, reply, err := Chat(context.Background(), srv.URL, []byte(`{"model":"moe-big-a","messages":[{"role":"user","content":"hi"}]}`))
	if err != nil || status != 200 || !strings.Contains(string(reply), "hello from fake engine") {
		t.Fatalf("chat: %d %s %v", status, reply, err)
	}
}

func TestProbeNotRunningIsGracefulAndBounded(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	start := time.Now()
	pr := Probe(context.Background(), "magnitude", "http://"+addr)
	if pr.Reachable || pr.Error == "" {
		t.Fatalf("closed port probe = %+v", pr)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("probe took too long: %v", time.Since(start))
	}

	// A port that accepts but never answers must hit the probe timeout.
	hang, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hang.Close()
	go func() {
		for {
			c, err := hang.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	start = time.Now()
	pr = Probe(context.Background(), "magnitude", "http://"+hang.Addr().String())
	if pr.Reachable {
		t.Fatal("hanging port reported reachable")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("hanging probe not bounded: %v", d)
	}
}
