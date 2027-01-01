package memory

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func ptr[T any](v T) *T { return &v }

func lanURL(port string) string {
	return "http://" + net.IPv4(192, 168, 7, 9).String() + ":" + port
}

func TestEndpointValidation(t *testing.T) {
	good := []string{"http://127.0.0.1:8000", "http://localhost:8000", "http://[::1]:8000", lanURL("8000"),
		"http://" + net.IPv4(10, 1, 2, 3).String() + ":8000", "http://" + net.IPv4(172, 16, 0, 5).String()}
	for _, g := range good {
		if err := ValidateEndpoint(g); err != nil {
			t.Errorf("ValidateEndpoint(%q) = %v, want nil", g, err)
		}
	}
	bad := []string{"", "http://example.com:8000", "http://" + net.IPv4(192, 0, 2, 4).String() + ":8000",
		"http://" + net.IPv4(8, 8, 8, 8).String(), "http://honcho.lan:8000",
		"https://127.0.0.1:8000", "http://user:pw@127.0.0.1:8000", "http://127.0.0.1:8000/?x=1", "http://127.0.0.1:8000/#f",
		"http://127.0.0.1:8000;rm", "http://127.0.0.1:8000/$(id)", "ftp://127.0.0.1", "http://0.0.0.0:8000"}
	for _, b := range bad {
		if err := ValidateEndpoint(b); err == nil {
			t.Errorf("ValidateEndpoint(%q) = nil, want error", b)
		}
	}
}

func TestStoreDefaultsPersistAndKeyRedaction(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := s.Get()
	if c.Backend != BackendBuiltin || c.Honcho.Endpoint != DefaultEndpoint || c.Honcho.WorkspaceID != DefaultWorkspace || !c.Honcho.FallbackToBuiltin || c.Honcho.TimeoutMS != DefaultTimeoutMS || c.Honcho.APIKeySet {
		t.Fatalf("defaults = %+v", c)
	}
	secret := "sekret-token-123"
	got, err := s.Update(Patch{Backend: ptr(BackendHoncho), Honcho: &HonchoPatch{Endpoint: ptr(lanURL("8000")), FallbackToBuiltin: ptr(false), APIKey: ptr(secret)}})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Honcho.APIKeySet || got.Honcho.FallbackToBuiltin {
		t.Fatalf("updated = %+v", got)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), secret) {
		t.Fatal("config JSON leaks the API key")
	}
	disk, _ := os.ReadFile(filepath.Join(dir, configFile))
	if strings.Contains(string(disk), secret) {
		t.Fatal("config.json contains the API key")
	}
	for _, n := range []string{configFile, keyFile} {
		fi, err := os.Stat(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s perm = %o", n, fi.Mode().Perm())
		}
	}
	s2, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	c2 := s2.Get()
	if c2.Backend != BackendHoncho || c2.Honcho.Endpoint != lanURL("8000") || c2.Honcho.FallbackToBuiltin || !c2.Honcho.APIKeySet || s2.apiKey() != secret {
		t.Fatalf("reloaded = %+v", c2)
	}
	c3, err := s2.Update(Patch{Honcho: &HonchoPatch{ClearAPIKey: true}})
	if err != nil || c3.Honcho.APIKeySet {
		t.Fatalf("clear key = %+v %v", c3, err)
	}
	if _, err := os.Stat(filepath.Join(dir, keyFile)); !os.IsNotExist(err) {
		t.Fatal("key file not removed")
	}
}

func TestStoreRejectsBadPatches(t *testing.T) {
	s, _ := OpenStore("")
	if _, err := s.Update(Patch{Backend: ptr("other")}); err == nil {
		t.Error("bad backend accepted")
	}
	if _, err := s.Update(Patch{Honcho: &HonchoPatch{Endpoint: ptr("http://example.com")}}); err == nil {
		t.Error("public endpoint accepted")
	}
	if _, err := s.Update(Patch{Honcho: &HonchoPatch{WorkspaceID: ptr("bad id;x")}}); err == nil {
		t.Error("bad workspace accepted")
	}
	if _, err := s.Update(Patch{Honcho: &HonchoPatch{TimeoutMS: ptr(99999)}}); err == nil {
		t.Error("bad timeout accepted")
	}
	if s.Get().Backend != BackendBuiltin {
		t.Error("failed patch changed config")
	}
}

type fakeHoncho struct {
	mu       sync.Mutex
	auth     []string
	messages []string
	redirect bool
}

func (f *fakeHoncho) server(t *testing.T) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		redirect := f.redirect
		f.mu.Unlock()
		if redirect {
			http.Redirect(w, r, "http://example.com/", http.StatusFound)
			return
		}
		p := r.URL.Path
		switch {
		case p == "/health":
			_, _ = w.Write([]byte("{\"status\":\"ok\"}"))
		case r.Method == http.MethodPost && (p == "/v3/workspaces" || strings.HasSuffix(p, "/peers") || strings.HasSuffix(p, "/sessions")):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{\"id\":\"x\"}"))
		case strings.HasSuffix(p, "/context") && strings.Contains(p, "/sessions/"):
			_, _ = w.Write([]byte("{\"id\":\"s1\",\"summary\":{\"content\":\"likes puzzles\",\"summary_type\":\"short\"},\"messages\":[{\"content\":\"hello\"},{\"content\":\"hi there\"}],\"peer_card\":[\"plays chess\"]}"))
		case strings.HasSuffix(p, "/context") && strings.Contains(p, "/peers/"):
			_, _ = w.Write([]byte("{\"peer_id\":\"p1\",\"representation\":\"peer summary\",\"peer_card\":[\"kind\"]}"))
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/messages"):
			var body struct {
				Messages []struct {
					Content string `json:"content"`
					PeerID  string `json:"peer_id"`
				} `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.mu.Lock()
			for _, m := range body.Messages {
				f.messages = append(f.messages, m.PeerID+":"+m.Content)
			}
			f.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte("[]"))
		default:
			http.NotFound(w, r)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func closedURL(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := ln.Addr().String()
	_ = ln.Close()
	return "http://" + a
}

func externalStore(t *testing.T, endpoint string, fallback bool) *Store {
	s, _ := OpenStore("")
	if _, err := s.Update(Patch{Backend: ptr(BackendHoncho), Honcho: &HonchoPatch{Endpoint: ptr(endpoint), FallbackToBuiltin: ptr(fallback), TimeoutMS: ptr(500)}}); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestProbeContextRecordAgainstFakeHoncho(t *testing.T) {
	f := &fakeHoncho{}
	srv := f.server(t)
	s := externalStore(t, srv.URL, true)
	if _, err := s.Update(Patch{Honcho: &HonchoPatch{APIKey: ptr("k-abc")}}); err != nil {
		t.Fatal(err)
	}
	p := s.Client().Probe(context.Background())
	if !p.Reachable {
		t.Fatalf("probe = %+v", p)
	}
	if st := s.Status(context.Background()); st.State != "connected" {
		t.Fatalf("status = %+v", st)
	}
	ctx, err := s.FetchContext(context.Background(), "", "p1", "s1")
	if err != nil || ctx.Source != BackendHoncho || ctx.Summary != "likes puzzles" || len(ctx.Messages) != 2 || len(ctx.PeerCard) != 1 {
		t.Fatalf("session context = %+v %v", ctx, err)
	}
	pc, err := s.FetchContext(context.Background(), "", "p1", "")
	if err != nil || pc.Summary != "peer summary" {
		t.Fatalf("peer context = %+v %v", pc, err)
	}
	if rr := s.RecordMessage(context.Background(), "", "p1", "s1", "remember this"); !rr.Recorded {
		t.Fatalf("record = %+v", rr)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.messages) != 1 || f.messages[0] != "p1:remember this" {
		t.Fatalf("messages = %v", f.messages)
	}
	for _, a := range f.auth {
		if a != "Bearer k-abc" {
			t.Fatalf("auth header = %q", a)
		}
	}
}

func TestOfflineFallbackAndBuiltinSkipsHoncho(t *testing.T) {
	down := closedURL(t)
	s := externalStore(t, down, true)
	if p := s.Client().Probe(context.Background()); p.Reachable || p.Error == "" {
		t.Fatalf("probe down = %+v", p)
	}
	if st := s.Status(context.Background()); st.State != "fallback" {
		t.Fatalf("status = %+v", st)
	}
	ctx, err := s.FetchContext(context.Background(), "", "p1", "s1")
	if err != nil || ctx.Source != BackendBuiltin || !ctx.Fallback {
		t.Fatalf("fallback context = %+v %v", ctx, err)
	}
	if rr := s.RecordMessage(context.Background(), "", "p1", "s1", "x"); rr.Recorded || rr.Error == "" {
		t.Fatalf("record down = %+v", rr)
	}

	s2 := externalStore(t, down, false)
	if st := s2.Status(context.Background()); st.State != "offline" {
		t.Fatalf("status no fallback = %+v", st)
	}
	if _, err := s2.FetchContext(context.Background(), "", "p1", "s1"); err == nil {
		t.Fatal("expected error when offline and fallback disabled")
	}

	b, _ := OpenStore("")
	_, _ = b.Update(Patch{Honcho: &HonchoPatch{Endpoint: ptr(down)}})
	if st := b.Status(context.Background()); st.State != BackendBuiltin {
		t.Fatalf("builtin status = %+v", st)
	}
	if c, err := b.FetchContext(context.Background(), "", "p1", "s1"); err != nil || c.Source != BackendBuiltin || c.Fallback {
		t.Fatalf("builtin context = %+v %v", c, err)
	}
	if rr := b.RecordMessage(context.Background(), "", "p1", "s1", "x"); !rr.Skipped {
		t.Fatalf("builtin record = %+v", rr)
	}
}

func TestRedirectsRefused(t *testing.T) {
	f := &fakeHoncho{redirect: true}
	srv := f.server(t)
	s := externalStore(t, srv.URL, true)
	p := s.Client().Probe(context.Background())
	if p.Reachable || p.Error != "redirect refused" {
		t.Fatalf("redirect probe = %+v", p)
	}
}
