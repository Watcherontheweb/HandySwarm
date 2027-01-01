package api

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// newMountTestServer builds a Server with no database and no committer, which
// is all the routing tests need.
func newMountTestServer(allowUIDs ...uint32) *Server {
	allow := map[uint32]bool{}
	for _, u := range allowUIDs {
		allow[u] = true
	}
	return &Server{allow: allow, peerUIDFn: func(net.Conn) (uint32, error) { return 0, nil }, done: make(chan struct{})}
}

// fakeListener hands out a fixed list of connections and then reports EOF, so
// credListener.Accept returns instead of looping.
type fakeListener struct {
	conns []net.Conn
}

func (f *fakeListener) Accept() (net.Conn, error) {
	if len(f.conns) == 0 {
		return nil, io.EOF
	}
	c := f.conns[0]
	f.conns = f.conns[1:]
	return c, nil
}

func (f *fakeListener) Close() error   { return nil }
func (f *fakeListener) Addr() net.Addr { return fakeAddr{} }

type fakeAddr struct{}

func (fakeAddr) Network() string { return "unix" }
func (fakeAddr) String() string  { return "unix/test" }

func pipeConn(t *testing.T) net.Conn {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	return a
}

// TestG3APIMount_DispatchesMounted checks that a mounted handler receives the
// requests under its prefix, that anything outside the prefix is still 404, and
// that the peer-credential check still runs before a mounted handler.
func TestG3APIMount_DispatchesMounted(t *testing.T) {
	s := newMountTestServer()
	var seen []string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Path)
		writeJSON(w, map[string]string{"ok": "yes"})
	})
	if err := Mount(s, "/v1/checkpoints", h); err != nil {
		t.Fatalf("Mount: %v", err)
	}

	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/checkpoints/7", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("mounted route answered %d, want 200", rec.Code)
	}
	if len(seen) != 1 || seen[0] != "/v1/checkpoints/7" {
		t.Fatalf("mounted handler saw %v, want [/v1/checkpoints/7]", seen)
	}

	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/elsewhere", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("a path outside the prefix answered %d, want 404", rec.Code)
	}

	// The peer-credential check runs before any handler, mounted or built in.
	called := false
	s2 := newMountTestServer(4242)
	s2.peerUIDFn = func(net.Conn) (uint32, error) { return 9999, nil }
	if err := Mount(s2, "/v1/checkpoints", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	})); err != nil {
		t.Fatalf("Mount: %v", err)
	}
	l := &credListener{Listener: &fakeListener{conns: []net.Conn{pipeConn(t)}}, srv: s2}
	if _, err := l.Accept(); err == nil {
		t.Fatal("a disallowed peer was accepted")
	}
	if called {
		t.Fatal("a mounted handler ran for a disallowed peer")
	}

	s3 := newMountTestServer(4242)
	s3.peerUIDFn = func(net.Conn) (uint32, error) { return 4242, nil }
	if err := Mount(s3, "/v1/checkpoints", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	})); err != nil {
		t.Fatalf("Mount: %v", err)
	}
	l3 := &credListener{Listener: &fakeListener{conns: []net.Conn{pipeConn(t)}}, srv: s3}
	c, err := l3.Accept()
	if err != nil {
		t.Fatalf("an allowed peer was dropped: %v", err)
	}
	c.Close()
}

// TestG3APIMount_RefusesOverlap gives every refusal rule its own case.
func TestG3APIMount_RefusesOverlap(t *testing.T) {
	cases := []struct {
		name   string
		prefix string
		// setup mounts these first, so the overlap is with something already
		// mounted rather than with a built-in family.
		setup []string
	}{
		{name: "empty", prefix: ""},
		{name: "root only", prefix: "/v1/"},
		{name: "no version prefix", prefix: "/checkpoints"},
		{name: "outside v1", prefix: "/other/checkpoints"},
		{name: "query in prefix", prefix: "/v1/checkpoints?x=1"},
		{name: "space in prefix", prefix: "/v1/check points"},
		{name: "session family", prefix: "/v1/session/x"},
		{name: "session root", prefix: "/v1/session"},
		{name: "signin family", prefix: "/v1/signin/open"},
		{name: "recover family", prefix: "/v1/recover/active"},
		{name: "pos endpoint", prefix: "/v1/pos"},
		{name: "pos overlap", prefix: "/v1/po"},
		{name: "feed endpoint", prefix: "/v1/feed"},
		{name: "feed overlap", prefix: "/v1/feed/x"},
		{name: "principals family", prefix: "/v1/principals/"},
		{name: "entries endpoint", prefix: "/v1/entries"},
		{name: "signing family", prefix: "/v1/sign/open"},
		{name: "lock family", prefix: "/v1/lock/x"},
		{name: "duplicate prefix", prefix: "/v1/checkpoints", setup: []string{"/v1/checkpoints"}},
		{name: "child of a mount", prefix: "/v1/checkpoints/detail", setup: []string{"/v1/checkpoints"}},
		{name: "parent of a mount", prefix: "/v1/checkpoints", setup: []string{"/v1/checkpoints/detail"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newMountTestServer()
			for _, p := range tc.setup {
				if err := Mount(s, p, http.NotFoundHandler()); err != nil {
					t.Fatalf("setup Mount(%q): %v", p, err)
				}
			}
			err := Mount(s, tc.prefix, http.NotFoundHandler())
			if err == nil {
				t.Fatalf("Mount(%q) was accepted, want a refusal", tc.prefix)
			}
			if !errors.Is(err, ErrBadMountPrefix) && !errors.Is(err, ErrMountConflict) {
				t.Fatalf("Mount(%q) refused with %v, want ErrBadMountPrefix or ErrMountConflict", tc.prefix, err)
			}
		})
	}
}

// TestG3APIMount_BuiltinsUnchanged checks that a mount never shadows a
// built-in route and that the built-in routes still answer as before.
func TestG3APIMount_BuiltinsUnchanged(t *testing.T) {
	s := newMountTestServer()
	if err := Mount(s, "/v1/checkpoints", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})); err != nil {
		t.Fatalf("Mount: %v", err)
	}

	// POST /v1/entries with no committer wired answers 503, not the mount.
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/entries", strings.NewReader("{}")))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/v1/entries answered %d, want 503", rec.Code)
	}

	// The passkey and signing families answer 503 with nothing registered.
	for _, p := range []string{"/v1/session/reload", "/v1/sign/open"} {
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, p, strings.NewReader("{}")))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s answered %d, want 503", p, rec.Code)
		}
	}

	// An unknown path is still 404.
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/nothing", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("an unknown path answered %d, want 404", rec.Code)
	}
}

// TestG3APIMount_NoWallClock greps the sources this slice owns for the clock
// and timer calls the plan forbids (R1 to R5).
func TestG3APIMount_NoWallClock(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Skip("cannot locate the test source")
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(thisFile), "mount.go"))
	if err != nil {
		t.Fatalf("read mount.go: %v", err)
	}
	for _, bad := range []string{"time.Now", "time.Sleep", "time.After", "time.Tick", "time.NewTimer", "time.NewTicker"} {
		if strings.Contains(string(raw), bad) {
			t.Fatalf("mount.go uses %s", bad)
		}
	}
}
