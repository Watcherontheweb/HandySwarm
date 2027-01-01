package embedded

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/initflow"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/peer"
)

const testAuthKey = "tskey-auth-synthetic-0123456789abcdef"

var _ initflow.Embedded = (*Node)(nil) // the adapter is what initflow (G2-13) expects

func stateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func newNode(t *testing.T) (*Node, *fakeDriver, *logCapture, string) {
	t.Helper()
	dir := stateDir(t)
	fd := newFakeDriver()
	lc := &logCapture{}
	n, err := NewNode(NodeConfig{StateDir: dir, Hostname: "signing-test", Driver: fd, Logger: lc.log})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	t.Cleanup(func() { n.Close() })
	return n, fd, lc, dir
}

func promptOnce(count *int, key string) func() (string, error) {
	return func() (string, error) { *count++; return key, nil }
}

// ---- whois

func TestG2Embedded_WhoisReturnsTheNodeAndTagsForTheAddressTheServerSaw(t *testing.T) {
	fd := newFakeDriver()
	fd.table["100.64.0.7"] = fakePeer{node: "node-laptop-1", tags: []string{"tag:signing"}}
	w := NewWhois(fd)
	p, err := w.Lookup(context.Background(), "100.64.0.7:51234")
	if err != nil || p.NodeID != "node-laptop-1" || len(p.Tags) != 1 || p.Tags[0] != "tag:signing" {
		t.Fatalf("Lookup = %+v, %v", p, err)
	}
	if got := fd.askedCopy(); len(got) != 1 || got[0] != "100.64.0.7:51234" {
		t.Errorf("the driver was asked %v, want the address exactly as given", got)
	}
	var _ peer.Whois = w
}

func TestG2Embedded_ForwardedHeadersNeverChangeWhoWeAsk(t *testing.T) {
	fd := newFakeDriver()
	fd.table["127.0.0.1"] = fakePeer{node: "node-real"}
	fd.table["100.64.0.9"] = fakePeer{node: "node-spoofed"}
	var got peer.Peer
	h := peer.Require(NewWhois(fd), nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = peer.PeerFrom(r.Context())
	}))
	srv := httptest.NewServer(h)
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL, nil)
	req.Header.Set("X-Forwarded-For", "100.64.0.9")
	req.Header.Set("Forwarded", "for=100.64.0.9")
	req.Header.Set("X-Real-IP", "100.64.0.9")
	req.Header.Set("X-Forwarded-Host", "100.64.0.9")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got.NodeID != "node-real" {
		t.Errorf("identified as %q, want node-real (the connection's own address)", got.NodeID)
	}
	for _, a := range fd.askedCopy() {
		if strings.Contains(a, "100.64.0.9") {
			t.Errorf("the driver was asked about a forwarded address: %s", a)
		}
	}
}

func TestG2Embedded_AddressForms(t *testing.T) {
	for _, addr := range []string{"100.64.0.7:443", "[fd" + "7a:115c:a1e0::1]:8443", "100.64.0.7", "fd" + "7a:115c:a1e0::1", "[::1]:5555"} {
		fd := newFakeDriver()
		host := addr
		if h, _, err := net.SplitHostPort(addr); err == nil {
			host = h
		}
		fd.table[strings.Trim(host, "[]")] = fakePeer{node: "node-x"}
		p, err := NewWhois(fd).Lookup(context.Background(), addr)
		if err != nil || p.NodeID != "node-x" {
			t.Errorf("%q: %+v, %v", addr, p, err)
		}
	}
}

func TestG2Embedded_UnknownPeerCases(t *testing.T) {
	for _, addr := range []string{"", "not-an-address", "host.example:80", ":80", "[::1", "100.64.0.7:99999999", "100.64.0.7:http:x", "100.64.0.7 :80"} {
		fd := newFakeDriver()
		fd.table["100.64.0.7"] = fakePeer{node: "node-x"}
		_, err := NewWhois(fd).Lookup(context.Background(), addr)
		if !errors.Is(err, peer.ErrUnknownPeer) {
			t.Errorf("address %q: %v, want peer.ErrUnknownPeer", addr, err)
		}
		if a := fd.askedCopy(); len(a) != 0 {
			t.Errorf("address %q was malformed but the driver was asked %v", addr, a)
		}
	}
	fd := newFakeDriver()
	fd.whoisErr = errors.New("daemon unreachable")
	if _, err := NewWhois(fd).Lookup(context.Background(), "100.64.0.7:1"); !errors.Is(err, peer.ErrUnknownPeer) {
		t.Errorf("driver error: %v", err)
	}
	fd = newFakeDriver()
	fd.table["100.64.0.7"] = fakePeer{node: ""}
	if _, err := NewWhois(fd).Lookup(context.Background(), "100.64.0.7:1"); !errors.Is(err, peer.ErrUnknownPeer) {
		t.Errorf("empty node id: %v", err)
	}
	if _, err := NewWhois(nil).Lookup(context.Background(), "100.64.0.7:1"); !errors.Is(err, peer.ErrUnknownPeer) {
		t.Errorf("no driver: %v", err)
	}
}

func TestG2Embedded_RequireGives403OnWhoisFailureAnd429WhenTheBucketIsEmpty(t *testing.T) {
	fd := newFakeDriver()
	fd.whoisErr = errors.New("daemon unreachable")
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true })
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "100.64.0.7:1"
	peer.Require(NewWhois(fd), nil, next).ServeHTTP(rec, req)
	if rec.Code != 403 || called {
		t.Errorf("whois failure: %d, handler called %v", rec.Code, called)
	}

	fd = newFakeDriver()
	fd.table["100.64.0.7"] = fakePeer{node: "node-a"}
	b := peer.NewBucket(0, 1, func() int64 { return 1000 })
	h := peer.Require(NewWhois(fd), b, next)
	codes := []int{}
	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "100.64.0.7:1"
		h.ServeHTTP(rec, req)
		codes = append(codes, rec.Code)
		if i == 1 && rec.Header().Get("Retry-After") != "1" {
			t.Error("no Retry-After on 429")
		}
	}
	if codes[0] != 200 || codes[1] != 429 {
		t.Errorf("codes = %v, want [200 429]", codes)
	}
}

func TestG2Embedded_WhoisSourceReadsNoHeader(t *testing.T) {
	src, err := os.ReadFile("whois.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{".Header", "Forwarded", "X-Real"} {
		for _, line := range strings.Split(string(src), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			if strings.Contains(line, bad) {
				t.Errorf("whois.go touches %q outside a comment: %s", bad, line)
			}
		}
	}
}

// ---- join

func TestG2Embedded_UpWithAKnownIdentityNeverAsksForAKey(t *testing.T) {
	n, fd, _, _ := newNode(t)
	fd.known = true
	prompts := 0
	id, err := n.Up(promptOnce(&prompts, testAuthKey))
	if err != nil || string(id) != "node-signing-1" {
		t.Fatalf("Up = %q, %v", id, err)
	}
	if prompts != 0 || len(fd.starts) != 0 {
		t.Errorf("prompts %d, driver starts %d, want none", prompts, len(fd.starts))
	}
	if got, ok := n.Identity(); !ok || string(got) != "node-signing-1" {
		t.Errorf("Identity = %q %v", got, ok)
	}
}

func TestG2Embedded_UpWithoutAnIdentityAsksOnceAndStartsWithTheKey(t *testing.T) {
	n, fd, _, dir := newNode(t)
	if _, ok := n.Identity(); ok {
		t.Fatal("a fresh node reports an identity")
	}
	prompts := 0
	id, err := n.Up(promptOnce(&prompts, testAuthKey))
	if err != nil || string(id) != "node-signing-1" {
		t.Fatalf("Up = %q, %v", id, err)
	}
	if prompts != 1 || len(fd.starts) != 1 {
		t.Fatalf("prompts %d, starts %d, want 1 and 1", prompts, len(fd.starts))
	}
	cfg := fd.starts[0]
	if cfg.AuthKey != testAuthKey || cfg.Hostname != "signing-test" || cfg.StateDir != filepath.Join(dir, "tailnet") {
		t.Errorf("driver config = %+v", cfg)
	}
	// a second Up (a restart) asks for nothing
	n2, _, _, _ := newNodeOver(t, fd, dir)
	if _, err := n2.Up(promptOnce(&prompts, testAuthKey)); err != nil || prompts != 1 {
		t.Errorf("second Up: %v, prompts %d", err, prompts)
	}
}

// newNodeOver builds a second Node over the same driver and state, as a restart would.
func newNodeOver(t *testing.T, fd *fakeDriver, dir string) (*Node, *fakeDriver, *logCapture, string) {
	t.Helper()
	lc := &logCapture{}
	n, err := NewNode(NodeConfig{StateDir: dir, Hostname: "signing-test", Driver: fd, Logger: lc.log})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	return n, fd, lc, dir
}

func TestG2Embedded_AFailingStartReturnsTheErrorAndNoIdentity(t *testing.T) {
	n, fd, lc, _ := newNode(t)
	fd.startErr = errors.New("control plane refused key " + testAuthKey)
	prompts := 0
	id, err := n.Up(promptOnce(&prompts, testAuthKey))
	if err == nil || id != nil {
		t.Fatalf("Up = %q, %v, want an error and no identity", id, err)
	}
	if strings.Contains(err.Error(), testAuthKey) {
		t.Errorf("the error carries the auth key: %v", err)
	}
	if !strings.Contains(err.Error(), "control plane refused") {
		t.Errorf("the cause is lost: %v", err)
	}
	if _, ok := n.Identity(); ok {
		t.Error("an identity exists after a failed start")
	}
	if strings.Contains(lc.all(), testAuthKey) {
		t.Error("the log carries the auth key")
	}
}

func TestG2Embedded_NoKeyOrAFailingPromptNeverStartsTheDriver(t *testing.T) {
	n, fd, _, _ := newNode(t)
	if _, err := n.Up(func() (string, error) { return "", nil }); !errors.Is(err, ErrNoAuthKey) {
		t.Errorf("empty key: %v, want ErrNoAuthKey", err)
	}
	if _, err := n.Up(func() (string, error) { return "   \n", nil }); !errors.Is(err, ErrNoAuthKey) {
		t.Errorf("blank key: %v, want ErrNoAuthKey", err)
	}
	boom := errors.New("input closed")
	if _, err := n.Up(func() (string, error) { return "", boom }); !errors.Is(err, boom) {
		t.Errorf("prompt error: %v", err)
	}
	if _, err := n.Up(nil); err == nil {
		t.Error("Up with no prompt function and no identity succeeded")
	}
	if len(fd.starts) != 0 {
		t.Error("the driver was started without a key")
	}
}

func TestG2Embedded_TheAuthKeyIsInNoLogNoStateFileAndNoError(t *testing.T) {
	n, _, lc, dir := newNode(t)
	prompts := 0
	if _, err := n.Up(promptOnce(&prompts, testAuthKey)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(lc.all(), testAuthKey) {
		t.Error("a log line carries the auth key")
	}
	hits, err := keystore.FindSecret(dir, [][]byte{[]byte(testAuthKey)})
	if err != nil || len(hits) != 0 {
		t.Errorf("the auth key is in the state directory: %v %v", hits, err)
	}
	// the node's own copy of the config is cleared after Start
	if n.cfg.AuthKey != "" {
		t.Error("the Node still holds the auth key after Start")
	}
}

func TestG2Embedded_StartFromStoredStateNeedsAnIdentityAndNoKey(t *testing.T) {
	n, fd, _, _ := newNode(t)
	if err := n.Start(context.Background()); !errors.Is(err, ErrNoIdentity) {
		t.Errorf("Start with no identity = %v, want ErrNoIdentity", err)
	}
	fd.known = true
	if err := n.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fd.starts) != 1 || fd.starts[0].AuthKey != "" {
		t.Errorf("Start config = %+v, want no auth key", fd.starts)
	}
}

func TestG2Embedded_ListenNeedsAStartedNodeAndCloseIsIdempotent(t *testing.T) {
	n, fd, _, _ := newNode(t)
	if _, err := n.Listen("127.0.0.1:0"); !errors.Is(err, ErrNotStarted) {
		t.Errorf("Listen before start = %v, want ErrNotStarted", err)
	}
	prompts := 0
	if _, err := n.Up(promptOnce(&prompts, testAuthKey)); err != nil {
		t.Fatal(err)
	}
	l, err := n.Listen(":443")
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if fd.closed != 1 {
		t.Errorf("driver closed %d times, want 1", fd.closed)
	}
}

// ---- state directory

func TestG2Embedded_StateDirectoryRules(t *testing.T) {
	// missing: created 0700
	dir := stateDir(t)
	got, err := EnsureStateDir(dir)
	if err != nil || got != filepath.Join(dir, "tailnet") {
		t.Fatalf("EnsureStateDir = %q, %v", got, err)
	}
	if st, _ := os.Stat(got); st.Mode().Perm() != 0o700 || !st.IsDir() {
		t.Errorf("created with mode %v", st.Mode())
	}
	if _, err := EnsureStateDir(dir); err != nil {
		t.Errorf("second call: %v", err)
	}
	// group bits
	if err := os.Chmod(got, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureStateDir(dir); !errors.Is(err, ErrUnsafeState) {
		t.Errorf("0750: %v, want ErrUnsafeState", err)
	}
	// symlink
	dir2 := stateDir(t)
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir2, "tailnet")); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureStateDir(dir2); !errors.Is(err, ErrUnsafeState) {
		t.Errorf("symlink: %v, want ErrUnsafeState", err)
	}
	// a file in the place
	dir3 := stateDir(t)
	if err := os.WriteFile(filepath.Join(dir3, "tailnet"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureStateDir(dir3); !errors.Is(err, ErrUnsafeState) {
		t.Errorf("file in place: %v, want ErrUnsafeState", err)
	}
	// an unsafe parent is refused too, and NewNode refuses before anything runs
	fd := newFakeDriver()
	if _, err := NewNode(NodeConfig{StateDir: dir3, Driver: fd}); !errors.Is(err, ErrUnsafeState) {
		t.Errorf("NewNode over a file: %v", err)
	}
	if _, err := NewNode(NodeConfig{StateDir: "", Driver: fd}); err == nil {
		t.Error("NewNode with no state dir succeeded")
	}
	if _, err := NewNode(NodeConfig{StateDir: dir, Driver: nil}); err == nil {
		t.Error("NewNode with no driver succeeded")
	}
}

// ---- real driver, default build

func TestG2Embedded_TheDefaultBuildHasNoRealDriver(t *testing.T) {
	d, err := NewRealDriver("")
	if RealDriverBuilt {
		t.Skip("built with the tsnet tag")
	}
	if !errors.Is(err, ErrNoEmbeddedNode) || d != nil {
		t.Errorf("NewRealDriver = %v, %v, want ErrNoEmbeddedNode", d, err)
	}
	if !strings.Contains(ErrNoEmbeddedNode.Error(), "the embedded tailnet node is not built into this binary") {
		t.Errorf("message = %q", ErrNoEmbeddedNode)
	}
}

// ---- listener

func TestG2Embedded_ServeAnswersOverLoopbackAndStopsWhenTheContextEnds(t *testing.T) {
	n, _, _, _ := newNode(t)
	prompts := 0
	if _, err := n.Up(promptOnce(&prompts, testAuthKey)); err != nil {
		t.Fatal(err)
	}
	l, err := n.Listen(":443")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "signing shell") })
	go func() { done <- Serve(ctx, l, h, ServeConfig{}) }()
	resp, err := http.Get("http://" + l.Addr().String() + "/sign/x")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "signing shell" {
		t.Errorf("body = %q", body)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Serve after cancel = %v, want nil", err)
	}
}

func TestG2Embedded_ServeDefaultsAreSetAndOnlyTheGivenHandlerIsMounted(t *testing.T) {
	cfg := ServeConfig{}.withDefaults()
	if cfg.ReadHeaderTimeout <= 0 || cfg.IdleTimeout <= 0 {
		t.Errorf("defaults = %+v", cfg)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, l, nil, ServeConfig{}) }() // no handler: nothing is routed
	resp, err := http.Get("http://" + l.Addr().String() + "/anything")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Errorf("an unmounted path gave %d, want 404 (the adapter adds no route)", resp.StatusCode)
	}
	cancel()
	<-done
}
