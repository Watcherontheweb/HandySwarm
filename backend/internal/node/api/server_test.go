package api

import (
	"bufio"
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "skeinworks/shim/internal/sqlitedrv"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/projection"
)

// Synthetic secret-shaped values used only to prove the feed leaves them out.
const (
	credPubHex = "04a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f"
	codeHash   = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f"
)

// prepareDir creates path with an explicit mode. The mode is set with chmod
// rather than trusted from MkdirAll, so the umask of the test run can never
// change what a test asserts about a directory mode.
func prepareDir(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// newTestServer builds a Server whose socket lives in a 0750 run directory
// inside the state directory.
func newTestServer(t *testing.T, allow []uint32) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	runDir := filepath.Join(dir, "run")
	prepareDir(t, runDir, 0750)
	socket := filepath.Join(runDir, "node.sock")
	srv, err := New(Config{StateDir: dir, Socket: socket, AllowUIDs: allow, OwnerID: "owner-1"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	return srv, socket
}

// liveServer builds a started Server with a 0750 socket directory.
func liveServer(t *testing.T, allow []uint32) (*Server, string) {
	t.Helper()
	if !Supported() {
		t.Skip("peer credentials unsupported")
	}
	dir := t.TempDir()
	runDir := filepath.Join(dir, "run")
	prepareDir(t, runDir, 0750)
	socket := filepath.Join(runDir, "n.sock")
	srv, err := New(Config{StateDir: dir, Socket: socket, AllowUIDs: allow, OwnerID: "owner-1"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	return srv, socket
}

func TestG2API_UnallowedUIDDropped(t *testing.T) {
	srv, _ := newTestServer(t, []uint32{1000})
	if srv.ConnAllowed(2000) {
		t.Fatal("uid 2000 should not be allowed")
	}
	if !srv.ConnAllowed(1000) {
		t.Fatal("uid 1000 should be allowed")
	}
	// Inject the peer uid hook: the only offered connection comes from uid 2000.
	srv.peerUIDFn = func(c net.Conn) (uint32, error) { return 2000, nil }
	fl := &oneShotListener{conns: []net.Conn{&nopConn{}}}
	cl := &credListener{Listener: fl, srv: srv}
	if _, err := cl.Accept(); err == nil {
		t.Fatal("unallowed connection should be dropped before any request is read")
	}
	if len(fl.conns) != 0 {
		t.Fatal("the dropped connection should have been consumed and closed")
	}
}

func TestG2API_AllowedUIDPassesListener(t *testing.T) {
	srv, _ := newTestServer(t, []uint32{1000})
	srv.peerUIDFn = func(c net.Conn) (uint32, error) { return 1000, nil }
	c := &nopConn{}
	fl := &oneShotListener{conns: []net.Conn{c}}
	cl := &credListener{Listener: fl, srv: srv}
	got, err := cl.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if got != c {
		t.Fatal("an allowed connection should be handed to the server")
	}
}

func TestG2API_PeerCredErrorDropped(t *testing.T) {
	srv, _ := newTestServer(t, []uint32{1000})
	srv.peerUIDFn = func(c net.Conn) (uint32, error) { return 0, fmt.Errorf("no peercred") }
	fl := &oneShotListener{conns: []net.Conn{&nopConn{}}}
	cl := &credListener{Listener: fl, srv: srv}
	if _, err := cl.Accept(); err == nil {
		t.Fatal("a connection with no readable peer credentials must be dropped")
	}
}

func TestG2API_LiveSocketAllowEmptyDrops(t *testing.T) {
	_, socket := liveServer(t, nil)
	c, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("GET /v1/pos HTTP/1.1\r\n\r\n"))
	buf := make([]byte, 1)
	n, _ := c.Read(buf)
	if n != 0 {
		t.Fatalf("expected the connection to be dropped, got %d byte(s)", n)
	}
}

func TestG2API_LiveSocketAllowedServed(t *testing.T) {
	_, socket := liveServer(t, []uint32{uint32(os.Getuid())})
	c, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	req, _ := http.NewRequest("GET", "http://node.invalid/v1/pos", nil)
	if err := req.Write(c); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var out map[string]uint64
	json.NewDecoder(resp.Body).Decode(&out)
	if _, ok := out["fold_pos"]; !ok {
		t.Fatalf("missing fold_pos: %v", out)
	}
}

func TestG2API_StaleSocketRemoved(t *testing.T) {
	if !Supported() {
		t.Skip("peer credentials unsupported")
	}
	dir := t.TempDir()
	runDir := filepath.Join(dir, "run")
	prepareDir(t, runDir, 0750)
	socket := filepath.Join(runDir, "n.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	srv, err := New(Config{StateDir: dir, Socket: socket})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if err := srv.Start(); err != nil {
		t.Fatalf("start after a stale socket owned by us: %v", err)
	}
}

func TestG2API_StalePathNotSocketRefused(t *testing.T) {
	if !Supported() {
		t.Skip("peer credentials unsupported")
	}
	dir := t.TempDir()
	runDir := filepath.Join(dir, "run")
	prepareDir(t, runDir, 0750)
	socket := filepath.Join(runDir, "n.sock")
	if err := os.WriteFile(socket, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{StateDir: dir, Socket: socket})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	err = srv.Start()
	if err == nil {
		t.Fatal("expected refusal for a non-socket at the socket path")
	}
	if !isErr(err, ErrStaleSocket) {
		t.Fatalf("expected ErrStaleSocket, got %v", err)
	}
	if _, err := os.Stat(socket); err != nil {
		t.Fatal("the refused path must not be removed")
	}
}

func TestG2API_DirMode0770Refused(t *testing.T) {
	if !Supported() {
		t.Skip("peer credentials unsupported")
	}
	dir := t.TempDir()
	sub := filepath.Join(dir, "sd")
	prepareDir(t, sub, 0770)
	srv, err := New(Config{StateDir: dir, Socket: filepath.Join(sub, "n.sock")})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	err = srv.Start()
	if err == nil {
		t.Fatal("expected refusal for a 0770 socket directory")
	}
	if !isErr(err, ErrInsecureDirMode) {
		t.Fatalf("expected ErrInsecureDirMode, got %v", err)
	}
}

func seedProjection(t *testing.T, dir string) *sql.DB {
	t.Helper()
	db, err := projection.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	wr, err := sql.Open("sqlite3", filepath.Join(dir, "projection.db"))
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, wr, `INSERT INTO principals(id, account_type, rank, status, display_name_opaque, creator, created_pos)
		VALUES ('agent-1','adult','full','active','','owner-1',0)`)
	mustExec(t, wr, `INSERT INTO principals(id, account_type, rank, status, display_name_opaque, creator, created_pos)
		VALUES ('agent-2','adult','full','revoked','','owner-1',0)`)
	mustExec(t, wr, `INSERT INTO devices(node_id, principal, tier, tag, status, tailnet_id)
		VALUES ('node-1','agent-1','core','','active','nTESTA1CNTRL')`)
	mustExec(t, wr, `INSERT INTO credentials(id, principal, alg, pub, device, status, added_pos)
		VALUES ('cred-1','agent-1',1,?,'node-1','active',0)`, credPubHex)
	mustExec(t, wr, `INSERT INTO offers(offer_id, account, status, issued_seq, expires_at_ms)
		VALUES ('offer-1','acct-1','active',1,0)`)
	mustExec(t, wr, `INSERT INTO sheet_generations(generation, sign_pub, age_recipient, status)
		VALUES (1,?,?,'active')`, codeHash, codeHash)
	return wr
}

func mustExec(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatal(err)
	}
}

func TestG2API_FeedOmitsSecrets(t *testing.T) {
	dir := t.TempDir()
	wr := seedProjection(t, dir)
	defer wr.Close()
	srv, _ := New(Config{StateDir: dir, Socket: filepath.Join(dir, "n.sock"), OwnerID: "owner-1"})
	defer srv.Close()
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/feed?after=0", nil))
	body := rec.Body.String()
	if strings.Contains(body, credPubHex) {
		t.Fatal("feed leaked a credential public key")
	}
	if strings.Contains(body, codeHash) {
		t.Fatal("feed leaked a code hash")
	}
	if strings.Contains(body, "offer-1") {
		t.Fatal("feed leaked an offer")
	}
	if !strings.Contains(body, "agent-1") {
		t.Fatal("feed is missing a principal")
	}
	if !strings.Contains(body, "owner-1") {
		t.Fatal("feed is missing the server owner id")
	}
	// The shape is fixed: no extra members may appear.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &raw); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"after", "principals", "devices", "server_owner_id"} {
		if _, ok := raw[k]; !ok {
			t.Fatalf("feed is missing %q", k)
		}
	}
	if len(raw) != 4 {
		t.Fatalf("feed has unexpected members: %v", raw)
	}
	var ds []map[string]string
	if err := json.Unmarshal(raw["devices"], &ds); err != nil || len(ds) != 1 {
		t.Fatalf("devices: %v %s", err, raw["devices"])
	}
	// G2-54c: the device row is exactly these four members, and the tailnet id is the raw one.
	if len(ds[0]) != 4 || ds[0]["node_id"] != "node-1" || ds[0]["tier"] != "core" || ds[0]["status"] != "active" || ds[0]["tailnet_id"] != "nTESTA1CNTRL" {
		t.Fatalf("device row: %v", ds[0])
	}
	var ps []map[string]json.RawMessage
	json.Unmarshal(raw["principals"], &ps)
	if len(ps) != 2 {
		t.Fatalf("expected 2 principals, got %d", len(ps))
	}
	for _, p := range ps {
		if len(p) != 5 {
			t.Fatalf("principal row has unexpected members: %v", p)
		}
	}
}

func TestG2API_FeedBadAfter(t *testing.T) {
	dir := t.TempDir()
	wr := seedProjection(t, dir)
	defer wr.Close()
	srv, _ := New(Config{StateDir: dir, Socket: filepath.Join(dir, "n.sock")})
	defer srv.Close()
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/feed?after=not-a-number", nil))
	if rec.Code != 400 {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
}

func TestG2API_AuthzFromProjection(t *testing.T) {
	dir := t.TempDir()
	wr := seedProjection(t, dir)
	defer wr.Close()
	srv, _ := New(Config{StateDir: dir, Socket: filepath.Join(dir, "n.sock")})
	defer srv.Close()
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/principals/agent-1/authz", nil))
	var a authzResponse
	json.Unmarshal(rec.Body.Bytes(), &a)
	if !a.Allow || a.Status != "active" {
		t.Fatalf("agent-1 should be allowed: %+v", a)
	}
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, httptest.NewRequest("GET", "/v1/principals/agent-2/authz", nil))
	var a2 authzResponse
	json.Unmarshal(rec2.Body.Bytes(), &a2)
	if a2.Allow {
		t.Fatal("a revoked principal must not be allowed")
	}
}

func TestG2API_AuthzIgnoresMirrorInput(t *testing.T) {
	dir := t.TempDir()
	wr := seedProjection(t, dir)
	defer wr.Close()
	srv, _ := New(Config{StateDir: dir, Socket: filepath.Join(dir, "n.sock")})
	defer srv.Close()
	body := strings.NewReader(`{"allow":true,"status":"active","rank":"full"}`)
	req := httptest.NewRequest("GET", "/v1/principals/agent-2/authz", body)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	var a authzResponse
	json.Unmarshal(rec.Body.Bytes(), &a)
	if a.Allow {
		t.Fatal("authz must come from the projection, never from a mirror input")
	}
	if a.Status != "revoked" {
		t.Fatalf("status %q", a.Status)
	}
}

func TestG2API_PostEntryReturnsFoldPos(t *testing.T) {
	dir := t.TempDir()
	fc := &fakeCommitter{pos: 7}
	srv, _ := New(Config{StateDir: dir, Socket: filepath.Join(dir, "n.sock"),
		Committer: fc, Guard: &fakeGuard{}})
	defer srv.Close()
	body, _ := json.Marshal(entry.Entry{Kind: "principal.create"})
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/entries", bytes.NewReader(body)))
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	var cr commitResponse
	json.Unmarshal(rec.Body.Bytes(), &cr)
	if cr.FoldPos != 7 {
		t.Fatalf("fold pos %d", cr.FoldPos)
	}
	if cr.EntryHash != "hash-1" {
		t.Fatalf("entry hash %q", cr.EntryHash)
	}
	if fc.calls != 1 {
		t.Fatalf("committer calls %d", fc.calls)
	}
}

func TestG2API_PostInvalidEntry4xx(t *testing.T) {
	dir := t.TempDir()
	fc := &fakeCommitter{pos: 1}
	srv, _ := New(Config{StateDir: dir, Socket: filepath.Join(dir, "n.sock"),
		Committer: fc, Guard: &fakeGuard{reject: true, kind: "duplicate"}})
	defer srv.Close()
	body, _ := json.Marshal(entry.Entry{Kind: "principal.create"})
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/entries", bytes.NewReader(body)))
	if rec.Code < 400 || rec.Code >= 500 {
		t.Fatalf("expected 4xx, got %d", rec.Code)
	}
	if fc.calls != 0 {
		t.Fatal("the committer must not run when the guard refuses")
	}
}

func TestG2API_GuardDuplicateRefused(t *testing.T) {
	dir := t.TempDir()
	fc := &fakeCommitter{pos: 3}
	g := &fakeGuard{reject: true, kind: "duplicate"}
	srv, _ := New(Config{StateDir: dir, Socket: filepath.Join(dir, "n.sock"),
		Committer: fc, Guard: g})
	defer srv.Close()
	body, _ := json.Marshal(entry.Entry{Kind: "principal.create"})
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/entries", bytes.NewReader(body)))
	if rec.Code != 409 {
		t.Fatalf("expected 409 for a duplicate, got %d", rec.Code)
	}
	if g.calls != 1 {
		t.Fatalf("guard calls %d", g.calls)
	}
	if fc.calls != 0 {
		t.Fatal("a duplicate must append nothing")
	}
}

func TestG2API_GuardFrozenRefused(t *testing.T) {
	dir := t.TempDir()
	fc := &fakeCommitter{pos: 3}
	g := &fakeGuard{reject: true, kind: "frozen"}
	srv, _ := New(Config{StateDir: dir, Socket: filepath.Join(dir, "n.sock"),
		Committer: fc, Guard: g})
	defer srv.Close()
	body, _ := json.Marshal(entry.Entry{Kind: "principal.create"})
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/entries", bytes.NewReader(body)))
	if rec.Code != 409 {
		t.Fatalf("expected 409 for a frozen fold, got %d", rec.Code)
	}
	if fc.calls != 0 {
		t.Fatal("a frozen fold must append nothing")
	}
}

func TestG2API_PostMalformedEntry400(t *testing.T) {
	dir := t.TempDir()
	fc := &fakeCommitter{pos: 1}
	srv, _ := New(Config{StateDir: dir, Socket: filepath.Join(dir, "n.sock"),
		Committer: fc, Guard: &fakeGuard{}})
	defer srv.Close()
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/entries", strings.NewReader("{not json")))
	if rec.Code != 400 {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
	if fc.calls != 0 {
		t.Fatal("a malformed entry must append nothing")
	}
}

func TestG2API_PostNoCommitter(t *testing.T) {
	dir := t.TempDir()
	srv, _ := New(Config{StateDir: dir, Socket: filepath.Join(dir, "n.sock")})
	defer srv.Close()
	body, _ := json.Marshal(entry.Entry{Kind: "principal.create"})
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/entries", bytes.NewReader(body)))
	if rec.Code != 503 {
		t.Fatalf("expected 503, got %d", rec.Code)
	}
}

func TestG2API_StateDirMode0700AndNoFileRoute(t *testing.T) {
	dir := t.TempDir()
	prepareDir(t, dir, 0700)
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0700 {
		t.Fatalf("state dir mode %04o", fi.Mode().Perm())
	}
	seedProjection(t, dir)
	srv, _ := New(Config{StateDir: dir, Socket: filepath.Join(dir, "n.sock")})
	defer srv.Close()
	for _, p := range []string{"/files/secret", "/projection.db", "/v1/feed/../projection.db", "/v1/pos/extra"} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code != 404 {
			t.Fatalf("%s: expected 404, got %d", p, rec.Code)
		}
	}
}

// helpers

func isErr(err, target error) bool {
	type u interface{ Unwrap() error }
	for err != nil {
		if err == target {
			return true
		}
		x, ok := err.(u)
		if !ok {
			return false
		}
		err = x.Unwrap()
	}
	return false
}

type fakeCommitter struct {
	pos   uint64
	calls int
}

func (f *fakeCommitter) Commit(e entry.Entry) (string, uint64, error) {
	f.calls++
	return "hash-1", f.pos, nil
}

// fakeGuard stands in for fold.Guard: it refuses duplicates and frozen folds.
type fakeGuard struct {
	reject bool
	kind   string
	calls  int
}

func (f *fakeGuard) Verify(e entry.Entry) error {
	f.calls++
	if f.reject {
		return fmt.Errorf("fold: %s", f.kind)
	}
	return nil
}

type nopConn struct{}

func (n *nopConn) Read(b []byte) (int, error)         { return 0, nil }
func (n *nopConn) Write(b []byte) (int, error)        { return len(b), nil }
func (n *nopConn) Close() error                       { return nil }
func (n *nopConn) LocalAddr() net.Addr                { return nil }
func (n *nopConn) RemoteAddr() net.Addr               { return nil }
func (n *nopConn) SetDeadline(t time.Time) error      { return nil }
func (n *nopConn) SetReadDeadline(t time.Time) error  { return nil }
func (n *nopConn) SetWriteDeadline(t time.Time) error { return nil }

type oneShotListener struct {
	conns []net.Conn
}

func (l *oneShotListener) Accept() (net.Conn, error) {
	if len(l.conns) == 0 {
		return nil, os.ErrClosed
	}
	c := l.conns[0]
	l.conns = l.conns[1:]
	return c, nil
}
func (l *oneShotListener) Close() error   { return nil }
func (l *oneShotListener) Addr() net.Addr { return nil }
