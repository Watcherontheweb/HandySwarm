package signing

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/peer"
)

// Synthetic fixtures only.
const (
	rsHost = "node-r.example"
	rsAddr = "node-r.example:5443"
	rsPeer = "node-r"
	rsTab  = "tab-0001"
)

type rsWhois struct{ peers map[string]peer.Peer }

func (w rsWhois) Lookup(_ context.Context, addr string) (peer.Peer, error) {
	p, ok := w.peers[addr]
	if !ok {
		return peer.Peer{}, peer.ErrUnknownPeer
	}
	return p, nil
}

type rsRand struct {
	ctr uint64
	buf []byte
}

func (r *rsRand) Read(p []byte) (int, error) {
	for i := range p {
		if len(r.buf) == 0 {
			var b [8]byte
			binary.BigEndian.PutUint64(b[:], r.ctr)
			r.ctr++
			s := sha256.Sum256(b[:])
			r.buf = s[:]
		}
		p[i] = r.buf[0]
		r.buf = r.buf[1:]
	}
	return len(p), nil
}

// countingHead is the sheet view at the fold head, counting every read.
type countingHead struct {
	inner SheetHead
	reads int
}

func (c *countingHead) ActiveSheetGeneration() (uint32, error) {
	c.reads++
	return c.inner.ActiveSheetGeneration()
}

func (c *countingHead) SheetGeneration(g uint32) (ed25519.PublicKey, string, bool, error) {
	c.reads++
	return c.inner.SheetGeneration(g)
}

// countingVerifier checks Ed25519 for real and counts calls.
type countingVerifier struct{ calls int }

func (v *countingVerifier) Verify(pub ed25519.PublicKey, msg, sig []byte) bool {
	v.calls++
	return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, msg, sig)
}

func rsKey(tag byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{tag}, ed25519.SeedSize))
}

// rsState is a fold head whose sheet moved from generation 1 (key 0x51) to
// generation 2 (key 0x52) by a recovery; generation 1 is retired.
func rsState() *fold.State {
	st := fold.NewState()
	g1 := rsKey(0x51).Public().(ed25519.PublicKey)
	g2 := rsKey(0x52).Public().(ed25519.PublicKey)
	st.Sheet = genesis.SheetRef{Generation: 2, SignPub: g2, AgeRecipient: bytes.Repeat([]byte{7}, 32)}
	st.SheetHistory = map[string]*fold.SheetGeneration{
		"1": {Generation: 1, SignPub: g1, Status: fold.SheetRetired},
		"2": {Generation: 2, SignPub: g2, Status: fold.SheetActive},
	}
	return st
}

type rsEnv struct {
	handler  http.Handler
	rs       *RecoverSheet
	head     *countingHead
	verifier *countingVerifier
	delay    *peer.FailureDelay
	slept    []time.Duration
	logs     []string
	now      int64
	st       *fold.State
}

func newRSEnv(t *testing.T, bucket *peer.Bucket) *rsEnv {
	t.Helper()
	env := &rsEnv{now: 1000, st: rsState(), delay: peer.NewFailureDelay(), verifier: &countingVerifier{}}
	env.head = &countingHead{inner: FoldSheetHead(func() *fold.State { return env.st })}
	rs, err := NewRecoverSheet(RecoverSheetConfig{
		Head:     env.head,
		Verifier: env.verifier,
		Delay:    env.delay,
		Sleep:    func(d time.Duration) { env.slept = append(env.slept, d) },
		Clock:    func() int64 { return env.now },
		Rand:     &rsRand{},
		TTLMs:    genesis.DefaultPolicy().SigningRequestTTLMs,
	})
	if err != nil {
		t.Fatal(err)
	}
	env.rs = rs
	if bucket == nil {
		bucket = peer.NewBucket(1000, 100, func() int64 { return env.now })
	}
	env.handler = NewHandler(HandlerConfig{
		Whois:     rsWhois{peers: map[string]peer.Peer{rsAddr: {NodeID: rsPeer}}},
		Bucket:    bucket,
		Store:     NewStore(func() int64 { return env.now }, &rsRand{ctr: 1 << 40}, fakePoPInternal{}),
		Hostnames: []string{rsHost},
		Origins:   []string{"https://" + rsHost},
		RPID:      rsHost,
		Logger:    func(l string) { env.logs = append(env.logs, l) },
		Recover:   rs,
	})
	return env
}

type fakePoPInternal struct{}

func (fakePoPInternal) Verify(_, _, _ []byte) error { return nil }

func (env *rsEnv) post(t *testing.T, path, body, addr string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.RemoteAddr = addr
	r.Host = rsHost
	rw := httptest.NewRecorder()
	env.handler.ServeHTTP(rw, r)
	return rw
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (env *rsEnv) nonce(t *testing.T, tab string) (uint32, string) {
	t.Helper()
	rw := env.post(t, RecoverSheetPath, mustJSON(t, map[string]any{"phase": "nonce", "tab_session_id": tab}), rsAddr)
	if rw.Code != http.StatusOK {
		t.Fatalf("nonce phase: %d %s", rw.Code, rw.Body.String())
	}
	var out struct {
		Generation uint32 `json:"generation"`
		NodeNonce  string `json:"node_nonce"`
	}
	dec := json.NewDecoder(rw.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out.Generation, out.NodeNonce
}

func proveBody(t *testing.T, key ed25519.PrivateKey, signTab, sendTab string, gen uint32, nonce string) string {
	t.Helper()
	msg, err := RecoverSheetProofBytes(signTab, gen, nonce)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(key, msg)
	return mustJSON(t, map[string]any{
		"phase": "prove", "tab_session_id": sendTab, "generation": gen, "node_nonce": nonce,
		"sig": base64.StdEncoding.EncodeToString(sig),
	})
}

func (env *rsEnv) prove(t *testing.T, key ed25519.PrivateKey, signTab, sendTab string, gen uint32, nonce string) *httptest.ResponseRecorder {
	t.Helper()
	return env.post(t, RecoverSheetPath, proveBody(t, key, signTab, sendTab, gen, nonce), rsAddr)
}

func credentialOf(t *testing.T, rw *httptest.ResponseRecorder) string {
	t.Helper()
	var out exchangeResponse
	dec := json.NewDecoder(rw.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out.Credential
}

func TestG2RecoverPage_HappyPath(t *testing.T) {
	env := newRSEnv(t, nil)
	gen, nonce := env.nonce(t, rsTab)
	if gen != 2 || len(nonce) != 64 {
		t.Fatalf("nonce phase gave generation %d, nonce of %d characters", gen, len(nonce))
	}
	rw := env.prove(t, rsKey(0x52), rsTab, rsTab, gen, nonce)
	if rw.Code != http.StatusOK {
		t.Fatalf("prove: %d %s", rw.Code, rw.Body.String())
	}
	cred := credentialOf(t, rw)
	if len(cred) != 64 {
		t.Fatalf("credential of %d characters, want the 64 of a page credential", len(cred))
	}
	// The credential is tab bound and serves the sheet.recover ceremony only.
	if _, err := env.rs.RedeemCredential(cred, rsPeer, "tab-other"); err == nil {
		t.Fatal("credential worked for another tab")
	}
	if _, err := env.rs.RedeemCredential(cred, "node-other", rsTab); err == nil {
		t.Fatal("credential worked for another node")
	}
	g, err := env.rs.RedeemCredential(cred, rsPeer, rsTab)
	if err != nil || g != 2 {
		t.Fatalf("redeem: generation %d, %v", g, err)
	}
	if _, err := env.rs.RedeemCredential(cred, rsPeer, rsTab); err == nil {
		t.Fatal("credential redeemed twice")
	}
	// It is not a signing page credential.
	rw = env.post(t, "/sign/request", mustJSON(t, map[string]string{"credential": cred, "tab": rsTab}), rsAddr)
	if rw.Code != http.StatusForbidden {
		t.Fatalf("recovery credential on /sign/request: %d", rw.Code)
	}
	checkSecurityHeadersInternal(t, rw)
}

func checkSecurityHeadersInternal(t *testing.T, rw *httptest.ResponseRecorder) {
	t.Helper()
	if rw.Header().Get("Content-Security-Policy") != securityPolicy || rw.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("security headers missing")
	}
}

func TestG2RecoverPage_EmptyBucketDoesNoWork(t *testing.T) {
	env := newRSEnv(t, peer.NewBucket(0, 0, func() int64 { return 1000 }))
	for _, body := range []string{
		mustJSON(t, map[string]any{"phase": "nonce", "tab_session_id": rsTab}),
		proveBody(t, rsKey(0x52), rsTab, rsTab, 2, strings.Repeat("ab", 32)),
	} {
		rw := env.post(t, RecoverSheetPath, body, rsAddr)
		if rw.Code != http.StatusTooManyRequests {
			t.Fatalf("empty bucket: %d", rw.Code)
		}
	}
	if env.verifier.calls != 0 || env.head.reads != 0 {
		t.Fatalf("work before the bucket allowed it: %d verifier calls, %d head reads", env.verifier.calls, env.head.reads)
	}
	if env.delay.Delay(rsPeer) != 0 || len(env.slept) != 0 {
		t.Fatal("a flood refusal touched the failure delay")
	}
}

func TestG2RecoverPage_RevokedGenerationOldKeyFails(t *testing.T) {
	env := newRSEnv(t, nil)
	old := rsKey(0x51)
	// The old generation by number.
	_, nonce := env.nonce(t, rsTab)
	if rw := env.prove(t, old, rsTab, rsTab, 1, nonce); rw.Code != http.StatusForbidden {
		t.Fatalf("old generation: %d", rw.Code)
	}
	// The old key claiming the active generation.
	_, nonce = env.nonce(t, rsTab)
	if rw := env.prove(t, old, rsTab, rsTab, 2, nonce); rw.Code != http.StatusForbidden {
		t.Fatalf("old key: %d", rw.Code)
	}
	// An unknown, newer generation.
	_, nonce = env.nonce(t, rsTab)
	if rw := env.prove(t, rsKey(0x53), rsTab, rsTab, 3, nonce); rw.Code != http.StatusForbidden {
		t.Fatalf("unknown generation: %d", rw.Code)
	}
	// A rotation revoked generation 2 and made 3 active: 2 now fails too.
	env.st.SheetHistory["2"].Status = fold.SheetRevoked
	g3 := rsKey(0x53).Public().(ed25519.PublicKey)
	env.st.SheetHistory["3"] = &fold.SheetGeneration{Generation: 3, SignPub: g3, Status: fold.SheetActive}
	env.st.Sheet = genesis.SheetRef{Generation: 3, SignPub: g3, AgeRecipient: bytes.Repeat([]byte{7}, 32)}
	_, nonce = env.nonce(t, rsTab)
	if rw := env.prove(t, rsKey(0x52), rsTab, rsTab, 2, nonce); rw.Code != http.StatusForbidden {
		t.Fatalf("revoked generation: %d", rw.Code)
	}
	gen, nonce := env.nonce(t, rsTab)
	if rw := env.prove(t, rsKey(0x53), rsTab, rsTab, gen, nonce); rw.Code != http.StatusOK {
		t.Fatalf("active generation 3: %d", rw.Code)
	}
}

func TestG2RecoverPage_WrongTabFails(t *testing.T) {
	env := newRSEnv(t, nil)
	gen, nonce := env.nonce(t, rsTab)
	// Signed over another tab id, sent for this one.
	if rw := env.prove(t, rsKey(0x52), "tab-9999", rsTab, gen, nonce); rw.Code != http.StatusForbidden {
		t.Fatalf("wrong tab in the tuple: %d", rw.Code)
	}
	// A nonce issued to one tab, presented by another (a foreign nonce).
	gen, nonce = env.nonce(t, rsTab)
	if rw := env.prove(t, rsKey(0x52), "tab-9999", "tab-9999", gen, nonce); rw.Code != http.StatusForbidden {
		t.Fatalf("foreign nonce: %d", rw.Code)
	}
	// A nonce from another peer.
	gen, nonce = env.nonce(t, rsTab)
	env.rs.mu.Lock()
	env.rs.nonces[nonce].node = "node-other"
	env.rs.mu.Unlock()
	if rw := env.prove(t, rsKey(0x52), rsTab, rsTab, gen, nonce); rw.Code != http.StatusForbidden {
		t.Fatalf("nonce of another peer: %d", rw.Code)
	}
}

func TestG2RecoverPage_NonceReplayFails(t *testing.T) {
	env := newRSEnv(t, nil)
	gen, nonce := env.nonce(t, rsTab)
	if rw := env.prove(t, rsKey(0x52), rsTab, rsTab, gen, nonce); rw.Code != http.StatusOK {
		t.Fatalf("first proof: %d", rw.Code)
	}
	if rw := env.prove(t, rsKey(0x52), rsTab, rsTab, gen, nonce); rw.Code != http.StatusForbidden {
		t.Fatalf("replay: %d", rw.Code)
	}
	// A failed presentation also uses the nonce up.
	gen, nonce = env.nonce(t, rsTab)
	_ = env.prove(t, rsKey(0x51), rsTab, rsTab, gen, nonce)
	if rw := env.prove(t, rsKey(0x52), rsTab, rsTab, gen, nonce); rw.Code != http.StatusForbidden {
		t.Fatalf("nonce reused after a failure: %d", rw.Code)
	}
	// A nonce never issued.
	if rw := env.prove(t, rsKey(0x52), rsTab, rsTab, gen, strings.Repeat("cd", 32)); rw.Code != http.StatusForbidden {
		t.Fatalf("unknown nonce: %d", rw.Code)
	}
	// An expired nonce stays dead when the clock steps back.
	gen, nonce = env.nonce(t, rsTab)
	env.now += genesis.DefaultPolicy().SigningRequestTTLMs
	if rw := env.prove(t, rsKey(0x52), rsTab, rsTab, gen, nonce); rw.Code != http.StatusForbidden {
		t.Fatalf("expired nonce: %d", rw.Code)
	}
	env.now = 1000
	if rw := env.prove(t, rsKey(0x52), rsTab, rsTab, gen, nonce); rw.Code != http.StatusForbidden {
		t.Fatalf("expired nonce came back: %d", rw.Code)
	}
}

func TestG2RecoverPage_UnknownPeerForbidden(t *testing.T) {
	env := newRSEnv(t, nil)
	rw := env.post(t, RecoverSheetPath, mustJSON(t, map[string]any{"phase": "nonce", "tab_session_id": rsTab}), "203.0.113.9:4000")
	if rw.Code != http.StatusForbidden {
		t.Fatalf("unknown peer: %d", rw.Code)
	}
	if env.head.reads != 0 || env.verifier.calls != 0 {
		t.Fatal("work for an unknown peer")
	}
}

func TestG2RecoverPage_RefusesBadBodies(t *testing.T) {
	env := newRSEnv(t, nil)
	cases := map[string]string{
		"too large":     mustJSON(t, map[string]any{"phase": "nonce", "tab_session_id": strings.Repeat("a", 8*1024)}),
		"words":         `{"phase":"prove","tab_session_id":"tab-0001","words":"alpha beta gamma"}`,
		"seed":          `{"phase":"nonce","tab_session_id":"tab-0001","seed":"00"}`,
		"unknown phase": `{"phase":"derive","tab_session_id":"tab-0001"}`,
		"trailing":      `{"phase":"nonce","tab_session_id":"tab-0001"}{}`,
		"no tab":        `{"phase":"nonce"}`,
		"nonce extras":  `{"phase":"nonce","tab_session_id":"tab-0001","node_nonce":"00"}`,
		"short sig":     `{"phase":"prove","tab_session_id":"tab-0001","generation":2,"node_nonce":"` + strings.Repeat("ab", 32) + `","sig":"AAAA"}`,
	}
	for name, body := range cases {
		rw := env.post(t, RecoverSheetPath, body, rsAddr)
		if rw.Code < 400 {
			t.Fatalf("%s: %d", name, rw.Code)
		}
	}
	if rw := env.post(t, RecoverSheetPath, cases["too large"], rsAddr); rw.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("too large: %d", rw.Code)
	}
	if env.head.reads != 0 || env.verifier.calls != 0 {
		t.Fatal("key or head work for a refused body")
	}
	// The request type has no field for words, a seed or a key.
	rt := reflect.TypeOf(recoverSheetRequest{})
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		name := strings.ToLower(f.Name + " " + f.Tag.Get("json"))
		for _, bad := range []string{"word", "seed", "key", "mnemonic", "priv", "secret"} {
			if strings.Contains(name, bad) {
				t.Fatalf("request field %s can carry %s", f.Name, bad)
			}
		}
	}
	if len(env.logs) != 0 {
		t.Fatalf("refusals wrote %d log lines", len(env.logs))
	}
}

func TestG2RecoverPage_OnlyUnauthenticatedPost(t *testing.T) {
	env := newRSEnv(t, nil)
	paths := registeredPaths(t)
	if len(paths) < 5 {
		t.Fatalf("found only %d routes", len(paths))
	}
	bodies := []string{"{}", mustJSON(t, map[string]any{"phase": "nonce", "tab_session_id": rsTab}), `{"tab":"tab-0001"}`}
	var open []string
	for _, p := range paths {
		for _, b := range bodies {
			if rw := env.post(t, p, b, rsAddr); rw.Code/100 == 2 {
				open = append(open, p)
				break
			}
		}
	}
	if len(open) != 1 || open[0] != RecoverSheetPath {
		t.Fatalf("POST routes that work without a credential: %v", open)
	}
}

// registeredPaths lists every path the handler routes: the case labels of
// route in http.go.
func registeredPaths(t *testing.T) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "http.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "route" {
			return true
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			cc, ok := n.(*ast.CaseClause)
			if !ok {
				return true
			}
			for _, e := range cc.List {
				p := ""
				switch v := e.(type) {
				case *ast.BasicLit:
					if v.Kind == token.STRING {
						p, _ = strconv.Unquote(v.Value)
					}
				case *ast.Ident:
					if v.Name == "RecoverSheetPath" {
						p = RecoverSheetPath
					}
				}
				if strings.HasPrefix(p, "/") && !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
			return true
		})
		return false
	})
	if !seen[RecoverSheetPath] {
		t.Fatalf("route in http.go does not register %s", RecoverSheetPath)
	}
	return out
}

func TestG2RecoverPage_DelayAfterTenFailuresThenSuccess(t *testing.T) {
	env := newRSEnv(t, nil)
	for i := 0; i < 10; i++ {
		gen, nonce := env.nonce(t, rsTab)
		if rw := env.prove(t, rsKey(0x51), rsTab, rsTab, gen, nonce); rw.Code != http.StatusForbidden {
			t.Fatalf("failure %d: %d", i+1, rw.Code)
		}
	}
	if d := env.delay.Delay(rsPeer); d != 4000*time.Millisecond {
		t.Fatalf("delay after 10 failures: %v", d)
	}
	gen, nonce := env.nonce(t, rsTab)
	env.slept = nil
	rw := env.prove(t, rsKey(0x52), rsTab, rsTab, gen, nonce)
	if rw.Code != http.StatusOK {
		t.Fatalf("11th, correct proof: %d", rw.Code)
	}
	if len(env.slept) != 1 || env.slept[0] != 4000*time.Millisecond {
		t.Fatalf("waited %v before the 11th proof", env.slept)
	}
	if env.delay.Delay(rsPeer) != 0 {
		t.Fatal("a success did not clear the delay")
	}
	for _, l := range env.logs {
		if strings.Contains(l, rsTab) || strings.Contains(l, nonce) {
			t.Fatal("a log line carries a request field")
		}
	}
}

func TestG2RecoverPage_FoldSheetHead(t *testing.T) {
	st := rsState()
	h := FoldSheetHead(func() *fold.State { return st })
	if g, err := h.ActiveSheetGeneration(); err != nil || g != 2 {
		t.Fatalf("active %d %v", g, err)
	}
	if pub, status, ok, _ := h.SheetGeneration(1); !ok || status != fold.SheetRetired || !bytes.Equal(pub, st.SheetHistory["1"].SignPub) {
		t.Fatal("generation 1")
	}
	if _, _, ok, _ := h.SheetGeneration(9); ok {
		t.Fatal("unknown generation found")
	}
	// Before any sheet entry the genesis generation has no history record.
	st2 := fold.NewState()
	st2.Sheet = genesis.SheetRef{Generation: 1, SignPub: rsKey(0x51).Public().(ed25519.PublicKey)}
	h2 := FoldSheetHead(func() *fold.State { return st2 })
	if _, status, ok, _ := h2.SheetGeneration(1); !ok || status != fold.SheetActive {
		t.Fatal("genesis generation")
	}
	if _, err := FoldSheetHead(func() *fold.State { return nil }).ActiveSheetGeneration(); err == nil {
		t.Fatal("no state gave a generation")
	}
}

func TestG2RecoverPage_SameLayersAsEveryRoute(t *testing.T) {
	env := newRSEnv(t, nil)
	body := mustJSON(t, map[string]any{"phase": "nonce", "tab_session_id": rsTab})
	send := func(host, addr string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, RecoverSheetPath, strings.NewReader(body))
		r.RemoteAddr = addr
		r.Host = host
		rw := httptest.NewRecorder()
		env.handler.ServeHTTP(rw, r)
		return rw
	}
	// Peer identity comes before the host guard, as for every route.
	if rw := send("other.example", "203.0.113.9:4000"); rw.Code != http.StatusForbidden || !strings.Contains(rw.Body.String(), "forbidden") {
		t.Fatalf("unknown peer on a wrong host: %d %s", rw.Code, rw.Body.String())
	}
	// The host guard refuses a wrong host and an IP literal.
	if rw := send("other.example", rsAddr); rw.Code != http.StatusForbidden || !strings.Contains(rw.Body.String(), "host not accepted") {
		t.Fatalf("wrong host: %d %s", rw.Code, rw.Body.String())
	}
	if rw := send("192.0.2.1", rsAddr); rw.Code != http.StatusMisdirectedRequest {
		t.Fatalf("ip literal host: %d", rw.Code)
	}
	if env.head.reads != 0 || env.verifier.calls != 0 {
		t.Fatal("work before the host guard passed")
	}
	// Security headers are on refusals and on success alike.
	checkSecurityHeadersInternal(t, send("other.example", rsAddr))
	ok := send(rsHost, rsAddr)
	if ok.Code != http.StatusOK {
		t.Fatalf("nonce: %d", ok.Code)
	}
	checkSecurityHeadersInternal(t, ok)
	// Only POST: GET serves the page shell like every /recover/ path.
	r := httptest.NewRequest(http.MethodGet, RecoverSheetPath, nil)
	r.RemoteAddr, r.Host = rsAddr, rsHost
	rw := httptest.NewRecorder()
	env.handler.ServeHTTP(rw, r)
	if rw.Code != http.StatusOK || !strings.HasPrefix(rw.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("GET: %d %s", rw.Code, rw.Header().Get("Content-Type"))
	}
}

func TestG2RecoverPage_NotConfiguredIsNotFound(t *testing.T) {
	h := NewHandler(HandlerConfig{
		Whois:     rsWhois{peers: map[string]peer.Peer{rsAddr: {NodeID: rsPeer}}},
		Store:     NewStore(func() int64 { return 1000 }, &rsRand{}, fakePoPInternal{}),
		Hostnames: []string{rsHost},
	})
	r := httptest.NewRequest(http.MethodPost, RecoverSheetPath, strings.NewReader("{}"))
	r.RemoteAddr, r.Host = rsAddr, rsHost
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, r)
	if rw.Code != http.StatusNotFound {
		t.Fatalf("route without a RecoverSheet: %d", rw.Code)
	}
}
