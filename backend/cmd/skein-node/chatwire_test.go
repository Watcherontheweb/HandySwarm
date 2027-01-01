package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/auth"
	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/peer"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/sheet"
	"skeinworks/shim/internal/node/wauthn"
	"skeinworks/shim/internal/server"
	"skeinworks/shim/internal/store"
)

const (
	cwHost      = "sign.example"
	cwHousehold = "00112233445566778899aabbccddeeff"
)

type cwAuth struct {
	priv ed25519.PrivateKey
	raw  []byte
}

func newCWAuth() *cwAuth {
	return &cwAuth{
		priv: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x4b}, 32)),
		raw:  bytes.Repeat([]byte{0x4b}, 16),
	}
}

func (a *cwAuth) id() string { return base64.RawURLEncoding.EncodeToString(a.raw) }
func (a *cwAuth) cose() []byte {
	return wauthn.MarshalKey(wauthn.Key{Alg: wauthn.AlgEdDSA, Pub: a.priv.Public().(ed25519.PublicKey)})
}

func (a *cwAuth) sign(challenge []byte, counter uint32) (cd, ad, sig []byte) {
	cd, _ = json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   base64.RawURLEncoding.EncodeToString(challenge),
		"origin":      "https://" + cwHost,
		"crossOrigin": false,
	})
	rp := sha256.Sum256([]byte(cwHost))
	ad = append(append([]byte{}, rp[:]...), wauthn.FlagUserPresent|wauthn.FlagUserVerified, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(ad[33:], counter)
	h := sha256.Sum256(cd)
	return cd, ad, ed25519.Sign(a.priv, append(append([]byte{}, ad...), h[:]...))
}

type cwWhois struct{}

func (cwWhois) Lookup(context.Context, string) (peer.Peer, error) {
	return peer.Peer{NodeID: "node-cw", Tailnet: "node-cw"}, nil
}

func newCWState(t *testing.T, a *cwAuth) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ks, err := keystore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ks.CreateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	seed, err := sheet.NewSeed(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := sheet.Derive(seed, cwHousehold, 1)
	if err != nil {
		t.Fatal(err)
	}
	node := hex.EncodeToString(pub)
	g, err := genesis.Build(genesis.Body{
		Household:       cwHousehold,
		Owner:           genesis.Principal{ID: "owner-1"},
		OwnerCredential: genesis.Credential{ID: a.id(), PubCOSE: a.cose(), Alg: wauthn.AlgEdDSA},
		FirstNode:       genesis.NodeRef{Key: node, Tier: genesis.TierTrusted},
		Quorum:          []string{node},
		Policy:          genesis.DefaultPolicy(),
		Mode:            genesis.ModeSolo,
		Sheet:           genesis.SheetRef{Generation: 1, SignPub: k.SignPub, AgeRecipient: k.Recipient},
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := entry.Hash(g)
	if err != nil {
		t.Fatal(err)
	}
	cd, ad, sig := a.sign(wauthn.Challenge(wauthn.EntrySign, []byte(h)), 1)
	ps, err := api.PasskeySignature(a.id(), cd, ad, sig)
	if err != nil {
		t.Fatal(err)
	}
	g.Signatures = append(g.Signatures, ps)
	if err := entry.SignEd25519(&g, entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(k.SignPub)}, k.SignPriv); err != nil {
		t.Fatal(err)
	}
	l, err := authlog.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(g); err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	return dir
}

func cwSockDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "cw")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func cwUnixClient(sock string) *http.Client {
	var d net.Dialer
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return d.DialContext(ctx, "unix", sock)
			},
			DisableKeepAlives: true,
		},
	}
}

func cwCommitWorkspace(t *testing.T, p *nodeProc, a *cwAuth, id, name string, counter uint32) {
	t.Helper()
	signer := entry.Signer{Kind: entry.SignerCredential, ID: a.id()}
	env, err := p.log.NextEnvelope(signer)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(fold.WorkspaceCreateBody{ID: id, Name: name})
	e := entry.Entry{
		V: 1, Kind: fold.KindWorkspaceCreate, Household: cwHousehold,
		Signer: signer, SignerSeq: env.SignerSeq, PrevSignerHash: env.PrevSignerHash,
		Parents: env.Parents, Body: body,
	}
	eh, err := entry.Hash(e)
	if err != nil {
		t.Fatal(err)
	}
	cd, ad, sig := a.sign(wauthn.Challenge(wauthn.EntrySign, []byte(eh)), counter)
	ps, err := api.PasskeySignature(a.id(), cd, ad, sig)
	if err != nil {
		t.Fatal(err)
	}
	e.Signatures = append(e.Signatures, ps)
	if _, _, err := p.commits.Commit(e); err != nil {
		t.Fatalf("commit workspace.create: %v", err)
	}
}

func cwOpenLiveSession(t *testing.T, p *nodeProc, a *cwAuth, sessID, browser string, counter uint32) ed25519.PrivateKey {
	t.Helper()
	// Bind client device once if not yet bound.
	pub := p.nodeKey.Public().(ed25519.PublicKey)
	clientNode := keystore.NodeID(pub)
	if st := p.committer.State(); st == nil || st.Devices[clientNode] == nil {
		signer := entry.Signer{Kind: entry.SignerCredential, ID: a.id()}
		env, err := p.log.NextEnvelope(signer)
		if err != nil {
			t.Fatal(err)
		}
		db, _ := json.Marshal(fold.DeviceRegisterBody{
			Node: clientNode, Principal: "owner-1", Tag: "personal", TailnetID: "node-cw",
		})
		de := entry.Entry{
			V: 1, Kind: fold.KindDeviceRegister, Household: cwHousehold,
			Signer: signer, SignerSeq: env.SignerSeq, PrevSignerHash: env.PrevSignerHash,
			Parents: env.Parents, Body: db,
		}
		dh, err := entry.Hash(de)
		if err != nil {
			t.Fatal(err)
		}
		cd, ad, sig := a.sign(wauthn.Challenge(wauthn.EntrySign, []byte(dh)), counter)
		counter++
		ps, err := api.PasskeySignature(a.id(), cd, ad, sig)
		if err != nil {
			t.Fatal(err)
		}
		de.Signatures = append(de.Signatures, ps)
		if _, _, err := p.commits.Commit(de); err != nil {
			t.Fatalf("commit device.register: %v", err)
		}
	}

	sessPub, sessPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reqID, nonce, err := p.signIns.OpenSignIn(context.Background(), sessPub, clientNode, browser, "personal", "https://gui.example")
	if err != nil {
		t.Fatalf("OpenSignIn: %v", err)
	}
	pageCred, err := p.signIns.ExchangeSignIn(nonce, clientNode, "tab-1")
	if err != nil {
		t.Fatalf("ExchangeSignIn: %v", err)
	}
	view, err := p.signIns.ViewPageSignIn(pageCred, clientNode, "tab-1")
	if err != nil {
		t.Fatalf("ViewPageSignIn: %v", err)
	}
	cd, ad, sig := a.sign(wauthn.Challenge(wauthn.SessionCert, view.CertBytes), counter)
	assertion, _ := json.Marshal(map[string]any{
		"type": "session-cert",
		"result": map[string]string{
			"credId":            a.id(),
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cd),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(ad),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
		},
	})
	if err := p.signIns.FinishSignIn(pageCred, clientNode, "tab-1", view.CertBytes, assertion); err != nil {
		t.Fatalf("FinishSignIn: %v", err)
	}
	if _, err := p.signIns.BeginSession(reqID, sessID, browser); err != nil {
		t.Fatalf("BeginSession: %v", err)
	}
	return sessPriv
}

func cwDoPoP(t *testing.T, hc *http.Client, p *nodeProc, sessID string, priv ed25519.PrivateKey, method, path string, body any) (int, []byte) {
	t.Helper()
	nonce, err := p.signIns.IssueNonce(sessID)
	if err != nil {
		t.Fatalf("IssueNonce: %v", err)
	}
	sig := ed25519.Sign(priv, session.PopPreimage(nonce, method, path))
	var r io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, "http://skein-node"+path, r)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Skein-Session", sessID)
	req.Header.Set("X-Skein-Pop-Nonce", nonce)
	req.Header.Set("X-Skein-Pop-Sig", base64.RawURLEncoding.EncodeToString(sig))
	res, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	got, _ := io.ReadAll(res.Body)
	return res.StatusCode, got
}

// TestChatWire_LiveNodeAndShimEndToEnd proves that a real skein-node and a real
// skein-shim connected over a Unix socket can list workspaces, read channel
// history, post a message, read it back, and keep messages across node restart.
func TestChatWire_LiveNodeAndShimEndToEnd(t *testing.T) {
	cwA := newCWAuth()
	stateDir := newCWState(t, cwA)
	sockDir := cwSockDir(t)
	sockPath := filepath.Join(sockDir, "node.sock")

	nowMs := int64(1766000000000)
	clock := func() int64 {
		nowMs += 1000
		return nowMs
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	o := serveOpts{
		state:       stateDir,
		socket:      sockPath,
		signingHost: cwHost,
		allowUIDs:   []uint32{uint32(os.Getuid())},
	}
	p, err := buildNode(ctx, o, clock, rand.Reader, cwWhois{})
	if err != nil {
		t.Fatalf("buildNode: %v", err)
	}
	if err := p.api.Start(); err != nil {
		p.Close()
		t.Fatalf("api.Start: %v", err)
	}

	// Commit one real workspace to the node's authority log and projection.
	cwCommitWorkspace(t, p, cwA, "ws-home", "Household", 2)

	// Start a real skein-shim HTTP server wired to skein-node via SetBClient.
	dbPath := filepath.Join(t.TempDir(), "shim.db")
	st, err := store.OpenSQLite(dbPath, time.Now)
	if err != nil {
		p.Close()
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	const demoPW = "chat-wire-demo-pass-123"
	if _, err := server.SeedDemo(st, demoPW, auth.Params{Memory: 8 * 1024, Time: 1, Threads: 1, KeyLen: 32}); err != nil {
		p.Close()
		t.Fatalf("SeedDemo: %v", err)
	}

	var roomID string
	_ = st.View(func(db *store.DB) error {
		for _, g := range db.GuildIDs() {
			for _, c := range db.ChannelsOf(g) {
				if c.Kind != "category" {
					roomID = c.ID
					return nil
				}
			}
		}
		return nil
	})
	if roomID == "" {
		p.Close()
		t.Fatal("demo fixture has no room")
	}

	srv := server.New(server.Options{
		Store:          st,
		DistDir:        t.TempDir(),
		AllowedHosts:   []string{"127.0.0.1:8787"},
		AllowedOrigins: []string{"http://127.0.0.1:8787"},
		AgentReplies:   false,
	})
	defer srv.Close()

	sc, err := server.NewSetBClient(sockPath)
	if err != nil {
		p.Close()
		t.Fatalf("NewSetBClient: %v", err)
	}
	server.SetBSource(srv, sc, nil)

	shimDo := func(method, path string, body any, cookie *http.Cookie) *httptest.ResponseRecorder {
		var r io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			r = bytes.NewReader(raw)
		}
		req := httptest.NewRequest(method, path, r)
		req.Host = "127.0.0.1:8787"
		req.Header.Set("Origin", "http://127.0.0.1:8787")
		req.Header.Set("X-Skein-Request", "1")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		return w
	}

	// Sign in as the demo owner.
	loginW := shimDo(http.MethodPost, "/api/auth/login", map[string]string{
		"username": "owner", "password": demoPW,
	}, nil)
	if loginW.Code != http.StatusOK {
		p.Close()
		t.Fatalf("login: %d %s", loginW.Code, loginW.Body.String())
	}
	var sessionCookie *http.Cookie
	for _, ck := range loginW.Result().Cookies() {
		if ck.Value != "" {
			sessionCookie = ck
			break
		}
	}
	if sessionCookie == nil {
		p.Close()
		t.Fatal("login returned no session cookie")
	}

	// 1. GET /api/workspaces -> 200 OK with the projected workspace (never 503).
	wsW := shimDo(http.MethodGet, "/api/workspaces", nil, sessionCookie)
	if wsW.Code != http.StatusOK {
		p.Close()
		t.Fatalf("GET /api/workspaces: %d %s", wsW.Code, wsW.Body.String())
	}
	var workspaces []server.SetBWorkspace
	if err := json.Unmarshal(wsW.Body.Bytes(), &workspaces); err != nil {
		p.Close()
		t.Fatalf("decode workspaces: %v", err)
	}
	if len(workspaces) != 1 || workspaces[0].ID != "ws-home" || workspaces[0].Name != "Household" || workspaces[0].Archived {
		p.Close()
		t.Fatalf("unexpected workspaces: %+v", workspaces)
	}

	// 2. GET /api/channels/{id}/messages -> 200 OK, empty initially.
	msgPath := "/api/channels/" + roomID + "/messages"
	emptyW := shimDo(http.MethodGet, msgPath, nil, sessionCookie)
	if emptyW.Code != http.StatusOK {
		p.Close()
		t.Fatalf("GET %s: %d %s", msgPath, emptyW.Code, emptyW.Body.String())
	}
	var msgs []map[string]any
	if err := json.Unmarshal(emptyW.Body.Bytes(), &msgs); err != nil || len(msgs) != 0 {
		p.Close()
		t.Fatalf("expected empty messages, got err=%v body=%s", err, emptyW.Body.String())
	}

	// 3. POST /api/channels/{id}/messages -> 200 OK, then read back.
	postW := shimDo(http.MethodPost, msgPath, map[string]string{"content": "hello live chat"}, sessionCookie)
	if postW.Code != http.StatusOK {
		p.Close()
		t.Fatalf("POST %s: %d %s", msgPath, postW.Code, postW.Body.String())
	}
	var posted map[string]any
	if err := json.Unmarshal(postW.Body.Bytes(), &posted); err != nil {
		p.Close()
		t.Fatalf("decode posted: %v", err)
	}
	if posted["content"] != "hello live chat" || posted["channel_id"] != roomID || posted["author_id"] != "u-owner" {
		p.Close()
		t.Fatalf("unexpected posted row: %+v", posted)
	}

	listW := shimDo(http.MethodGet, msgPath, nil, sessionCookie)
	if listW.Code != http.StatusOK {
		p.Close()
		t.Fatalf("GET %s after post: %d %s", msgPath, listW.Code, listW.Body.String())
	}
	msgs = nil
	if err := json.Unmarshal(listW.Body.Bytes(), &msgs); err != nil || len(msgs) != 1 || msgs[0]["content"] != "hello live chat" || msgs[0]["author_id"] != "u-owner" {
		p.Close()
		t.Fatalf("expected 1 message back, got err=%v body=%s", err, listW.Body.String())
	}

	// 4. Restart skein-node on the same stateDir + socket and verify persistence.
	p.Close()
	_ = os.Remove(sockPath)

	p2, err := buildNode(ctx, o, clock, rand.Reader, cwWhois{})
	if err != nil {
		t.Fatalf("buildNode after restart: %v", err)
	}
	defer p2.Close()
	if err := p2.api.Start(); err != nil {
		t.Fatalf("api.Start after restart: %v", err)
	}

	listAfterRestartW := shimDo(http.MethodGet, msgPath, nil, sessionCookie)
	if listAfterRestartW.Code != http.StatusOK {
		t.Fatalf("GET %s after restart: %d %s", msgPath, listAfterRestartW.Code, listAfterRestartW.Body.String())
	}
	msgs = nil
	if err := json.Unmarshal(listAfterRestartW.Body.Bytes(), &msgs); err != nil || len(msgs) != 1 || msgs[0]["content"] != "hello live chat" {
		t.Fatalf("message did not persist across restart: err=%v body=%s", err, listAfterRestartW.Body.String())
	}
}

// TestChatWire_NodeSetBConvAndPeerRecoverAPIs proves that /v1/setb/*, /v1/conv/*,
// and /v1/peer-recover/* are mounted on skein-node with PoP enforcement and
// durable board storage (code hash only, never raw code).
func TestChatWire_NodeSetBConvAndPeerRecoverAPIs(t *testing.T) {
	cwA := newCWAuth()
	stateDir := newCWState(t, cwA)
	sockDir := cwSockDir(t)
	sockPath := filepath.Join(sockDir, "node.sock")

	nowMs := int64(1766000000000)
	clock := func() int64 { return nowMs }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	o := serveOpts{
		state:       stateDir,
		socket:      sockPath,
		signingHost: cwHost,
		allowUIDs:   []uint32{uint32(os.Getuid())},
	}
	p, err := buildNode(ctx, o, clock, rand.Reader, cwWhois{})
	if err != nil {
		t.Fatalf("buildNode: %v", err)
	}
	defer p.Close()
	if err := p.api.Start(); err != nil {
		t.Fatalf("api.Start: %v", err)
	}

	cwCommitWorkspace(t, p, cwA, "ws-1", "Main", 2)
	hc := cwUnixClient(sockPath)

	// Unauthenticated requests to /v1/setb/*, /v1/conv/*, and /v1/peer-recover/* are refused.
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/v1/setb/channels", http.StatusUnauthorized},
		{http.MethodGet, "/v1/setb/workspaces", http.StatusUnauthorized}, // no X-Skein-GUI-Shim header -> PoP required
		{http.MethodPost, "/v1/conv/read", http.StatusBadRequest},
		{http.MethodPost, "/v1/peer-recover/open", http.StatusUnauthorized},
	} {
		req, _ := http.NewRequest(tc.method, "http://skein-node"+tc.path, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		res, err := hc.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.path, err)
		}
		res.Body.Close()
		if res.StatusCode != tc.want {
			t.Fatalf("%s %s without PoP: got %d, want %d", tc.method, tc.path, res.StatusCode, tc.want)
		}
	}

	// Open two live sessions with real passkey certificates.
	privA := cwOpenLiveSession(t, p, cwA, "sess-a", "browser-a", 3)
	privB := cwOpenLiveSession(t, p, cwA, "sess-b", "browser-b", 6)

	// Authenticated GET /v1/setb/workspaces returns the G3-54 projection rows + fold_pos.
	stCode, raw := cwDoPoP(t, hc, p, "sess-a", privA, http.MethodGet, "/v1/setb/workspaces", nil)
	if stCode != http.StatusOK {
		t.Fatalf("PoP GET /v1/setb/workspaces: %d %s", stCode, raw)
	}
	var sbOut map[string]any
	if err := json.Unmarshal(raw, &sbOut); err != nil {
		t.Fatalf("decode setb: %v", err)
	}
	rows, _ := sbOut["rows"].(map[string]any)
	if rows["ws-1"] == nil {
		t.Fatalf("expected ws-1 in projection rows, got %s", raw)
	}

	// Authenticated POST /v1/peer-recover/open mints code + unsigned draft and persists hash only.
	stCode, raw = cwDoPoP(t, hc, p, "sess-a", privA, http.MethodPost, "/v1/peer-recover/open", map[string]string{"target": "adult-1"})
	if stCode != http.StatusOK {
		t.Fatalf("POST /v1/peer-recover/open: %d %s", stCode, raw)
	}
	var prOut map[string]string
	if err := json.Unmarshal(raw, &prOut); err != nil {
		t.Fatalf("decode peer-recover open: %v", err)
	}
	recID := prOut["recovery_id"]
	rawCode := prOut["code"]
	if recID == "" || rawCode == "" || !strings.Contains(prOut["draft"], fold.KindRecoveryOffer) {
		t.Fatalf("unexpected peer-recover open response: %+v", prOut)
	}

	// Verify board.json persisted on disk and NEVER contains the raw recovery code.
	boardBytes, err := os.ReadFile(filepath.Join(stateDir, "peer-recover", "board.json"))
	if err != nil {
		t.Fatalf("read board.json: %v", err)
	}
	if strings.Contains(string(boardBytes), rawCode) {
		t.Fatal("board.json leaked the raw recovery code")
	}

	// GET /v1/peer-recover/status/{id} succeeds for opening session sess-a, 404 for sess-b.
	stCode, raw = cwDoPoP(t, hc, p, "sess-a", privA, http.MethodGet, "/v1/peer-recover/status/"+recID, nil)
	if stCode != http.StatusOK {
		t.Fatalf("GET /v1/peer-recover/status/%s (sess-a): %d %s", recID, stCode, raw)
	}
	var stOut map[string]string
	if err := json.Unmarshal(raw, &stOut); err != nil || stOut["recovery_id"] != recID || stOut["state"] != api.PeerRecoverWaiting {
		t.Fatalf("unexpected status response: %s", raw)
	}
	stCode, _ = cwDoPoP(t, hc, p, "sess-b", privB, http.MethodGet, "/v1/peer-recover/status/"+recID, nil)
	if stCode != http.StatusNotFound {
		t.Fatalf("GET /v1/peer-recover/status/%s (sess-b): got %d, want 404", recID, stCode)
	}
}
