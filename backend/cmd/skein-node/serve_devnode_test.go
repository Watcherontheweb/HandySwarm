//go:build devnode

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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/peer"
	"skeinworks/shim/internal/node/recovery"
	"skeinworks/shim/internal/node/sheet"
	"skeinworks/shim/internal/node/signing"
	"skeinworks/shim/internal/node/wauthn"
)

// Synthetic fixtures only.
const (
	svHost      = "sign.example"
	svHousehold = "00112233445566778899aabbccddeeff"
)

type svAuth struct {
	priv ed25519.PrivateKey
	raw  []byte
}

func newSvAuth() *svAuth {
	return &svAuth{priv: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x5a}, 32)), raw: bytes.Repeat([]byte{0x5a}, 16)}
}

func (a *svAuth) id() string { return base64.RawURLEncoding.EncodeToString(a.raw) }
func (a *svAuth) cose() []byte {
	return wauthn.MarshalKey(wauthn.Key{Alg: wauthn.AlgEdDSA, Pub: a.priv.Public().(ed25519.PublicKey)})
}

// sign answers navigator.credentials.get for challenge from the signing origin.
func (a *svAuth) sign(challenge []byte, counter uint32) (cd, ad, sig []byte) {
	cd = []byte(fmt.Sprintf("{\"type\":\"webauthn.get\",\"challenge\":%q,\"origin\":%q,\"crossOrigin\":false}",
		base64.RawURLEncoding.EncodeToString(challenge), "https://"+svHost))
	rp := sha256.Sum256([]byte(svHost))
	ad = append(append([]byte{}, rp[:]...), wauthn.FlagUserPresent|wauthn.FlagUserVerified, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(ad[33:], counter)
	h := sha256.Sum256(cd)
	return cd, ad, ed25519.Sign(a.priv, append(append([]byte{}, ad...), h[:]...))
}

// newServeState makes a state directory holding a node key and a committed genesis whose owner passkey is a.
func newServeState(t *testing.T, a *svAuth, withGenesis bool) string {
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
	if !withGenesis {
		return dir
	}
	seed, err := sheet.NewSeed(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := sheet.Derive(seed, svHousehold, 1)
	if err != nil {
		t.Fatal(err)
	}
	node := hex.EncodeToString(pub)
	g, err := genesis.Build(genesis.Body{
		Household: svHousehold, Owner: genesis.Principal{ID: "owner-1"},
		OwnerCredential: genesis.Credential{ID: a.id(), PubCOSE: a.cose(), Alg: wauthn.AlgEdDSA},
		FirstNode:       genesis.NodeRef{Key: node, Tier: genesis.TierTrusted}, Quorum: []string{node},
		Policy: genesis.DefaultPolicy(), Mode: genesis.ModeSolo,
		Sheet: genesis.SheetRef{Generation: 1, SignPub: k.SignPub, AgeRecipient: k.Recipient},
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
	log, err := authlog.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(g); err != nil {
		t.Fatal(err)
	}
	_ = log.Close()
	return dir
}

// bindDevnodeClient commits a device.register that binds the devnode loopback caller's tailnet id to the owner's
// personal device on this node (G2-54): whois refuses a tailnet id no device is bound to, so a test that serves a
// signing page to that caller needs the binding in the log. The passkey assertion uses counter 2 (genesis used 1).
func bindDevnodeClient(t *testing.T, dir string, a *svAuth) {
	t.Helper()
	ks, err := keystore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ks.LoadNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	node := keystore.NodeID(priv.Public().(ed25519.PublicKey))
	log, err := authlog.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	all, err := log.All()
	if err != nil || len(all) != 1 {
		t.Fatalf("log: %v %d", err, len(all))
	}
	gh, err := entry.Hash(all[0])
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(fold.DeviceRegisterBody{Node: node, Tag: "personal", Principal: "owner-1", TailnetID: devnodeClient})
	if err != nil {
		t.Fatal(err)
	}
	e := entry.Entry{V: 1, Kind: fold.KindDeviceRegister, Household: svHousehold,
		Signer: entry.Signer{Kind: entry.SignerCredential, ID: a.id()}, SignerSeq: 2, Parents: []string{gh}, Body: body}
	eh, err := entry.Hash(e)
	if err != nil {
		t.Fatal(err)
	}
	cd, ad, sig := a.sign(wauthn.Challenge(wauthn.EntrySign, []byte(eh)), 2)
	ps, err := api.PasskeySignature(a.id(), cd, ad, sig)
	if err != nil {
		t.Fatal(err)
	}
	e.Signatures = append(e.Signatures, ps)
	if _, err := log.Append(e); err != nil {
		t.Fatal(err)
	}
}

func joinDevnode(t *testing.T, state string) {
	t.Helper()
	tn := filepath.Join(state, "tailnet")
	if err := os.MkdirAll(tn, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tn, devnodeIdentityFile), []byte("devnode-server\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func shortSockDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "sv")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	if err := os.Chmod(d, 0o750); err != nil {
		t.Fatal(err)
	}
	return d
}

func serveArgs(state, sock string) []string {
	return []string{"-state", state, "-socket", sock, "-signing-host", svHost, "-allow-uid", fmt.Sprint(os.Getuid())}
}

func TestG2Serve_RefusesWithoutAHousehold(t *testing.T) {
	state := newServeState(t, newSvAuth(), false)
	joinDevnode(t, state)
	var errOut bytes.Buffer
	rc := serveMain(context.Background(), serveArgs(state, filepath.Join(shortSockDir(t), "n.sock")), io.Discard, &errOut)
	if rc != 2 || !strings.Contains(errOut.String(), "run skein-node init first") {
		t.Fatalf("rc %d %q", rc, errOut.String())
	}
}

func TestG2Serve_RefusesWithoutATailnetIdentity(t *testing.T) {
	state := newServeState(t, newSvAuth(), true)
	var errOut bytes.Buffer
	rc := serveMain(context.Background(), serveArgs(state, filepath.Join(shortSockDir(t), "n.sock")), io.Discard, &errOut)
	if rc != 2 || !strings.Contains(errOut.String(), "has not joined") {
		t.Fatalf("rc %d %q", rc, errOut.String())
	}
}

func get(t *testing.T, addr, path string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
	req.Host = svHost
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, b
}

// serve with the devnode fake: the socket API answers /v1/pos and routes the passkey, recovery and idle lock paths;
// the signing listener serves /sign/ and /signin/ with the same shell bytes, COOP same-origin on /sign/ and
// unsafe-none on /signin/ only (KeepSignInOpener outermost), serves page_signin_return.js, and the process stops
// cleanly when asked.
func TestG2Serve_StartsServesAndStops(t *testing.T) {
	auth := newSvAuth()
	state := newServeState(t, auth, true)
	bindDevnodeClient(t, state, auth)
	joinDevnode(t, state)
	sock := filepath.Join(shortSockDir(t), "n.sock")
	addrs := make(chan string, 1)
	serveStarted = func(a string) { addrs <- a }
	defer func() { serveStarted = nil }()
	ctx, cancel := context.WithCancel(context.Background())
	var out, errOut bytes.Buffer
	var wg sync.WaitGroup
	rc := -1
	wg.Add(1)
	go func() { defer wg.Done(); rc = serveMain(ctx, serveArgs(state, sock), &out, &errOut) }()
	var addr string
	select {
	case addr = <-addrs:
	case <-time.After(20 * time.Second):
		cancel()
		wg.Wait()
		t.Fatalf("serve did not start: rc %d %q", rc, errOut.String())
	}

	sc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	res, err := sc.Get("http://node/v1/pos")
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("/v1/pos: %v %v", err, res)
	}
	res.Body.Close()
	for _, p := range []string{"/v1/signin/open", "/v1/recover/active", "/v1/lock/state", "/v1/session/reload"} {
		res, err := sc.Post("http://node"+p, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		// The socket's own 404 is plain "not found"; a wired handler answers JSON (an unknown session is its 404).
		if res.StatusCode == http.StatusServiceUnavailable || strings.TrimSpace(string(b)) == "not found" {
			t.Errorf("%s answered %d %q: not routed or not wired", p, res.StatusCode, b)
		}
	}

	r1, b1 := get(t, addr, "/sign/abc")
	r2, b2 := get(t, addr, "/signin/abc")
	if r1.StatusCode != 200 || r2.StatusCode != 200 || !bytes.Equal(b1, b2) || len(b1) == 0 {
		t.Fatalf("shell: %d %d same=%v", r1.StatusCode, r2.StatusCode, bytes.Equal(b1, b2))
	}
	if r1.Header.Get("Cross-Origin-Opener-Policy") != "same-origin" || r2.Header.Get("Cross-Origin-Opener-Policy") != "unsafe-none" {
		t.Fatalf("COOP: /sign/ %q /signin/ %q", r1.Header.Get("Cross-Origin-Opener-Policy"), r2.Header.Get("Cross-Origin-Opener-Policy"))
	}
	if r1.Header.Get("Content-Security-Policy") == "" {
		t.Fatal("/sign/ lost its strict headers")
	}
	r3, b3 := get(t, addr, "/static/page_signin_return.js")
	if r3.StatusCode != 200 || len(b3) == 0 || !strings.Contains(r3.Header.Get("Content-Type"), "javascript") {
		t.Fatalf("page_signin_return.js: %d %q", r3.StatusCode, r3.Header.Get("Content-Type"))
	}

	cancel()
	wg.Wait()
	if rc != 0 {
		t.Fatalf("serve stopped with %d: %q", rc, errOut.String())
	}
	all := out.String() + errOut.String()
	for _, bad := range []string{"nonce", "seed", "token", "auth key"} {
		if strings.Contains(strings.ToLower(all), bad) {
			t.Fatalf("output mentions %q: %q", bad, all)
		}
	}
}

type svWhois struct{}

func (svWhois) Lookup(_ context.Context, addr string) (peer.Peer, error) {
	return peer.Peer{NodeID: "device-never-seen"}, nil
}

// One TokenStore and one Board per process: a ceremony the terminal adapter opens is answered by the signing route
// (the same Board), and a token no adapter opened is refused.
func TestG2Serve_OneBoardSharedByTheAdapterAndTheSigningRoute(t *testing.T) {
	state := newServeState(t, newSvAuth(), true)
	o := serveOpts{state: state, socket: filepath.Join(shortSockDir(t), "n.sock"), signingHost: svHost}
	p, err := buildNode(context.Background(), o, func() int64 { return time.Now().UnixMilli() }, rand.Reader, svWhois{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	cer, err := p.adapter.OpenCeremony(recovery.CeremonyRequest{RequestID: "req-1", Household: svHousehold, Generation: 1})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(cer.URL, "https://"+svHost+signing.RecoverRegisterPath) {
		t.Fatalf("ceremony address %q", cer.URL)
	}
	post := func(token string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"phase": "challenge", "token": token, "tab_session_id": "tab-1"})
		r := httptest.NewRequest(http.MethodPost, signing.RecoverRegisterPath, bytes.NewReader(body))
		r.Host = svHost
		r.RemoteAddr = "100.64.0.9:5555"
		w := httptest.NewRecorder()
		p.signing.ServeHTTP(w, r)
		return w
	}
	if w := post(cer.Token); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "sheet-recover-register") {
		t.Fatalf("the signing route does not see the adapter's ceremony: %d %s", w.Code, w.Body.String())
	}
	if w := post(strings.Repeat("cd", 32)); w.Code == http.StatusOK {
		t.Fatal("a token no adapter opened was answered")
	}
}
