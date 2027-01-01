package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/session"
)

// ---------------------------------------------------------------- G2-FX9 (3): the G2-27 labels, cross-checked

type popVectors struct {
	Label     string `json:"label"`
	SeedHex   string `json:"seed_hex"`
	PublicKey string `json:"public_key"`
	Connect   struct {
		Method string `json:"method"`
		Path   string `json:"path"`
	} `json:"connect"`
	Frame struct {
		Method string `json:"method"`
		Prefix string `json:"prefix"`
	} `json:"frame"`
	Vectors []struct {
		Nonce       string `json:"nonce"`
		Method      string `json:"method"`
		Path        string `json:"path"`
		PreimageHex string `json:"preimage_hex"`
		Sig         string `json:"sig"`
	} `json:"vectors"`
}

// popVectorsFile is the fixture the front end's pop.test.ts reads too: if either side's label bytes drift, one of the
// two tests fails.
const popVectorsFile = "../../../frontend/src/lib/pop-vectors.json"

func TestG2FX9_ServerLabelsAreG227s(t *testing.T) {
	signer := session.Ed25519PoPSigner{Priv: pkKey(3)}
	pub := pkKey(3).Public().(ed25519.PublicKey)
	c, err := session.ConnectPoP("s", pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	if wsConnectMethod != c.Method || wsConnectTarget != c.Path {
		t.Fatalf("connect label %q %q, G2-27 says %q %q", wsConnectMethod, wsConnectTarget, c.Method, c.Path)
	}
	f, err := session.FramePoP("s", pub, "message.send", signer)
	if err != nil {
		t.Fatal(err)
	}
	if wsFrameMethod != f.Method || wsFrameTarget("message.send") != f.Path {
		t.Fatalf("frame label %q %q, G2-27 says %q %q", wsFrameMethod, wsFrameTarget("message.send"), f.Method, f.Path)
	}
}

func TestG2FX9_PopVectorsMatchTheSharedFixture(t *testing.T) {
	raw, err := os.ReadFile(popVectorsFile)
	if err != nil {
		t.Fatalf("shared fixture: %v", err)
	}
	var v popVectors
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	if v.Connect.Method != wsConnectMethod || v.Connect.Path != wsConnectTarget || v.Frame.Method != wsFrameMethod || wsFrameTarget("x") != v.Frame.Prefix+"x" {
		t.Fatalf("fixture labels %+v %+v differ from the server's", v.Connect, v.Frame)
	}
	if string(session.PopPreimage("", "", "")[:len(v.Label)]) != v.Label {
		t.Fatalf("label %q", v.Label)
	}
	seed, _ := hex.DecodeString(v.SeedHex)
	priv := ed25519.NewKeyFromSeed(seed)
	if b64u(priv.Public().(ed25519.PublicKey)) != v.PublicKey {
		t.Fatal("public key differs")
	}
	if len(v.Vectors) < 4 {
		t.Fatalf("%d vectors", len(v.Vectors))
	}
	for _, x := range v.Vectors {
		pre := session.PopPreimage(x.Nonce, x.Method, x.Path)
		if hex.EncodeToString(pre) != x.PreimageHex {
			t.Errorf("%s: preimage %q", x.Nonce, pre)
		}
		if b64u(ed25519.Sign(priv, pre)) != x.Sig {
			t.Errorf("%s: signature differs", x.Nonce)
		}
	}
}

func TestG2FX9_WebsocketUsesTheG227Labels(t *testing.T) {
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	tok, _ := p.signIn("u-owner", key, false)
	c := p.dialWS(tok)
	wsConnect(t, c, key)
	n := wsNonce(t, c)
	wsSend(t, c, map[string]any{"t": "typing.start", "pop": map[string]string{"nonce": n, "sig": wsFrameSig(key, n, "typing.start")}})
	n2 := wsNonce(t, c) // the socket is still open after the proved frame
	if n2 == "" {
		t.Fatal("no nonce")
	}
	p.fake.mu.Lock()
	got := strings.Join(p.fake.verifyMethods, ",")
	p.fake.mu.Unlock()
	if !strings.Contains(got, "GET ws/connect") || !strings.Contains(got, "FRAME frame/typing.start") || strings.Contains(got, "WS ") {
		t.Fatalf("verified labels %s", got)
	}
}

// ---------------------------------------------------------------- G2-FX9 (2): tier, origin, the cert by postMessage

func TestG2FX9_StartCarriesTheChosenTierAndTheGUIOrigin(t *testing.T) {
	p := newPKEnv(t, true, nil)
	for _, tier := range []string{"shared", "personal"} {
		r := p.req("POST", "/api/auth/passkey/start", map[string]string{"session_pub": b64u(pkKey(1).Public().(ed25519.PublicKey)), "tier": tier}, pkReq{})
		if r.status != 200 {
			t.Fatalf("%s: %d %s", tier, r.status, r.body)
		}
		o := p.fake.opens[len(p.fake.opens)-1]
		if o.tier != tier || o.origin != p.origin {
			t.Fatalf("node asked with tier %q origin %q", o.tier, o.origin)
		}
	}
}

func TestG2FX9_StartRefusesAMissingOrUnknownTier(t *testing.T) {
	p := newPKEnv(t, true, nil)
	good := b64u(pkKey(1).Public().(ed25519.PublicKey))
	for _, raw := range []string{`{"session_pub":"` + good + `"}`, `{"session_pub":"` + good + `","tier":"trusted"}`, `{"session_pub":"` + good + `","tier":"Shared"}`} {
		if r := p.req("POST", "/api/auth/passkey/start", nil, pkReq{raw: []byte(raw)}); r.status != http.StatusBadRequest {
			t.Errorf("%s: %d", raw, r.status)
		}
	}
	if len(p.fake.opens) != 0 {
		t.Fatal("the node was asked")
	}
}

func TestG2FX9_TierMismatchIsRefused(t *testing.T) {
	p := newPKEnv(t, true, nil)
	p.fake.openErr = ErrTierMismatch
	r := p.req("POST", "/api/auth/passkey/start", map[string]string{"session_pub": b64u(pkKey(1).Public().(ed25519.PublicKey)), "tier": "personal"}, pkReq{})
	if r.status != http.StatusForbidden {
		t.Fatalf("status %d", r.status)
	}
	if m := r.json(t); m["code"] != "tier_mismatch" {
		t.Fatalf("answer %v", m)
	}
	if r.cookies[cookieSignin] != nil {
		t.Fatal("a refused sign-in left a cookie")
	}
}

// finish posts the certificate the signing page sent back by postMessage.
func (p *pkEnv) finish(jar map[string]string, cert string) (int, map[string]any, pkResp) {
	p.t.Helper()
	r := p.req("POST", "/api/auth/passkey/result", map[string]string{"cert": cert}, pkReq{cookies: jar})
	if r.status != 200 {
		return r.status, nil, r
	}
	return r.status, r.json(p.t), r
}

func TestG2FX9_CertFromThePopupCompletesTheSignIn(t *testing.T) {
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	jar := p.start(key, nil)
	p.done("u-madam", key, false)
	cert := []byte("node-built-certificate-bytes")
	st, m, r := p.finish(jar, b64u(cert))
	if st != 200 || m["signed_in"] != true || m["state"] != "done" {
		t.Fatalf("finish: %d %s", st, r.body)
	}
	if len(p.fake.completes) != 1 || p.fake.completes[0] != string(cert) {
		t.Fatalf("node got %q", p.fake.completes)
	}
	if c := r.cookies[cookieSession]; c == nil || c.Value == "" {
		t.Fatal("no session cookie")
	}
	if strings.Contains(p.logText(), b64u(cert)) {
		t.Fatal("the certificate was logged")
	}
}

func TestG2FX9_CertFromThePopupRefusals(t *testing.T) {
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	jar := p.start(key, nil)
	p.done("u-madam", key, false)
	for name, raw := range map[string]string{
		"not base64url": `{"cert":"+++"}`,
		"empty":         `{"cert":""}`,
		"unknown field": `{"cert":"YWJj","x":1}`,
		"too large":     `{"cert":"` + strings.Repeat("a", 70000) + `"}`,
	} {
		if r := p.req("POST", "/api/auth/passkey/result", nil, pkReq{cookies: jar, raw: []byte(raw)}); r.status < 400 || r.status >= 500 {
			t.Errorf("%s: %d", name, r.status)
		}
	}
	if len(p.fake.completes) != 0 {
		t.Fatal("the node was asked")
	}
	// The node refuses the certificate: refused, no session.
	p.fake.result = SignInResult{State: SignInRefused}
	if _, m, r := p.finish(jar, b64u([]byte("forged"))); m["state"] != "refused" || r.cookies[cookieSession] != nil {
		t.Fatalf("refused cert: %v", m)
	}
}

func TestG2FX9_CertForAnotherTierIsRefused(t *testing.T) {
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	p.tier = "shared"
	jar := p.start(key, nil)
	p.done("u-madam", key, false) // the node says personal, the user chose shared
	_, m, r := p.finish(jar, b64u([]byte("cert")))
	if m["state"] != "refused" || r.cookies[cookieSession] != nil {
		t.Fatalf("tier mismatch accepted: %v", m)
	}
}

func TestG2FX9_GUIKeepsItsPopupsOpener(t *testing.T) {
	p := newPKEnv(t, true, nil)
	r := p.req("GET", "/api/auth/session", nil, pkReq{})
	if got := r.header.Get("Cross-Origin-Opener-Policy"); got != "same-origin-allow-popups" {
		t.Fatalf("COOP %q", got)
	}
}

var _ = context.Background
var _ = base64.RawURLEncoding
