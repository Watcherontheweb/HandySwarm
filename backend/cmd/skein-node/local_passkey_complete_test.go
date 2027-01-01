package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"skeinworks/shim/internal/node/peer"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/auth"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/signing"
	"skeinworks/shim/internal/node/wauthn"
	"skeinworks/shim/internal/store"
)

type localClientWhois struct{}

func (localClientWhois) Lookup(context.Context, string) (peer.Peer, error) {
	return peer.Peer{NodeID: "local-client", Tailnet: "local-client"}, nil
}

func cborHead(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	default:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
}

func cborText(s string) []byte  { return append(cborHead(3, len(s)), s...) }
func cborBytes(b []byte) []byte { return append(cborHead(2, len(b)), b...) }

func TestLocalOnlyPasskeyRegisterAndSignInComplete(t *testing.T) {
	prevLocal := localOnlyActive
	prevSess := session.DevLocalhostOrigins
	prevSign := signing.DevLocalhostOrigins
	localOnlyActive = true
	session.DevLocalhostOrigins = true
	signing.DevLocalhostOrigins = true
	t.Cleanup(func() {
		localOnlyActive = prevLocal
		session.DevLocalhostOrigins = prevSess
		signing.DevLocalhostOrigins = prevSign
	})

	cwA := newCWAuth()
	stateDir := newCWState(t, cwA)
	sockPath := filepath.Join(cwSockDir(t), "node.sock")
	distDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(distDir, "index.html"), []byte("<!doctype html><html><body>ok</body></html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o := serveOpts{
		state:       stateDir,
		socket:      sockPath,
		signingHost: "node.example.test",
		allowUIDs:   []uint32{uint32(os.Getuid())},
		guiListen:   "127.0.0.1:0",
		dist:        distDir,
		guiDB:       filepath.Join(stateDir, "gui", "app.db"),
	}
	p, err := buildNode(ctx, o, func() int64 { return time.Now().UnixMilli() }, rand.Reader, localClientWhois{})
	if err != nil {
		t.Fatalf("buildNode: %v", err)
	}
	defer p.Close()
	if err := p.api.Start(); err != nil {
		t.Fatal(err)
	}
	if err := p.startGUI(o); err != nil {
		t.Fatalf("startGUI: %v", err)
	}

	const pw = "local-owner-pass-123"
	fast := auth.Params{Memory: 8 * 1024, Time: 1, Threads: 1, KeyLen: 32}
	hash, err := auth.Hash(pw, fast)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.gui.store.Update(func(db *store.DB) error {
		now := db.Now()
		db.AddUser(&model.User{ID: "u-rt", Username: "owner1", DisplayName: "Owner", AccountType: model.Human, Status: "online"})
		db.PutCredential(&store.Credential{UserID: "u-rt", Hash: hash, UpdatedAt: now})
		db.SetServerOwner("u-rt")
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	_, port, _ := strings.Cut(p.gui.Addr(), ":")
	base := "http://localhost:" + port
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Timeout: 8 * time.Second, Jar: jar}
	do := func(method, path string, body any) (int, []byte) {
		var rd io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rd = bytes.NewReader(raw)
		}
		req, _ := http.NewRequest(method, base+path, rd)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", base)
		req.Header.Set("X-Skein-Request", "1")
		res, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, b
	}

	if st, b := do(http.MethodPost, "/api/auth/login", map[string]string{"username": "owner1", "password": pw}); st != 200 {
		t.Fatalf("login %d %s", st, b)
	}

	st, b := do(http.MethodPost, "/api/auth/passkey/register/start", map[string]any{})
	if st != 200 {
		t.Fatalf("register start %d %s", st, b)
	}
	var start struct {
		ID        string `json:"id"`
		Challenge string `json:"challenge"`
		RPID      string `json:"rp_id"`
	}
	if err := json.Unmarshal(b, &start); err != nil {
		t.Fatal(err)
	}
	chal, err := base64.RawURLEncoding.DecodeString(start.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credID := make([]byte, 32)
	_, _ = rand.Read(credID)
	cose := wauthn.MarshalKey(wauthn.Key{Alg: wauthn.AlgES256, Pub: &key.PublicKey})
	rpHash := sha256.Sum256([]byte(start.RPID))
	authData := append([]byte{}, rpHash[:]...)
	authData = append(authData, 0x01|0x04|0x40)
	authData = append(authData, 0, 0, 0, 0)
	authData = append(authData, make([]byte, 16)...)
	var cl [2]byte
	binary.BigEndian.PutUint16(cl[:], uint16(len(credID)))
	authData = append(authData, cl[:]...)
	authData = append(authData, credID...)
	authData = append(authData, cose...)
	att := []byte{0xa3}
	att = append(att, cborText("fmt")...)
	att = append(att, cborText("none")...)
	att = append(att, cborText("attStmt")...)
	att = append(att, 0xa0)
	att = append(att, cborText("authData")...)
	att = append(att, cborBytes(authData)...)
	cd := []byte(fmt.Sprintf(`{"type":"webauthn.create","challenge":%q,"origin":%q,"crossOrigin":false}`, base64.RawURLEncoding.EncodeToString(chal), base))
	st, b = do(http.MethodPost, "/api/auth/passkey/register/finish", map[string]any{
		"id":                 start.ID,
		"client_data_json":   base64.RawURLEncoding.EncodeToString(cd),
		"attestation_object": base64.RawURLEncoding.EncodeToString(att),
		"label":              "Passkey",
		"transports":         []string{"internal"},
	})
	if st != 200 {
		t.Fatalf("register finish %d %s rp=%s", st, b, start.RPID)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	st, b = do(http.MethodPost, "/api/auth/passkey/start", map[string]string{
		"session_pub": base64.RawURLEncoding.EncodeToString(pub),
		"tier":        "personal",
	})
	if st != 200 {
		t.Fatalf("passkey start %d %s", st, b)
	}
	var ticket struct {
		SigningHost string `json:"signing_host"`
		RequestID   string `json:"request_id"`
		Nonce       string `json:"nonce"`
	}
	if err := json.Unmarshal(b, &ticket); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ticket.SigningHost, "node.example.test") || !strings.HasPrefix(ticket.SigningHost, "localhost:") {
		t.Fatalf("signing host %q, want localhost loopback", ticket.SigningHost)
	}

	st, b = do(http.MethodPost, "/signin/exchange", map[string]string{"nonce": ticket.Nonce, "tab": "tab-local-1"})
	if st != 200 {
		t.Fatalf("exchange %d %s", st, b)
	}
	var ex struct {
		Credential string `json:"credential"`
	}
	_ = json.Unmarshal(b, &ex)
	st, b = do(http.MethodPost, "/signin/request", map[string]string{"credential": ex.Credential, "tab": "tab-local-1"})
	if st != 200 {
		t.Fatalf("signin request %d %s", st, b)
	}
	var view struct {
		Cert      string `json:"cert"`
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(b, &view); err != nil {
		t.Fatal(err)
	}
	signChal, err := base64.RawURLEncoding.DecodeString(view.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	origin := "http://" + ticket.SigningHost
	getCD := []byte(fmt.Sprintf(`{"type":"webauthn.get","challenge":%q,"origin":%q,"crossOrigin":false}`, base64.RawURLEncoding.EncodeToString(signChal), origin))
	getRP := sha256.Sum256([]byte("localhost"))
	ad := append([]byte{}, getRP[:]...)
	ad = append(ad, 0x01|0x04)
	ad = append(ad, 0, 0, 0, 1)
	cdHash := sha256.Sum256(getCD)
	sum := sha256.Sum256(append(append([]byte{}, ad...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	assertionJSON, _ := json.Marshal(map[string]any{
		"type": "session-cert",
		"result": map[string]string{
			"credId":            base64.RawURLEncoding.EncodeToString(credID),
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(getCD),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(ad),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
		},
	})
	st, b = do(http.MethodPost, "/signin/submit", map[string]string{
		"credential": ex.Credential,
		"tab":        "tab-local-1",
		"cert":       view.Cert,
		"assertion":  base64.RawURLEncoding.EncodeToString(assertionJSON),
	})
	if st != 200 {
		t.Fatalf("signin submit %d %s", st, b)
	}
	st, b = do(http.MethodPost, "/api/auth/passkey/result", map[string]string{"cert": view.Cert})
	if st != 200 {
		t.Fatalf("passkey result %d %s", st, b)
	}
	var done struct {
		SignedIn bool   `json:"signed_in"`
		State    string `json:"state"`
	}
	_ = json.Unmarshal(b, &done)
	if !done.SignedIn {
		t.Fatalf("sign-in did not complete: %s", b)
	}
	probe := func() (int, []byte) {
		st, b := do(http.MethodGet, "/api/auth/pop-nonce", nil)
		if st != 200 {
			t.Fatalf("pop nonce %d %s", st, b)
		}
		var nonce struct {
			Nonce string `json:"nonce"`
		}
		if err := json.Unmarshal(b, &nonce); err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(priv, session.PopPreimage(nonce.Nonce, http.MethodGet, "/api/auth/session"))
		req, _ := http.NewRequest(http.MethodGet, base+"/api/auth/session", nil)
		req.Header.Set("X-Skein-Request", "1")
		req.Header.Set("X-Skein-Pop-Nonce", nonce.Nonce)
		req.Header.Set("X-Skein-Pop-Sig", base64.RawURLEncoding.EncodeToString(sig))
		res, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return res.StatusCode, body
	}
	st, b = probe()
	if st != 200 {
		t.Fatalf("session before reload %d %s", st, b)
	}
	var before struct {
		UserID *string `json:"user_id"`
	}
	_ = json.Unmarshal(b, &before)
	if before.UserID == nil || *before.UserID == "" {
		t.Fatalf("session missing before reload: %s", b)
	}
	st, b = do(http.MethodPost, "/api/auth/passkey/reload", map[string]string{})
	if st != 200 {
		t.Fatalf("passkey reload %d %s", st, b)
	}
	var rel struct {
		Ended bool `json:"ended"`
	}
	_ = json.Unmarshal(b, &rel)
	t.Logf("reload %s", b)
	if rel.Ended {
		t.Fatalf("reload ended the personal session: %s", b)
	}
	st, b = probe()
	if st != 200 {
		t.Fatalf("session %d %s", st, b)
	}
	var sess struct {
		UserID *string `json:"user_id"`
	}
	_ = json.Unmarshal(b, &sess)
	if sess.UserID == nil || *sess.UserID == "" {
		t.Fatalf("session lost after reload: %s", b)
	}
}
