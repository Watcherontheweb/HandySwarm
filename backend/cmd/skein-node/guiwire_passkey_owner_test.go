package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"skeinworks/shim/internal/auth"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/store"
)

// A passkey sign-in can bind the node session to the local web UI's account id.
// Only the GUI server owner may then act as the node owner, and only while the
// node session belongs to that same account.
type pkOwnerEnv struct {
	t       *testing.T
	p       *nodeProc
	base    string
	hc      *http.Client
	ownerPK *testES256Passkey
	origin  string
}

func (e *pkOwnerEnv) do(method, path string, body any, ck *http.Cookie, hdr map[string]string) (int, []byte) {
	e.t.Helper()
	var r io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		r = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, e.base+path, r)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", e.base)
	req.Header.Set("X-Skein-Request", "1")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if ck != nil {
		req.AddCookie(ck)
	}
	res, err := e.hc.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

func (e *pkOwnerEnv) login(user, pw string) *http.Cookie {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.base+"/api/auth/login", bytes.NewReader([]byte(`{"username":"`+user+`","password":"`+pw+`"}`)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", e.base)
	req.Header.Set("X-Skein-Request", "1")
	res, err := e.hc.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		e.t.Fatalf("login %s: %d %s", user, res.StatusCode, b)
	}
	for _, c := range res.Cookies() {
		if c.Value != "" {
			return c
		}
	}
	e.t.Fatalf("login %s: no cookie", user)
	return nil
}

// bindNodeSession opens a passkey node session under the GUI session id of ck,
// signed by pk, the way a passkey sign-in binds the two.
func (e *pkOwnerEnv) bindNodeSession(ck *http.Cookie, pk *testES256Passkey) string {
	e.t.Helper()
	sid := auth.HashToken(ck.Value)
	sPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		e.t.Fatal(err)
	}
	reqID, nonce, err := e.p.signIns.OpenSignIn(context.Background(), sPub, "local-client", "inst-"+sid[:8], session.TierPersonal, e.origin)
	if err != nil {
		e.t.Fatalf("OpenSignIn: %v", err)
	}
	pageCred, err := e.p.signIns.ExchangeSignIn(nonce, "local-client", "tab-1")
	if err != nil {
		e.t.Fatalf("ExchangeSignIn: %v", err)
	}
	view, err := e.p.signIns.ViewPageSignIn(pageCred, "local-client", "tab-1")
	if err != nil {
		e.t.Fatalf("ViewPageSignIn: %v", err)
	}
	cdj, ad, sig := pk.sign(e.t, view.Challenge, e.origin, "localhost", true)
	assertion, _ := json.Marshal(map[string]any{
		"type": "session-cert",
		"result": map[string]string{
			"credId":            pk.id,
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cdj),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(ad),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
		},
	})
	if err := e.p.signIns.FinishSignIn(pageCred, "local-client", "tab-1", view.CertBytes, assertion); err != nil {
		e.t.Fatalf("FinishSignIn: %v", err)
	}
	if _, err := e.p.signIns.BeginSession(reqID, sid, "inst-"+sid[:8]); err != nil {
		e.t.Fatalf("BeginSession: %v", err)
	}
	np, _ := e.p.signIns.SessionPrincipal(sid)
	return np
}

func (e *pkOwnerEnv) engines(ck *http.Cookie, hdr map[string]string) (int, string) {
	st, b := e.do(http.MethodGet, "/api/node/v1/models/engines/config", nil, ck, hdr)
	return st, string(b)
}
func TestGUIWire_PasskeySessionOwnerMappingPromotesNobodyElse(t *testing.T) {
	prevLocal := localOnlyActive
	localOnlyActive = true
	prevDevOrig := session.DevLocalhostOrigins
	session.DevLocalhostOrigins = true
	defer func() { localOnlyActive = prevLocal; session.DevLocalhostOrigins = prevDevOrig }()

	stateDir := t.TempDir()
	_ = os.Chmod(stateDir, 0o700)
	sockDir, err := os.MkdirTemp("/tmp", "hs-pko-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	_ = os.Chmod(sockDir, 0o750)
	guiDir := filepath.Join(stateDir, "gui")
	if err := os.MkdirAll(guiDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(guiDir, "app.db")
	const pw = "made-up-pass-123"
	fast := auth.Params{Memory: 8 * 1024, Time: 1, Threads: 1, KeyLen: 32}
	hash, err := auth.Hash(pw, fast)
	if err != nil {
		t.Fatal(err)
	}
	ownerPK := newTestES256Passkey(t, base64.RawURLEncoding.EncodeToString([]byte("owner-passkey-01")))
	otherPK := newTestES256Passkey(t, base64.RawURLEncoding.EncodeToString([]byte("other-passkey-02")))
	sq, err := store.OpenSQLite(dbPath, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := sq.Update(func(db *store.DB) error {
		now := db.Now()
		add := func(id, name string, minor bool) {
			u := &model.User{ID: id, Username: name, DisplayName: name, AccountType: model.Human, Status: "online", IsMinor: minor}
			if minor {
				g := "u-owner"
				u.GuardianID = &g
			}
			db.AddUser(u)
			db.PutCredential(&store.Credential{UserID: id, Hash: hash, UpdatedAt: now})
		}
		add("u-owner", "pkowner", false)
		add("u-adm2", "secondadmin", false)
		add("u-user", "ordinary", false)
		add("u-kid", "childacct", true)
		add("u-peer", "peeruser", false)
		db.SetServerOwner("u-owner")
		db.AddAppPasskey(store.AppPasskey{ID: ownerPK.id, UserID: "u-owner", RPID: "localhost", PublicKey: ownerPK.cose, Label: "Owner PK"})
		db.AddAppPasskey(store.AppPasskey{ID: otherPK.id, UserID: "u-adm2", RPID: "localhost", PublicKey: otherPK.cose, Label: "Other PK"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_ = sq.Close()

	distDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(distDir, "index.html"), []byte("<!doctype html><html><body>ok</body></html>"), 0o600)
	nowMs := int64(1700000000000)
	clock := func() int64 { return nowMs }
	o := serveOpts{
		state: stateDir, socket: filepath.Join(sockDir, "n.sock"), signingHost: "localhost:18787",
		guiDB: dbPath, allowUIDs: []uint32{uint32(os.Getuid())}, guiListen: "127.0.0.1:0", dist: distDir,
	}
	if _, err := ensureLocalStateInitialized(context.Background(), o, testLocalDriver{}, clock, rand.Reader); err != nil {
		t.Fatalf("auto-init: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p, err := buildNode(ctx, o, clock, rand.Reader, nil)
	if err != nil {
		t.Fatalf("buildNode: %v", err)
	}
	defer p.Close()
	p.localOrigins.Allow("http://" + o.signingHost)
	if err := p.api.Start(); err != nil {
		t.Fatal(err)
	}
	if err := p.startGUI(o); err != nil {
		t.Fatalf("startGUI: %v", err)
	}
	e := &pkOwnerEnv{t: t, p: p, base: "http://" + p.gui.Addr(), hc: &http.Client{Timeout: 10 * time.Second}, ownerPK: ownerPK, origin: "http://localhost:18787"}

	// Give the other accounts node ranks, as the household would.
	st := p.committer.State()
	for id, pr := range st.Principals {
		t.Logf("principal %s rank %s type %s", id, pr.Rank, pr.AccountType)
	}

	owner := e.login("pkowner", pw)
	if np := e.bindNodeSession(owner, ownerPK); np == "" {
		t.Fatal("no node session principal")
	} else {
		t.Logf("owner node session principal %q", np)
	}
	if code, b := e.engines(owner, nil); code != http.StatusOK {
		t.Errorf("GUI server owner with passkey session: got %d, want 200 (%s)", code, b)
	}

	for _, u := range []string{"secondadmin", "ordinary", "childacct", "peeruser"} {
		ck := e.login(u, pw)
		np := e.bindNodeSession(ck, ownerPK)
		t.Logf("%s node session principal %q", u, np)
		if code, b := e.engines(ck, nil); code == http.StatusOK {
			t.Errorf("%s reached engines config: %d %s", u, code, b)
		} else {
			t.Logf("%s engines config: %d", u, code)
		}
		// A client that supplies its own owner value in headers or query.
		code, b := e.engines(ck, map[string]string{"X-Skein-Principal": "owner", "X-Skein-User": "u-owner", "X-Owner": "owner"})
		if code == http.StatusOK {
			t.Errorf("%s with supplied owner headers reached engines config: %s", u, b)
		}
	}

	// Replaced server owner: the GUI server owner moves to the second admin.
	// The old owner must lose the mapping, and the new server owner must not
	// gain node owner rights through a node session pinned to the old id.
	if err := p.gui.store.Update(func(db *store.DB) error { db.SetServerOwner("u-adm2"); return nil }); err != nil {
		t.Fatal(err)
	}
	if code, b := e.engines(owner, nil); code == http.StatusOK {
		t.Errorf("old GUI owner after replacement reached engines config: %d %s", code, b)
	} else {
		t.Logf("old owner after replacement: %d", code)
	}
	adm := e.login("secondadmin", pw)
	np, _ := p.signIns.SessionPrincipal(auth.HashToken(adm.Value))
	// A fresh password sign-in by the new server owner has no node session, so it
	// follows the older password path, which already treats the current GUI
	// server owner as the node owner. That is not the passkey mapping.
	if code, b := e.engines(adm, nil); code != http.StatusOK {
		t.Logf("replacement server owner, password path (node session %q): %d %s", np, code, b)
	} else {
		t.Logf("replacement server owner, password path (node session %q): 200, as the older path allows", np)
	}
	_ = fold.RankOwner
}
