//go:build devnode

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/peer"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/wauthn"
)

// G4-24: the Gate 4 exit test that runs the real thing. A node is built the way serve builds it, with a real
// household, a real sign-in by a test authenticator, a real session key, a model server on a unix socket behind the
// real gateway gate, and a second passkey waiting for approval. It runs one turn and one approval through the socket
// API and checks the effects in the log's own fold, not in a fake.

// g4eWhois answers every caller as the enrolled devnode client, the way the devnode serve does.
type g4eWhois struct{}

func (g4eWhois) Lookup(context.Context, string) (peer.Peer, error) {
	return peer.Peer{NodeID: devnodeClient}, nil
}

// g4eModel serves the llama-server subset the gateway client speaks, on a unix socket.
func g4eModel(t *testing.T, sock string) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/completion", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		fl, _ := w.(http.Flusher)
		for _, line := range []string{`{"content":"hel"}`, `{"content":"lo"}`, `{"content":"","done":true}`} {
			fmt.Fprintln(w, line)
			if fl != nil {
				fl.Flush()
			}
		}
	})
	mux.HandleFunc("/slots", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `[{"id":0},{"id":1}]`)
	})
	mux.HandleFunc("/slots/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sock, 0o660); err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
}

// g4eUser and g4eGroup name the current account and its primary group, which stand in for the model account and the
// shared group: on a single-user box one account plays both roles, which is the layout the doctor accepts.
func g4eUser(t *testing.T) *user.User {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func g4eGroup(t *testing.T) *user.Group {
	t.Helper()
	g, err := user.LookupGroupId(g4eUser(t).Gid)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// g4eAuth2 is a second authenticator, the "new phone" whose credential waits for approval.
func g4eAuth2() *svAuth {
	return &svAuth{priv: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x6b}, 32)), raw: bytes.Repeat([]byte{0x6b}, 16)}
}

// g4eSign answers a get for challenge like svAuth.sign, with user verification left off when uv is false.
func g4eSign(a *svAuth, challenge []byte, counter uint32, uv bool) (cd, ad, sig []byte) {
	cd = []byte(fmt.Sprintf("{\"type\":\"webauthn.get\",\"challenge\":%q,\"origin\":%q,\"crossOrigin\":false}",
		base64.RawURLEncoding.EncodeToString(challenge), "https://"+svHost))
	rp := sha256.Sum256([]byte(svHost))
	flags := byte(wauthn.FlagUserPresent)
	if uv {
		flags |= wauthn.FlagUserVerified
	}
	ad = append(append([]byte{}, rp[:]...), flags, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(ad[33:], counter)
	h := sha256.Sum256(cd)
	return cd, ad, ed25519.Sign(a.priv, append(append([]byte{}, ad...), h[:]...))
}

// turn is call for the turn routes, whose body names its own method and target.
func (c *g4eClient) turn(path string, fields map[string]any) (int, []byte) {
	c.t.Helper()
	m := map[string]any{"method": "POST", "target": path}
	for k, v := range fields {
		m[k] = v
	}
	return c.call("POST", path, m)
}

func (c *g4eClient) rawTurn(path string, fields map[string]any) (*http.Response, error) {
	m := map[string]any{"method": "POST", "target": path}
	for k, v := range fields {
		m[k] = v
	}
	return c.raw("POST", path, m)
}

type g4eClient struct {
	t       *testing.T
	hc      *http.Client
	p       *nodeProc
	session string
	priv    ed25519.PrivateKey
}

// call posts body (with a fresh nonce and a proof over method and path added) and returns status and body.
func (c *g4eClient) call(method, path string, fields map[string]any) (int, []byte) {
	c.t.Helper()
	res, err := c.raw(method, path, fields)
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

func (c *g4eClient) raw(method, path string, fields map[string]any) (*http.Response, error) {
	nonce, err := c.p.signIns.IssueNonce(c.session)
	if err != nil {
		c.t.Fatal(err)
	}
	body := map[string]any{"session_id": c.session, "nonce": nonce}
	for k, v := range fields {
		body[k] = v
	}
	if _, set := body["sig"]; !set {
		body["sig"] = base64.RawURLEncoding.EncodeToString(ed25519.Sign(c.priv, session.PopPreimage(nonce, method, path)))
	}
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, "http://node"+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	return c.hc.Do(req)
}

func TestG4Exit_RealNodeTurnAndApproval(t *testing.T) {
	auth := newSvAuth()
	state := newServeState(t, auth, true)
	bindDevnodeClient(t, state, auth)
	dir := shortSockDir(t)
	modelSock := filepath.Join(dir, "m.sock")
	g4eModel(t, modelSock)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o := serveOpts{state: state, socket: filepath.Join(dir, "n.sock"), signingHost: svHost, allowUIDs: []uint32{uint32(os.Getuid())},
		gatewaySocket: modelSock, poolTokens: 8, modelUser: g4eUser(t).Username, nodeGroup: g4eGroup(t).Name}
	p, err := buildNode(ctx, o, func() int64 { return time.Now().UnixMilli() }, rand.Reader, g4eWhois{})
	if err != nil {
		t.Fatalf("the node did not build: %v", err)
	}
	defer p.Close()
	if err := p.api.Start(); err != nil {
		t.Fatal(err)
	}
	if p.turns == nil {
		t.Fatal("the node serves no turns although a gateway socket was given")
	}

	// A second passkey asks to join: a credential.add signed by itself, left pending.
	auth2 := g4eAuth2()
	addBody, _ := json.Marshal(fold.CredentialAddBody{CredentialID: auth2.id(), Principal: "owner-1", PubCOSE: auth2.cose(), Alg: wauthn.AlgEdDSA, Device: "phone-2", AuthorPendingSeq: 1})
	signer := entry.Signer{Kind: entry.SignerCredential, ID: auth2.id()}
	env, err := p.log.NextEnvelope(signer)
	if err != nil {
		t.Fatal(err)
	}
	add := entry.Entry{V: 1, Kind: fold.KindCredentialAdd, Household: svHousehold, Signer: signer, SignerSeq: env.SignerSeq,
		PrevSignerHash: env.PrevSignerHash, Parents: env.Parents, Body: addBody}
	addHash, err := entry.Hash(add)
	if err != nil {
		t.Fatal(err)
	}
	cd, ad, sg := auth2.sign(wauthn.Challenge(wauthn.EntrySign, []byte(addHash)), 1)
	ps, err := api.PasskeySignature(auth2.id(), cd, ad, sg)
	if err != nil {
		t.Fatal(err)
	}
	add.Signatures = append(add.Signatures, ps)
	if _, _, err := p.committer.Commit(add); err != nil {
		t.Fatalf("the pending credential.add did not commit: %v", err)
	}
	if c := p.committer.State().Credentials[auth2.id()]; c == nil || c.Status != fold.CredPending {
		t.Fatalf("the new passkey should be pending, got %+v", c)
	}

	// A real sign-in: the owner's passkey signs the node's certificate; the browser holds an Ed25519 session key.
	ks, _ := keystore.Open(state)
	nodePriv, _ := ks.LoadNodeKey()
	clientNode := keystore.NodeID(nodePriv.Public().(ed25519.PublicKey))
	spub, spriv, _ := ed25519.GenerateKey(rand.Reader)
	rid, nonce, err := p.signIns.OpenSignIn(ctx, spub, clientNode, "browser-1", session.TierPersonal, "https://"+svHost)
	if err != nil {
		t.Fatalf("open sign-in: %v", err)
	}
	pageCred, err := p.signIns.ExchangeSignIn(nonce, clientNode, "tab-1")
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	view, err := p.signIns.ViewPageSignIn(pageCred, clientNode, "tab-1")
	if err != nil {
		t.Fatalf("view: %v", err)
	}
	cd, ad, sg = auth.sign(view.Challenge, 3)
	assertion, _ := json.Marshal(map[string]any{"type": "session-cert", "result": map[string]string{
		"credId": auth.id(), "clientDataJSON": base64.RawURLEncoding.EncodeToString(cd),
		"authenticatorData": base64.RawURLEncoding.EncodeToString(ad), "signature": base64.RawURLEncoding.EncodeToString(sg)}})
	if err := p.signIns.FinishSignIn(pageCred, clientNode, "tab-1", view.CertBytes, assertion); err != nil {
		t.Fatalf("finish sign-in: %v", err)
	}
	if _, err := p.signIns.BeginSession(rid, "session-e2e", "browser-1"); err != nil {
		t.Fatalf("begin session: %v", err)
	}

	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", o.socket)
	}}}
	c := &g4eClient{t: t, hc: hc, p: p, session: "session-e2e", priv: spriv}

	// ---- the turn ----
	if st, b := c.turn("/v1/turn/request", map[string]any{"sig": "bad", "request": map[string]any{"Conversation": "conv-e2e"}, "prompt": "hi"}); st != http.StatusUnauthorized && st != http.StatusBadRequest && st != http.StatusForbidden {
		t.Fatalf("a turn with a bad proof was answered %d %s", st, b)
	}
	runTurn := func() {
		t.Helper()
		st, b := c.turn("/v1/turn/request", map[string]any{"request": map[string]any{"Conversation": "conv-e2e"}, "prompt": "hello"})
		if st != http.StatusAccepted {
			t.Fatalf("turn request: %d %s", st, b)
		}
		var started struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(b, &started); err != nil || started.ID == "" {
			t.Fatalf("turn request body %q: %v", b, err)
		}
		res, err := c.rawTurn("/v1/turn/"+started.ID+"/stream", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			eb, _ := io.ReadAll(res.Body)
			t.Fatalf("turn stream: %d %s", res.StatusCode, eb)
		}
		var text strings.Builder
		var types []string
		sc := bufio.NewScanner(res.Body)
		for sc.Scan() {
			var ev struct {
				Type  string `json:"type"`
				Text  string `json:"text"`
				Error string `json:"error"`
			}
			if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
				t.Fatalf("stream line %q: %v", sc.Text(), err)
			}
			types = append(types, ev.Type)
			text.WriteString(ev.Text)
			if ev.Error != "" {
				t.Fatalf("the turn failed: %s", ev.Error)
			}
		}
		if text.String() != "hello" {
			t.Fatalf("the model's words did not arrive: %q (events %v)", text.String(), types)
		}
		if len(types) == 0 || types[len(types)-1] != "done" {
			t.Fatalf("the stream did not end with done: %v", types)
		}
	}
	runTurn()
	// A second turn in the same conversation runs too: the first turn's log entries do not make it stale.
	runTurn()

	// ---- the approval ----
	st, b := c.call("pending", "/v1/pending/list", nil)
	if st != http.StatusOK || !strings.Contains(string(b), addHash) {
		t.Fatalf("the pending list does not show the new passkey: %d %s", st, b)
	}
	prepare := func() (string, string, []byte) {
		t.Helper()
		st, b := c.call("POST", "/v1/pending/prepare", map[string]any{"entry": addHash, "decision": "approve"})
		if st != http.StatusOK {
			t.Fatalf("prepare: %d %s", st, b)
		}
		var pr struct {
			PrepareID string `json:"prepare_id"`
			EntryHash string `json:"entry_hash"`
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(b, &pr); err != nil {
			t.Fatal(err)
		}
		ch, err := base64.RawURLEncoding.DecodeString(pr.Challenge)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ch, wauthn.Challenge(wauthn.EntrySign, []byte(pr.EntryHash))) {
			t.Fatal("the challenge is not the entry-sign challenge over the entry hash")
		}
		return pr.PrepareID, pr.EntryHash, ch
	}
	decide := func(prepID string, a, b64cd, b64ad, b64sig string) (int, []byte) {
		return c.call("POST", "/v1/pending/decide", map[string]any{"prepare_id": prepID, "entry": addHash, "decision": "approve",
			"assertion": map[string]string{"credential_id": a, "authenticator_data": b64ad, "client_data_json": b64cd, "signature": b64sig}})
	}
	e64 := base64.RawURLEncoding.EncodeToString

	// Without user verification the approval is refused and nothing is written.
	prepID, _, ch := prepare()
	cd, ad, sg = g4eSign(auth, ch, 4, false)
	if st, b := decide(prepID, auth.id(), e64(cd), e64(ad), e64(sg)); st < 400 || st >= 500 || strings.Contains(string(b), "unknown_prepare") {
		t.Fatalf("an assertion without user verification was answered %d %s", st, b)
	} else {
		t.Logf("no user verification: %d %s", st, b)
	}
	if c := p.committer.State().Credentials[auth2.id()]; c.Status != fold.CredPending {
		t.Fatalf("a refused approval changed the passkey to %q", c.Status)
	}
	// An assertion over another challenge is refused too.
	prepID, _, _ = prepare()
	cd, ad, sg = auth.sign(wauthn.Challenge(wauthn.EntrySign, []byte("some-other-entry")), 5)
	if st, b := decide(prepID, auth.id(), e64(cd), e64(ad), e64(sg)); st < 400 || st >= 500 || strings.Contains(string(b), "unknown_prepare") {
		t.Fatalf("an assertion over the wrong challenge was answered %d %s", st, b)
	} else {
		t.Logf("wrong challenge: %d %s", st, b)
	}
	if c := p.committer.State().Credentials[auth2.id()]; c.Status != fold.CredPending {
		t.Fatalf("a refused approval changed the passkey to %q", c.Status)
	}

	// The real approval.
	prepID, entryHash, ch := prepare()
	cd, ad, sg = auth.sign(ch, 6)
	st, b = decide(prepID, auth.id(), e64(cd), e64(ad), e64(sg))
	if st != http.StatusOK {
		t.Fatalf("decide: %d %s", st, b)
	}
	var decided struct {
		EntryHash string `json:"entry_hash"`
	}
	if err := json.Unmarshal(b, &decided); err != nil || decided.EntryHash != entryHash {
		t.Fatalf("decide answered %s, not the prepared entry %s", b, entryHash)
	}
	if c := p.committer.State().Credentials[auth2.id()]; c.Status != fold.CredActive {
		t.Fatalf("the approved passkey is %q, not active", c.Status)
	}
	if pc := p.committer.State().Pending[addHash]; pc == nil || pc.Status != fold.PendingApproved {
		t.Fatalf("the pending change is %+v, not approved", pc)
	}
	// The prepared entry is single use.
	if st, _ := decide(prepID, auth.id(), e64(cd), e64(ad), e64(sg)); st < 400 || st >= 500 {
		t.Fatalf("a spent prepare answered %d", st)
	}
	// And the log, not just memory, holds the approval.
	all, err := p.log.All()
	if err != nil {
		t.Fatal(err)
	}
	last := all[len(all)-1]
	if h, _ := entry.Hash(last); last.Kind != fold.KindCredentialApprove || h != entryHash {
		t.Fatalf("the last log entry is %q %s, not the prepared credential.approve %s", last.Kind, h, entryHash)
	}
}
