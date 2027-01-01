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
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/embedded"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/toolpolicy"
	"skeinworks/shim/internal/node/wauthn"
	"skeinworks/shim/internal/store"
)

type testES256Passkey struct {
	id   string
	priv *ecdsa.PrivateKey
	cose []byte
	cnt  uint32
}

func newTestES256Passkey(t *testing.T, id string) *testES256Passkey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cose := wauthn.MarshalKey(wauthn.Key{Alg: wauthn.AlgES256, Pub: &priv.PublicKey})
	return &testES256Passkey{id: id, priv: priv, cose: cose}
}

func (k *testES256Passkey) sign(t *testing.T, challenge []byte, origin, rpID string, uv bool) (cdj, ad, sig []byte) {
	t.Helper()
	k.cnt++
	cdj = []byte(fmt.Sprintf(`{"type":"webauthn.get","challenge":%q,"origin":%q,"crossOrigin":false}`,
		base64.RawURLEncoding.EncodeToString(challenge), origin))
	rpHash := sha256.Sum256([]byte(rpID))
	flags := byte(wauthn.FlagUserPresent)
	if uv {
		flags |= wauthn.FlagUserVerified
	}
	ad = append(append([]byte{}, rpHash[:]...), flags, byte(k.cnt>>24), byte(k.cnt>>16), byte(k.cnt>>8), byte(k.cnt))
	cdHash := sha256.Sum256(cdj)
	signed := append(append([]byte{}, ad...), cdHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return cdj, ad, sig
}

func makeTestSocketClient(sock string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
}

func postNodeJSON(t *testing.T, hc *http.Client, path string, body map[string]any, out any) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	res, err := hc.Post("http://node"+path, "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer res.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(res.Body).Decode(&m)
	if out != nil && m != nil {
		b, _ := json.Marshal(m)
		_ = json.Unmarshal(b, out)
	}
	return res.StatusCode, m
}

func openPasskeySession(t *testing.T, p *nodeProc, clientID, origin string, pk *testES256Passkey, _ int64) (string, ed25519.PrivateKey) {
	t.Helper()
	sPub, sPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reqID, nonce, err := p.signIns.OpenSignIn(context.Background(), sPub, clientID, "inst-test-1", session.TierPersonal, origin)
	if err != nil {
		t.Fatalf("OpenSignIn: %v", err)
	}
	pageCred, err := p.signIns.ExchangeSignIn(nonce, clientID, "tab-1")
	if err != nil {
		t.Fatalf("ExchangeSignIn: %v", err)
	}
	view, err := p.signIns.ViewPageSignIn(pageCred, clientID, "tab-1")
	if err != nil {
		t.Fatalf("ViewPageSignIn: %v", err)
	}
	cdj, ad, sig := pk.sign(t, view.Challenge, origin, "localhost", true)
	assertion, _ := json.Marshal(map[string]any{
		"type": "session-cert",
		"result": map[string]string{
			"credId":            pk.id,
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cdj),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(ad),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
		},
	})
	if err := p.signIns.FinishSignIn(pageCred, clientID, "tab-1", view.CertBytes, assertion); err != nil {
		t.Fatalf("FinishSignIn: %v", err)
	}
	sid := fmt.Sprintf("sess-%d", time.Now().UnixNano())
	if _, err := p.signIns.BeginSession(reqID, sid, "inst-test-1"); err != nil {
		t.Fatalf("BeginSession: %v", err)
	}
	return sid, sPriv
}

func popBody(t *testing.T, p *nodeProc, sid string, sPriv ed25519.PrivateKey, target string, extra map[string]any) map[string]any {
	t.Helper()
	nonce, err := p.signIns.IssueNonce(sid)
	if err != nil {
		t.Fatalf("IssueNonce: %v", err)
	}
	sig := ed25519.Sign(sPriv, session.PopPreimage(nonce, http.MethodPost, target))
	m := map[string]any{
		"session_id": sid,
		"nonce":      nonce,
		"sig":        base64.RawURLEncoding.EncodeToString(sig),
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}


type testLocalDriver struct{}
func (testLocalDriver) Start(context.Context, embedded.DriverConfig) error { return nil }
func (testLocalDriver) Identity() (string, bool)                           { return "", false }
func (testLocalDriver) WhoIs(context.Context, string) (string, []string, error) {
	return "local-client", nil, nil
}
func (testLocalDriver) ListenTLS(network, addr string) (net.Listener, error) { return net.Listen(network, addr) }
func (testLocalDriver) Close() error                                         { return nil }

func TestLocalOwnerEnrollAndToolGrantApprovals(t *testing.T) {
	prevLocal := localOnlyActive
	localOnlyActive = true
	prevDevOrig := session.DevLocalhostOrigins
	session.DevLocalhostOrigins = true
	defer func() { localOnlyActive = prevLocal; session.DevLocalhostOrigins = prevDevOrig }()

	stateDir := t.TempDir()
	_ = os.Chmod(stateDir, 0o700)
	sockDir, err := os.MkdirTemp("/tmp", "hs-tg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	_ = os.Chmod(sockDir, 0o750)
	sock := filepath.Join(sockDir, "n.sock")
	guiDir := filepath.Join(stateDir, "gui")
	if err := os.MkdirAll(guiDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(guiDir, "app.db")

	// Seed GUI SQLite with owner u-owner, non-owner u-other, and passkeys.
	sq, err := store.OpenSQLite(dbPath, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	ownerPK := newTestES256Passkey(t, base64.RawURLEncoding.EncodeToString([]byte("owner-passkey-01")))
	otherPK := newTestES256Passkey(t, base64.RawURLEncoding.EncodeToString([]byte("other-passkey-02")))
	if err := sq.Update(func(db *store.DB) error {
		db.AddUser(&model.User{ID: "u-owner", Username: "owner", DisplayName: "Owner", AccountType: model.Human})
		db.AddUser(&model.User{ID: "u-other", Username: "other", DisplayName: "Other", AccountType: model.Human})
		db.SetServerOwner("u-owner")
		db.AddAppPasskey(store.AppPasskey{ID: ownerPK.id, UserID: "u-owner", RPID: "localhost", PublicKey: ownerPK.cose, Label: "Owner PK"})
		db.AddAppPasskey(store.AppPasskey{ID: otherPK.id, UserID: "u-other", RPID: "localhost", PublicKey: otherPK.cose, Label: "Other PK"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_ = sq.Close()

	nowMs := int64(1700000000000)
	clock := func() int64 { return nowMs }

	o := serveOpts{
		state:       stateDir,
		socket:      sock,
		signingHost: "localhost:18787",
		guiDB:       dbPath,
		allowUIDs:   []uint32{uint32(os.Getuid())},
	}
	drv := testLocalDriver{}
	if _, err := ensureLocalStateInitialized(context.Background(), o, drv, clock, rand.Reader); err != nil {
		t.Fatalf("auto-init: %v", err)
	}

	buildAndStart := func() (*nodeProc, *http.Client) {
		t.Helper()
		p, err := buildNode(context.Background(), o, clock, rand.Reader, nil)
		if err != nil {
			t.Fatalf("buildNode: %v", err)
		}
		p.localOrigins.Allow("http://" + o.signingHost)
		if err := p.api.Start(); err != nil {
			t.Fatalf("api.Start: %v", err)
		}
		return p, makeTestSocketClient(sock)
	}

	p, hc := buildAndStart()
	defer p.Close()

	origin := "http://localhost:18787"
	sid, sPriv := openPasskeySession(t, p, "local-client", origin, ownerPK, nowMs)

	// 1. Before enrollment, tool-grant prepare returns 409 needs_passkey_activation and leaves proposal open.
	addProposal := func(tool string, argv []string) string {
		req := toolpolicy.Request{Tool: tool, Raw: argv, Root: "/ws"}
		out := toolpolicy.Outcome{Verdict: toolpolicy.VerdictCard, Class: "medium"}
		return nodeProposals.AddIn(sid, "", "", req, out, "", nil, argv)
	}
	prop1 := addProposal("write_file", []string{"/ws/a.txt"})
	st, body := postNodeJSON(t, hc, api.ToolGrantPreparePath, popBody(t, p, sid, sPriv, api.ToolGrantPreparePath, map[string]any{
		"proposal_id": prop1, "option": "once", "minutes": 0,
	}), nil)
	if st != http.StatusConflict || body["error"] != "needs_passkey_activation" {
		t.Fatalf("before enroll: got %d %v, want 409 needs_passkey_activation", st, body)
	}
	if _, ok := nodeProposals.Record(prop1); !ok {
		t.Fatal("failed prepare must not consume proposal")
	}

	// 2. Attack: enroll with another user's credential must be refused.
	st, body = postNodeJSON(t, hc, localEnrollPreparePath, popBody(t, p, sid, sPriv, localEnrollPreparePath, map[string]any{
		"credential_id": otherPK.id,
	}), nil)
	if st != http.StatusConflict || body["error"] != "no_passkey" {
		t.Fatalf("enroll with another user's credential: got %d %v, want 409 no_passkey", st, body)
	}

	// 3. Attack: expired enrollment prepare is refused.
	var prepResp struct {
		PrepareID    string `json:"prepare_id"`
		EntryHash    string `json:"entry_hash"`
		Challenge    string `json:"challenge"`
		CredentialID string `json:"credential_id"`
	}
	st, _ = postNodeJSON(t, hc, localEnrollPreparePath, popBody(t, p, sid, sPriv, localEnrollPreparePath, nil), &prepResp)
	if st != http.StatusOK || prepResp.PrepareID == "" {
		t.Fatalf("enroll prepare failed: %d", st)
	}
	nowMs += localEnrollTTLMs + 1000
	chalBytes, _ := base64.RawURLEncoding.DecodeString(prepResp.Challenge)
	cdj, ad, sig := ownerPK.sign(t, chalBytes, origin, "localhost", true)
	st, _ = postNodeJSON(t, hc, localEnrollFinishPath, popBody(t, p, sid, sPriv, localEnrollFinishPath, map[string]any{
		"prepare_id": prepResp.PrepareID,
		"assertion": map[string]string{
			"credential_id":      ownerPK.id,
			"authenticator_data": base64.RawURLEncoding.EncodeToString(ad),
			"client_data_json":   base64.RawURLEncoding.EncodeToString(cdj),
			"signature":          base64.RawURLEncoding.EncodeToString(sig),
		},
	}), nil)
	if st != http.StatusForbidden {
		t.Fatalf("expired enroll finish: got %d, want 403", st)
	}

	// 4. Attack: UV=false on enrollment assertion is refused.
	st, _ = postNodeJSON(t, hc, localEnrollPreparePath, popBody(t, p, sid, sPriv, localEnrollPreparePath, nil), &prepResp)
	if st != http.StatusOK {
		t.Fatalf("enroll prepare 2: %d", st)
	}
	chalBytes, _ = base64.RawURLEncoding.DecodeString(prepResp.Challenge)
	cdj, ad, sig = ownerPK.sign(t, chalBytes, origin, "localhost", false)
	st, _ = postNodeJSON(t, hc, localEnrollFinishPath, popBody(t, p, sid, sPriv, localEnrollFinishPath, map[string]any{
		"prepare_id": prepResp.PrepareID,
		"assertion": map[string]string{
			"credential_id":      ownerPK.id,
			"authenticator_data": base64.RawURLEncoding.EncodeToString(ad),
			"client_data_json":   base64.RawURLEncoding.EncodeToString(cdj),
			"signature":          base64.RawURLEncoding.EncodeToString(sig),
		},
	}), nil)
	if st != http.StatusUnauthorized {
		t.Fatalf("enroll with UV=false: got %d, want 401", st)
	}

	// 5. Attack: evil origin on enrollment assertion is refused.
	st, _ = postNodeJSON(t, hc, localEnrollPreparePath, popBody(t, p, sid, sPriv, localEnrollPreparePath, nil), &prepResp)
	chalBytes, _ = base64.RawURLEncoding.DecodeString(prepResp.Challenge)
	cdj, ad, sig = ownerPK.sign(t, chalBytes, "https://evil.example", "localhost", true)
	st, _ = postNodeJSON(t, hc, localEnrollFinishPath, popBody(t, p, sid, sPriv, localEnrollFinishPath, map[string]any{
		"prepare_id": prepResp.PrepareID,
		"assertion": map[string]string{
			"credential_id":      ownerPK.id,
			"authenticator_data": base64.RawURLEncoding.EncodeToString(ad),
			"client_data_json":   base64.RawURLEncoding.EncodeToString(cdj),
			"signature":          base64.RawURLEncoding.EncodeToString(sig),
		},
	}), nil)
	if st != http.StatusUnauthorized {
		t.Fatalf("enroll with evil origin: got %d, want 401", st)
	}

	// 5b. Attack: another program on a DIFFERENT localhost port (sharing the "localhost" passkey)
	//     must be refused for a NEW live enrollment!
	st, _ = postNodeJSON(t, hc, localEnrollPreparePath, popBody(t, p, sid, sPriv, localEnrollPreparePath, nil), &prepResp)
	chalBytes, _ = base64.RawURLEncoding.DecodeString(prepResp.Challenge)
	cdj, ad, sig = ownerPK.sign(t, chalBytes, "http://localhost:9999", "localhost", true)
	st, _ = postNodeJSON(t, hc, localEnrollFinishPath, popBody(t, p, sid, sPriv, localEnrollFinishPath, map[string]any{
		"prepare_id": prepResp.PrepareID,
		"assertion": map[string]string{
			"credential_id":      ownerPK.id,
			"authenticator_data": base64.RawURLEncoding.EncodeToString(ad),
			"client_data_json":   base64.RawURLEncoding.EncodeToString(cdj),
			"signature":          base64.RawURLEncoding.EncodeToString(sig),
		},
	}), nil)
	if st != http.StatusUnauthorized {
		t.Fatalf("enroll from different localhost port: got %d, want 401", st)
	}

	// 6. Happy path: valid passkey-signed enrollment commits cleanly!
	st, _ = postNodeJSON(t, hc, localEnrollPreparePath, popBody(t, p, sid, sPriv, localEnrollPreparePath, nil), &prepResp)
	if st != http.StatusOK {
		t.Fatalf("enroll prepare 3: %d", st)
	}
	chalBytes, _ = base64.RawURLEncoding.DecodeString(prepResp.Challenge)
	cdj, ad, sig = ownerPK.sign(t, chalBytes, origin, "localhost", true)
	st, body = postNodeJSON(t, hc, localEnrollFinishPath, popBody(t, p, sid, sPriv, localEnrollFinishPath, map[string]any{
		"prepare_id": prepResp.PrepareID,
		"assertion": map[string]string{
			"credential_id":      ownerPK.id,
			"authenticator_data": base64.RawURLEncoding.EncodeToString(ad),
			"client_data_json":   base64.RawURLEncoding.EncodeToString(cdj),
			"signature":          base64.RawURLEncoding.EncodeToString(sig),
		},
	}), nil)
	if st != http.StatusOK || body["entry_hash"] == "" {
		t.Fatalf("valid enroll finish: got %d %v, want 200", st, body)
	}

	// 7. Replay / second enrollment attempt is refused!
	st, _ = postNodeJSON(t, hc, localEnrollPreparePath, popBody(t, p, sid, sPriv, localEnrollPreparePath, nil), nil)
	if st != http.StatusConflict {
		t.Fatalf("second enroll prepare: got %d, want 409", st)
	}

	// 8. Two proposals at once + changed proposal + another credential + replay + happy approve once!
	prop2 := addProposal("write_file", []string{"/ws/b.txt"})
	var tgPrep1, tgPrep2 struct {
		PrepareID    string `json:"prepare_id"`
		EntryHash    string `json:"entry_hash"`
		Challenge    string `json:"challenge"`
		CredentialID string `json:"credential_id"`
	}
	st, _ = postNodeJSON(t, hc, api.ToolGrantPreparePath, popBody(t, p, sid, sPriv, api.ToolGrantPreparePath, map[string]any{
		"proposal_id": prop1, "option": "once", "minutes": 0,
	}), &tgPrep1)
	if st != http.StatusOK || tgPrep1.CredentialID != ownerPK.id {
		t.Fatalf("tg prepare 1: %d %+v", st, tgPrep1)
	}
	st, _ = postNodeJSON(t, hc, api.ToolGrantPreparePath, popBody(t, p, sid, sPriv, api.ToolGrantPreparePath, map[string]any{
		"proposal_id": prop2, "option": "time", "minutes": 5,
	}), &tgPrep2)
	if st != http.StatusOK || tgPrep2.PrepareID == tgPrep1.PrepareID {
		t.Fatalf("tg prepare 2: %d %+v", st, tgPrep2)
	}

	// Attack: changed proposal (using tgPrep1's prepare_id with prop2's proposal_id).
	chal1, _ := base64.RawURLEncoding.DecodeString(tgPrep1.Challenge)
	cdj, ad, sig = ownerPK.sign(t, chal1, origin, "localhost", true)
	st, _ = postNodeJSON(t, hc, api.ToolGrantDecidePath, popBody(t, p, sid, sPriv, api.ToolGrantDecidePath, map[string]any{
		"prepare_id": tgPrep1.PrepareID, "proposal_id": prop2, "option": "once", "minutes": 0,
		"assertion": map[string]string{
			"credential_id": ownerPK.id, "authenticator_data": base64.RawURLEncoding.EncodeToString(ad),
			"client_data_json": base64.RawURLEncoding.EncodeToString(cdj), "signature": base64.RawURLEncoding.EncodeToString(sig),
		},
	}), nil)
	if st != http.StatusForbidden {
		t.Fatalf("changed proposal on decide: got %d, want 403", st)
	}
	if _, ok := nodeProposals.Record(prop1); !ok {
		t.Fatal("prop1 should still be open after mismatched decide")
	}

	// Attack: another credential (otherPK) signing prop1's challenge.
	st, _ = postNodeJSON(t, hc, api.ToolGrantPreparePath, popBody(t, p, sid, sPriv, api.ToolGrantPreparePath, map[string]any{
		"proposal_id": prop1, "option": "once", "minutes": 0,
	}), &tgPrep1)
	chal1, _ = base64.RawURLEncoding.DecodeString(tgPrep1.Challenge)
	cdj, ad, sig = otherPK.sign(t, chal1, origin, "localhost", true)
	st, _ = postNodeJSON(t, hc, api.ToolGrantDecidePath, popBody(t, p, sid, sPriv, api.ToolGrantDecidePath, map[string]any{
		"prepare_id": tgPrep1.PrepareID, "proposal_id": prop1, "option": "once", "minutes": 0,
		"assertion": map[string]string{
			"credential_id": otherPK.id, "authenticator_data": base64.RawURLEncoding.EncodeToString(ad),
			"client_data_json": base64.RawURLEncoding.EncodeToString(cdj), "signature": base64.RawURLEncoding.EncodeToString(sig),
		},
	}), nil)
	if st != http.StatusUnauthorized {
		t.Fatalf("another credential on decide: got %d, want 401", st)
	}

	// Happy path: approve prop1 once!
	st, _ = postNodeJSON(t, hc, api.ToolGrantPreparePath, popBody(t, p, sid, sPriv, api.ToolGrantPreparePath, map[string]any{
		"proposal_id": prop1, "option": "once", "minutes": 0,
	}), &tgPrep1)
	chal1, _ = base64.RawURLEncoding.DecodeString(tgPrep1.Challenge)
	cdj, ad, sig = ownerPK.sign(t, chal1, origin, "localhost", true)
	st, body = postNodeJSON(t, hc, api.ToolGrantDecidePath, popBody(t, p, sid, sPriv, api.ToolGrantDecidePath, map[string]any{
		"prepare_id": tgPrep1.PrepareID, "proposal_id": prop1, "option": "once", "minutes": 0,
		"assertion": map[string]string{
			"credential_id": ownerPK.id, "authenticator_data": base64.RawURLEncoding.EncodeToString(ad),
			"client_data_json": base64.RawURLEncoding.EncodeToString(cdj), "signature": base64.RawURLEncoding.EncodeToString(sig),
		},
	}), nil)
	if st != http.StatusOK || body["entry_hash"] == "" {
		t.Fatalf("valid tool-grant decide: got %d %v, want 200", st, body)
	}

	// Attack: replay the same prepare_id + assertion!
	st, _ = postNodeJSON(t, hc, api.ToolGrantDecidePath, popBody(t, p, sid, sPriv, api.ToolGrantDecidePath, map[string]any{
		"prepare_id": tgPrep1.PrepareID, "proposal_id": prop1, "option": "once", "minutes": 0,
		"assertion": map[string]string{
			"credential_id": ownerPK.id, "authenticator_data": base64.RawURLEncoding.EncodeToString(ad),
			"client_data_json": base64.RawURLEncoding.EncodeToString(cdj), "signature": base64.RawURLEncoding.EncodeToString(sig),
		},
	}), nil)
	if st != http.StatusNotFound {
		t.Fatalf("replay decide: got %d, want 404", st)
	}

	// 9. Restart between prepare and approve (prop2 was prepared as tgPrep2 before restart):
	//    After restart on a DIFFERENT loopback port, log replays cleanly, enrollment is still active,
	//    and the old prepare_id from before restart is refused (404)!
	p.Close()
	o.signingHost = "localhost:29999"
	p2, hc2 := buildAndStart()
	defer p2.Close()

	st2 := p2.committer.State()
	nodeHex := hex.EncodeToString(p2.nodeKey.Public().(ed25519.PublicKey))
	if st2.InitialOwnerCredentialAllowed(nodeHex) {
		t.Fatal("after restart, InitialOwnerCredentialAllowed must remain false")
	}
	if _, ok := nodeToolGrantCredential(st2, "u-owner"); !ok {
		t.Fatalf("after restart, u-owner credential must still be active; rejected=%v creds=%v", st2.Rejected, st2.Credentials)
	}
	if len(st2.Grants) != 1 {
		t.Fatalf("after restart, expected 1 committed grant, got %d; rejected=%v", len(st2.Grants), st2.Rejected)
	}

	sid2, sPriv2 := openPasskeySession(t, p2, "local-client", "http://localhost:29999", ownerPK, nowMs)
	chal2, _ := base64.RawURLEncoding.DecodeString(tgPrep2.Challenge)
	cdj2, ad2, sig2 := ownerPK.sign(t, chal2, "http://localhost:29999", "localhost", true)
	st, _ = postNodeJSON(t, hc2, api.ToolGrantDecidePath, popBody(t, p2, sid2, sPriv2, api.ToolGrantDecidePath, map[string]any{
		"prepare_id": tgPrep2.PrepareID, "proposal_id": prop2, "option": "time", "minutes": 5,
		"assertion": map[string]string{
			"credential_id": ownerPK.id, "authenticator_data": base64.RawURLEncoding.EncodeToString(ad2),
			"client_data_json": base64.RawURLEncoding.EncodeToString(cdj2), "signature": base64.RawURLEncoding.EncodeToString(sig2),
		},
	}), nil)
	if st != http.StatusNotFound {
		t.Fatalf("decide with pre-restart prepare_id: got %d, want 404", st)
	}

	// 10. After restart on localhost:29999, old-port entries replayed cleanly above,
	//     but a NEW live tool-grant approval signed on the OLD port (origin) or another
	//     localhost port (http://localhost:9999) MUST be refused, while current port succeeds!
	var tgPrep3 struct {
		PrepareID    string `json:"prepare_id"`
		EntryHash    string `json:"entry_hash"`
		Challenge    string `json:"challenge"`
		CredentialID string `json:"credential_id"`
	}
	for _, badOrigin := range []string{origin, "http://localhost:9999", "http://127.0.0.1:9999"} {
		propBad := nodeProposals.AddIn(sid2, "", "", toolpolicy.Request{Tool: "write_file", Raw: []string{"/ws/c.txt"}, Root: "/ws"},
			toolpolicy.Outcome{Verdict: toolpolicy.VerdictCard, Class: "medium"}, "", nil, []string{"/ws/c.txt"})
		st, _ = postNodeJSON(t, hc2, api.ToolGrantPreparePath, popBody(t, p2, sid2, sPriv2, api.ToolGrantPreparePath, map[string]any{
			"proposal_id": propBad, "option": "once", "minutes": 0,
		}), &tgPrep3)
		if st != http.StatusOK {
			t.Fatalf("prepare for bad origin %s: %d", badOrigin, st)
		}
		chalBad, _ := base64.RawURLEncoding.DecodeString(tgPrep3.Challenge)
		cdjBad, adBad, sigBad := ownerPK.sign(t, chalBad, badOrigin, "localhost", true)
		st, _ = postNodeJSON(t, hc2, api.ToolGrantDecidePath, popBody(t, p2, sid2, sPriv2, api.ToolGrantDecidePath, map[string]any{
			"prepare_id": tgPrep3.PrepareID, "proposal_id": propBad, "option": "once", "minutes": 0,
			"assertion": map[string]string{
				"credential_id": ownerPK.id, "authenticator_data": base64.RawURLEncoding.EncodeToString(adBad),
				"client_data_json": base64.RawURLEncoding.EncodeToString(cdjBad), "signature": base64.RawURLEncoding.EncodeToString(sigBad),
			},
		}), nil)
		if st != http.StatusUnauthorized {
			t.Fatalf("live decide from non-current localhost origin %s: got %d, want 401", badOrigin, st)
		}
	}
	propGood := nodeProposals.AddIn(sid2, "", "", toolpolicy.Request{Tool: "write_file", Raw: []string{"/ws/c.txt"}, Root: "/ws"},
		toolpolicy.Outcome{Verdict: toolpolicy.VerdictCard, Class: "medium"}, "", nil, []string{"/ws/c.txt"})
	st, _ = postNodeJSON(t, hc2, api.ToolGrantPreparePath, popBody(t, p2, sid2, sPriv2, api.ToolGrantPreparePath, map[string]any{
		"proposal_id": propGood, "option": "once", "minutes": 0,
	}), &tgPrep3)
	if st != http.StatusOK {
		t.Fatalf("prepare for exact current origin: %d", st)
	}
	chalGood, _ := base64.RawURLEncoding.DecodeString(tgPrep3.Challenge)
	cdjGood, adGood, sigGood := ownerPK.sign(t, chalGood, "http://localhost:29999", "localhost", true)
	st, body = postNodeJSON(t, hc2, api.ToolGrantDecidePath, popBody(t, p2, sid2, sPriv2, api.ToolGrantDecidePath, map[string]any{
		"prepare_id": tgPrep3.PrepareID, "proposal_id": propGood, "option": "once", "minutes": 0,
		"assertion": map[string]string{
			"credential_id": ownerPK.id, "authenticator_data": base64.RawURLEncoding.EncodeToString(adGood),
			"client_data_json": base64.RawURLEncoding.EncodeToString(cdjGood), "signature": base64.RawURLEncoding.EncodeToString(sigGood),
		},
	}), nil)
	if st != http.StatusOK || body["entry_hash"] == "" {
		t.Fatalf("live decide from exact current origin: got %d %v, want 200", st, body)
	}
}

func TestLocalOwnerEnroll_RaceTailnetAndNonOwnerAdmin(t *testing.T) {
	origLocalOnly := localOnlyActive
	localOnlyActive = true
	prevDevOrig := session.DevLocalhostOrigins
	session.DevLocalhostOrigins = true
	t.Cleanup(func() { localOnlyActive = origLocalOnly; session.DevLocalhostOrigins = prevDevOrig })

	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	sockDir := filepath.Join(dir, "sock")
	if err := os.MkdirAll(sockDir, 0o750); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(sockDir, "node.sock")
	guiDB := filepath.Join(stateDir, "gui", "app.db")
	if err := os.MkdirAll(filepath.Dir(guiDB), 0o700); err != nil {
		t.Fatal(err)
	}

	ownerPK := newTestES256Passkey(t, base64.RawURLEncoding.EncodeToString([]byte("owner-race-cred-01")))
	adminPK := newTestES256Passkey(t, base64.RawURLEncoding.EncodeToString([]byte("admin-race-cred-02")))
	otherPK := newTestES256Passkey(t, base64.RawURLEncoding.EncodeToString([]byte("second-race-cred-03")))

	sq, err := store.OpenSQLite(guiDB, time.Now)
	if err != nil {
		t.Fatalf("open gui db: %v", err)
	}
	if err := sq.Update(func(db *store.DB) error {
		db.AddUser(&model.User{ID: "u-owner", Username: "owner", DisplayName: "Owner", AccountType: model.Human})
		db.AddUser(&model.User{ID: "u-admin", Username: "admin2", DisplayName: "Admin Two", AccountType: model.Human})
		db.AddUser(&model.User{ID: "u-second", Username: "second", DisplayName: "Second", AccountType: model.Human})
		db.SetServerOwner("u-owner")
		db.AddAppPasskey(store.AppPasskey{ID: ownerPK.id, UserID: "u-owner", RPID: "localhost", PublicKey: ownerPK.cose, Label: "Owner PK"})
		db.AddAppPasskey(store.AppPasskey{ID: adminPK.id, UserID: "u-admin", RPID: "localhost", PublicKey: adminPK.cose, Label: "Admin PK"})
		db.AddAppPasskey(store.AppPasskey{ID: otherPK.id, UserID: "u-second", RPID: "localhost", PublicKey: otherPK.cose, Label: "Second PK"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_ = sq.Close()

	nowMs := int64(1_800_000_000_000)
	clock := func() int64 { return nowMs }
	origin := "http://localhost:18555"
	o := serveOpts{
		state:       stateDir,
		socket:      sockPath,
		signingHost: "localhost:18555",
		guiDB:       guiDB,
		allowUIDs:   []uint32{uint32(os.Getuid())},
	}
	if _, err := ensureLocalStateInitialized(context.Background(), o, testLocalDriver{}, clock, rand.Reader); err != nil {
		t.Fatalf("auto-init: %v", err)
	}
	p, err := buildNode(context.Background(), o, clock, rand.Reader, nil)
	if err != nil {
		t.Fatalf("buildNode: %v", err)
	}
	p.localOrigins.Allow(origin)
	if err := p.api.Start(); err != nil {
		t.Fatalf("api.Start: %v", err)
	}
	defer p.Close()
	hc := makeTestSocketClient(sockPath)

	// 1. Tailnet joined (localOnlyActive = false): refused 403 not_local_only.
	sidOwner, sPrivOwner := openPasskeySession(t, p, "local-client", origin, ownerPK, nowMs)
	localOnlyActive = false
	st, body := postNodeJSON(t, hc, localEnrollPreparePath, popBody(t, p, sidOwner, sPrivOwner, localEnrollPreparePath, nil), nil)
	if st != http.StatusForbidden || body["error"] != "not_local_only" {
		t.Fatalf("tailnet joined enroll prepare: got %d %v, want 403 not_local_only", st, body)
	}
	localOnlyActive = true

	// 2. Non-owner administrator and second local account cannot enroll.
	for _, nonOwner := range []string{"u-admin", "u-second"} {
		canApp, canEnr := p.localOwnerApprovalStatus(guiDB, nonOwner)
		if canApp || canEnr {
			t.Fatalf("non-owner %s got canApprove=%v canEnroll=%v, want false/false", nonOwner, canApp, canEnr)
		}
	}

	// 3. Stolen password-only session (no PoP key registered in p.signIns) cannot enroll.
	_, fakePriv, _ := ed25519.GenerateKey(rand.Reader)
	st, _ = postNodeJSON(t, hc, localEnrollPreparePath, map[string]any{"session_id": "stolen-password-only-sid", "nonce": "n-stolen", "sig": base64.RawURLEncoding.EncodeToString(ed25519.Sign(fakePriv, []byte("skein-pop-v1|n-stolen|POST|" + localEnrollPreparePath)))}, nil)
	if st != http.StatusUnauthorized {
		t.Fatalf("stolen password-only session enroll: got %d, want 401", st)
	}

	// 4. Concurrent race: prepare TWO ceremonies before either finishes, then fire both finish calls
	//    simultaneously on a barrier. Exactly ONE must succeed and ONE must fail!
	var p1, p2 struct {
		PrepareID string `json:"prepare_id"`
		Challenge string `json:"challenge"`
	}
	if st, _ := postNodeJSON(t, hc, localEnrollPreparePath, popBody(t, p, sidOwner, sPrivOwner, localEnrollPreparePath, nil), &p1); st != http.StatusOK {
		t.Fatalf("race prepare 1: %d", st)
	}
	if st, _ := postNodeJSON(t, hc, localEnrollPreparePath, popBody(t, p, sidOwner, sPrivOwner, localEnrollPreparePath, nil), &p2); st != http.StatusOK {
		t.Fatalf("race prepare 2: %d", st)
	}
	buildFinishBody := func(prepID, chalB64 string) map[string]any {
		cb, _ := base64.RawURLEncoding.DecodeString(chalB64)
		cdj, ad, sig := ownerPK.sign(t, cb, origin, "localhost", true)
		return popBody(t, p, sidOwner, sPrivOwner, localEnrollFinishPath, map[string]any{
			"prepare_id": prepID,
			"assertion": map[string]string{
				"credential_id":      ownerPK.id,
				"authenticator_data": base64.RawURLEncoding.EncodeToString(ad),
				"client_data_json":   base64.RawURLEncoding.EncodeToString(cdj),
				"signature":          base64.RawURLEncoding.EncodeToString(sig),
			},
		})
	}
	b1 := buildFinishBody(p1.PrepareID, p1.Challenge)
	b2 := buildFinishBody(p2.PrepareID, p2.Challenge)

	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]int, 2)
	for i, b := range []map[string]any{b1, b2} {
		wg.Add(1)
		go func(idx int, reqBody map[string]any) {
			defer wg.Done()
			<-start
			code, _ := postNodeJSON(t, hc, localEnrollFinishPath, reqBody, nil)
			results[idx] = code
		}(i, b)
	}
	close(start)
	wg.Wait()

	okCount := 0
	for _, code := range results {
		if code == http.StatusOK {
			okCount++
		}
	}
	if okCount != 1 {
		t.Fatalf("concurrent enroll race: got statuses %v (ok=%d), want exactly 1 success", results, okCount)
	}
	entries, err := p.log.All()
	if err != nil {
		t.Fatalf("log.All: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("after concurrent race, expected exactly 2 log entries (genesis + 1 credential.add), got %d", len(entries))
	}
}

func TestLocalLoopbackAssertionVerifier_DefaultAutoInitGenesisReplayBounds(t *testing.T) {
	origins := newLocalOriginGuard("http://localhost:28781", "localhost")
	committedGenesisHash := "genesis-hash-001"
	committedOtherHash := "grant-hash-002"
	v := newLocalLoopbackAssertionVerifier(nil, origins, []string{committedGenesisHash, committedOtherHash})

	// Positive: already-committed genesis signed under default placeholder host replays.
	cfg, ok := v.replayConfig(entry.Entry{Kind: fold.KindGenesis}, committedGenesisHash, "https://handyswarm.local")
	if !ok || cfg.RPID != "handyswarm.local" || len(cfg.Origins) != 1 || cfg.Origins[0] != "https://handyswarm.local" {
		t.Fatalf("committed auto-init genesis replay: got (%+v, %v), want allowed with RPID handyswarm.local", cfg, ok)
	}

	// Negative 1: a NEW (uncommitted) genesis entry under handyswarm.local must be refused.
	if cfg, ok := v.replayConfig(entry.Entry{Kind: fold.KindGenesis}, "brand-new-genesis-hash", "https://handyswarm.local"); ok {
		t.Fatalf("new uncommitted genesis under handyswarm.local must be refused, got %+v", cfg)
	}

	// Negative 2: an already-committed NON-genesis entry under handyswarm.local must be refused.
	for _, kind := range []string{fold.KindCredentialAdd, fold.KindGrantIssue, "device.enroll"} {
		if cfg, ok := v.replayConfig(entry.Entry{Kind: kind}, committedOtherHash, "https://handyswarm.local"); ok {
			t.Fatalf("committed non-genesis (%s) under handyswarm.local must be refused, got %+v", kind, cfg)
		}
	}

	// Negative 3: already-committed genesis under any different scheme, port, path, or host must be refused.
	for _, badOrigin := range []string{
		"http://handyswarm.local",
		"https://handyswarm.local:8443",
		"https://handyswarm.local/extra",
		"https://handyswarm.local?q=1",
		"https://evil.example",
		"https://sub.handyswarm.local",
	} {
		if cfg, ok := v.replayConfig(entry.Entry{Kind: fold.KindGenesis}, committedGenesisHash, badOrigin); ok {
			t.Fatalf("genesis with origin %q must be refused, got %+v", badOrigin, cfg)
		}
	}

	// Negative 4: a NEW (uncommitted) entry under a different loopback port must be refused,
	// while the exact live origin is allowed.
	if cfg, ok := v.replayConfig(entry.Entry{Kind: fold.KindGrantIssue}, "new-grant-hash", "http://localhost:9999"); ok {
		t.Fatalf("new grant from wrong loopback port must be refused, got %+v", cfg)
	}
	if cfg, ok := v.replayConfig(entry.Entry{Kind: fold.KindGrantIssue}, "new-grant-hash", "http://localhost:28781"); !ok || cfg.RPID != "localhost" {
		t.Fatalf("new grant from exact live loopback origin should be allowed, got (%+v, %v)", cfg, ok)
	}
}
