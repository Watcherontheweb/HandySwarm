package api_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/projection"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/wauthn"
)

// Tests of the node side of the idle lock (G2-50): the socket endpoints, the proof-of-possession guard, the
// production unlock verifier over wauthn and the ledger-backed idle limit.

// The node's lock service is what both the socket endpoints and G2-47's wiring take.
var _ api.IdleLockService = (*session.Locks)(nil)

type fakeLockSvc struct {
	locked    map[string]bool
	limitMs   int64
	never     bool
	neverOK   bool
	setErr    error
	limitOpen []string
	activity  []string
	sets      []string
	openErr   error
	resultSt  session.UnlockState
	resultErr error
}

func (f *fakeLockSvc) Check(id string) (bool, error) {
	if id == "sess-unknown" {
		return false, session.ErrSessionUnknown
	}
	return f.locked[id], nil
}
func (f *fakeLockSvc) Activity(id string) error {
	if f.locked[id] {
		return session.ErrSessionLocked
	}
	f.activity = append(f.activity, id)
	return nil
}
func (f *fakeLockSvc) OpenUnlock(id, client, origin string) (string, string, error) {
	if f.openErr != nil {
		return "", "", f.openErr
	}
	return "rid-1", "nonce-1", nil
}
func (f *fakeLockSvc) UnlockResult(id, rid, client string) (session.UnlockState, error) {
	return f.resultSt, f.resultErr
}
func (f *fakeLockSvc) IdleLimit(string) (int64, bool, error) { return f.limitMs, f.never, nil }
func (f *fakeLockSvc) NeverAllowed() (bool, error)           { return f.neverOK, nil }
func (f *fakeLockSvc) OpenLimitChange(id, client, origin string, ms int64, never bool) (string, string, error) {
	if f.setErr != nil {
		return "", "", f.setErr
	}
	f.limitOpen = append(f.limitOpen, fmt.Sprintf("%s %s %s %d %v", id, client, origin, ms, never))
	return "rid-2", "nonce-2", nil
}
func (f *fakeLockSvc) LimitChangeResult(id, rid, client string) (session.UnlockState, error) {
	return f.resultSt, f.resultErr
}
func (f *fakeLockSvc) SetIdleLimit(id string, ms int64, never bool) error {
	if f.setErr != nil {
		return f.setErr
	}
	f.sets = append(f.sets, fmt.Sprintf("%s %d %v", id, ms, never))
	return nil
}
func (f *fakeLockSvc) SigningHost() string { return "signer.example" }

func lockCall(t *testing.T, h http.Handler, path string, body any) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b)))
	var m map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	return rec.Code, m
}

func TestG2IdleLock_NodeSocketEndpoints(t *testing.T) {
	svc := &fakeLockSvc{locked: map[string]bool{"sess-locked": true}, limitMs: 900000, neverOK: true, resultSt: session.UnlockPending}
	h := api.NewIdleLockHandler(svc)
	if !api.IsIdleLockPath("/v1/lock/state") || api.IsIdleLockPath("/v1/session/nonce") {
		t.Fatal("IsIdleLockPath")
	}
	if code, m := lockCall(t, h, "/v1/lock/state", map[string]string{"session_id": "sess-locked"}); code != 200 || m["locked"] != true {
		t.Fatalf("state: %d %v", code, m)
	}
	if code, m := lockCall(t, h, "/v1/lock/state", map[string]string{"session_id": "sess-unknown"}); code != 404 || m["error"] != "unknown_session" {
		t.Fatalf("unknown: %d %v", code, m)
	}
	if code, m := lockCall(t, h, "/v1/lock/activity", map[string]string{"session_id": "sess-locked"}); code != http.StatusLocked || m["error"] != "locked" {
		t.Fatalf("activity while locked: %d %v", code, m)
	}
	if code, _ := lockCall(t, h, "/v1/lock/activity", map[string]string{"session_id": "sess-1"}); code != 200 || len(svc.activity) != 1 {
		t.Fatalf("activity: %d", code)
	}
	if code, m := lockCall(t, h, "/v1/lock/open", map[string]string{"session_id": "sess-locked", "client_node": "client-1", "gui_origin": "https://gui.example"}); code != 200 ||
		m["signing_host"] != "signer.example" || m["request_id"] != "rid-1" || m["nonce"] != "nonce-1" {
		t.Fatalf("open: %d %v", code, m)
	}
	svc.openErr = session.ErrNotLocked
	if code, m := lockCall(t, h, "/v1/lock/open", map[string]string{"session_id": "sess-1", "client_node": "client-1", "gui_origin": "https://gui.example"}); code != 409 || m["error"] != "not_locked" {
		t.Fatalf("open unlocked: %d %v", code, m)
	}
	svc.openErr = session.ErrUnlockRefused
	if code, _ := lockCall(t, h, "/v1/lock/open", map[string]string{"session_id": "sess-1", "client_node": "client-2", "gui_origin": "https://gui.example"}); code != 403 {
		t.Fatalf("open refused: %d", code)
	}
	if code, m := lockCall(t, h, "/v1/lock/result", map[string]string{"session_id": "sess-locked", "request_id": "rid-1", "client_node": "client-1"}); code != 200 || m["state"] != "pending" {
		t.Fatalf("result: %d %v", code, m)
	}
	svc.resultErr = session.ErrUnlockUnknown
	if code, _ := lockCall(t, h, "/v1/lock/result", map[string]string{"session_id": "sess-2", "request_id": "rid-1", "client_node": "client-1"}); code != 404 {
		t.Fatalf("result unknown: %d", code)
	}
	if code, m := lockCall(t, h, "/v1/lock/limit", map[string]string{"principal": "owner-1"}); code != 200 || m["limit_ms"] != float64(900000) || m["never"] != false || m["never_allowed"] != true {
		t.Fatalf("limit: %d %v", code, m)
	}
	if code, _ := lockCall(t, h, "/v1/lock/set_limit", map[string]any{"session_id": "sess-1", "limit_ms": 600000}); code != 200 || len(svc.sets) != 1 {
		t.Fatalf("set: %d", code)
	}
	for err, want := range map[error]int{
		fmt.Errorf("%w: %w", session.ErrIdleLimit, fold.ErrIdleNeverNeedsOneUser): http.StatusForbidden,
		fmt.Errorf("%w: %w", session.ErrIdleLimit, fold.ErrInvalidBody):           http.StatusBadRequest,
		session.ErrIdleNeedsPasskey:  http.StatusConflict,
		fold.ErrIdleNodeMayOnlyLower: http.StatusConflict,
		session.ErrSessionLocked:     http.StatusLocked,
		session.ErrSessionUnknown:    http.StatusNotFound,
	} {
		svc.setErr = err
		if code, _ := lockCall(t, h, "/v1/lock/set_limit", map[string]any{"session_id": "sess-1", "limit_ms": 600000}); code != want {
			t.Errorf("set with %v: %d, want %d", err, code, want)
		}
	}
	if code, _ := lockCall(t, h, "/v1/lock/set_limit", map[string]any{"session_id": "sess-1", "limit_ms": 600000, "extra": 1}); code != 400 {
		t.Fatalf("unknown field: %d", code)
	}
	svc.setErr = session.ErrIdleNeedsPasskey
	if code, m := lockCall(t, h, "/v1/lock/set_limit", map[string]any{"session_id": "sess-1", "limit_ms": 3600000}); code != 409 || m["error"] != "needs_passkey" {
		t.Fatalf("raise through the node path: %d %v", code, m)
	}
	svc.setErr = nil
	// G2-50b: a raise or never opens a passkey limit change for the popup.
	if code, m := lockCall(t, h, "/v1/lock/limit_open", map[string]any{"session_id": "sess-1", "client_node": "client-1", "gui_origin": "https://gui.example", "limit_ms": 3600000}); code != 200 ||
		m["signing_host"] != "signer.example" || m["request_id"] != "rid-2" || m["nonce"] != "nonce-2" || len(svc.limitOpen) != 1 || svc.limitOpen[0] != "sess-1 client-1 https://gui.example 3600000 false" {
		t.Fatalf("limit_open: %d %v %v", code, m, svc.limitOpen)
	}
	svc.setErr = fmt.Errorf("%w: %w", session.ErrIdleLimit, fold.ErrIdleNeverNeedsOneUser)
	if code, m := lockCall(t, h, "/v1/lock/limit_open", map[string]any{"session_id": "sess-1", "client_node": "client-1", "gui_origin": "https://gui.example", "never": true}); code != 403 || m["error"] != "never_not_allowed" {
		t.Fatalf("limit_open never with two users: %d %v", code, m)
	}
	svc.setErr = session.ErrSessionLocked
	if code, _ := lockCall(t, h, "/v1/lock/limit_open", map[string]any{"session_id": "sess-locked", "client_node": "client-1", "gui_origin": "https://gui.example", "limit_ms": 3600000}); code != http.StatusLocked {
		t.Fatalf("limit_open while locked: %d", code)
	}
	svc.setErr, svc.resultErr, svc.resultSt = nil, nil, session.UnlockDone
	if code, m := lockCall(t, h, "/v1/lock/limit_result", map[string]string{"session_id": "sess-1", "request_id": "rid-2", "client_node": "client-1"}); code != 200 || m["state"] != "done" {
		t.Fatalf("limit_result: %d %v", code, m)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/lock/state", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %d", rec.Code)
	}
	if code, _ := lockCall(t, api.NewIdleLockHandler(nil), "/v1/lock/state", map[string]string{"session_id": "x"}); code != 503 {
		t.Fatalf("no service: %d", code)
	}
}

// lockPasskey is the inner passkey service under the lock guard; it only counts.
type lockPasskey struct {
	api.PasskeyService
	nonces, pops, touches int
}

func (l *lockPasskey) IssueNonce(string) (string, error) { l.nonces++; return "n", nil }
func (l *lockPasskey) VerifyPoP(string, string, string, string, []byte) error {
	l.pops++
	return nil
}
func (l *lockPasskey) Touch(string) (session.SessionStatus, error) {
	l.touches++
	return session.SessionStatus{}, nil
}

func TestG2IdleLock_LockedSessionGetsNoNonceAndNoProof(t *testing.T) {
	inner := &lockPasskey{}
	svc := &fakeLockSvc{locked: map[string]bool{"sess-locked": true}}
	g := api.NewLockingPasskey(inner, svc)
	if _, err := g.IssueNonce("sess-locked"); !errors.Is(err, session.ErrSessionLocked) {
		t.Fatalf("nonce: %v", err)
	}
	if err := g.VerifyPoP("sess-locked", "n", "GET", "/api/x", nil); !errors.Is(err, session.ErrSessionLocked) {
		t.Fatalf("pop: %v", err)
	}
	if inner.nonces != 0 || inner.pops != 0 {
		t.Fatal("a locked session reached the inner service")
	}
	// Touch is never refused for a lock: a refused touch would read as an ended session at the GUI.
	if _, err := g.Touch("sess-locked"); err != nil || inner.touches != 1 {
		t.Fatalf("touch: %v", err)
	}
	if _, err := g.IssueNonce("sess-1"); err != nil || inner.nonces != 1 {
		t.Fatalf("unlocked nonce: %v", err)
	}
	if err := g.VerifyPoP("sess-1", "n", "GET", "/api/x", nil); err != nil || inner.pops != 1 {
		t.Fatalf("unlocked pop: %v", err)
	}
}

// ulAssertion answers the unlock challenge like the unlock page encodes navigator.credentials.get.
func ulAssertion(a *pvAuth, credID string, challenge []byte, counter uint32, typ string) []byte {
	cd := []byte(fmt.Sprintf("{\"type\":%q,\"challenge\":%q,\"origin\":%q,\"crossOrigin\":false}", a.typ, base64.RawURLEncoding.EncodeToString(challenge), a.orig))
	rp := sha256.Sum256([]byte(a.rpID))
	ad := append(append([]byte{}, rp[:]...), a.flags, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(ad[33:], counter)
	h := sha256.Sum256(cd)
	sig := ed25519Sign(a, append(append([]byte{}, ad...), h[:]...))
	b64 := base64.RawURLEncoding.EncodeToString
	out, _ := json.Marshal(map[string]any{"type": typ, "result": map[string]string{"credId": b64([]byte(credID)), "clientDataJSON": b64(cd),
		"authenticatorData": b64(ad), "signature": b64(sig), "userHandle": ""}})
	return out
}

func ed25519Sign(a *pvAuth, msg []byte) []byte { return ed25519.Sign(a.priv, msg) }

func TestG2IdleLock_UnlockVerifierChecksEverything(t *testing.T) {
	a := newPVAuth(7)
	other := newPVAuth(8)
	credID := base64.RawURLEncoding.EncodeToString([]byte("cred-unlock-1"))
	otherID := base64.RawURLEncoding.EncodeToString([]byte("cred-unlock-2"))
	st := &fold.State{Credentials: map[string]*fold.Credential{
		credID:  {ID: credID, Principal: "owner-1", PubCOSE: a.cose(), Alg: wauthn.AlgEdDSA, Status: fold.CredActive},
		otherID: {ID: otherID, Principal: "other-1", PubCOSE: other.cose(), Alg: wauthn.AlgEdDSA, Status: fold.CredActive},
	}}
	v, err := api.NewUnlockVerifier(wauthn.Config{RPID: pvRP, Origins: []string{pvOrigin}}, func() *fold.State { return st })
	if err != nil {
		t.Fatal(err)
	}
	chal := session.UnlockChallenge(session.UnlockPreimage("rid-1", "nonce-1", "owner-1", "client-1", make([]byte, 32)))
	ctx := context.Background()
	if err := v.VerifyUnlock(ctx, "owner-1", chal, ulAssertion(a, "cred-unlock-1", chal, 3, "session-unlock")); err != nil {
		t.Fatalf("good assertion: %v", err)
	}
	noUV := newPVAuth(7)
	noUV.flags = wauthn.FlagUserPresent
	otherChal := session.UnlockChallenge(session.UnlockPreimage("rid-2", "nonce-2", "owner-1", "client-1", make([]byte, 32)))
	certChal := wauthn.Challenge(wauthn.SessionCert, session.UnlockPreimage("rid-1", "nonce-1", "owner-1", "client-1", make([]byte, 32)))
	for name, c := range map[string]struct {
		principal string
		body      []byte
	}{
		"replay (same counter)":      {"owner-1", ulAssertion(a, "cred-unlock-1", chal, 3, "session-unlock")},
		"stale counter":              {"owner-1", ulAssertion(a, "cred-unlock-1", chal, 2, "session-unlock")},
		"no user verification":       {"owner-1", ulAssertion(noUV, "cred-unlock-1", chal, 9, "session-unlock")},
		"another request":            {"owner-1", ulAssertion(a, "cred-unlock-1", otherChal, 10, "session-unlock")},
		"a session-cert challenge":   {"owner-1", ulAssertion(a, "cred-unlock-1", certChal, 11, "session-unlock")},
		"another principal's key":    {"owner-1", ulAssertion(other, "cred-unlock-2", chal, 12, "session-unlock")},
		"credential of the asker":    {"other-1", ulAssertion(a, "cred-unlock-1", chal, 13, "session-unlock")},
		"unknown credential":         {"owner-1", ulAssertion(a, "cred-unknown", chal, 14, "session-unlock")},
		"wrong ceremony type":        {"owner-1", ulAssertion(a, "cred-unlock-1", chal, 15, "session-cert")},
		"not JSON":                   {"owner-1", []byte("assert")},
		"signature by the other key": {"owner-1", ulAssertion(other, "cred-unlock-1", chal, 16, "session-unlock")},
	} {
		if err := v.VerifyUnlock(ctx, c.principal, chal, c.body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	st.Credentials[credID].Status = fold.CredRevoked
	if err := v.VerifyUnlock(ctx, "owner-1", chal, ulAssertion(a, "cred-unlock-1", chal, 30, "session-unlock")); err == nil {
		t.Fatal("revoked credential accepted")
	}
	if _, err := api.NewUnlockVerifier(wauthn.Config{}, func() *fold.State { return st }); err == nil {
		t.Fatal("verifier without an RP")
	}
}

// idleRig is a ledger whose genesis owner credential is a real (synthetic) passkey and whose committer verifies
// credential signatures with G2-52's PasskeyVerifier, as G2-47 must wire it.
type idleRig struct {
	log     *authlog.Log
	c       *api.LogCommitter
	nodeKey ed25519.PrivateKey
	owner   *pvAuth
	credID  string
	l       *api.LedgerIdleLimits
}

func newIdleRig(t *testing.T) *idleRig {
	t.Helper()
	dir := cmStateDir(t)
	rig := &idleRig{owner: newPVAuth(0x31), credID: base64.RawURLEncoding.EncodeToString([]byte("cred-idle-owner"))}
	rig.nodeKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x4e}, ed25519.SeedSize))
	nodeHex := hex.EncodeToString(rig.nodeKey.Public().(ed25519.PublicKey))
	k1 := cmKeys(t, 0x11, 1)
	b := genesis.Body{
		Household: cmHousehold, Owner: genesis.Principal{ID: "owner-1"},
		OwnerCredential: genesis.Credential{ID: rig.credID, PubCOSE: rig.owner.cose(), Alg: wauthn.AlgEdDSA},
		FirstNode:       genesis.NodeRef{Key: nodeHex, Tier: genesis.TierTrusted},
		Quorum:          []string{nodeHex}, Policy: genesis.DefaultPolicy(), Mode: genesis.ModeSolo,
		Sheet: genesis.SheetRef{Generation: 1, SignPub: k1.SignPub, AgeRecipient: k1.Recipient},
	}
	g, err := genesis.Build(b)
	if err != nil {
		t.Fatal(err)
	}
	h, _ := entry.Hash(g)
	g.Signatures = []entry.Signature{rig.owner.sign(t, rig.credID, h, 1)}
	if err := entry.SignEd25519(&g, genesis.SheetSigner(b), k1.SignPriv); err != nil {
		t.Fatal(err)
	}
	if rig.log, err = authlog.OpenWithClock(dir, func() int64 { return 1_700_000_000_000 }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rig.log.Close() })
	if _, err := rig.log.Append(g); err != nil {
		t.Fatal(err)
	}
	proj, err := projection.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { proj.Close() })
	if rig.c, err = api.NewCommitter(api.CommitterConfig{Log: rig.log, Verifier: api.NewSignatureVerifier(newPV(t)), Projection: proj}); err != nil {
		t.Fatal(err)
	}
	if rig.l, err = api.NewLedgerIdleLimits(api.LedgerIdleLimitsConfig{Log: rig.log, Committer: rig.c, NodeKey: rig.nodeKey}); err != nil {
		t.Fatal(err)
	}
	return rig
}

// raise drafts ms/never and answers the single draft with a, under credential credRaw, at counter.
func (rig *idleRig) raise(t *testing.T, ms int64, never bool, a *pvAuth, credRaw string, counter uint32) error {
	t.Helper()
	drafts, err := rig.l.DraftIdleLimit("owner-1", ms, never)
	if err != nil {
		t.Fatal(err)
	}
	if len(drafts) != 1 || drafts[0].Credential != rig.credID {
		t.Fatalf("drafts %+v", drafts)
	}
	return rig.l.CommitIdleLimit(context.Background(), drafts[0], ulAssertion(a, credRaw, drafts[0].Challenge, counter, "entry-sign"))
}

func TestG2IdleLock_LedgerIdleLimitIsOneEntry(t *testing.T) {
	rig := newIdleRig(t)
	l := rig.l
	if ms, never, err := l.IdleLimit("owner-1"); err != nil || ms != fold.IdleLimitDefaultMs || never {
		t.Fatalf("default: %d %v %v", ms, never, err)
	}
	if n, err := l.ActiveUsers(); err != nil || n != 1 {
		t.Fatalf("active users %d %v", n, err)
	}
	all, _ := rig.log.All()
	before := len(all)
	if err := l.LowerIdleLimit("owner-1", 5*60*1000); err != nil {
		t.Fatalf("node-signed lower: %v", err)
	}
	all, _ = rig.log.All()
	if len(all) != before+1 || all[len(all)-1].Kind != fold.KindSessionIdleLimit || all[len(all)-1].Signer.Kind != "node" {
		t.Fatal("not exactly one node-signed ledger entry")
	}
	if ms, never, _ := l.IdleLimit("owner-1"); ms != 5*60*1000 || never {
		t.Fatalf("after lower: %d %v", ms, never)
	}
	// The fold refuses a node-signed raise, and an equal limit.
	for _, ms := range []int64{10 * 60 * 1000, 5 * 60 * 1000} {
		if err := l.LowerIdleLimit("owner-1", ms); !errors.Is(err, fold.ErrIdleNodeMayOnlyLower) {
			t.Fatalf("node-signed %d: %v", ms, err)
		}
	}
	if err := l.LowerIdleLimit("owner-1", 30_000); err == nil {
		t.Fatal("half a minute accepted")
	}
	// A misbehaving node that skips the API check: the fold refuses its raise and its never.
	for _, body := range []fold.IdleLimitBody{{Principal: "owner-1", LimitMs: 60 * 60 * 1000}, {Principal: "owner-1", Never: true}} {
		signer := entry.Signer{Kind: entry.SignerNode, ID: hex.EncodeToString(rig.nodeKey.Public().(ed25519.PublicKey))}
		env, err := rig.log.NextEnvelope(signer)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(body)
		e := entry.Entry{V: 1, Kind: fold.KindSessionIdleLimit, Household: env.Household, Signer: signer, SignerSeq: env.SignerSeq,
			PrevSignerHash: env.PrevSignerHash, Parents: env.Parents, Body: raw}
		if err := entry.SignEd25519(&e, signer, rig.nodeKey); err != nil {
			t.Fatal(err)
		}
		if _, _, err := rig.c.Commit(e); !errors.Is(err, api.ErrRefused) || !strings.Contains(err.Error(), "only lower") {
			t.Fatalf("node-signed %+v: %v", body, err)
		}
	}
	all, _ = rig.log.All()
	if len(all) != before+1 {
		t.Fatal("a refused limit reached the log")
	}
}

func TestG2IdleLock50b_PasskeyRaiseThroughTheFoldVerifier(t *testing.T) {
	rig := newIdleRig(t)
	raw := "cred-idle-owner"
	// Without user verification: the fold verifier refuses it.
	noUV := *rig.owner
	noUV.flags = wauthn.FlagUserPresent
	if err := rig.raise(t, 60*60*1000, false, &noUV, raw, 2); err == nil {
		t.Fatal("raise without UV accepted")
	}
	// Another person's key under this credential id, or the right key under another id: refused.
	if err := rig.raise(t, 60*60*1000, false, newPVAuth(0x32), raw, 2); err == nil {
		t.Fatal("raise signed by another key accepted")
	}
	if err := rig.raise(t, 60*60*1000, false, rig.owner, "cred-someone-else", 2); !errors.Is(err, api.ErrIdleLimitAssertion) {
		t.Fatalf("another credential id: %v", err)
	}
	// An assertion over another challenge.
	drafts, _ := rig.l.DraftIdleLimit("owner-1", 60*60*1000, false)
	if err := rig.l.CommitIdleLimit(context.Background(), drafts[0], ulAssertion(rig.owner, raw, []byte("not the draft"), 2, "entry-sign")); err == nil {
		t.Fatal("assertion over another challenge accepted")
	}
	// An unlock assertion is not an entry signature.
	if err := rig.l.CommitIdleLimit(context.Background(), drafts[0], ulAssertion(rig.owner, raw, drafts[0].Challenge, 2, "session-unlock")); !errors.Is(err, api.ErrIdleLimitAssertion) {
		t.Fatalf("unlock-typed assertion: %v", err)
	}
	if ms, _, _ := rig.l.IdleLimit("owner-1"); ms != fold.IdleLimitDefaultMs {
		t.Fatalf("a refused raise changed the limit: %d", ms)
	}
	// The good one: own active credential, UV, entry-sign challenge over the draft hash.
	if err := rig.raise(t, 60*60*1000, false, rig.owner, raw, 2); err != nil {
		t.Fatalf("raise: %v", err)
	}
	if ms, never, _ := rig.l.IdleLimit("owner-1"); ms != 60*60*1000 || never {
		t.Fatalf("after raise: %d %v", ms, never)
	}
	all, _ := rig.log.All()
	if last := all[len(all)-1]; last.Signer.Kind != entry.SignerCredential || last.Signer.ID != rig.credID || last.Signatures[0].Alg != "webauthn" {
		t.Fatalf("raise entry signer %+v", last.Signer)
	}
	// Never, by the passkey, with one active user.
	if err := rig.raise(t, 0, true, rig.owner, raw, 3); err != nil {
		t.Fatalf("never: %v", err)
	}
	if _, never, _ := rig.l.IdleLimit("owner-1"); !never {
		t.Fatal("never not recorded")
	}
	// Under never the node may lower to a finite limit.
	if err := rig.l.LowerIdleLimit("owner-1", 20*60*1000); err != nil {
		t.Fatalf("lower under never: %v", err)
	}
}
