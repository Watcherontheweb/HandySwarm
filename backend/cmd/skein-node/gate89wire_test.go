package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"skeinworks/shim/internal/node/appstore"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/injectguard"
	"skeinworks/shim/internal/node/planner"
	"skeinworks/shim/internal/node/protocol"
	"skeinworks/shim/internal/node/session"
)

// g89Sess is a fake sign-in service: session "s-<principal>" proves possession
// with the signature "good".
type g89Sess struct{ calls int }

func (f *g89Sess) PendingPrincipal(sid string) (string, bool) {
	switch sid {
	case "s-owner":
		return "owner-1", true
	case "s-adult":
		return "adult-1", true
	}
	return "", false
}

func (f *g89Sess) VerifyPoP(sid, _, method, _ string, sig []byte) error {
	f.calls++
	if _, ok := f.PendingPrincipal(sid); !ok {
		return session.ErrSessionUnknown
	}
	if method != http.MethodPost || string(sig) != "good" {
		return errors.New("bad pop")
	}
	return nil
}

func g89State() *fold.State {
	st := fold.NewState()
	st.Household = "household-a"
	st.Owner = "owner-1"
	st.Principals["owner-1"] = &fold.Principal{ID: "owner-1", AccountType: fold.AccountHuman, Rank: fold.RankOwner}
	st.Principals["adult-1"] = &fold.Principal{ID: "adult-1", AccountType: fold.AccountHuman, Rank: fold.RankAdult}
	for _, id := range []string{"owner-1", "adult-1"} {
		st.Credentials["cred-"+id] = &fold.Credential{ID: "cred-" + id, Principal: id, Status: fold.CredActive}
		st.Ranks[id] = st.Principals[id].Rank
	}
	return st
}

type g89Fixture struct {
	g     *gate89
	sess  *g89Sess
	reads int
}

func newG89(t *testing.T) *g89Fixture {
	t.Helper()
	fx := &g89Fixture{sess: &g89Sess{}}
	st := g89State()
	g, err := newGate89(func() *fold.State { fx.reads++; return st }, fx.sess, nil)
	if err != nil {
		t.Fatal(err)
	}
	fx.g = g
	return fx
}

func (fx *g89Fixture) call(t *testing.T, method, path, sid, sig string, fields map[string]any) (int, map[string]any) {
	t.Helper()
	body := map[string]any{}
	if sid != "" {
		body["session"] = sid
		body["nonce"] = "n-1"
		body["sig"] = base64.RawURLEncoding.EncodeToString([]byte(sig))
	}
	for k, v := range fields {
		body[k] = v
	}
	raw, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	fx.g.ServeHTTP(rec, httptest.NewRequest(method, "http://node"+path, bytes.NewReader(raw)))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestG1116_NoPoPReadsNothing(t *testing.T) {
	fx := newG89(t)
	for _, c := range []struct{ sid, sig string }{{"", ""}, {"s-owner", "bad"}, {"s-unknown", "good"}} {
		code, _ := fx.call(t, http.MethodPost, "/v1/store/list", c.sid, c.sig, nil)
		if code != http.StatusUnauthorized && code != http.StatusNotFound {
			t.Fatalf("session %q sig %q: status %d", c.sid, c.sig, code)
		}
	}
	if fx.reads != 0 {
		t.Fatalf("an unproven caller caused %d state reads", fx.reads)
	}
}

func TestG1116_UnknownPathAndMethod(t *testing.T) {
	fx := newG89(t)
	if code, _ := fx.call(t, http.MethodPost, "/v1/store/nope", "s-owner", "good", nil); code != http.StatusNotFound {
		t.Fatalf("unknown path: %d", code)
	}
	if code, _ := fx.call(t, http.MethodGet, "/v1/store/list", "s-owner", "good", nil); code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %d", code)
	}
}

func acceptIndex(t *testing.T, g *gate89, blocked bool) {
	t.Helper()
	idx := appstore.Index{Version: appstore.IndexVersion, Serial: 1, Apps: []appstore.IndexEntry{{AppID: "example.panel", Name: "Example", Publisher: "publisher-a", Version: "1.0.0", Price: appstore.PriceFree}}}
	if blocked {
		idx.Blocklist = []appstore.BlockEntry{{AppID: "example.panel", Reason: "example"}}
	}
	if err := g.index.Accept(idx); err != nil {
		t.Fatal(err)
	}
}

func TestG1116_StoreListAndPages(t *testing.T) {
	fx := newG89(t)
	acceptIndex(t, fx.g, false)
	code, out := fx.call(t, http.MethodPost, "/v1/store/list", "s-adult", "good", nil)
	if code != http.StatusOK || len(out["items"].([]any)) != 1 {
		t.Fatalf("list: %d %v", code, out)
	}
	if code, _ := fx.call(t, http.MethodPost, "/v1/store/app", "s-adult", "good", map[string]any{"app_id": "example.panel"}); code != http.StatusOK {
		t.Fatalf("app page: %d", code)
	}
	if code, _ := fx.call(t, http.MethodPost, "/v1/store/app", "s-adult", "good", map[string]any{"app_id": "example.other"}); code != http.StatusNotFound {
		t.Fatalf("unknown app page: %d", code)
	}
	code, out = fx.call(t, http.MethodPost, "/v1/store/install-screen", "s-adult", "good", map[string]any{"app_id": "example.panel",
		"models": []map[string]any{{"Name": "model-a", "SizeBytes": 1, "SourceURL": "https://models.example/a", "Licence": "l", "Hash": "h"}}})
	if code != http.StatusOK || out["model_download"] != appstore.ModelDownloadNotice {
		t.Fatalf("install screen: %d %v", code, out)
	}
}

func TestG1116_StorePrepareAdminOnly(t *testing.T) {
	fx := newG89(t)
	body := map[string]any{"kind": fold.KindAppInstall, "body": map[string]any{"app_id": "example.panel", "version": "1.0.0", "publisher_key_id": "publisher-a"}}
	if code, _ := fx.call(t, http.MethodPost, "/v1/store/prepare", "s-adult", "good", body); code != http.StatusForbidden {
		t.Fatalf("non-admin prepare: %d", code)
	}
	if code, _ := fx.call(t, http.MethodPost, "/v1/store/prepare", "s-owner", "good", body); code != http.StatusUnprocessableEntity {
		t.Fatalf("prepare with no signed index: %d", code)
	}
	acceptIndex(t, fx.g, false)
	code, out := fx.call(t, http.MethodPost, "/v1/store/prepare", "s-owner", "good", body)
	if code != http.StatusOK || out["hash"] == "" || out["commit_path"] != "/v1/entries" {
		t.Fatalf("admin prepare: %d %v", code, out)
	}
	e, _ := out["entry"].(map[string]any)
	if e == nil || e["kind"] != fold.KindAppInstall {
		t.Fatalf("prepared entry: %v", out["entry"])
	}
	// The prepared entry is unsigned: only a passkey signature makes it land.
	if arr, _ := e["signatures"].([]any); len(arr) != 0 {
		t.Fatalf("prepared entry carries signatures: %v", e)
	}
	if code, _ := fx.call(t, http.MethodPost, "/v1/store/prepare", "s-owner", "good", map[string]any{"kind": "catalog.model_add", "body": map[string]any{}}); code != http.StatusBadRequest {
		t.Fatalf("non-store kind: %d", code)
	}
}

func TestG1116_StoreBlockedAppNotPrepared(t *testing.T) {
	fx := newG89(t)
	acceptIndex(t, fx.g, true)
	body := map[string]any{"kind": fold.KindAppEnable, "body": map[string]any{"app_id": "example.panel"}}
	if code, out := fx.call(t, http.MethodPost, "/v1/store/prepare", "s-owner", "good", body); code != http.StatusUnprocessableEntity || out["reason"] != appstore.ErrBlocked.Error() {
		t.Fatalf("blocked enable: %d %v", code, out)
	}
}

func TestG1116_StoreRefreshNeedsAdminAndFetcher(t *testing.T) {
	fx := newG89(t)
	if code, _ := fx.call(t, http.MethodPost, "/v1/store/refresh", "s-adult", "good", nil); code != http.StatusForbidden {
		t.Fatalf("non-admin refresh: %d", code)
	}
	if code, _ := fx.call(t, http.MethodPost, "/v1/store/refresh", "s-owner", "good", nil); code != http.StatusServiceUnavailable {
		t.Fatalf("refresh with no fetcher: %d", code)
	}
}

func TestG1116_ProtocolsOverHTTP(t *testing.T) {
	fx := newG89(t)
	code, out := fx.call(t, http.MethodPost, "/v1/protocols/presets", "s-adult", "good", nil)
	if code != http.StatusOK || len(out["presets"].([]any)) != len(protocol.Presets()) {
		t.Fatalf("presets: %d %v", code, out)
	}
	var doc map[string]any
	author := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	pf := protocol.Presets()[0]
	pf.AuthorKey = hex.EncodeToString(author.Public().(ed25519.PublicKey))
	signed, err := protocol.Sign(pf, author)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(signed)
	_ = json.Unmarshal(raw, &doc)
	if code, out := fx.call(t, http.MethodPost, "/v1/protocols/validate", "s-adult", "good", map[string]any{"protocol": doc}); code != http.StatusOK {
		t.Fatalf("a preset does not validate: %d %v", code, out)
	}
	doc["guard"] = "off"
	if code, _ := fx.call(t, http.MethodPost, "/v1/protocols/validate", "s-adult", "good", map[string]any{"protocol": doc}); code != http.StatusUnprocessableEntity {
		t.Fatalf("protocol with a guard field: %d", code)
	}
	if code, _ := fx.call(t, http.MethodPost, "/v1/protocols/plan", "s-adult", "good", map[string]any{"preset": "no-such-preset", "planner": planner.Input{}}); code != http.StatusNotFound {
		t.Fatalf("unknown preset: %d", code)
	}
	// The node's policy denies by default and no machine is live: a plan is refused.
	if code, _ := fx.call(t, http.MethodPost, "/v1/protocols/plan", "s-adult", "good", map[string]any{"preset": protocol.Presets()[0].ID, "planner": planner.Input{}}); code == http.StatusOK {
		t.Fatal("a plan was made with no allowed machine")
	}
}

func TestG1116_GuardOverHTTP(t *testing.T) {
	fx := newG89(t)
	code, out := fx.call(t, http.MethodPost, "/v1/guard/halted", "s-adult", "good", map[string]any{"run_id": "run-1"})
	if code != http.StatusOK || out["halted"] != false {
		t.Fatalf("halted: %d %v", code, out)
	}
	rel := map[string]any{"release": map[string]any{"incident_id": "i-1", "run_id": "run-1", "action": 0, "signer": "adult-1", "sig": []byte("x")}}
	if code, _ := fx.call(t, http.MethodPost, "/v1/guard/release", "s-adult", "good", rel); code != http.StatusForbidden {
		t.Fatalf("non-admin release: %d", code)
	}
	rel = map[string]any{"release": map[string]any{"incident_id": "i-1", "run_id": "run-1", "action": 0, "signer": "owner-1", "sig": []byte("x")}}
	if code, _ := fx.call(t, http.MethodPost, "/v1/guard/release", "s-owner", "good", rel); code != http.StatusUnprocessableEntity {
		t.Fatalf("release the guard cannot verify: %d", code)
	}
	ov := map[string]any{"override": map[string]string{"task_id": "t-1", "reason": "example", "signer": "owner-1", "sig": "x", "duration": "1h"}}
	if code, _ := fx.call(t, http.MethodPost, "/v1/guard/override", "s-owner", "good", ov); code != http.StatusUnprocessableEntity {
		t.Fatalf("override with a duration: %d", code)
	}
	ov = map[string]any{"override": map[string]string{"task_id": "t-1", "reason": "example", "signer": "owner-1", "sig": "x"}}
	if code, _ := fx.call(t, http.MethodPost, "/v1/guard/override", "s-owner", "good", ov); code != http.StatusUnprocessableEntity {
		t.Fatalf("override with no admin key: %d", code)
	}
	if code, _ := fx.call(t, http.MethodPost, "/v1/guard/override", "s-adult", "good", ov); code != http.StatusForbidden {
		t.Fatalf("non-admin override: %d", code)
	}
}

func TestG1116_PlacementRefusesWithoutIdleMachine(t *testing.T) {
	fx := newG89(t)
	if code, _ := fx.call(t, http.MethodPost, "/v1/placement/place", "s-adult", "good", map[string]any{"plan": planner.Plan{}}); code == http.StatusOK {
		t.Fatal("placement succeeded with no idle machine")
	}
}

func TestG1116_MountedOnNodeAPI(t *testing.T) {
	if err := registerGate89(nil, false); err == nil {
		t.Fatal("registerGate89 accepted no node")
	}
	if _, err := newGate89(nil, nil, nil); err == nil {
		t.Fatal("newGate89 accepted no state")
	}
}

func TestGate89_GuardOverrideHTTPJSONEd25519RoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sess := &g89Sess{}
	st := g89State()
	g, err := newGate89(
		func() *fold.State { return st },
		sess,
		[]injectguard.Admin{{Principal: "owner-1", Pub: pub}},
	)
	if err != nil {
		t.Fatalf("newGate89: %v", err)
	}
	fx := &g89Fixture{g: g, sess: sess}

	// Base64-encoded Ed25519 signature over HTTP JSON succeeds.
	sig1 := ed25519.Sign(priv, protocol.OverridePreimage("task-b64", "approved test run"))
	ov1 := map[string]any{"override": map[string]string{
		"task_id": "task-b64",
		"reason":  "approved test run",
		"signer":  "owner-1",
		"sig":     base64.StdEncoding.EncodeToString(sig1),
	}}
	code, out := fx.call(t, http.MethodPost, "/v1/guard/override", "s-owner", "good", ov1)
	if code != http.StatusOK {
		t.Fatalf("base64 Ed25519 override over HTTP JSON failed: status=%d body=%v", code, out)
	}
	if out["task_id"] != "task-b64" || out["active"] != true {
		t.Fatalf("unexpected override response: %v", out)
	}

	// Hex-encoded Ed25519 signature over HTTP JSON succeeds.
	sig2 := ed25519.Sign(priv, protocol.OverridePreimage("task-hex", "approved hex run"))
	ov2 := map[string]any{"override": map[string]string{
		"task_id": "task-hex",
		"reason":  "approved hex run",
		"signer":  "owner-1",
		"sig":     hex.EncodeToString(sig2),
	}}
	code, out = fx.call(t, http.MethodPost, "/v1/guard/override", "s-owner", "good", ov2)
	if code != http.StatusOK {
		t.Fatalf("hex Ed25519 override over HTTP JSON failed: status=%d body=%v", code, out)
	}

	// Tampered base64 signature is rejected with 422.
	badSig := append([]byte(nil), sig1...)
	badSig[0] ^= 0xff
	ovBad := map[string]any{"override": map[string]string{
		"task_id": "task-bad",
		"reason":  "tampered",
		"signer":  "owner-1",
		"sig":     base64.StdEncoding.EncodeToString(badSig),
	}}
	if code, _ := fx.call(t, http.MethodPost, "/v1/guard/override", "s-owner", "good", ovBad); code != http.StatusUnprocessableEntity {
		t.Fatalf("tampered signature should return 422, got %d", code)
	}
}

func TestGate89_AppStoreFeatureFlagDisabledReturns404(t *testing.T) {
	fx := newG89(t)
	fx.g.storeEnabled = false
	if code, _ := fx.call(t, http.MethodPost, "/v1/store/list", "s-owner", "good", nil); code != http.StatusNotFound {
		t.Fatalf("store list when flag disabled = %d, want 404", code)
	}
	// Protocols remain available when store flag is off.
	if code, _ := fx.call(t, http.MethodPost, "/v1/guard/halted", "s-owner", "good", map[string]any{"run_id": "r1"}); code != http.StatusOK {
		t.Fatalf("protocols list when store flag disabled = %d, want 200", code)
	}
}
