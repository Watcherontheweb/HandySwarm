//go:build devnode

package main

// G11-16: live-node versions of the Gate 8 and Gate 9 end-to-end tests. A real
// node is built and started, a real passkey sign-in opens a session, and the
// mounted /v1/store, /v1/protocols, /v1/guard and /v1/placement families are
// driven over the node socket with session proofs of possession. Every change
// lands as a passkey-signed fold entry committed through the node's committer.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/appstore"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/planner"
	"skeinworks/shim/internal/node/protocol"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/wauthn"
)

// g89Node starts a real node and signs the owner in with a real passkey.
func g89Node(t *testing.T, sessionID string) (*nodeProc, *g4eClient, *svAuth) {
	return g89NodeWithOpts(t, sessionID, true)
}

func g89NodeWithOpts(t *testing.T, sessionID string, enableAppStore bool) (*nodeProc, *g4eClient, *svAuth) {
	t.Helper()
	auth := newSvAuth()
	state := newServeState(t, auth, true)
	bindDevnodeClient(t, state, auth)
	dir := shortSockDir(t)
	modelSock := filepath.Join(dir, "m.sock")
	g4eModel(t, modelSock)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	o := serveOpts{state: state, socket: filepath.Join(dir, "n.sock"), signingHost: svHost, allowUIDs: []uint32{uint32(os.Getuid())},
		gatewaySocket: modelSock, poolTokens: 8, modelUser: g4eUser(t).Username, nodeGroup: g4eGroup(t).Name, enableAppStore: enableAppStore}
	p, err := buildNode(ctx, o, func() int64 { return time.Now().UnixMilli() }, rand.Reader, g4eWhois{})
	if err != nil {
		t.Fatalf("the node did not build: %v", err)
	}
	t.Cleanup(p.Close)
	if err := p.api.Start(); err != nil {
		t.Fatal(err)
	}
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
	cd, ad, sg := auth.sign(view.Challenge, 11)
	assertion, _ := json.Marshal(map[string]any{"type": "session-cert", "result": map[string]string{
		"credId": auth.id(), "clientDataJSON": base64.RawURLEncoding.EncodeToString(cd),
		"authenticatorData": base64.RawURLEncoding.EncodeToString(ad), "signature": base64.RawURLEncoding.EncodeToString(sg)}})
	if err := p.signIns.FinishSignIn(pageCred, clientNode, "tab-1", view.CertBytes, assertion); err != nil {
		t.Fatalf("finish sign-in: %v", err)
	}
	if _, err := p.signIns.BeginSession(rid, sessionID, "browser-1"); err != nil {
		t.Fatalf("begin session: %v", err)
	}
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", o.socket)
	}}}
	return p, &g4eClient{t: t, hc: hc, p: p, session: sessionID, priv: spriv}, auth
}

// g89Commit passkey-signs a prepared entry and commits it.
func g89Commit(t *testing.T, p *nodeProc, auth *svAuth, e entry.Entry, counter uint32) {
	t.Helper()
	h, err := entry.Hash(e)
	if err != nil {
		t.Fatal(err)
	}
	cd, ad, sg := auth.sign(wauthn.Challenge(wauthn.EntrySign, []byte(h)), counter)
	ps, err := api.PasskeySignature(auth.id(), cd, ad, sg)
	if err != nil {
		t.Fatal(err)
	}
	e.Signatures = append(e.Signatures, ps)
	if _, _, err := p.committer.Commit(e); err != nil {
		t.Fatalf("%s did not commit: %v", e.Kind, err)
	}
}

// g89Prepare asks the node for an unsigned store entry over HTTP.
func g89Prepare(t *testing.T, c *g4eClient, kind string, body any) entry.Entry {
	t.Helper()
	var out struct {
		Entry entry.Entry `json:"entry"`
		Error string      `json:"error"`
	}
	if st := c.g5eSessionCall("/v1/store/prepare", "POST", map[string]any{"kind": kind, "body": body}, &out); st != http.StatusOK {
		t.Fatalf("prepare %s: %d %s", kind, st, out.Error)
	}
	if out.Entry.Kind != kind || len(out.Entry.Signatures) != 0 {
		t.Fatalf("prepared entry: %+v", out.Entry)
	}
	return out.Entry
}

type g89Fetcher struct{ got appstore.FetchedIndex }

func (f g89Fetcher) Fetch(context.Context, string) (appstore.FetchedIndex, error) { return f.got, nil }

func TestG9Exit_RealNodeInstallUseRemove(t *testing.T) {
	if !appStoreCompiled {
		_, c, _ := g89NodeWithOpts(t, "sess-store-disabled", true)
		for _, path := range []string{"/v1/store/list", "/v1/store/app", "/v1/store/install-screen", "/v1/store/prepare", "/v1/store/refresh"} {
			if st := c.g5eSessionCall(path, "POST", nil, nil); st != http.StatusNotFound {
				t.Errorf("%s = %d, want 404 until v2", path, st)
			}
		}
		if st := c.g5eSessionCall("/v1/guard/halted", "POST", map[string]any{"run_id": "run-off"}, nil); st != http.StatusNotFound && st != http.StatusOK {
			t.Errorf("guard route = %d", st)
		}
		return
	}
	p, c, auth := g89Node(t, "session-g89a")
	g, ok := gate89Of(p)
	if !ok {
		t.Fatal("the gate 8/9 families are not mounted on the node")
	}
	cm, err := appstore.CommunityManifest()
	if err != nil {
		t.Fatal(err)
	}

	// 1. An explicit admin refresh of a 2-of-3 signed index, over HTTP.
	idx := appstore.Index{Version: appstore.IndexVersion, Serial: 1, Apps: []appstore.IndexEntry{{
		AppID: cm.AppID, Name: "Community", Publisher: cm.Publisher, Version: cm.Version, Price: cm.Price}}}
	raw, _ := json.Marshal(idx)
	keys := map[string][]byte{}
	var sigs []appstore.IndexSignature
	for i := 0; i < 3; i++ {
		k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(0x60 + i)}, ed25519.SeedSize))
		id := "project-" + string(rune('a'+i))
		keys[id] = k.Public().(ed25519.PublicKey)
		if i < 2 {
			sigs = append(sigs, appstore.IndexSignature{KeyID: id, Sig: ed25519.Sign(k, raw)})
		}
	}
	refresh := map[string]any{"refresh": map[string]any{"url": "https://index.example/apps", "keys": keys, "threshold": 2}}
	// Default registerGate89 wires the direct HTTPS stripped-header egress fetcher;
	// clearing it must still fail closed with 503.
	if g.fetcher == nil {
		t.Fatalf("expected default direct HTTPS egress fetcher to be wired")
	}
	g.setFetcher(nil)
	if st := c.g5eSessionCall("/v1/store/refresh", "POST", refresh, nil); st != http.StatusServiceUnavailable {
		t.Fatalf("refresh with no egress fetcher wired: %d", st)
	}
	g.setFetcher(g89Fetcher{appstore.FetchedIndex{Raw: raw, Sigs: sigs}})
	if st := c.g5eSessionCall("/v1/store/refresh", "POST", refresh, nil); st != http.StatusOK {
		t.Fatalf("signed refresh: %d", st)
	}
	var list struct {
		Items []struct {
			ID    string `json:"id"`
			State string `json:"state"`
		} `json:"items"`
	}
	if st := c.g5eSessionCall("/v1/store/list", "POST", nil, &list); st != http.StatusOK || len(list.Items) != 1 || list.Items[0].State != "" {
		t.Fatalf("store list: %d %+v", st, list)
	}

	// 2. Install with an admin passkey: disabled, no grants, no sharing.
	sha, _ := appstore.PackageHash(cm)
	install := g89Prepare(t, c, fold.KindAppInstall, fold.AppInstallBody{AppID: cm.AppID, Version: cm.Version, PackageSHA256: sha, PublisherKey: cm.Publisher, Price: fold.AppPriceFree})
	g89Commit(t, p, auth, install, 20)
	st := p.committer.State()
	if s, ok := fold.AppStoreStateOf(st, cm.AppID); !ok || s == fold.AppStateEnabled || len(fold.AppStoreGrants(st, cm.AppID)) != 0 {
		t.Fatalf("install left state %q grants %v", s, fold.AppStoreGrants(st, cm.AppID))
	}
	if pre := appstore.PreinstallRecord(); pre.Sharing {
		t.Fatal("the community app shares before the signed opt-in")
	}

	// 3. Enable, grant and revoke, each prepared over HTTP and passkey-signed.
	g89Commit(t, p, auth, g89Prepare(t, c, fold.KindAppEnable, fold.AppEnableBody{AppID: cm.AppID}), 21)
	g89Commit(t, p, auth, g89Prepare(t, c, fold.KindAppGrantSet, fold.AppGrantSetBody{AppID: cm.AppID, Permissions: []string{"net.named"}}), 22)
	if got := fold.AppStoreGrants(p.committer.State(), cm.AppID); len(got) != 1 || !fold.AppStoreEnabled(p.committer.State(), cm.AppID) {
		t.Fatalf("enable and grant: %v", got)
	}
	g89Commit(t, p, auth, g89Prepare(t, c, fold.KindAppGrantSet, fold.AppGrantSetBody{AppID: cm.AppID, Permissions: []string{}}), 23)
	if got := fold.AppStoreGrants(p.committer.State(), cm.AppID); len(got) != 0 {
		t.Fatalf("revoke: %v", got)
	}

	// 4. An update that widens permissions is held until an admin approves it.
	appstore.SetPackageOpener(func(string) (io.Reader, error) { return strings.NewReader("export {}"), nil })
	t.Cleanup(func() { appstore.SetPackageOpener(nil) })
	admin := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x41}, ed25519.SeedSize))
	appstore.SetAdminKeys(func(id string) (ed25519.PublicKey, bool) { return admin.Public().(ed25519.PublicKey), id == "owner" })
	t.Cleanup(func() { appstore.SetAdminKeys(nil) })
	next := cm
	next.Version = "0.2.0"
	next.Permissions = append(appstore.CommunityPermissions(), "inventory.read")
	plan, err := appstore.PlanUpdate(appstore.Installed{AppID: cm.AppID, Version: cm.Version, PriceKind: cm.Price, Grants: cm.Permissions}, next, appstore.SignatureCheck{Verified: true, Publisher: cm.Publisher})
	if err != nil || !plan.Held() {
		t.Fatalf("widening update: %+v %v", plan, err)
	}
	if err := appstore.Apply(plan, appstore.Approval{}); err == nil {
		t.Fatal("a held update applied without approval")
	}
	ap, _ := appstore.SignApproval(admin, plan, plan.Widened, nil)
	ap.Admin = "owner"
	if err := appstore.Apply(plan, ap); err != nil {
		t.Fatalf("approved update: %v", err)
	}

	// 5. Remove, then check the audit journal holds every step in order.
	g89Commit(t, p, auth, g89Prepare(t, c, fold.KindAppRemove, fold.AppRemoveBody{AppID: cm.AppID}), 24)
	if _, ok := fold.AppStoreApp(p.committer.State(), cm.AppID); ok {
		t.Fatal("the removed app is still installed")
	}
	all, err := p.log.All()
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, e := range all {
		if strings.HasPrefix(e.Kind, "app.") {
			kinds = append(kinds, e.Kind)
		}
	}
	want := []string{fold.KindAppInstall, fold.KindAppEnable, fold.KindAppGrantSet, fold.KindAppGrantSet, fold.KindAppRemove}
	if strings.Join(kinds, ",") != strings.Join(want, ",") {
		t.Fatalf("audit journal app entries %v, want %v", kinds, want)
	}
}

func TestG8Exit_RealNodeRouting(t *testing.T) {
	p, c, auth := g89Node(t, "session-g89b")

	// An admin passkey-signed catalog add lands through the committer.
	add := fold.CatalogModelAddBody{Model: fold.CatalogEntry{
		ModelID: "model-1", WeightSHA256: strings.Repeat("a", 64), Family: "family-a", Quantization: "q4",
		MinVRAMBytes: 4 << 30, MinRAMBytes: 8 << 30, ContextWindow: 8192, Licence: "example-licence-1",
		Categories: []string{"chat"}, Subtypes: []string{"chat:small"}, CheatAudit: fold.CatalogAuditClear,
		Settings: fold.CatalogSettings{"temperature": "0.7"}, SourceURL: "https://models.example/model-1",
		Status: fold.CatalogStatusApproved}}
	body, _ := json.Marshal(add)
	signer := entry.Signer{Kind: entry.SignerCredential, ID: auth.id()}
	env, err := p.log.NextEnvelope(signer)
	if err != nil {
		t.Fatal(err)
	}
	g89Commit(t, p, auth, entry.Entry{V: 1, Kind: fold.KindCatalogModelAdd, Household: svHousehold, Signer: signer, SignerSeq: env.SignerSeq,
		PrevSignerHash: env.PrevSignerHash, Parents: env.Parents, Body: body}, 30)
	if _, ok := fold.CatalogTable(p.committer.State()).Model("model-1"); !ok {
		t.Fatal("the signed catalog add did not land")
	}

	// Protocols over HTTP: presets listed; a protocol file that tries to turn
	// the guard off is refused; a plan with no allowed, idle machine is refused.
	var presets struct {
		Presets []string `json:"presets"`
	}
	if st := c.g5eSessionCall("/v1/protocols/presets", "POST", nil, &presets); st != http.StatusOK || len(presets.Presets) != len(protocol.Presets()) {
		t.Fatalf("presets: %d %+v", st, presets)
	}
	author := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	pf := protocol.Presets()[0]
	pf.AuthorKey = hex.EncodeToString(author.Public().(ed25519.PublicKey))
	signed, _ := protocol.Sign(pf, author)
	var doc map[string]any
	raw, _ := json.Marshal(signed)
	_ = json.Unmarshal(raw, &doc)
	if st := c.g5eSessionCall("/v1/protocols/validate", "POST", map[string]any{"protocol": doc}, nil); st != http.StatusOK {
		t.Fatalf("a signed preset does not validate: %d", st)
	}
	doc["guard"] = "off"
	if st := c.g5eSessionCall("/v1/protocols/validate", "POST", map[string]any{"protocol": doc}, nil); st != http.StatusUnprocessableEntity {
		t.Fatalf("a protocol turning the guard off: %d", st)
	}
	if st := c.g5eSessionCall("/v1/protocols/plan", "POST", map[string]any{"preset": pf.ID, "planner": planner.Input{}}, nil); st == http.StatusOK {
		t.Fatal("a run was planned with no allowed, idle machine")
	}
	if st := c.g5eSessionCall("/v1/placement/place", "POST", map[string]any{"plan": planner.Plan{}}, nil); st == http.StatusOK {
		t.Fatal("a role was placed with no idle machine")
	}

	// Guard over HTTP: an unknown run is not halted; a release the guard cannot
	// verify and an override with a duration are refused.
	var halted struct {
		Halted bool `json:"halted"`
	}
	if st := c.g5eSessionCall("/v1/guard/halted", "POST", map[string]any{"run_id": "run-1"}, &halted); st != http.StatusOK || halted.Halted {
		t.Fatalf("halted: %d %+v", st, halted)
	}
	principal, _ := p.signIns.SessionPrincipal("session-g89b")
	rel := map[string]any{"release": map[string]any{"incident_id": "i-1", "run_id": "run-1", "action": 0, "signer": principal, "sig": []byte("x")}}
	if st := c.g5eSessionCall("/v1/guard/release", "POST", rel, nil); st != http.StatusUnprocessableEntity {
		t.Fatalf("unverifiable release: %d", st)
	}
	ov := map[string]any{"override": map[string]string{"task_id": "t-1", "reason": "example", "signer": principal, "sig": "x", "duration": "1h"}}
	if st := c.g5eSessionCall("/v1/guard/override", "POST", ov, nil); st != http.StatusUnprocessableEntity {
		t.Fatalf("override with a duration: %d", st)
	}

	// No proof of possession, no answer.
	req, _ := http.NewRequest(http.MethodPost, "http://node/v1/store/list", strings.NewReader("{}"))
	res, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("store list without a proof of possession: %d", res.StatusCode)
	}
}
