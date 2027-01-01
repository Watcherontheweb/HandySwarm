// G11-16 (delegated default, Dec 17; D148): node wiring for Gate 8 and Gate 9.
// registerGate89 mounts the app store, protocols, injection guard and
// placement families on the node API with api.Mount, behind the same session
// proof of possession the pending routes use. Every route is POST only, checks
// the PoP before it reads any state, and refuses unknown paths and methods.
// Changes are never made here: store changes are prepared as unsigned fold
// entries that land only when an admin passkey signs them and the fold, which
// re-checks the signer's rank, accepts them; guard releases and overrides need
// an admin Ed25519 signature that the guard itself verifies. No route starts a
// timer, a download or an index refresh on its own.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/appstore"
	"skeinworks/shim/internal/node/community"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/injectguard"
	"skeinworks/shim/internal/node/placement"
	"skeinworks/shim/internal/node/planner"
	"skeinworks/shim/internal/node/policy"
	"skeinworks/shim/internal/node/protocol"
	"skeinworks/shim/internal/node/session"
)

// The mounted families.
const (
	gate89StorePrefix     = "/v1/store"
	gate89ProtocolsPrefix = "/v1/protocols"
	gate89GuardPrefix     = "/v1/guard"
	gate89PlacementPrefix = "/v1/placement"

	gate89MaxBody = 64 << 10
	// gate89RulePack names the rule pack the node's guard screens with.
	gate89RulePack = "default-rules"
)

// gate89Caps are the node's protocol size limits (the preset limits).
var gate89Caps = protocol.Caps{RoleCount: 8, Participants: 8, Rounds: 8, MaxRounds: 8, MaxRevisions: 8}

// gate89Session is the slice of the node's sign-in service the routes need.
type gate89Session interface {
	PendingPrincipal(sessionID string) (string, bool)
	VerifyPoP(sessionID, nonce, method, target string, sig []byte) error
}

// gate89 holds the node-side state of the mounted families.
type gate89 struct {
	state        func() *fold.State
	sess         gate89Session
	envelope     func(entry.Signer) (gate89Envelope, error)
	index        *appstore.IndexStore
	storeEnabled bool
	fetcher      appstore.Fetcher // nil: the node has no egress fetcher wired, refresh is refused
	guard        *injectguard.Guard
	binding      *protocol.Binding
	policy       func() policy.Settings
	live         func() []placement.Candidate
	mu           sync.Mutex
}

// gate89Envelope is the chain position a prepared entry needs.
type gate89Envelope struct {
	SignerSeq      uint64
	PrevSignerHash string
	Parents        []string
}

// errGate89 is a refusal with its HTTP status and stable code.
type errGate89 struct {
	status int
	code   string
}

func (e *errGate89) Error() string { return "skein-node: " + e.code }

func refuse(status int, code string) error { return &errGate89{status: status, code: code} }

// ruleDetector screens with the default rule set only (no classifier or
// checker layers are wired on the node yet).
func ruleDetector(content string, o injectguard.Origin, pt injectguard.Point, _ injectguard.LayerList) (injectguard.Detection, error) {
	v := injectguard.Screen(content, o, pt, injectguard.Layers{Rules: injectguard.DefaultRules()})
	return injectguard.Detection{Flagged: v.Detected, RuleIDs: v.Rules}, nil
}

// newGate89 builds the families. admins are the guard's Ed25519 admin keys;
// with none, every release and override is refused (default deny).
func newGate89(state func() *fold.State, sess gate89Session, admins []injectguard.Admin) (*gate89, error) {
	if state == nil || sess == nil {
		return nil, errors.New("skein-node: gate 8/9 wiring needs the fold state and the sign-in service")
	}
	guard, err := injectguard.NewGuard(injectguard.Config{RulePackVersion: gate89RulePack, Admins: admins, Detector: ruleDetector})
	if err != nil {
		return nil, err
	}
	keys := map[string]injectguard.Admin{}
	for _, a := range admins {
		keys[a.Principal] = a
	}
	binding, err := protocol.NewBinding(guard,
		func(id string) (ed25519PublicKey, bool) { a, ok := keys[id]; return a.Pub, ok },
		func(id string) bool { _, ok := keys[id]; return ok })
	if err != nil {
		return nil, err
	}
	return &gate89{
		state:        state,
		sess:         sess,
		index:        appstore.NewIndexStore(),
		storeEnabled: true,
		guard:        guard,
		binding:      binding,
		policy:       func() policy.Settings { return policy.Settings{} },
		live:         func() []placement.Candidate { return nil },
	}, nil
}

// registerGate89 mounts the Gate 8/9 families on the node API. The Gate 9 App
// Store family (/v1/store) is mounted only in builds with -tags appstore and
// when enableAppStore is true. It is unavailable until v2.
func registerGate89(p *nodeProc, enableAppStore bool) error {
	if p == nil || p.api == nil || p.committer == nil {
		return errors.New("skein-node: no node API to mount the gate 8/9 routes on")
	}
	g, err := newGate89(p.committer.State, &nodePending{state: p.committer.State, signIns: p.signIns}, nil)
	if err != nil {
		return err
	}
	g.storeEnabled = appStoreCompiled && enableAppStore
	if g.storeEnabled {
		g.setFetcher(newAppStoreEgressFetcher(nil))
	}
	if p.log != nil {
		g.envelope = func(s entry.Signer) (gate89Envelope, error) {
			env, err := p.log.NextEnvelope(s)
			if err != nil {
				return gate89Envelope{}, err
			}
			return gate89Envelope{SignerSeq: env.SignerSeq, PrevSignerHash: env.PrevSignerHash, Parents: env.Parents}, nil
		}
	}
	gate89Registry.Store(p, g)
	return g.mount(p.api)
}

// gate89Registry maps a *nodeProc to its mounted families, held beside the
// process so serve.go keeps its shape.
var gate89Registry sync.Map // *nodeProc -> *gate89

// gate89Of returns the families mounted on p.
func gate89Of(p *nodeProc) (*gate89, bool) {
	v, ok := gate89Registry.Load(p)
	if !ok {
		return nil, false
	}
	g, ok := v.(*gate89)
	return g, ok
}

// setFetcher wires the egress client the explicit admin refresh uses.
func (g *gate89) setFetcher(f appstore.Fetcher) {
	g.mu.Lock()
	g.fetcher = f
	g.mu.Unlock()
}

func (g *gate89) mount(s *api.Server) error {
	prefixes := []string{gate89ProtocolsPrefix, gate89GuardPrefix, gate89PlacementPrefix}
	if g.storeEnabled {
		prefixes = append([]string{gate89StorePrefix}, prefixes...)
	}
	for _, prefix := range prefixes {
		if err := api.Mount(s, prefix, g); err != nil {
			return err
		}
	}
	return nil
}

// gate89Request is the decoded body: the PoP fields plus the route's fields.
type gate89Request struct {
	principal string
	fields    map[string]json.RawMessage
}

func (q *gate89Request) str(k string) string {
	var s string
	if raw, ok := q.fields[k]; ok {
		_ = json.Unmarshal(raw, &s)
	}
	return s
}

func (q *gate89Request) decode(k string, out any) error {
	raw, ok := q.fields[k]
	if !ok {
		return refuse(http.StatusBadRequest, "missing_"+k)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return refuse(http.StatusBadRequest, "bad_"+k)
	}
	return nil
}

// authenticate decodes the body and checks the session proof of possession
// before anything else is read.
func (g *gate89) authenticate(r *http.Request) (*gate89Request, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, gate89MaxBody+1))
	if err != nil || len(raw) > gate89MaxBody {
		return nil, refuse(http.StatusRequestEntityTooLarge, "body_too_large")
	}
	fields := map[string]json.RawMessage{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &fields); err != nil {
			return nil, refuse(http.StatusBadRequest, "bad_request")
		}
	}
	q := &gate89Request{fields: fields}
	if principal, ok := guiBridgePrincipal(r); ok {
		q.principal = principal
		return q, nil
	}
	sid, nonce, sigB64 := q.str("session"), q.str("nonce"), q.str("sig")
	if sid == "" || nonce == "" || sigB64 == "" {
		return nil, refuse(http.StatusUnauthorized, "pop_required")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(sigB64)
	if err != nil {
		return nil, refuse(http.StatusBadRequest, "bad_request")
	}
	if err := g.sess.VerifyPoP(sid, nonce, http.MethodPost, r.URL.Path, sig); err != nil {
		switch {
		case errors.Is(err, session.ErrSessionUnknown):
			return nil, refuse(http.StatusNotFound, "unknown_session")
		case errors.Is(err, session.ErrSessionEnded), errors.Is(err, session.ErrSessionExpired),
			errors.Is(err, session.ErrSessionRevoked), errors.Is(err, session.ErrSessionReplaced):
			return nil, refuse(http.StatusUnauthorized, "session_ended")
		default:
			return nil, refuse(http.StatusUnauthorized, "pop_refused")
		}
	}
	principal, ok := g.sess.PendingPrincipal(sid)
	if !ok || principal == "" {
		return nil, refuse(http.StatusUnauthorized, "unknown_principal")
	}
	q.principal = principal
	return q, nil
}

// rankOf reads the caller's rank from the folded state.
func rankOf(st *fold.State, principal string) string {
	if st == nil {
		return ""
	}
	if r, ok := st.Ranks[principal]; ok && r != "" {
		return r
	}
	if p := st.Principals[principal]; p != nil {
		return p.Rank
	}
	return ""
}

// requireAdmin refuses a caller below co-owner, or a non-human account.
func (g *gate89) requireAdmin(principal string) error {
	st := g.state()
	if st == nil {
		return refuse(http.StatusServiceUnavailable, "no_state")
	}
	if p := st.Principals[principal]; p != nil && p.AccountType != "" && p.AccountType != fold.AccountHuman {
		return refuse(http.StatusForbidden, "not_admin")
	}
	if r := rankOf(st, principal); r == "" || !fold.RankAtLeast(r, fold.RankCoOwner) {
		return refuse(http.StatusForbidden, "not_admin")
	}
	return nil
}

// credentialOf returns an active credential of principal.
func credentialOf(st *fold.State, principal string) (string, bool) {
	if st == nil {
		return "", false
	}
	best := ""
	for id, c := range st.Credentials {
		if c != nil && c.Principal == principal && c.Status == fold.CredActive && (best == "" || id < best) {
			best = id
		}
	}
	return best, best != ""
}

func (g *gate89) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h, ok := g.route(r.URL.Path)
	if !ok {
		writeGate89(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	if r.Method != http.MethodPost {
		writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	q, err := g.authenticate(r)
	if err == nil {
		var out any
		out, err = h(r.Context(), q)
		if err == nil {
			writeGate89(w, http.StatusOK, out)
			return
		}
	}
	var e *errGate89
	if errors.As(err, &e) {
		writeGate89(w, e.status, map[string]string{"error": e.code})
		return
	}
	// A package refusal: the error text is a fixed sentinel message, never content.
	writeGate89(w, http.StatusUnprocessableEntity, map[string]string{"error": "refused", "reason": err.Error()})
}

type gate89Handler func(context.Context, *gate89Request) (any, error)

func (g *gate89) route(path string) (gate89Handler, bool) {
	if !g.storeEnabled && strings.HasPrefix(path, gate89StorePrefix+"/") {
		return nil, false
	}
	switch path {
	case gate89StorePrefix + "/list":
		return g.storeList, true
	case gate89StorePrefix + "/app":
		return g.storeApp, true
	case gate89StorePrefix + "/install-screen":
		return g.storeInstallScreen, true
	case gate89StorePrefix + "/prepare":
		return g.storePrepare, true
	case gate89StorePrefix + "/refresh":
		return g.storeRefresh, true
	case gate89ProtocolsPrefix + "/presets":
		return g.protocolPresets, true
	case gate89ProtocolsPrefix + "/validate":
		return g.protocolValidate, true
	case gate89ProtocolsPrefix + "/plan":
		return g.protocolPlan, true
	case gate89GuardPrefix + "/halted":
		return g.guardHalted, true
	case gate89GuardPrefix + "/release":
		return g.guardRelease, true
	case gate89GuardPrefix + "/override":
		return g.guardOverride, true
	case gate89PlacementPrefix + "/place":
		return g.placementPlace, true
	}
	return nil, false
}

func writeGate89(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ---- store ----

type storeRow struct {
	appstore.ListingItem
	State string `json:"state,omitempty"`
}

func (g *gate89) storeList(_ context.Context, _ *gate89Request) (any, error) {
	st := g.state()
	var in []appstore.ListingInput
	for _, a := range g.index.Apps() {
		_, blocked := g.index.Blocked(a.AppID, a.Publisher, a.Version)
		in = append(in, appstore.ListingInput{ID: a.AppID, Name: a.Name, Publisher: a.Publisher, Price: a.Price, Blocked: blocked})
	}
	listing := appstore.BuildListing(in)
	rows := make([]storeRow, 0, len(listing.Items))
	for _, it := range listing.Items {
		row := storeRow{ListingItem: it}
		if s, ok := fold.AppStoreStateOf(st, it.ID); ok {
			row.State = s
		}
		rows = append(rows, row)
	}
	var installed []string
	for _, a := range fold.AppStoreApps(st) {
		installed = append(installed, a.AppID)
	}
	return map[string]any{"items": rows, "installed": installed, "serial": g.index.Serial()}, nil
}

func (g *gate89) indexEntry(id string) (appstore.IndexEntry, bool) {
	for _, a := range g.index.Apps() {
		if a.AppID == id {
			return a, true
		}
	}
	return appstore.IndexEntry{}, false
}

func (g *gate89) storeApp(_ context.Context, q *gate89Request) (any, error) {
	a, ok := g.indexEntry(q.str("app_id"))
	if !ok {
		return nil, refuse(http.StatusNotFound, "unknown_app")
	}
	_, blocked := g.index.Blocked(a.AppID, a.Publisher, a.Version)
	st := g.state()
	return map[string]any{
		"page":    appstore.BuildAppPage(appstore.AppPageInput{ID: a.AppID, Name: a.Name, Publisher: a.Publisher, Price: a.Price, Blocked: blocked}),
		"enabled": fold.AppStoreEnabled(st, a.AppID),
		"grants":  fold.AppStoreGrants(st, a.AppID),
	}, nil
}

func (g *gate89) storeInstallScreen(_ context.Context, q *gate89Request) (any, error) {
	a, ok := g.indexEntry(q.str("app_id"))
	if !ok {
		return nil, refuse(http.StatusNotFound, "unknown_app")
	}
	_, blocked := g.index.Blocked(a.AppID, a.Publisher, a.Version)
	var models []appstore.RequestedModelInput
	if _, has := q.fields["models"]; has {
		if err := q.decode("models", &models); err != nil {
			return nil, err
		}
	}
	return appstore.BuildInstallScreen(appstore.InstallInput{AppID: a.AppID, AppName: a.Name, Blocked: blocked, Models: models}), nil
}

// storeKinds are the fold kinds the store may prepare.
var storeKinds = map[string]bool{
	fold.KindAppInstall: true, fold.KindAppEnable: true, fold.KindAppDisable: true,
	fold.KindAppRemove: true, fold.KindAppGrantSet: true,
}

// storePrepare returns an unsigned fold entry for an admin to sign with a
// passkey and commit through /v1/entries. Nothing is committed here; the fold
// re-checks the signer's rank when the signed entry arrives.
func (g *gate89) storePrepare(_ context.Context, q *gate89Request) (any, error) {
	kind := q.str("kind")
	if !storeKinds[kind] {
		return nil, refuse(http.StatusBadRequest, "unknown_kind")
	}
	if err := g.requireAdmin(q.principal); err != nil {
		return nil, err
	}
	var body json.RawMessage
	if err := q.decode("body", &body); err != nil {
		return nil, err
	}
	var app struct {
		AppID        string `json:"app_id"`
		Version      string `json:"version"`
		PublisherKey string `json:"publisher_key_id"`
	}
	if err := json.Unmarshal(body, &app); err != nil || strings.TrimSpace(app.AppID) == "" {
		return nil, refuse(http.StatusBadRequest, "bad_body")
	}
	if kind == fold.KindAppInstall || kind == fold.KindAppEnable {
		gate := appstore.NewGate(g.index)
		check := gate.Enable
		if kind == fold.KindAppInstall {
			check = gate.Install
		}
		version, pub := app.Version, app.PublisherKey
		if a, ok := g.indexEntry(app.AppID); ok {
			if version == "" {
				version = a.Version
			}
			if pub == "" {
				pub = a.Publisher
			}
		}
		if err := check(app.AppID, pub, version); err != nil {
			return nil, err
		}
	}
	st := g.state()
	cred, ok := credentialOf(st, q.principal)
	if !ok {
		return nil, refuse(http.StatusForbidden, "no_active_credential")
	}
	signer := entry.Signer{Kind: entry.SignerCredential, ID: cred}
	e := entry.Entry{V: 1, Kind: kind, Household: st.Household, Signer: signer, Body: body}
	if g.envelope != nil {
		env, err := g.envelope(signer)
		if err != nil {
			return nil, refuse(http.StatusServiceUnavailable, "no_envelope")
		}
		e.SignerSeq, e.PrevSignerHash, e.Parents = env.SignerSeq, env.PrevSignerHash, env.Parents
	}
	hash, err := entry.Hash(e)
	if err != nil {
		return nil, refuse(http.StatusBadRequest, "bad_entry")
	}
	return map[string]any{"entry": e, "hash": hash, "commit_path": "/v1/entries"}, nil
}

// storeRefresh refreshes the signed index on an explicit admin request. The
// node has no egress fetcher wired yet, so it is refused until one is.
func (g *gate89) storeRefresh(ctx context.Context, q *gate89Request) (any, error) {
	if err := g.requireAdmin(q.principal); err != nil {
		return nil, err
	}
	g.mu.Lock()
	f := g.fetcher
	g.mu.Unlock()
	if f == nil {
		return nil, refuse(http.StatusServiceUnavailable, "no_fetcher")
	}
	var req struct {
		URL       string            `json:"url"`
		Keys      map[string][]byte `json:"keys"`
		Threshold int               `json:"threshold"`
	}
	if err := q.decode("refresh", &req); err != nil {
		return nil, err
	}
	keys := map[string]ed25519PublicKey{}
	for id, k := range req.Keys {
		keys[id] = ed25519PublicKey(k)
	}
	idx, err := g.index.Refresh(ctx, f, appstore.RefreshRequest{URL: req.URL, Keys: keys, Threshold: req.Threshold, AdminSigned: true})
	if err != nil {
		return nil, err
	}
	return map[string]any{"serial": idx.Serial, "apps": len(idx.Apps), "blocked": len(idx.Blocklist)}, nil
}

// ---- protocols ----

func (g *gate89) protocolPresets(context.Context, *gate89Request) (any, error) {
	var ids []string
	for _, p := range protocol.Presets() {
		ids = append(ids, p.ID)
	}
	return map[string]any{"presets": ids}, nil
}

func (g *gate89) protocolValidate(_ context.Context, q *gate89Request) (any, error) {
	var raw json.RawMessage
	if err := q.decode("protocol", &raw); err != nil {
		return nil, err
	}
	f, err := protocol.Parse(raw, gate89Caps)
	if err != nil {
		return nil, err
	}
	return map[string]any{"id": f.ID, "valid": true}, nil
}

// protocolPlan plans a run of a preset under the node's own policy and live
// machine view; the caller supplies only the preset, the agent and the
// planner input, never the policy or the machines.
func (g *gate89) protocolPlan(_ context.Context, q *gate89Request) (any, error) {
	pf, ok := protocol.Preset(q.str("preset"))
	if !ok {
		return nil, refuse(http.StatusNotFound, "unknown_preset")
	}
	var in planner.Input
	if err := q.decode("planner", &in); err != nil {
		return nil, err
	}
	var bg bool
	if raw, ok := q.fields["background"]; ok {
		_ = json.Unmarshal(raw, &bg)
	}
	plan, err := protocol.PlanRun(protocol.RunInput{Protocol: pf, Planner: in, Policy: g.policy(), Agent: q.principal, Background: bg, Live: g.live()}, nil)
	if err != nil {
		return nil, err
	}
	return plan, nil
}

// ---- guard ----

func (g *gate89) guardHalted(_ context.Context, q *gate89Request) (any, error) {
	run := q.str("run_id")
	if run == "" {
		return nil, refuse(http.StatusBadRequest, "missing_run_id")
	}
	halted, incident := g.binding.Halted(run)
	return map[string]any{"run_id": run, "halted": halted, "incident": incident}, nil
}

func (g *gate89) guardRelease(_ context.Context, q *gate89Request) (any, error) {
	if err := g.requireAdmin(q.principal); err != nil {
		return nil, err
	}
	var req struct {
		IncidentID string `json:"incident_id"`
		RunID      string `json:"run_id"`
		Action     int    `json:"action"`
		Signer     string `json:"signer"`
		Sig        []byte `json:"sig"`
	}
	if err := q.decode("release", &req); err != nil {
		return nil, err
	}
	if req.Signer != q.principal {
		return nil, refuse(http.StatusForbidden, "signer_not_caller")
	}
	if err := g.guard.Release(injectguard.ReleaseRequest{IncidentID: req.IncidentID, RunID: req.RunID,
		Action: injectguard.ReleaseAction(req.Action), Signer: req.Signer, Sig: req.Sig}); err != nil {
		return nil, err
	}
	return map[string]any{"released": true}, nil
}

func (g *gate89) guardOverride(_ context.Context, q *gate89Request) (any, error) {
	if err := g.requireAdmin(q.principal); err != nil {
		return nil, err
	}
	var fields map[string]string
	if err := q.decode("override", &fields); err != nil {
		return nil, err
	}
	req, err := protocol.OverrideFromFields(fields)
	if err != nil {
		return nil, err
	}
	if req.Signer != q.principal {
		return nil, refuse(http.StatusForbidden, "signer_not_caller")
	}
	o, err := g.binding.Override(req)
	if err != nil {
		return nil, err
	}
	return map[string]any{"task_id": o.TaskID, "active": o.Active}, nil
}

// ---- placement ----

func (g *gate89) placementPlace(_ context.Context, q *gate89Request) (any, error) {
	var plan planner.Plan
	if err := q.decode("plan", &plan); err != nil {
		return nil, err
	}
	out, err := placement.Place(plan, g.live(), g.policy(), q.principal, 0)
	if err != nil {
		return nil, err
	}
	return map[string]any{"assignments": out}, nil
}

// ed25519PublicKey keeps the crypto import local to this file.
type ed25519PublicKey = ed25519.PublicKey

// appStoreEgressFetcher fetches a signed app-store index directly over HTTPS
// with identifying headers stripped (no cookies, no user-agent/node-id, no
// X-Forwarded-For, strict zero-IP-logging collector policy). An optional Tor
// or proxy fetcher can be plugged in via OptionalTor without being mandatory.
type appStoreEgressFetcher struct {
	Client      *http.Client
	OptionalTor appstore.Fetcher
	UseTor      bool
}

func newAppStoreEgressFetcher(client *http.Client) *appStoreEgressFetcher {
	if client == nil {
		client = &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 3 {
					return errors.New("appstore: too many redirects")
				}
				if req.URL.Scheme != "https" {
					return appstore.ErrBadURL
				}
				community.StripIdentifyingHeaders(req)
				return nil
			},
		}
	}
	return &appStoreEgressFetcher{Client: client}
}

func (f *appStoreEgressFetcher) Fetch(ctx context.Context, rawURL string) (appstore.FetchedIndex, error) {
	if f.UseTor {
		if f.OptionalTor == nil {
			return appstore.FetchedIndex{}, community.ErrNoTor
		}
		return f.OptionalTor.Fetch(ctx, rawURL)
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.User != nil || u.Hostname() == "" || u.Scheme != "https" {
		return appstore.FetchedIndex{}, appstore.ErrBadURL
	}
	if ctx == nil {
		ctx = context.Background()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return appstore.FetchedIndex{}, appstore.ErrBadURL
	}
	community.StripIdentifyingHeaders(req)
	c := f.Client
	if c == nil {
		c = newAppStoreEgressFetcher(nil).Client
	}
	resp, err := c.Do(req)
	if err != nil {
		return appstore.FetchedIndex{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return appstore.FetchedIndex{}, errors.New("appstore: index fetch refused")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return appstore.FetchedIndex{}, err
	}
	var env struct {
		Raw  json.RawMessage           `json:"raw"`
		Sigs []appstore.IndexSignature `json:"sigs"`
	}
	if json.Unmarshal(body, &env) == nil && len(env.Raw) > 0 {
		return appstore.FetchedIndex{Raw: env.Raw, Sigs: env.Sigs}, nil
	}
	return appstore.FetchedIndex{Raw: body}, nil
}
