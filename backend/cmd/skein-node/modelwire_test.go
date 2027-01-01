package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/inventory"
	"skeinworks/shim/internal/node/modelbrowser"
	"skeinworks/shim/internal/node/modelsrc"
	"skeinworks/shim/internal/node/modelverify"
	"skeinworks/shim/internal/node/sorter"
)

type mwFakeSession struct {
	principals map[string]string
}

func (s *mwFakeSession) VerifyPoP(sid, _, _, _ string, _ []byte) error {
	if _, ok := s.principals[sid]; !ok {
		return errors.New("unknown session")
	}
	return nil
}

func (s *mwFakeSession) PendingPrincipal(sid string) (string, bool) {
	p, ok := s.principals[sid]
	return p, ok
}

type mwFakeFetcher struct {
	byURL map[string][]byte
	calls []string
}

func (f *mwFakeFetcher) Fetch(_ context.Context, rawURL string) ([]byte, error) {
	f.calls = append(f.calls, rawURL)
	if body, ok := f.byURL[rawURL]; ok {
		return body, nil
	}
	// Prefix match for query strings on HF search URLs.
	for k, v := range f.byURL {
		if strings.HasPrefix(rawURL, k) {
			return v, nil
		}
	}
	return nil, errors.New("fake fetch: not found")
}

type mwFakeTorrentEngine struct {
	lastMagnet string
	lastCaps   modelsrc.Caps
	outPath    string
}

func (e *mwFakeTorrentEngine) Fetch(_ context.Context, magnet string, caps modelsrc.Caps) (string, error) {
	e.lastMagnet = magnet
	e.lastCaps = caps
	return e.outPath, nil
}

type mwFakeLauncher struct {
	calls int
	argv  []string
	env   []string
	dir   string
}

func (l *mwFakeLauncher) Start(_ context.Context, argv, env []string, dir string) error {
	l.calls++
	l.argv = append([]string(nil), argv...)
	l.env = append([]string(nil), env...)
	l.dir = dir
	return nil
}

type mwFixture struct {
	mw       *modelWiring
	st       *fold.State
	dir      string
	direct   *mwFakeFetcher
	torrent  *mwFakeTorrentEngine
	launcher *mwFakeLauncher
	sess     *mwFakeSession
}

func readyProbeFS() fstest.MapFS {
	return fstest.MapFS{
		"proc/sys/kernel/unprivileged_userns_clone": {Data: []byte("1\n")},
		"sys/kernel/security/lsm":                   {Data: []byte("lockdown,capability,landlock,yama\n")},
	}
}

func blockedProbeFS() fstest.MapFS {
	return fstest.MapFS{
		"proc/sys/kernel/unprivileged_userns_clone": {Data: []byte("0\n")},
		"sys/kernel/security/lsm":                   {Data: []byte("capability,yama\n")},
	}
}

func newModelFixture(t *testing.T, readySandbox bool) *mwFixture {
	t.Helper()
	dir := t.TempDir()
	st := fold.NewState()
	st.Household = "hh-model-test"
	st.Owner = "owner-1"
	st.Principals = map[string]*fold.Principal{
		"owner-1": {ID: "owner-1", Rank: fold.RankOwner, AccountType: fold.AccountHuman},
		"adult-1": {ID: "adult-1", Rank: fold.RankAdult, AccountType: fold.AccountHuman},
		"agent-1": {ID: "agent-1", Rank: fold.RankCoOwner, AccountType: fold.AccountAgent},
	}
	st.Ranks = map[string]string{
		"owner-1": fold.RankOwner,
		"adult-1": fold.RankAdult,
		"agent-1": fold.RankCoOwner,
	}

	sess := &mwFakeSession{
		principals: map[string]string{
			"sid-owner": "owner-1",
			"sid-adult": "adult-1",
			"sid-agent": "agent-1",
		},
	}

	ggufSHA := strings.Repeat("a", 64)
	userListJSON := `{"models":[
		{
			"id": "demo-org/small-model",
			"card": "Small local model for testing",
			"licence": "apache-2.0",
			"files": [
				{
					"name": "small-q4.gguf",
					"size": 1073741824,
					"sha256": "` + ggufSHA + `",
					"url": "https://192.0.2.10/files/small-q4.gguf"
				}
			]
		},
		{
			"id": "demo-org/huge-model",
			"card": "Huge model for filtering tests",
			"licence": "mit",
			"files": [
				{
					"name": "huge-q8.gguf",
					"size": 107374182400,
					"sha256": "` + strings.Repeat("b", 64) + `",
					"url": "https://192.0.2.10/files/huge-q8.gguf"
				}
			]
		}
	]}`

	hfSearchJSON := `[{"id":"demo-org/hf-coder"}]`
	hfDetailsJSON := `{
		"id": "demo-org/hf-coder",
		"cardData": {"license": "apache-2.0"},
		"siblings": [
			{"rfilename": "coder-q4.gguf", "size": 2147483648, "lfs": {"sha256": "` + ggufSHA + `", "size": 2147483648}},
			{"rfilename": "coder-fp16.gguf", "size": 68719476736, "lfs": {"sha256": "` + strings.Repeat("c", 64) + `", "size": 68719476736}}
		]
	}`

	direct := &mwFakeFetcher{
		byURL: map[string][]byte{
			"https://192.0.2.10/models.json":                      []byte(userListJSON),
			"https://huggingface.co/api/models?search=":           []byte(hfSearchJSON),
			"https://huggingface.co/api/models/demo-org/hf-coder": []byte(hfDetailsJSON),
		},
	}
	torrent := &mwFakeTorrentEngine{outPath: filepath.Join(dir, "fetched.gguf")}
	launcher := &mwFakeLauncher{}

	pfs := readyProbeFS()
	lookPath := func(name string) (string, error) {
		if name == "bwrap" {
			return "/usr/bin/bwrap", nil
		}
		return "", errors.New("not found")
	}
	if !readySandbox {
		pfs = blockedProbeFS()
		lookPath = func(string) (string, error) { return "", errors.New("not found") }
	}

	mw, err := openModelWiring(modelConfig{
		Dir:           dir,
		State:         func() *fold.State { return st },
		Sess:          sess,
		DirectFetcher: direct,
		TorrentEngine: torrent,
		RunnerLaunch:  launcher,
		ProbeFS:       pfs,
		LookPath:      lookPath,
	})
	if err != nil {
		t.Fatalf("openModelWiring: %v", err)
	}
	return &mwFixture{
		mw:       mw,
		st:       st,
		dir:      dir,
		direct:   direct,
		torrent:  torrent,
		launcher: launcher,
		sess:     sess,
	}
}

func (fx *mwFixture) do(method, path, sid string, body any) *httptest.ResponseRecorder {
	var rbody *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			panic(err)
		}
		rbody = bytes.NewReader(raw)
	} else {
		rbody = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rbody)
	if sid != "" {
		req.Header.Set(benchSessionHeader, sid)
		req.Header.Set(benchNonceHeader, "nonce-1")
		req.Header.Set(benchSigHeader, base64.RawURLEncoding.EncodeToString([]byte("sig")))
	}
	rec := httptest.NewRecorder()
	fx.mw.ServeHTTP(rec, req)
	return rec
}

func decodeJSON(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON (%d): %v body=%s", rec.Code, err, rec.Body.String())
	}
	return out
}

func writeFakeGGUF(t *testing.T, path string, payload []byte) string {
	t.Helper()
	data := append([]byte{'G', 'G', 'U', 'F', 3, 0, 0, 0}, payload...)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write gguf: %v", err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func writeFakePickle(t *testing.T, path string) string {
	t.Helper()
	// Pickle protocol 2 header () + stop opcode (.).
	data := []byte{0x80, 0x02, 0x7d, 0x71, 0x00, 0x2e}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write pickle: %v", err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ---------------------------------------------------------------------------
// 1. Auth & Role Enforcement
// ---------------------------------------------------------------------------

func TestModelWire_AuthAndRoleEnforcement(t *testing.T) {
	fx := newModelFixture(t, true)

	// Unauthenticated GET and POST -> 401
	if rec := fx.do(http.MethodGet, "/v1/models/status", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET status: got %d want 401", rec.Code)
	}
	if rec := fx.do(http.MethodPost, "/v1/models/sources/add", "", map[string]any{"id": "x"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth POST sources/add: got %d want 401", rec.Code)
	}

	// Regular adult member can read status, but cannot invoke privileged mutations -> 403
	if rec := fx.do(http.MethodGet, "/v1/models/status", "sid-adult", nil); rec.Code != http.StatusOK {
		t.Fatalf("adult GET status: got %d want 200 (%s)", rec.Code, rec.Body.String())
	}
	adminRoutes := []string{
		"/v1/models/sources/add",
		"/v1/models/sources/remove",
		"/v1/models/policy/fetch",
		"/v1/models/policy/torrent",
		"/v1/models/machines",
		"/v1/models/verify",
		"/v1/sorter/config",
		"/v1/runner/config",
		"/v1/runner/run",
	}
	for _, route := range adminRoutes {
		if rec := fx.do(http.MethodPost, route, "sid-adult", map[string]any{}); rec.Code != http.StatusForbidden {
			t.Fatalf("adult POST %s: got %d want 403", route, rec.Code)
		}
		// Non-human agent with co-owner rank is also refused admin mutations -> 403
		if rec := fx.do(http.MethodPost, route, "sid-agent", map[string]any{}); rec.Code != http.StatusForbidden {
			t.Fatalf("agent POST %s: got %d want 403", route, rec.Code)
		}
	}
}

// ---------------------------------------------------------------------------
// 2. Model Sources, Policy, Browser & Persistence
// ---------------------------------------------------------------------------

func TestModelWire_SourcesBrowserAndPersistence(t *testing.T) {
	fx := newModelFixture(t, true)

	// Default fetch policy is Tor; without a Tor fetcher, HF search fails closed (503).
	statusRec := fx.do(http.MethodGet, "/v1/models/status", "sid-owner", nil)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("status: %d", statusRec.Code)
	}
	stBody := decodeJSON(t, statusRec)
	if stBody["notice"] != modelbrowser.Notice() {
		t.Fatalf("unexpected notice: %v", stBody["notice"])
	}
	if stBody["fetch_route"] != modelsrc.RouteTor {
		t.Fatalf("expected default tor route, got %v", stBody["fetch_route"])
	}
	if rec := fx.do(http.MethodGet, "/v1/models/browse/search?source=huggingface&q=coder", "sid-owner", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 without tor fetcher, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Unsigned direct fetch change is refused.
	if rec := fx.do(http.MethodPost, "/v1/models/policy/fetch", "sid-owner", map[string]any{
		"route":  "direct",
		"signed": false,
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("unsigned direct policy: got %d want 400", rec.Code)
	}

	// Signed direct fetch succeeds.
	if rec := fx.do(http.MethodPost, "/v1/models/policy/fetch", "sid-owner", map[string]any{
		"route":  "direct",
		"signed": true,
	}); rec.Code != http.StatusOK {
		t.Fatalf("signed direct policy: got %d (%s)", rec.Code, rec.Body.String())
	}

	// Register a household machine (8 GiB VRAM, 16 GiB RAM) for fit hints.
	rec := fx.do(http.MethodPost, "/v1/models/machines", "sid-owner", map[string]any{
		"machines": []inventory.Record{
			{
				V:         1,
				Node:      "node-gpu-1",
				Label:     "model-host-1",
				GPUClass:  "gpu-8g",
				VRAMBytes: 8 << 30,
				RAMBytes:  16 << 30,
				CPUCores:  8,
				OSClass:   "linux",
				Runtime:   "llama.cpp",
			},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("set machines: %d %s", rec.Code, rec.Body.String())
	}

	// Browse Hugging Face search + details (with fit hints) + unapproved download request.
	rec = fx.do(http.MethodGet, "/v1/models/browse/search?source=huggingface&q=coder", "sid-adult", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("hf search: %d %s", rec.Code, rec.Body.String())
	}
	searchBody := decodeJSON(t, rec)
	results := searchBody["results"].([]any)
	if len(results) != 1 {
		t.Fatalf("expected 1 hf result, got %d", len(results))
	}

	rec = fx.do(http.MethodGet, "/v1/models/browse/details?source=huggingface&model=demo-org/hf-coder", "sid-adult", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("hf details: %d %s", rec.Code, rec.Body.String())
	}
	detBody := decodeJSON(t, rec)
	fitFiles := detBody["fitting_files"].([]any)
	if len(fitFiles) != 1 {
		t.Fatalf("expected 1 fitting file (2 GiB fits 8 GiB VRAM, 64 GiB does not), got %d", len(fitFiles))
	}

	rec = fx.do(http.MethodPost, "/v1/models/browse/request", "sid-adult", map[string]any{
		"source": "huggingface",
		"model":  "demo-org/hf-coder",
		"file":   "coder-q4.gguf",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("browse request: %d %s", rec.Code, rec.Body.String())
	}
	reqBody := decodeJSON(t, rec)
	if reqBody["approved"] != false || reqBody["hash"] == "" {
		t.Fatalf("expected unapproved request with hash, got %v", reqBody)
	}

	// Add user source: refuse unsigned or bundled ID collision, accept signed HTTPS list.
	if rec := fx.do(http.MethodPost, "/v1/models/sources/add", "sid-owner", map[string]any{
		"id":       "community-1",
		"name":     "Community List",
		"list_url": "https://192.0.2.10/models.json",
		"signed":   false,
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("unsigned source add: got %d want 400", rec.Code)
	}
	if rec := fx.do(http.MethodPost, "/v1/models/sources/add", "sid-owner", map[string]any{
		"id":       "huggingface",
		"name":     "Collision",
		"list_url": "https://192.0.2.10/models.json",
		"signed":   true,
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("bundled id collision: got %d want 400", rec.Code)
	}
	if rec := fx.do(http.MethodPost, "/v1/models/sources/add", "sid-owner", map[string]any{
		"id":       "community-1",
		"name":     "Community List",
		"list_url": "https://192.0.2.10/models.json",
		"signed":   true,
	}); rec.Code != http.StatusOK {
		t.Fatalf("signed source add: got %d %s", rec.Code, rec.Body.String())
	}

	// Search user source with max_bytes filter (excludes 100 GiB model, keeps 1 GiB model).
	rec = fx.do(http.MethodGet, "/v1/models/browse/search?source=community-1&max_bytes=5000000000", "sid-adult", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("user source search: %d %s", rec.Code, rec.Body.String())
	}
	uRes := decodeJSON(t, rec)["results"].([]any)
	if len(uRes) != 1 {
		t.Fatalf("expected 1 filtered user-source result, got %d", len(uRes))
	}

	// Enable torrent policy with signed acknowledgement and invoke torrent/start.
	infoHash := strings.Repeat("1", 40)
	magnet := "magnet:?xt=urn:btih:" + infoHash + "&dn=test"
	if rec := fx.do(http.MethodPost, "/v1/models/policy/torrent", "sid-owner", map[string]any{
		"settings": modelsrc.TorrentSettings{
			Enabled:              true,
			ExposureAcknowledged: true,
			DownCapBytes:         10 << 20,
		},
		"signed": true,
	}); rec.Code != http.StatusOK {
		t.Fatalf("enable torrent: %d %s", rec.Code, rec.Body.String())
	}
	if rec := fx.do(http.MethodPost, "/v1/models/torrent/start", "sid-owner", map[string]any{
		"magnet":             magnet,
		"approval_info_hash": infoHash,
		"approval_sig_hex":   hex.EncodeToString([]byte("passkey-sig")),
	}); rec.Code != http.StatusOK {
		t.Fatalf("torrent start: %d %s", rec.Code, rec.Body.String())
	}
	if fx.torrent.lastMagnet != magnet {
		t.Fatalf("torrent engine did not receive magnet")
	}

	// Persistence check: reopen from same stateDir and confirm policy + user source + machines survived.
	reopened, err := openModelWiring(modelConfig{
		Dir:           fx.dir,
		State:         func() *fold.State { return fx.st },
		Sess:          fx.sess,
		DirectFetcher: fx.direct,
	})
	if err != nil {
		t.Fatalf("reopen modelWiring: %v", err)
	}
	fx2 := &mwFixture{mw: reopened}
	rec = fx2.do(http.MethodGet, "/v1/models/sources", "sid-adult", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("reopened sources: %d", rec.Code)
	}
	reBody := decodeJSON(t, rec)
	if reBody["fetch_route"] != modelsrc.RouteDirect {
		t.Fatalf("expected persisted direct route, got %v", reBody["fetch_route"])
	}
	if len(reBody["user_sources"].([]any)) != 1 {
		t.Fatalf("expected 1 persisted user source, got %v", reBody["user_sources"])
	}

	// Remove user source and confirm browser returns 404 for it.
	if rec := fx.do(http.MethodPost, "/v1/models/sources/remove", "sid-owner", map[string]any{
		"id":     "community-1",
		"signed": true,
	}); rec.Code != http.StatusOK {
		t.Fatalf("remove user source: %d %s", rec.Code, rec.Body.String())
	}
	if rec := fx.do(http.MethodGet, "/v1/models/browse/search?source=community-1", "sid-adult", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("removed source search: got %d want 404", rec.Code)
	}
}

// ---------------------------------------------------------------------------
// 3. Model Verification (modelverify)
// ---------------------------------------------------------------------------

func TestModelWire_VerifyAndQuarantine(t *testing.T) {
	fx := newModelFixture(t, true)
	workDir := t.TempDir()

	// Valid GGUF artifact passes /v1/models/verify.
	goodPath := filepath.Join(workDir, "good.gguf")
	goodSHA := writeFakeGGUF(t, goodPath, []byte("weights-payload-ok"))
	rec := fx.do(http.MethodPost, "/v1/models/verify", "sid-owner", map[string]any{
		"path":            goodPath,
		"expected_sha256": goodSHA,
		"licence":         "apache-2.0",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("verify valid gguf: got %d %s", rec.Code, rec.Body.String())
	}
	vBody := decodeJSON(t, rec)
	if vBody["loadable"] != true {
		t.Fatalf("expected loadable=true, got %v", vBody)
	}

	// Tampered / mismatched hash is rejected and marked quarantine.
	badSHA := strings.Repeat("f", 64)
	rec = fx.do(http.MethodPost, "/v1/models/verify", "sid-owner", map[string]any{
		"path":            goodPath,
		"expected_sha256": badSHA,
	})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("verify hash mismatch: got %d want 422", rec.Code)
	}
	if decodeJSON(t, rec)["loadable"] != false {
		t.Fatalf("expected loadable=false on hash mismatch")
	}

	// Pickle file refused without user-signed Ed25519 approval, accepted with valid approval.
	picklePath := filepath.Join(workDir, "unsafe.pkl")
	pickleSHA := writeFakePickle(t, picklePath)
	rec = fx.do(http.MethodPost, "/v1/models/verify", "sid-owner", map[string]any{
		"path":            picklePath,
		"expected_sha256": pickleSHA,
	})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unapproved pickle: got %d want 422", rec.Code)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	appr, err := modelverify.SignApproval(priv, pickleSHA)
	if err != nil {
		t.Fatal(err)
	}
	rec = fx.do(http.MethodPost, "/v1/models/verify", "sid-owner", map[string]any{
		"path":            picklePath,
		"expected_sha256": pickleSHA,
		"approval": map[string]any{
			"file_sha256":     appr.FileSHA256,
			"approved_unsafe": appr.ApprovedUnsafe,
			"signer_hex":      hex.EncodeToString(pub),
			"signature_hex":   hex.EncodeToString(appr.Signature),
		},
	})
	if rec.Code != http.StatusOK || decodeJSON(t, rec)["loadable"] != true {
		t.Fatalf("approved pickle: got %d %s", rec.Code, rec.Body.String())
	}

	// Post-download verification: valid file records sidecar, tampered file is quarantined.
	dlGood := filepath.Join(workDir, "dl-good.gguf")
	dlGoodSHA := writeFakeGGUF(t, dlGood, []byte("clean-download"))
	rec = fx.do(http.MethodPost, "/v1/models/verify/postdl", "sid-owner", map[string]any{
		"path":            dlGood,
		"expected_sha256": dlGoodSHA,
		"licence":         "mit",
	})
	if rec.Code != http.StatusOK || decodeJSON(t, rec)["outcome"] != string(modelverify.OutcomeVerified) {
		t.Fatalf("postdl good: got %d %s", rec.Code, rec.Body.String())
	}
	// Plan without hash records local .modelverify sidecar (OutcomeUnverified) and passes format scan.
	dlUnv := filepath.Join(workDir, "dl-unverified.gguf")
	dlUnvSHA := writeFakeGGUF(t, dlUnv, []byte("unverified-plan-download"))
	rec = fx.do(http.MethodPost, "/v1/models/verify/postdl", "sid-owner", map[string]any{
		"path":    dlUnv,
		"licence": "mit",
	})
	if rec.Code != http.StatusOK || decodeJSON(t, rec)["outcome"] != string(modelverify.OutcomeUnverified) {
		t.Fatalf("postdl unverified: got %d %s", rec.Code, rec.Body.String())
	}
	rec = fx.do(http.MethodGet, "/v1/models/verify/record?path="+dlUnv, "sid-adult", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify record: %d %s", rec.Code, rec.Body.String())
	}
	recBody := decodeJSON(t, rec)
	if recBody["recorded"] != true || recBody["matches"] != true || recBody["sha256"] != dlUnvSHA {
		t.Fatalf("unexpected verify record: %v", recBody)
	}

	dlBad := filepath.Join(workDir, "dl-tampered.gguf")
	_ = writeFakeGGUF(t, dlBad, []byte("tampered-download"))
	rec = fx.do(http.MethodPost, "/v1/models/verify/postdl", "sid-owner", map[string]any{
		"path":            dlBad,
		"expected_sha256": strings.Repeat("e", 64),
	})
	if rec.Code != http.StatusUnprocessableEntity || decodeJSON(t, rec)["outcome"] != string(modelverify.OutcomeQuarantined) {
		t.Fatalf("postdl tampered: got %d %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(dlBad); !os.IsNotExist(err) {
		t.Fatalf("expected tampered file to be moved out of original path")
	}
	qEntries, err := os.ReadDir(fx.mw.quarantineDir)
	if err != nil || len(qEntries) != 1 {
		t.Fatalf("expected 1 quarantined file, got %d (err=%v)", len(qEntries), err)
	}
}

// ---------------------------------------------------------------------------
// 4. Job Sorter (sorter)
// ---------------------------------------------------------------------------

func TestModelWire_SorterSortRefineAndConfig(t *testing.T) {
	fx := newModelFixture(t, true)

	// Valid model output -> SourceModel.
	rec := fx.do(http.MethodPost, "/v1/sorter/sort", "sid-adult", map[string]any{
		"model_output": `["coding", "planning"]`,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("sorter sort: %d %s", rec.Code, rec.Body.String())
	}
	res := decodeJSON(t, rec)["result"].(map[string]any)
	if res["Source"] != sorter.SourceModel {
		t.Fatalf("expected model source, got %v", res)
	}

	// Malformed model output -> fallback "chat".
	rec = fx.do(http.MethodPost, "/v1/sorter/sort", "sid-adult", map[string]any{
		"model_output": "not valid json",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("sorter fallback: %d %s", rec.Code, rec.Body.String())
	}
	res = decodeJSON(t, rec)["result"].(map[string]any)
	if res["Source"] != sorter.SourceFallback {
		t.Fatalf("expected fallback source, got %v", res)
	}

	// Person override -> SourcePerson; unknown override -> 400.
	rec = fx.do(http.MethodPost, "/v1/sorter/sort", "sid-adult", map[string]any{
		"model_output": `["chat"]`,
		"override":     []string{"research"},
	})
	if rec.Code != http.StatusOK || decodeJSON(t, rec)["result"].(map[string]any)["Source"] != sorter.SourcePerson {
		t.Fatalf("sorter override: %d %s", rec.Code, rec.Body.String())
	}
	if rec := fx.do(http.MethodPost, "/v1/sorter/sort", "sid-adult", map[string]any{
		"override": []string{"nonexistent-category"},
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid override: got %d want 400", rec.Code)
	}

	// Subtype refine + persisted counts.
	for i := 1; i <= 3; i++ {
		rec = fx.do(http.MethodPost, "/v1/sorter/refine", "sid-adult", map[string]any{
			"category":     "coding",
			"model_output": `"bugfix"`,
			"record_count": true,
			"min_count":    3,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("refine #%d: %d %s", i, rec.Code, rec.Body.String())
		}
		body := decodeJSON(t, rec)
		wantUse := i >= 3
		if body["use_subtype"] != wantUse {
			t.Fatalf("refine #%d: use_subtype=%v want %v", i, body["use_subtype"], wantUse)
		}
	}

	// Admin updates categories.
	rec = fx.do(http.MethodPost, "/v1/sorter/config", "sid-owner", map[string]any{
		"categories": sorter.CategoryList{
			Version:    "v2",
			Categories: []string{"chat", "ops", "coding"},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("sorter config set: %d %s", rec.Code, rec.Body.String())
	}
	rec = fx.do(http.MethodGet, "/v1/sorter/config", "sid-adult", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("sorter config get: %d", rec.Code)
	}
	cfgBody := decodeJSON(t, rec)
	if cfgBody["categories"].(map[string]any)["Version"] != "v2" {
		t.Fatalf("expected updated sorter v2, got %v", cfgBody)
	}
}

// ---------------------------------------------------------------------------
// 5. Sandboxed Tool Runner (runner)
// ---------------------------------------------------------------------------

func TestModelWire_RunnerValidationSandboxAndRefusals(t *testing.T) {
	fx := newModelFixture(t, true)
	workspace := filepath.Join(fx.dir, "workspace")
	if err := os.WriteFile(filepath.Join(workspace, "input.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(t.TempDir(), "out")

	// Probe reports ready.
	rec := fx.do(http.MethodGet, "/v1/runner/probe", "sid-adult", nil)
	if rec.Code != http.StatusOK || decodeJSON(t, rec)["blocked"] != false {
		t.Fatalf("probe ready: %d %s", rec.Code, rec.Body.String())
	}

	// Configure runner allowlist.
	rec = fx.do(http.MethodPost, "/v1/runner/config", "sid-owner", map[string]any{
		"workspace_root": workspace,
		"allow_env":      []string{"SAFE_FLAG"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("runner config set: %d %s", rec.Code, rec.Body.String())
	}

	// Sandbox preview builds bwrap argv and strips denied env.
	rec = fx.do(http.MethodPost, "/v1/runner/sandbox/preview", "sid-owner", map[string]any{
		"argv":     []string{"/usr/bin/echo", "ok"},
		"home_dir": t.TempDir(),
		"env": map[string]string{
			"SAFE_FLAG":  "yes",
			"LD_PRELOAD": "/tmp/evil.so",
			"PATH":       "/tmp/evil",
			"GIT_DIR":    "/tmp/git",
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("sandbox preview: %d %s", rec.Code, rec.Body.String())
	}
	previewRaw := rec.Body.String()
	if !strings.Contains(previewRaw, "--unshare-all") || !strings.Contains(previewRaw, "SAFE_FLAG") {
		t.Fatalf("preview missing expected sandbox flags/env: %s", previewRaw)
	}
	if strings.Contains(previewRaw, "LD_PRELOAD") || strings.Contains(previewRaw, "GIT_DIR") {
		t.Fatalf("preview leaked denied env: %s", previewRaw)
	}

	// Safe run succeeds and strips denied env before reaching launcher.
	rec = fx.do(http.MethodPost, "/v1/runner/run", "sid-owner", map[string]any{
		"id":      "job-1",
		"token":   7,
		"argv":    []string{"/usr/bin/true"},
		"path":    "input.txt",
		"outputs": []string{outDir},
		"env": map[string]string{
			"SAFE_FLAG":  "1",
			"LD_PRELOAD": "/evil.so",
			"PYTHONPATH": "/evil",
			"GIT_SSH":    "/evil",
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("safe runner run: %d %s", rec.Code, rec.Body.String())
	}
	if fx.launcher.calls != 1 {
		t.Fatalf("expected 1 launcher call, got %d", fx.launcher.calls)
	}
	if !slices.Contains(fx.launcher.env, "SAFE_FLAG=1") {
		t.Fatalf("allowlisted env missing: %v", fx.launcher.env)
	}
	for _, kv := range fx.launcher.env {
		if strings.HasPrefix(kv, "LD_PRELOAD=") || strings.HasPrefix(kv, "PYTHONPATH=") || strings.HasPrefix(kv, "GIT_") || strings.HasPrefix(kv, "PATH=") {
			t.Fatalf("denied env leaked into launcher: %s", kv)
		}
	}

	// Sandboxed run wraps argv with /usr/bin/bwrap.
	rec = fx.do(http.MethodPost, "/v1/runner/run", "sid-owner", map[string]any{
		"id":      "job-sandbox",
		"token":   8,
		"argv":    []string{"/usr/bin/true"},
		"sandbox": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("sandboxed runner run: %d %s", rec.Code, rec.Body.String())
	}
	if len(fx.launcher.argv) == 0 || fx.launcher.argv[0] != "/usr/bin/bwrap" {
		t.Fatalf("expected bwrap wrapper argv, got %v", fx.launcher.argv)
	}
	prevCalls := fx.launcher.calls

	// Refusal 1: stale fencing token -> 409 Conflict.
	expTok := uint64(99)
	if rec := fx.do(http.MethodPost, "/v1/runner/run", "sid-owner", map[string]any{
		"id":             "job-stale",
		"token":          10,
		"expected_token": expTok,
		"argv":           []string{"/usr/bin/true"},
	}); rec.Code != http.StatusConflict {
		t.Fatalf("stale token: got %d want 409", rec.Code)
	}

	// Refusal 2: empty argv -> 400.
	if rec := fx.do(http.MethodPost, "/v1/runner/run", "sid-owner", map[string]any{
		"id":    "job-empty",
		"token": 11,
		"argv":  []string{},
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty argv: got %d want 400", rec.Code)
	}

	// Refusal 3: path escape -> 400.
	if rec := fx.do(http.MethodPost, "/v1/runner/run", "sid-owner", map[string]any{
		"id":    "job-escape",
		"token": 12,
		"argv":  []string{"/usr/bin/true"},
		"path":  "../outside.txt",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("path escape: got %d want 400", rec.Code)
	}

	// Refusal 4: output directory inside workspace root -> 400.
	if rec := fx.do(http.MethodPost, "/v1/runner/run", "sid-owner", map[string]any{
		"id":      "job-out-inside",
		"token":   13,
		"argv":    []string{"/usr/bin/true"},
		"outputs": []string{filepath.Join(workspace, "subout")},
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("output inside root: got %d want 400", rec.Code)
	}

	// Refusal 5: compiled Python bytecode under workspace root -> 400.
	if err := os.WriteFile(filepath.Join(workspace, "evil.pyc"), []byte("bytecode"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rec := fx.do(http.MethodPost, "/v1/runner/run", "sid-owner", map[string]any{
		"id":    "job-pyc",
		"token": 14,
		"argv":  []string{"/usr/bin/true"},
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("pyc bytecode: got %d want 400", rec.Code)
	}

	if fx.launcher.calls != prevCalls {
		t.Fatalf("launcher should never have been called on refused runs (got %d calls, want %d)", fx.launcher.calls, prevCalls)
	}

	// Refusal 6: sandboxed run on blocked host -> 412 Precondition Failed.
	fxBlocked := newModelFixture(t, false)
	if rec := fxBlocked.do(http.MethodPost, "/v1/runner/run", "sid-owner", map[string]any{
		"id":      "job-blocked",
		"token":   1,
		"argv":    []string{"/usr/bin/true"},
		"sandbox": true,
	}); rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("blocked sandbox: got %d want 412 (%s)", rec.Code, rec.Body.String())
	}
	if fxBlocked.launcher.calls != 0 {
		t.Fatalf("blocked sandbox must not invoke launcher")
	}
}
