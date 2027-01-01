package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/appstore"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/nodelink"
	"skeinworks/shim/internal/node/toolpolicy"
	"skeinworks/shim/internal/node/turn"
)

func TestPersist_PendingApprovalBatchesSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	aw, err := openApprovalWiring(dir)
	if err != nil {
		t.Fatalf("openApprovalWiring: %v", err)
	}
	st := g89State()
	aw.state = func() *fold.State { return st }
	aw.sess = &benchTestSess{}

	// Submit a safe ask that gets batched
	body, _ := json.Marshal(map[string]any{
		"session": "s-owner",
		"nonce":   "n-1",
		"sig":     "Z29vZA", // base64url("good")
		"task_id": "task-persist-1",
		"kind":    "tool_call",
		"tool":    "read_file",
		"scope":   "workspace",
		"point":   "send_message",
		"action":  "send_external",
		"summary": "send a note",
	})
	req := httptest.NewRequest(http.MethodPost, approvalPrefix+"/evaluate", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	aw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ask = %d: %s", rec.Code, rec.Body.String())
	}

	info, err := os.Stat(filepath.Join(dir, "pending_batches.json"))
	if err != nil {
		t.Fatalf("stat pending_batches.json: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("pending_batches.json perm = %o, want 0600", info.Mode().Perm())
	}

	// Reopen wiring and verify pending batch survived
	aw2, err := openApprovalWiring(dir)
	if err != nil {
		t.Fatalf("reopen openApprovalWiring: %v", err)
	}
	if len(aw2.board.Pending()) == 0 {
		t.Fatalf("expected pending approval asks to survive restart")
	}
}

func TestPersist_TurnLogSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "turnlog.json")
	c1 := openConvLog(path)
	seq, err := c1.AppendTurnRequest(turn.Request{
		Conversation:   "conv-1",
		Requester:      "owner-1",
		IdempotencyKey: "idem-1",
		LeaseToken:     1,
		SessionID:      "s-owner",
	})
	if err != nil || seq != 1 {
		t.Fatalf("AppendTurnRequest = (%d, %v)", seq, err)
	}
	if err := c1.AppendTurnConsumed("conv-1", "idem-1"); err != nil {
		t.Fatalf("AppendTurnConsumed: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("turnlog.json stat/perm: err=%v mode=%o", err, info.Mode().Perm())
	}

	c2 := openConvLog(path)
	entries, err := c2.TurnEntries("conv-1")
	if err != nil {
		t.Fatalf("TurnEntries after reopen: %v", err)
	}
	if len(entries) != 2 || c2.Head("conv-1") != 2 {
		t.Fatalf("expected 2 persisted turn entries and head=2, got len=%d head=%d", len(entries), c2.Head("conv-1"))
	}
}

func TestPersist_ToolProposalsAndGrantUseSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	propPath := filepath.Join(dir, "tool-proposals.json")
	grantPath := filepath.Join(dir, "tool-grant-use.json")

	pt1 := openProposalTable(defaultProposalCap, propPath)
	req := toolpolicy.Request{
		Tool:  "shell",
		Raw:   []string{"ls", "-la"},
		Root:  "/tmp/ws",
		Agent: "agent-1",
	}
	out := toolpolicy.Outcome{
		Verdict: toolpolicy.VerdictCard,
		Reasons: []string{"needs_approval"},
	}
	id := pt1.AddIn("s-owner", "task-1", "room-1", req, out, "list files", nil, []string{"ls", "-la"})
	if id == "" {
		t.Fatalf("expected non-empty proposal id")
	}

	pt2 := openProposalTable(defaultProposalCap, propPath)
	got, ok := pt2.Lookup(id)
	if !ok || got.ID != id {
		t.Fatalf("expected proposal %q to survive restart", id)
	}

	gu1 := openGrantUse(grantPath)
	gu1.bump("grant-abc")
	gu1.bump("grant-abc")

	gu2 := openGrantUse(grantPath)
	if snap := gu2.snapshot(); snap["grant-abc"] != 2 {
		t.Fatalf("expected grant use count 2 after restart, got %d", snap["grant-abc"])
	}
}

func TestPersist_UnredeemedOnboardingCodesSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	nodeID := keystore.NodeID(priv.Public().(ed25519.PublicKey))
	st := g89State()
	cfg := householdConfig{
		Dir:     dir,
		NodeID:  nodeID,
		NodeKey: priv,
		State:   func() *fold.State { return st },
		Sess:    &benchTestSess{},
	}

	hw1, err := openHouseholdWiring(cfg)
	if err != nil {
		t.Fatalf("openHouseholdWiring: %v", err)
	}
	// Mint via HTTP route so both localOffers and onboard_codes.json persist
	mintBody, _ := json.Marshal(map[string]any{
		"session":       "s-owner",
		"nonce":         "n-1",
		"sig":           "Z29vZA",
		"offer_id":      "offer-restart-1",
		"account":       "member-2",
		"devices":       1,
		"allowed_tiers": []string{"trusted"},
	})
	rec := httptest.NewRecorder()
	hw1.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, householdPrefix+"/onboard/mint", bytes.NewReader(mintBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("mint = %d: %s", rec.Code, rec.Body.String())
	}
	var mintResp struct {
		Codes []string `json:"codes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &mintResp); err != nil || len(mintResp.Codes) != 1 {
		t.Fatalf("decode mint: %v (%s)", err, rec.Body.String())
	}
	code := mintResp.Codes[0]

	// Plaintext code must NOT appear on disk
	rawFile, err := os.ReadFile(filepath.Join(dir, "onboard_codes.json"))
	if err != nil {
		t.Fatalf("read onboard_codes.json: %v", err)
	}
	if strings.Contains(string(rawFile), code) {
		t.Fatalf("plaintext onboarding code leaked into onboard_codes.json")
	}

	// Reopen householdWiring and redeem the code after restart
	hw2, err := openHouseholdWiring(cfg)
	if err != nil {
		t.Fatalf("reopen openHouseholdWiring: %v", err)
	}
	redeemBody, _ := json.Marshal(map[string]any{
		"session":  "s-owner",
		"nonce":    "n-2",
		"sig":      "Z29vZA",
		"code":     code,
		"peer_key": "peer-1",
		"account":  "member-2",
		"device":   "phone-1",
	})
	rec2 := httptest.NewRecorder()
	hw2.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, householdPrefix+"/onboard/redeem", bytes.NewReader(redeemBody)))
	if rec2.Code != http.StatusOK {
		t.Fatalf("redeem after restart = %d: %s", rec2.Code, rec2.Body.String())
	}
}

func TestPeerListen_FlagAndHandlerServe(t *testing.T) {
	// Verify flag parsing
	var stderr bytes.Buffer
	opts, err := parseServe([]string{"-state", "/tmp/s", "-socket", "/tmp/s.sock", "-signing-host", "127.0.0.1:8443", "-peer-listen", "127.0.0.1:0"}, &stderr)
	if err != nil {
		t.Fatalf("parseServe: %v", err)
	}
	if opts.peerListen != "127.0.0.1:0" {
		t.Fatalf("peerListen = %q, want 127.0.0.1:0", opts.peerListen)
	}

	// Verify startPeer serves PeerHandler and closes cleanly
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	nodeID := keystore.NodeID(priv.Public().(ed25519.PublicKey))
	st := g89State()
	st.Household = "hh-test-1"
	hw, err := openHouseholdWiring(householdConfig{
		NodeID:  nodeID,
		NodeKey: priv,
		State:   func() *fold.State { return st },
		Sess:    &benchTestSess{},
		Whois:   staticWhois{node: "peer-unknown"},
	})
	if err != nil {
		t.Fatalf("openHouseholdWiring: %v", err)
	}
	p := &nodeProc{household: hw}
	if err := p.startPeer("127.0.0.1:0"); err != nil {
		t.Fatalf("startPeer: %v", err)
	}
	defer p.Close()

	resp, err := http.Get("http://" + p.peerLn.Addr().String() + "/sync/v1/conv/heads")
	if err != nil {
		t.Fatalf("GET peer listener: %v", err)
	}
	_ = resp.Body.Close()
	// PeerHandler (nodelink) should answer with an HTTP status (401/403/405) for unauthenticated request
	if resp.StatusCode == 0 {
		t.Fatalf("expected valid HTTP response from PeerHandler")
	}
}

type staticWhois struct{ node string }

func (s staticWhois) Lookup(_ context.Context, _ string) (string, error) { return s.node, nil }

var _ nodelink.Whois = staticWhois{}

func TestAppStoreEgressFetcher_DirectHTTPSStrippedHeaders(t *testing.T) {
	var gotUA, gotCookie, gotXFF string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		gotCookie = r.Header.Get("Cookie")
		gotXFF = r.Header.Get("X-Forwarded-For")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"raw":  map[string]any{"version": 1, "serial": 1, "apps": []any{}},
			"sigs": []appstore.IndexSignature{},
		})
	}))
	defer srv.Close()

	f := newAppStoreEgressFetcher(srv.Client())
	// Plain HTTP is refused
	if _, err := f.Fetch(context.Background(), "http://198.51.100.20/index.json"); err == nil {
		t.Fatalf("expected plain http to be refused")
	}
	// Direct HTTPS succeeds with identifying headers stripped
	fetched, err := f.Fetch(context.Background(), srv.URL+"/index.json")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(fetched.Raw) == 0 {
		t.Fatalf("expected non-empty fetched index raw bytes")
	}
	if gotUA != "" || gotCookie != "" || gotXFF != "" {
		t.Fatalf("headers not stripped: ua=%q cookie=%q xff=%q", gotUA, gotCookie, gotXFF)
	}
}
