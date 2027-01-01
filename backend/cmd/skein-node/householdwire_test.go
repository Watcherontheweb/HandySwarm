package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/convsync"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/fresh"
	"skeinworks/shim/internal/node/guardian"
	"skeinworks/shim/internal/node/nodelink"
	"skeinworks/shim/internal/node/onboard"
)

type hhTestWhois struct {
	byAddr map[string]string
	def    string
}

func (w hhTestWhois) Lookup(_ context.Context, remoteAddr string) (string, error) {
	if id, ok := w.byAddr[remoteAddr]; ok {
		return id, nil
	}
	if w.def != "" {
		return w.def, nil
	}
	return "", errors.New("unknown peer")
}

type hhTestFetcher struct {
	entries map[string]entry.Entry
}

func (f hhTestFetcher) Fetch(hash string) (entry.Entry, error) {
	if e, ok := f.entries[hash]; ok {
		return e, nil
	}
	return entry.Entry{}, errors.New("not found")
}

type hhFixture struct {
	hw          *householdWiring
	st          *fold.State
	dir         string
	nowMs       int64
	ownerNodeID string
	ownerPub    ed25519.PublicKey
	ownerPriv   ed25519.PrivateKey
	peerNodeID  string
	peerPub     ed25519.PublicKey
	peerPriv    ed25519.PrivateKey
	outNodeID   string
	outPub      ed25519.PublicKey
	outPriv     ed25519.PrivateKey
	fetcher     hhTestFetcher
}

func newHouseholdFixture(t *testing.T) *hhFixture {
	t.Helper()
	ownerPub, ownerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerPub, peerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	outPub, outPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ownerNodeID := "node-owner-1"
	peerNodeID := "node-minor-1"
	outNodeID := "node-outsider-1"

	fold.RegisterNodeKey(ownerNodeID, ownerPub)
	fold.RegisterNodeKey(peerNodeID, peerPub)
	fold.RegisterNodeKey(outNodeID, outPub)

	st := fold.NewState()
	st.Household = "hh-test-01"
	st.Mode = fold.ModeMulti + "/" + fold.TemplateHousehold
	st.Owner = "owner-1"
	st.Quorum = []string{ownerNodeID, peerNodeID, outNodeID}
	st.Principals = map[string]*fold.Principal{
		"owner-1":    {ID: "owner-1", Rank: fold.RankOwner, AccountType: fold.AccountHuman},
		"adult-1":    {ID: "adult-1", Rank: fold.RankAdult, AccountType: fold.AccountHuman},
		"p-minor":    {ID: "p-minor", Rank: fold.RankMinor, AccountType: fold.AccountHuman},
		"p-outsider": {ID: "p-outsider", Rank: fold.RankAdult, AccountType: fold.AccountHuman},
	}
	st.Ranks = map[string]string{
		"owner-1":    fold.RankOwner,
		"adult-1":    fold.RankAdult,
		"p-minor":    fold.RankMinor,
		"p-outsider": fold.RankAdult,
	}
	st.GuardianLinks = map[string][]string{
		"p-minor": {"owner-1"},
	}
	st.Nodes = map[string]*fold.Node{
		ownerNodeID: {Key: hex.EncodeToString(ownerPub), Tier: fold.TierTrusted, EnrolledBy: "owner-1"},
		peerNodeID:  {Key: hex.EncodeToString(peerPub), Tier: "standard", EnrolledBy: "p-minor"},
		outNodeID:   {Key: hex.EncodeToString(outPub), Tier: fold.TierTrusted, EnrolledBy: "p-outsider"},
		"node-ret":  {Key: hex.EncodeToString(outPub), Tier: fold.TierTrusted, EnrolledBy: "owner-1", Status: fold.NodeRetired},
	}
	st.Devices = map[string]*fold.Device{
		"dev-owner":    {ID: "dev-owner", Principal: "owner-1", Tier: fold.TierTrusted, Node: ownerNodeID, TailnetID: "ts-owner-1", Status: "active"},
		"dev-minor":    {ID: "dev-minor", Principal: "p-minor", Tier: "standard", Node: peerNodeID, TailnetID: "ts-minor-1", Status: "active"},
		"dev-outsider": {ID: "dev-outsider", Principal: "p-outsider", Tier: fold.TierTrusted, Node: outNodeID, TailnetID: "ts-out-1", Status: "active"},
	}

	dir := t.TempDir()
	fx := &hhFixture{
		st:          st,
		dir:         dir,
		nowMs:       1_760_000_000_000,
		ownerNodeID: ownerNodeID,
		ownerPub:    ownerPub,
		ownerPriv:   ownerPriv,
		peerNodeID:  peerNodeID,
		peerPub:     peerPub,
		peerPriv:    peerPriv,
		outNodeID:   outNodeID,
		outPub:      outPub,
		outPriv:     outPriv,
		fetcher: hhTestFetcher{
			entries: map[string]entry.Entry{
				"head-1": {Kind: "test.head"},
				"head-2": {Kind: "test.head"},
			},
		},
	}

	hw, err := openHouseholdWiring(householdConfig{
		Dir:     dir,
		NodeID:  ownerNodeID,
		NodeKey: ownerPriv,
		State:   func() *fold.State { return fx.st },
		Sess:    &benchTestSess{},
		Clock:   func() int64 { return fx.nowMs },
		Whois:   hhTestWhois{def: "ts-minor-1"},
		Fetcher: fx.fetcher,
	})
	if err != nil {
		t.Fatalf("openHouseholdWiring: %v", err)
	}
	fx.hw = hw
	return fx
}

func hhGET(t *testing.T, hw *householdWiring, path, sid, sig string, extraHeaders map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if sid != "" {
		req.Header.Set(benchSessionHeader, sid)
		req.Header.Set(benchNonceHeader, "n-hh-1")
		req.Header.Set(benchSigHeader, base64.RawURLEncoding.EncodeToString([]byte(sig)))
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	hw.ServeHTTP(rec, req)
	return rec
}

func hhPOST(t *testing.T, hw *householdWiring, path, sid, sig string, fields map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	body := map[string]any{}
	if sid != "" {
		body["session"] = sid
		body["nonce"] = "n-hh-1"
		body["sig"] = base64.RawURLEncoding.EncodeToString([]byte(sig))
	}
	for k, v := range fields {
		body[k] = v
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	hw.ServeHTTP(rec, req)
	return rec
}

func genX25519Hex(t *testing.T) string {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(priv.PublicKey().Bytes())
}

func TestHouseholdAuthAndRoleChecks(t *testing.T) {
	fx := newHouseholdFixture(t)

	readPaths := []string{
		"/v1/household/status",
		"/v1/household/onboard/status",
		"/v1/household/guardian/conversations",
		"/v1/household/nodelink/pins",
		"/v1/household/convsync/entitled?conversation=c1",
	}
	for _, p := range readPaths {
		if rec := hhGET(t, fx.hw, p, "", "", nil); rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s unauth: got %d, want 401", p, rec.Code)
		}
		if rec := hhGET(t, fx.hw, p, "s-owner", "bad", nil); rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s bad PoP: got %d, want 401", p, rec.Code)
		}
		if rec := hhGET(t, fx.hw, p, "s-adult", "good", nil); rec.Code != http.StatusOK {
			t.Fatalf("GET %s as adult: got %d %s, want 200", p, rec.Code, rec.Body.String())
		}
	}

	adminPaths := []string{
		"/v1/household/onboard/mint",
		"/v1/household/guardian/keys",
		"/v1/household/guardian/admit",
		"/v1/household/convsync/conversations",
		"/v1/household/nodelink/peers",
	}
	for _, p := range adminPaths {
		if rec := hhPOST(t, fx.hw, p, "", "", map[string]any{}); rec.Code != http.StatusUnauthorized {
			t.Fatalf("POST %s unauth: got %d, want 401", p, rec.Code)
		}
		if rec := hhPOST(t, fx.hw, p, "s-adult", "good", map[string]any{}); rec.Code != http.StatusForbidden {
			t.Fatalf("POST %s as non-admin adult: got %d %s, want 403", p, rec.Code, rec.Body.String())
		}
	}
}

func TestHouseholdOnboardMintRedeemAndRejections(t *testing.T) {
	fx := newHouseholdFixture(t)

	// Mint 2 one-time 256-bit codes for p-adult with a 1-hour expiry.
	rec := hhPOST(t, fx.hw, "/v1/household/onboard/mint", "s-owner", "good", map[string]any{
		"offer_id":      "offer-1",
		"devices":       2,
		"account":       "adult-1",
		"allowed_tiers": []string{"standard"},
		"expires_at_ms": fx.nowMs + 3_600_000,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("mint: got %d %s", rec.Code, rec.Body.String())
	}
	m := benchDecode(t, rec)
	codes := m["codes"].([]any)
	payloads := m["payloads"].([]any)
	hashes := m["hashes"].([]any)
	if len(codes) != 2 || len(hashes) != 2 {
		t.Fatalf("expected 2 codes/hashes, got %d/%d", len(codes), len(hashes))
	}
	code0 := codes[0].(string)
	code1 := codes[1].(string)
	if len(code0) != onboard.CodeLen {
		t.Fatalf("code length: got %d, want %d", len(code0), onboard.CodeLen)
	}
	if !strings.HasPrefix(payloads[0].(string), onboard.QRPrefix) {
		t.Fatalf("payload missing QR prefix: %s", payloads[0].(string))
	}

	// Raw codes must never appear on disk or in status dump.
	diskBytes, err := os.ReadFile(filepath.Join(fx.dir, "onboard.json"))
	if err != nil {
		t.Fatalf("read onboard.json: %v", err)
	}
	if strings.Contains(string(diskBytes), code0) || strings.Contains(string(diskBytes), code1) {
		t.Fatal("raw onboarding code leaked to onboard.json")
	}
	stRec := hhGET(t, fx.hw, "/v1/household/onboard/status", "s-owner", "good", nil)
	if strings.Contains(stRec.Body.String(), code0) {
		t.Fatal("raw onboarding code leaked in onboard status dump")
	}

	// Reject wrong tier.
	if r := hhPOST(t, fx.hw, "/v1/household/onboard/redeem", "s-adult", "good", map[string]any{
		"code": code0, "peer_key": "peer-a", "account": "adult-1", "tier": "trusted", "device": "dev-a1",
	}); r.Code != http.StatusForbidden {
		t.Fatalf("wrong tier: got %d %s, want 403", r.Code, r.Body.String())
	}

	// Reject wrong account.
	if r := hhPOST(t, fx.hw, "/v1/household/onboard/redeem", "s-adult", "good", map[string]any{
		"code": code0, "peer_key": "peer-a", "account": "p-minor", "tier": "standard", "device": "dev-a1",
	}); r.Code != http.StatusForbidden {
		t.Fatalf("wrong account: got %d %s, want 403", r.Code, r.Body.String())
	}

	// Redeem code0 once -> 200.
	r := hhPOST(t, fx.hw, "/v1/household/onboard/redeem", "s-adult", "good", map[string]any{
		"code": code0, "peer_key": "peer-a", "account": "adult-1", "tier": "standard", "device": "dev-a1",
	})
	if r.Code != http.StatusOK {
		t.Fatalf("redeem code0: got %d %s", r.Code, r.Body.String())
	}
	rd := benchDecode(t, r)
	if rd["code_hash"] != hashes[0] {
		t.Fatalf("redeem code_hash mismatch: got %v, want %v", rd["code_hash"], hashes[0])
	}

	// Replay code0 -> 409.
	if r := hhPOST(t, fx.hw, "/v1/household/onboard/redeem", "s-adult", "good", map[string]any{
		"code": code0, "peer_key": "peer-a", "account": "adult-1", "tier": "standard", "device": "dev-a2",
	}); r.Code != http.StatusConflict {
		t.Fatalf("replay code0: got %d %s, want 409", r.Code, r.Body.String())
	}

	// Bad/unknown code -> 400.
	if r := hhPOST(t, fx.hw, "/v1/household/onboard/redeem", "s-adult", "good", map[string]any{
		"code": "not-a-valid-code", "peer_key": "peer-b", "account": "adult-1", "tier": "standard", "device": "dev-a2",
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("bad code: got %d %s, want 400", r.Code, r.Body.String())
	}

	// Advance clock past expiry -> code1 must be refused as unusable.
	fx.nowMs += 4_000_000
	if r := hhPOST(t, fx.hw, "/v1/household/onboard/redeem", "s-adult", "good", map[string]any{
		"code": code1, "peer_key": "peer-c", "account": "adult-1", "tier": "standard", "device": "dev-a3",
	}); r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expired code1: got %d %s, want 422", r.Code, r.Body.String())
	}
}

func TestHouseholdGuardianAdmitAndSlotVerification(t *testing.T) {
	fx := newHouseholdFixture(t)

	// Register X25519 keys for participants and guardian inspection.
	for _, item := range []map[string]any{
		{"principal": "p-minor", "kind": "participant", "public_key": genX25519Hex(t)},
		{"principal": "adult-1", "kind": "participant", "public_key": genX25519Hex(t)},
		{"principal": "owner-1", "kind": "inspection", "public_key": genX25519Hex(t)},
	} {
		if r := hhPOST(t, fx.hw, "/v1/household/guardian/keys", "s-owner", "good", item); r.Code != http.StatusOK {
			t.Fatalf("register guardian key: %d %s", r.Code, r.Body.String())
		}
	}

	// Adult-only conversation needs no guardian admission -> 400.
	if r := hhPOST(t, fx.hw, "/v1/household/guardian/admit", "s-owner", "good", map[string]any{
		"conversation": "conv-adult-only",
		"participants": []string{"adult-1"},
		"policy_ref":   "pol-1",
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("adult-only admit: got %d %s, want 400", r.Code, r.Body.String())
	}

	// Admit minor conversation -> 200 with commitment and guardian slot wrap.
	admitRec := hhPOST(t, fx.hw, "/v1/household/guardian/admit", "s-owner", "good", map[string]any{
		"conversation": "conv-minor-1",
		"participants": []string{"p-minor", "adult-1"},
		"policy_ref":   "pol-family-1",
	})
	if admitRec.Code != http.StatusOK {
		t.Fatalf("guardian admit: got %d %s", admitRec.Code, admitRec.Body.String())
	}
	admitted := benchDecode(t, admitRec)
	commitment := admitted["commitment"].(string)
	if commitment == "" {
		t.Fatal("empty commitment")
	}

	// Matching slot verification -> 200.
	vOK := hhPOST(t, fx.hw, "/v1/household/guardian/verify-slot", "s-owner", "good", map[string]any{
		"conversation": "conv-minor-1",
		"epoch":        1,
		"recipient":    "owner-1",
		"node":         fx.ownerNodeID,
		"commitment":   commitment,
	})
	if vOK.Code != http.StatusOK {
		t.Fatalf("verify matching slot: got %d %s", vOK.Code, vOK.Body.String())
	}

	// Missing guardian wrap (only participant slot provided) -> 422.
	vMissing := hhPOST(t, fx.hw, "/v1/household/guardian/verify-slot", "s-owner", "good", map[string]any{
		"conversation": "conv-minor-1",
		"epoch":        1,
		"recipient":    "p-minor",
		"node":         fx.ownerNodeID,
		"commitment":   commitment,
		"slots": []guardian.Slot{
			{Recipient: "p-minor", Kind: guardian.SlotParticipant, Wrap: []byte("wrap-minor")},
		},
	})
	if vMissing.Code != http.StatusUnprocessableEntity {
		t.Fatalf("missing guardian wrap: got %d %s, want 422", vMissing.Code, vMissing.Body.String())
	}

	// Spoiled commitment -> 409 with signed MismatchNotice (alone_triggers: false).
	spoiled := strings.Repeat("aa", 32)
	if spoiled == commitment {
		spoiled = strings.Repeat("bb", 32)
	}
	vSpoiled := hhPOST(t, fx.hw, "/v1/household/guardian/verify-slot", "s-owner", "good", map[string]any{
		"conversation": "conv-minor-1",
		"epoch":        1,
		"recipient":    "owner-1",
		"node":         fx.ownerNodeID,
		"commitment":   spoiled,
	})
	if vSpoiled.Code != http.StatusConflict {
		t.Fatalf("spoiled commitment: got %d %s, want 409", vSpoiled.Code, vSpoiled.Body.String())
	}
	spBody := benchDecode(t, vSpoiled)
	if spBody["alone_triggers"] != false {
		t.Fatalf("mismatch notice alone must never trigger rewrap: %v", spBody["alone_triggers"])
	}

	// Verify the returned signed MismatchNotice via /verify-slot notice mode.
	vNotice := hhPOST(t, fx.hw, "/v1/household/guardian/verify-slot", "s-adult", "good", map[string]any{
		"notice": spBody["notice"],
	})
	if vNotice.Code != http.StatusOK {
		t.Fatalf("verify mismatch notice: got %d %s", vNotice.Code, vNotice.Body.String())
	}

	// Reload from disk and confirm admitted conversation persists.
	reloaded, err := openHouseholdWiring(householdConfig{
		Dir: fx.dir, NodeID: fx.ownerNodeID, NodeKey: fx.ownerPriv,
		State: func() *fold.State { return fx.st }, Sess: &benchTestSess{},
	})
	if err != nil {
		t.Fatalf("reload householdWiring: %v", err)
	}
	listRec := hhGET(t, reloaded, "/v1/household/guardian/conversations", "s-owner", "good", nil)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), "conv-minor-1") {
		t.Fatalf("reloaded guardian conversations: %d %s", listRec.Code, listRec.Body.String())
	}
}

func TestHouseholdConvsyncEntitledAndRefused(t *testing.T) {
	fx := newHouseholdFixture(t)

	// Register a minor conversation so both minor's node and guardian's trusted node are entitled.
	if r := hhPOST(t, fx.hw, "/v1/household/convsync/conversations", "s-owner", "good", map[string]any{
		"id":           "conv-sync-1",
		"participants": []string{"p-minor"},
	}); r.Code != http.StatusOK {
		t.Fatalf("register conv: %d %s", r.Code, r.Body.String())
	}

	// Check entitled list: includes ownerNodeID (guardian trusted node) and peerNodeID (minor's node), excludes outNodeID.
	entRec := hhGET(t, fx.hw, "/v1/household/convsync/entitled?conversation=conv-sync-1", "s-owner", "good", nil)
	if entRec.Code != http.StatusOK {
		t.Fatalf("entitled: %d %s", entRec.Code, entRec.Body.String())
	}
	entStr := entRec.Body.String()
	if !strings.Contains(entStr, fx.ownerNodeID) || !strings.Contains(entStr, fx.peerNodeID) || strings.Contains(entStr, fx.outNodeID) {
		t.Fatalf("unexpected entitled nodes: %s", entStr)
	}

	// Append a signed encrypted record from the entitled minor node.
	rec1 := convsync.Record{Seq: 1, Prev: "", Node: fx.peerNodeID, Body: []byte("ciphertext-payload-1")}
	if err := convsync.SignRecord(&rec1, fx.peerPriv); err != nil {
		t.Fatalf("SignRecord: %v", err)
	}
	if r := hhPOST(t, fx.hw, "/v1/household/convsync/append", "s-adult", "good", map[string]any{
		"conversation": "conv-sync-1",
		"record":       rec1,
	}); r.Code != http.StatusOK {
		t.Fatalf("append entitled record: %d %s", r.Code, r.Body.String())
	}

	// Append from non-entitled outsider node -> 403.
	badRec := convsync.Record{Seq: 2, Prev: "", Node: fx.outNodeID, Body: []byte("ciphertext-outsider")}
	if err := convsync.SignRecord(&badRec, fx.outPriv); err != nil {
		t.Fatalf("SignRecord outsider: %v", err)
	}
	if r := hhPOST(t, fx.hw, "/v1/household/convsync/append", "s-adult", "good", map[string]any{
		"conversation": "conv-sync-1",
		"record":       badRec,
	}); r.Code != http.StatusForbidden {
		t.Fatalf("append non-entitled: got %d %s, want 403", r.Code, r.Body.String())
	}

	// Pull heads & entries as entitled guardian node -> 200.
	hRec := hhGET(t, fx.hw, "/v1/household/convsync/sync/v1/conv/conv-sync-1/heads", "s-owner", "good",
		map[string]string{convsync.HeaderNode: fx.ownerNodeID})
	if hRec.Code != http.StatusOK {
		t.Fatalf("pull heads entitled: %d %s", hRec.Code, hRec.Body.String())
	}
	eRec := hhGET(t, fx.hw, "/v1/household/convsync/sync/v1/conv/conv-sync-1/entries?after=0", "s-owner", "good",
		map[string]string{convsync.HeaderNode: fx.ownerNodeID})
	if eRec.Code != http.StatusOK || !strings.Contains(eRec.Body.String(), base64.StdEncoding.EncodeToString([]byte("ciphertext-payload-1"))) {
		t.Fatalf("pull entries entitled: %d %s", eRec.Code, eRec.Body.String())
	}

	// Pull as non-entitled outsider node -> 403 refused.
	refRec := hhGET(t, fx.hw, "/v1/household/convsync/sync/v1/conv/conv-sync-1/entries?after=0", "s-adult", "good",
		map[string]string{convsync.HeaderNode: fx.outNodeID})
	if refRec.Code != http.StatusForbidden || strings.TrimSpace(refRec.Body.String()) != convsync.Refusal {
		t.Fatalf("pull non-entitled: got %d %s, want 403 %s", refRec.Code, refRec.Body.String(), convsync.Refusal)
	}
}

func TestHouseholdNodelinkPinningAndLiveTransport(t *testing.T) {
	fx := newHouseholdFixture(t)

	// Register a pinned peer on loopback -> 200.
	if r := hhPOST(t, fx.hw, "/v1/household/nodelink/peers", "s-owner", "good", map[string]any{
		"node_id": fx.peerNodeID,
		"addr":    "127.0.0.1:19443",
	}); r.Code != http.StatusOK {
		t.Fatalf("register pinned peer: %d %s", r.Code, r.Body.String())
	}

	// Reject retired/unpinned node -> 403.
	if r := hhPOST(t, fx.hw, "/v1/household/nodelink/peers", "s-owner", "good", map[string]any{
		"node_id": "node-ret",
		"addr":    "127.0.0.1:19444",
	}); r.Code != http.StatusForbidden {
		t.Fatalf("register retired peer: got %d %s, want 403", r.Code, r.Body.String())
	}

	// Verify pin matching and mismatching tailnet IDs.
	if r := hhPOST(t, fx.hw, "/v1/household/nodelink/verify-pin", "s-adult", "good", map[string]any{
		"node_id": fx.peerNodeID, "tailnet_id": "ts-minor-1",
	}); r.Code != http.StatusOK {
		t.Fatalf("verify-pin good: %d %s", r.Code, r.Body.String())
	}
	if r := hhPOST(t, fx.hw, "/v1/household/nodelink/verify-pin", "s-adult", "good", map[string]any{
		"node_id": fx.peerNodeID, "tailnet_id": "ts-wrong",
	}); r.Code != http.StatusForbidden {
		t.Fatalf("verify-pin mismatch: got %d %s, want 403", r.Code, r.Body.String())
	}

	// Live end-to-end nodelink mutual-challenge + convsync pull over loopback!
	if r := hhPOST(t, fx.hw, "/v1/household/convsync/conversations", "s-owner", "good", map[string]any{
		"id":           "conv-link-1",
		"participants": []string{"p-minor"},
	}); r.Code != http.StatusOK {
		t.Fatalf("register conv-link-1: %d %s", r.Code, r.Body.String())
	}
	rec1 := convsync.Record{Seq: 1, Prev: "", Node: fx.ownerNodeID, Body: []byte("encrypted-over-nodelink")}
	if err := convsync.SignRecord(&rec1, fx.ownerPriv); err != nil {
		t.Fatal(err)
	}
	if r := hhPOST(t, fx.hw, "/v1/household/convsync/append", "s-owner", "good", map[string]any{
		"conversation": "conv-link-1",
		"record":       rec1,
	}); r.Code != http.StatusOK {
		t.Fatalf("append conv-link-1: %d %s", r.Code, r.Body.String())
	}

	srv := httptest.NewServer(fx.hw.PeerHandler())
	defer srv.Close()

	// Peer node (minor's enrolled node) builds a pinned nodelink client to talk to ownerNodeID.
	peerHW, err := openHouseholdWiring(householdConfig{
		NodeID:  fx.peerNodeID,
		NodeKey: fx.peerPriv,
		State:   func() *fold.State { return fx.st },
		Sess:    &benchTestSess{},
	})
	if err != nil {
		t.Fatalf("peerHW: %v", err)
	}
	httpClient, err := peerHW.NewPeerClient(fx.ownerNodeID, srv.Client().Transport)
	if err != nil {
		t.Fatalf("NewPeerClient: %v", err)
	}
	convClient, err := convsync.NewClient(convsync.ClientConfig{
		BaseURL: srv.URL,
		Node:    fx.peerNodeID,
		RT:      httpClient.Transport,
	})
	if err != nil {
		t.Fatalf("convsync.NewClient: %v", err)
	}
	pulled, err := convClient.Since(context.Background(), "conv-link-1", 0)
	if err != nil {
		t.Fatalf("convsync pull over nodelink: %v", err)
	}
	if len(pulled) != 1 || string(pulled[0].Body) != "encrypted-over-nodelink" {
		t.Fatalf("unexpected pulled records: %+v", pulled)
	}

	// Verify an unpinned node cannot build a pinned client.
	if _, err := peerHW.NewPeerClient("node-ret", srv.Client().Transport); !errors.Is(err, nodelink.ErrNoPin) {
		t.Fatalf("unpinned NewPeerClient: got %v, want ErrNoPin", err)
	}
}

func TestHouseholdFreshChallengeVerifyAndReplayRejection(t *testing.T) {
	fx := newHouseholdFixture(t)

	// Issue challenge nonce.
	chRec := hhPOST(t, fx.hw, "/v1/household/fresh/challenge", "s-owner", "good", map[string]any{
		"action_id": "act-high-1",
	})
	if chRec.Code != http.StatusOK {
		t.Fatalf("fresh challenge: %d %s", chRec.Code, chRec.Body.String())
	}
	nonce := benchDecode(t, chRec)["nonce"].(string)
	if len(nonce) != fresh.NonceBytes*2 {
		t.Fatalf("unexpected nonce length: %d", len(nonce))
	}

	// Submit majority (2 of 3) quorum checkpoints bound to nonce with fetchable heads -> 200 ok.
	goodCPs := []authlog.Checkpoint{
		{Household: fx.st.Household, Node: fx.peerNodeID, Seq: 1, Heads: []string{"head-1"}, Nonce: nonce},
		{Household: fx.st.Household, Node: fx.outNodeID, Seq: 1, Heads: []string{"head-2"}, Nonce: nonce},
	}
	vRec := hhPOST(t, fx.hw, "/v1/household/fresh/verify", "s-owner", "good", map[string]any{
		"action_id":   "act-high-1",
		"nonce":       nonce,
		"risk":        fresh.RiskHigh,
		"checkpoints": goodCPs,
	})
	if vRec.Code != http.StatusOK {
		t.Fatalf("fresh verify high: %d %s", vRec.Code, vRec.Body.String())
	}
	if benchDecode(t, vRec)["ok"] != true {
		t.Fatalf("expected ok=true: %s", vRec.Body.String())
	}

	// Replay the same nonce -> 409 nonce_replayed.
	repRec := hhPOST(t, fx.hw, "/v1/household/fresh/verify", "s-owner", "good", map[string]any{
		"action_id":   "act-high-1",
		"nonce":       nonce,
		"risk":        fresh.RiskHigh,
		"checkpoints": goodCPs,
	})
	if repRec.Code != http.StatusConflict {
		t.Fatalf("replayed nonce: got %d %s, want 409", repRec.Code, repRec.Body.String())
	}

	// Issue second nonce and reject action_id mismatch.
	ch2 := hhPOST(t, fx.hw, "/v1/household/fresh/challenge", "s-owner", "good", map[string]any{
		"action_id": "act-high-2",
	})
	nonce2 := benchDecode(t, ch2)["nonce"].(string)
	if r := hhPOST(t, fx.hw, "/v1/household/fresh/verify", "s-owner", "good", map[string]any{
		"action_id":   "act-different",
		"nonce":       nonce2,
		"risk":        fresh.RiskHigh,
		"checkpoints": goodCPs,
	}); r.Code != http.StatusConflict {
		t.Fatalf("action mismatch: got %d %s, want 409", r.Code, r.Body.String())
	}

	// Stale/mismatched checkpoint nonce -> 409 ok=false.
	staleCPs := []authlog.Checkpoint{
		{Household: fx.st.Household, Node: fx.peerNodeID, Seq: 1, Heads: []string{"head-1"}, Nonce: strings.Repeat("00", fresh.NonceBytes)},
		{Household: fx.st.Household, Node: fx.outNodeID, Seq: 1, Heads: []string{"head-2"}, Nonce: strings.Repeat("00", fresh.NonceBytes)},
	}
	staleRec := hhPOST(t, fx.hw, "/v1/household/fresh/verify", "s-owner", "good", map[string]any{
		"action_id":   "act-high-2",
		"nonce":       nonce2,
		"risk":        fresh.RiskHigh,
		"checkpoints": staleCPs,
	})
	if staleRec.Code != http.StatusConflict {
		t.Fatalf("stale checkpoints: got %d %s, want 409", staleRec.Code, staleRec.Body.String())
	}
	if benchDecode(t, staleRec)["ok"] != false {
		t.Fatalf("expected ok=false for stale checkpoints: %s", staleRec.Body.String())
	}

	// Unfetchable head on medium risk -> 409.
	ch3 := hhPOST(t, fx.hw, "/v1/household/fresh/challenge", "s-owner", "good", map[string]any{
		"action_id": "act-med-3",
	})
	nonce3 := benchDecode(t, ch3)["nonce"].(string)
	missingHeadCPs := []authlog.Checkpoint{
		{Household: fx.st.Household, Node: fx.peerNodeID, Seq: 1, Heads: []string{"head-missing"}, Nonce: nonce3},
	}
	medRec := hhPOST(t, fx.hw, "/v1/household/fresh/verify", "s-owner", "good", map[string]any{
		"action_id":   "act-med-3",
		"nonce":       nonce3,
		"risk":        fresh.RiskMedium,
		"checkpoints": missingHeadCPs,
	})
	if medRec.Code != http.StatusConflict {
		t.Fatalf("unfetchable head: got %d %s, want 409", medRec.Code, medRec.Body.String())
	}

	// Unknown nonce -> 409.
	if r := hhPOST(t, fx.hw, "/v1/household/fresh/verify", "s-owner", "good", map[string]any{
		"action_id": "act-unknown",
		"nonce":     strings.Repeat("ff", fresh.NonceBytes),
		"risk":      fresh.RiskHigh,
	}); r.Code != http.StatusConflict {
		t.Fatalf("unknown nonce: got %d %s, want 409", r.Code, r.Body.String())
	}
}
func TestHouseholdPeerHandler_ReturnsUntypedNilWhenUninitialized(t *testing.T) {
	st := fold.NewState() // empty Household -> rebuildLinkServer cannot construct nodelink.Server
	hw, err := openHouseholdWiring(householdConfig{
		Dir:   t.TempDir(),
		State: func() *fold.State { return st },
	})
	if err != nil {
		t.Fatal(err)
	}
	if h := hw.PeerHandler(); h != nil {
		t.Fatalf("PeerHandler() = %T(%v), want untyped nil", h, h)
	}
}
