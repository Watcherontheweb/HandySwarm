package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/auth"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/inventory"
	"skeinworks/shim/internal/node/wauthn"
	"skeinworks/shim/internal/server"
	"skeinworks/shim/internal/store"
)

func gwCommitMember(t *testing.T, p *nodeProc, a *cwAuth, id, rank string, counter uint32) {
	t.Helper()
	signer := entry.Signer{Kind: entry.SignerCredential, ID: a.id()}
	env, err := p.log.NextEnvelope(signer)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(fold.PrincipalCreateBody{
		ID:                id,
		AccountType:       fold.AccountHuman,
		Rank:              rank,
		DisplayNameOpaque: id,
	})
	e := entry.Entry{
		V: 1, Kind: fold.KindPrincipalCreate, Household: cwHousehold,
		Signer: signer, SignerSeq: env.SignerSeq, PrevSignerHash: env.PrevSignerHash,
		Parents: env.Parents, Body: body,
	}
	eh, err := entry.Hash(e)
	if err != nil {
		t.Fatal(err)
	}
	cd, ad, sig := a.sign(wauthn.Challenge(wauthn.EntrySign, []byte(eh)), counter)
	ps, err := api.PasskeySignature(a.id(), cd, ad, sig)
	if err != nil {
		t.Fatal(err)
	}
	e.Signatures = append(e.Signatures, ps)
	if _, _, err := p.commits.Commit(e); err != nil {
		t.Fatalf("commit principal.create (%s): %v", id, err)
	}
}

func TestGUIWire_RefusesNonLoopback(t *testing.T) {
	bad := []string{
		"0.0.0.0:8080",
		"[::]:8080",
		":8080",
		"192.0.2.1:8080",
		"example.com:8080",
		"127.0.0.1",
	}
	for _, addr := range bad {
		var stderr bytes.Buffer
		_, err := parseServe([]string{
			"-state", t.TempDir(),
			"-socket", filepath.Join(t.TempDir(), "node.sock"),
			"-signing-host", cwHost,
			"-gui-listen", addr,
		}, &stderr)
		if err == nil {
			t.Fatalf("parseServe accepted non-loopback -gui-listen %q", addr)
		}
	}

	good := []string{
		"127.0.0.1:0",
		"127.0.0.1:8080",
		"[::1]:8080",
		"localhost:8080",
	}
	for _, addr := range good {
		var stderr bytes.Buffer
		o, err := parseServe([]string{
			"-state", t.TempDir(),
			"-socket", filepath.Join(t.TempDir(), "node.sock"),
			"-signing-host", cwHost,
			"-gui-listen", addr,
		}, &stderr)
		if err != nil {
			t.Fatalf("parseServe refused valid loopback -gui-listen %q: %v", addr, err)
		}
		if o.guiListen != addr {
			t.Fatalf("guiListen = %q, want %q", o.guiListen, addr)
		}
	}
}

func TestGUIWire_SingleNodeServesUIAndLiveChatAndNodeBridge(t *testing.T) {
	cwA := newCWAuth()
	stateDir := newCWState(t, cwA)
	sockDir := cwSockDir(t)
	sockPath := filepath.Join(sockDir, "node.sock")

	// Use built frontend/dist when present; otherwise fall back to a temp dist with index.html.
	distDir := filepath.Join("..", "..", "..", "frontend", "dist")
	if st, err := os.Stat(filepath.Join(distDir, "index.html")); err != nil || st.IsDir() {
		distDir = t.TempDir()
		if err := os.WriteFile(filepath.Join(distDir, "index.html"), []byte("<!doctype html><html><body>skein-ui</body></html>"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	nowMs := int64(1766100000000)
	clock := func() int64 {
		nowMs += 1000
		return nowMs
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	o := serveOpts{
		state:       stateDir,
		socket:      sockPath,
		signingHost: cwHost,
		allowUIDs:   []uint32{uint32(os.Getuid())},
		guiListen:   "127.0.0.1:0",
		dist:        distDir,
		guiDB:       filepath.Join(stateDir, "gui", "app.db"),
	}
	p, err := buildNode(ctx, o, clock, rand.Reader, cwWhois{})
	if err != nil {
		t.Fatalf("buildNode: %v", err)
	}
	defer p.Close()

	if err := p.api.Start(); err != nil {
		t.Fatalf("api.Start: %v", err)
	}
	if err := p.startGUI(o); err != nil {
		t.Fatalf("startGUI: %v", err)
	}

	// Commit one real workspace and one non-admin member principal to the node's authority log.
	cwCommitWorkspace(t, p, cwA, "ws-home", "Household", 2)
	gwCommitMember(t, p, cwA, "member-1", fold.RankAdult, 3)

	// Seed the in-process GUI SQLite store with owner-1 and member-1 (matching fold principal IDs)
	// and a workspace/channel so browser login and live chat work over loopback TCP with zero skein-shim.
	const ownerPW = "gui-wire-owner-pass-123"
	const memberPW = "gui-wire-member-pass-123"
	fast := auth.Params{Memory: 8 * 1024, Time: 1, Threads: 1, KeyLen: 32}
	ownerHash, err := auth.Hash(ownerPW, fast)
	if err != nil {
		t.Fatal(err)
	}
	memberHash, err := auth.Hash(memberPW, fast)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.gui.store.Update(func(db *store.DB) error {
		now := db.Now()
		db.AddUser(&model.User{
			ID: "owner-1", Username: "owner1", DisplayName: "Owner",
			AccountType: model.Human, Status: "online",
		})
		db.AddUser(&model.User{
			ID: "member-1", Username: "member1", DisplayName: "Member",
			AccountType: model.Human, Status: "online",
		})
		db.PutCredential(&store.Credential{UserID: "owner-1", Hash: ownerHash, UpdatedAt: now})
		db.PutCredential(&store.Credential{UserID: "member-1", Hash: memberHash, UpdatedAt: now})
		db.SetServerOwner("owner-1")
		gid := "ws-home"
		db.AddGuild(&model.Guild{ID: gid, Name: "Household", OwnerID: "owner-1"})
		db.AddChannel(&model.Channel{ID: "ch-general", GuildID: &gid, Name: "general", Kind: "text"})
		db.AddMember(&model.Member{GuildID: "ws-home", UserID: "owner-1", Roles: []string{}, JoinedAt: db.ISO(now)})
		db.AddMember(&model.Member{GuildID: "ws-home", UserID: "member-1", Roles: []string{}, JoinedAt: db.ISO(now)})
		return nil
	}); err != nil {
		t.Fatalf("seed gui store: %v", err)
	}

	baseURL := "http://" + p.gui.Addr()
	hc := &http.Client{Timeout: 5 * time.Second}

	doReq := func(method, path string, body any, cookie *http.Cookie, headers map[string]string) (*http.Response, []byte) {
		t.Helper()
		var r io.Reader
		if body != nil {
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			r = bytes.NewReader(raw)
		}
		req, err := http.NewRequest(method, baseURL+path, r)
		if err != nil {
			t.Fatal(err)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		res, err := hc.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer res.Body.Close()
		got, _ := io.ReadAll(res.Body)
		return res, got
	}

	stdHeaders := map[string]string{
		"Origin":          baseURL,
		"X-Skein-Request": "1",
	}

	// 1. GET / serves the frontend HTML (200 OK) with security headers.
	res, htmlBody := doReq(http.MethodGet, "/", nil, nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /: got %d, want 200 (%s)", res.StatusCode, string(htmlBody))
	}
	if !strings.Contains(strings.ToLower(string(htmlBody)), "<html") {
		t.Fatalf("GET /: expected HTML, got %q", string(htmlBody[:min(len(htmlBody), 120)]))
	}
	if res.Header.Get("X-Frame-Options") != "DENY" || res.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("GET /: missing expected security headers")
	}

	// Helper to log in and capture the HttpOnly session cookie.
	loginAs := func(username, password string) *http.Cookie {
		t.Helper()
		r, b := doReq(http.MethodPost, "/api/auth/login", map[string]string{
			"username": username,
			"password": password,
		}, nil, stdHeaders)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("login %s: got %d (%s)", username, r.StatusCode, string(b))
		}
		for _, ck := range r.Cookies() {
			if ck.Value != "" {
				return ck
			}
		}
		t.Fatalf("login %s: no session cookie returned", username)
		return nil
	}

	ownerCookie := loginAs("owner1", ownerPW)
	memberCookie := loginAs("member1", memberPW)

	// 2. Live chat works end-to-end with ZERO skein-shim process running.
	wsRes, wsBody := doReq(http.MethodGet, "/api/workspaces", nil, ownerCookie, stdHeaders)
	if wsRes.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/workspaces: got %d (%s)", wsRes.StatusCode, string(wsBody))
	}
	var workspaces []server.SetBWorkspace
	if err := json.Unmarshal(wsBody, &workspaces); err != nil {
		t.Fatalf("decode workspaces: %v", err)
	}
	if len(workspaces) != 1 || workspaces[0].ID != "ws-home" {
		t.Fatalf("unexpected workspaces: %+v", workspaces)
	}

	msgPath := "/api/channels/ch-general/messages"
	emptyRes, emptyBody := doReq(http.MethodGet, msgPath, nil, ownerCookie, stdHeaders)
	if emptyRes.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: got %d (%s)", msgPath, emptyRes.StatusCode, string(emptyBody))
	}
	var msgs []map[string]any
	if err := json.Unmarshal(emptyBody, &msgs); err != nil || len(msgs) != 0 {
		t.Fatalf("expected empty message list, got err=%v body=%s", err, string(emptyBody))
	}

	postRes, postBody := doReq(http.MethodPost, msgPath, map[string]string{"content": "hello from single skein-node"}, ownerCookie, stdHeaders)
	if postRes.StatusCode != http.StatusOK {
		t.Fatalf("POST %s: got %d (%s)", msgPath, postRes.StatusCode, string(postBody))
	}
	listRes, listBody := doReq(http.MethodGet, msgPath, nil, ownerCookie, stdHeaders)
	if listRes.StatusCode != http.StatusOK {
		t.Fatalf("GET %s after post: got %d (%s)", msgPath, listRes.StatusCode, string(listBody))
	}
	msgs = nil
	if err := json.Unmarshal(listBody, &msgs); err != nil || len(msgs) != 1 || msgs[0]["content"] != "hello from single skein-node" || msgs[0]["author_id"] != "owner-1" {
		t.Fatalf("unexpected read-back messages: err=%v body=%s", err, string(listBody))
	}

	// 3. /api/node/v1/* returns 401 when unauthenticated and enforces CSRF/origin + internal prefix blocklist.
	unauthRes, _ := doReq(http.MethodGet, "/api/node/v1/approvals/status", nil, nil, nil)
	if unauthRes.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/node/v1/approvals/status: got %d, want 401", unauthRes.StatusCode)
	}
	noCSRFRes, _ := doReq(http.MethodPost, "/api/node/v1/bench/policy", map[string]any{"mode": "manual_only"}, ownerCookie, map[string]string{
		"Origin": baseURL,
	})
	if noCSRFRes.StatusCode != http.StatusForbidden {
		t.Fatalf("POST without X-Skein-Request: got %d, want 403", noCSRFRes.StatusCode)
	}
	badOriginRes, _ := doReq(http.MethodPost, "/api/node/v1/bench/policy", map[string]any{"mode": "manual_only"}, ownerCookie, map[string]string{
		"Origin":          "http://evil.example",
		"X-Skein-Request": "1",
	})
	if badOriginRes.StatusCode != http.StatusForbidden {
		t.Fatalf("POST with foreign Origin: got %d, want 403", badOriginRes.StatusCode)
	}
	blockedRes, _ := doReq(http.MethodGet, "/api/node/v1/session/reload", nil, ownerCookie, stdHeaders)
	if blockedRes.StatusCode != http.StatusNotFound {
		t.Fatalf("blocked internal prefix /api/node/v1/session/reload: got %d, want 404", blockedRes.StatusCode)
	}

	// 4. Authenticated reads succeed (200 OK) across all newly wired node families.
	statusPaths := []string{
		"/api/node/v1/approvals/status",
		"/api/node/v1/household/status",
		"/api/node/v1/models/status",
		"/api/node/v1/bench/status",
		"/api/node/v1/swarm/status",
	}
	for _, sp := range statusPaths {
		r, b := doReq(http.MethodGet, sp, nil, ownerCookie, stdHeaders)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("authenticated GET %s: got %d, want 200 (%s)", sp, r.StatusCode, string(b))
		}
	}

	// A member who is not an administrator is chat-only, so even reading benchmark status is refused (403).
	memReadRes, memReadBody := doReq(http.MethodGet, "/api/node/v1/bench/status", nil, memberCookie, stdHeaders)
	if memReadRes.StatusCode != http.StatusForbidden {
		t.Fatalf("member GET /api/node/v1/bench/status: got %d, want 403 (%s)", memReadRes.StatusCode, string(memReadBody))
	}

	// 5. Admin-only mutations return 403 for non-admin member, 200 for owner.
	policyBody := defaultBenchPolicy()
	memPolRes, memPolBody := doReq(http.MethodPost, "/api/node/v1/bench/policy", policyBody, memberCookie, stdHeaders)
	if memPolRes.StatusCode != http.StatusForbidden {
		t.Fatalf("member POST /api/node/v1/bench/policy: got %d, want 403 (%s)", memPolRes.StatusCode, string(memPolBody))
	}
	ownPolRes, ownPolBody := doReq(http.MethodPost, "/api/node/v1/bench/policy", policyBody, ownerCookie, stdHeaders)
	if ownPolRes.StatusCode != http.StatusOK {
		t.Fatalf("owner POST /api/node/v1/bench/policy: got %d, want 200 (%s)", ownPolRes.StatusCode, string(ownPolBody))
	}

	machinesBody := map[string]any{
		"machines": []inventory.Record{
			{
				V:         1,
				Node:      "node-local-1",
				Label:     "local-host-1",
				GPUClass:  "gpu-8g",
				VRAMBytes: 8 << 30,
				RAMBytes:  16 << 30,
				CPUCores:  8,
				OSClass:   "linux",
				Runtime:   "llama.cpp",
			},
		},
	}
	memMachRes, memMachBody := doReq(http.MethodPost, "/api/node/v1/models/machines", machinesBody, memberCookie, stdHeaders)
	if memMachRes.StatusCode != http.StatusForbidden {
		t.Fatalf("member POST /api/node/v1/models/machines: got %d, want 403 (%s)", memMachRes.StatusCode, string(memMachBody))
	}
	ownMachRes, ownMachBody := doReq(http.MethodPost, "/api/node/v1/models/machines", machinesBody, ownerCookie, stdHeaders)
	if ownMachRes.StatusCode != http.StatusOK {
		t.Fatalf("owner POST /api/node/v1/models/machines: got %d, want 200 (%s)", ownMachRes.StatusCode, string(ownMachBody))
	}
}

func TestGUIWire_AutoAdmitsCurrentProcessUIDWithoutAllowUIDFlag(t *testing.T) {
	cwA := newCWAuth()
	stateDir := newCWState(t, cwA)
	sockDir := cwSockDir(t)
	sockPath := filepath.Join(sockDir, "node.sock")
	distDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(distDir, "index.html"), []byte("<!doctype html><html><body>ok</body></html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	nowMs := int64(1766100000000)
	clock := func() int64 { nowMs += 1000; return nowMs }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// AllowUIDs is intentionally omitted, matching 'skein-node serve -gui-listen ...'
	// on Windows and Linux when launched without -allow-uid.
	o := serveOpts{
		state:       stateDir,
		socket:      sockPath,
		signingHost: cwHost,
		guiListen:   "127.0.0.1:0",
		dist:        distDir,
		guiDB:       filepath.Join(stateDir, "gui", "app.db"),
	}
	p, err := buildNode(ctx, o, clock, rand.Reader, cwWhois{})
	if err != nil {
		t.Fatalf("buildNode: %v", err)
	}
	defer p.Close()
	if err := p.api.Start(); err != nil {
		t.Fatalf("api.Start: %v", err)
	}
	if err := p.startGUI(o); err != nil {
		t.Fatalf("startGUI: %v", err)
	}
	cwCommitWorkspace(t, p, cwA, "ws-auto", "Auto", 2)

	fast := auth.Params{Memory: 8 * 1024, Time: 1, Threads: 1, KeyLen: 32}
	ownerHash, err := auth.Hash("auto-uid-owner-pass-123", fast)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.gui.store.Update(func(db *store.DB) error {
		now := db.Now()
		db.AddUser(&model.User{ID: "owner-1", Username: "owner1", DisplayName: "Owner", AccountType: model.Human, Status: "online"})
		db.PutCredential(&store.Credential{UserID: "owner-1", Hash: ownerHash, UpdatedAt: now})
		db.SetServerOwner("owner-1")
		gid := "ws-auto"
		db.AddGuild(&model.Guild{ID: gid, Name: "Auto", OwnerID: "owner-1"})
		db.AddChannel(&model.Channel{ID: "ch-auto", GuildID: &gid, Name: "general", Kind: "text"})
		db.AddMember(&model.Member{GuildID: gid, UserID: "owner-1", Roles: []string{}, JoinedAt: db.ISO(now)})
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	baseURL := "http://" + p.gui.Addr()
	hc := &http.Client{Timeout: 5 * time.Second}
	loginBody, _ := json.Marshal(map[string]string{"username": "owner1", "password": "auto-uid-owner-pass-123"})
	loginReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/auth/login", bytes.NewReader(loginBody))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("Origin", baseURL)
	loginReq.Header.Set("X-Skein-Request", "1")
	loginRes, err := hc.Do(loginReq)
	if err != nil || loginRes.StatusCode != http.StatusOK {
		t.Fatalf("login failed: err=%v status=%v", err, loginRes)
	}
	var ck *http.Cookie
	for _, c := range loginRes.Cookies() {
		if c.Value != "" {
			ck = c
			break
		}
	}
	loginRes.Body.Close()

	msgBody, _ := json.Marshal(map[string]string{"content": "auto-uid chat works"})
	postReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/channels/ch-auto/messages", bytes.NewReader(msgBody))
	postReq.Header.Set("Content-Type", "application/json")
	postReq.Header.Set("Origin", baseURL)
	postReq.Header.Set("X-Skein-Request", "1")
	postReq.AddCookie(ck)
	postRes, err := hc.Do(postReq)
	if err != nil {
		t.Fatalf("POST message: %v", err)
	}
	body, _ := io.ReadAll(postRes.Body)
	postRes.Body.Close()
	if postRes.StatusCode != http.StatusOK {
		t.Fatalf("POST message without -allow-uid: got %d (%s), want 200", postRes.StatusCode, string(body))
	}
}
