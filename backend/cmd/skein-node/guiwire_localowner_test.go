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
	"testing"
	"time"

	"skeinworks/shim/internal/auth"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/store"
)

// TestGUIWire_LocalGUIOwnerReachesNodeBridge: the local web UI's first-run owner
// account gets a random GUI id that differs from the node's owner principal id.
// That GUI server owner must still reach /api/node/v1/* (as the node owner),
// while any other GUI account that is not a node principal stays refused.
func TestGUIWire_LocalGUIOwnerReachesNodeBridge(t *testing.T) {
	cwA := newCWAuth()
	stateDir := newCWState(t, cwA)
	sockPath := filepath.Join(cwSockDir(t), "node.sock")
	distDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(distDir, "index.html"), []byte("<!doctype html><html><body>ok</body></html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	nowMs := int64(1766100000000)
	clock := func() int64 { nowMs += 1000; return nowMs }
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
		t.Fatal(err)
	}
	if err := p.startGUI(o); err != nil {
		t.Fatalf("startGUI: %v", err)
	}
	cwCommitWorkspace(t, p, cwA, "ws-home", "Household", 2)
	gwCommitMember(t, p, cwA, "member-1", fold.RankAdult, 3)

	const pw = "gui-local-owner-pass-123"
	fast := auth.Params{Memory: 8 * 1024, Time: 1, Threads: 1, KeyLen: 32}
	hash, err := auth.Hash(pw, fast)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.gui.store.Update(func(db *store.DB) error {
		now := db.Now()
		for _, u := range []struct{ id, name string }{{"u-rv", "localowner"}, {"u-zz", "someoneelse"}} {
			db.AddUser(&model.User{ID: u.id, Username: u.name, DisplayName: u.name, AccountType: model.Human, Status: "online"})
			db.PutCredential(&store.Credential{UserID: u.id, Hash: hash, UpdatedAt: now})
		}
		db.SetServerOwner("u-rv")
		gid := "ws-home"
		db.AddGuild(&model.Guild{ID: gid, Name: "Household", OwnerID: "u-rv"})
		db.AddMember(&model.Member{GuildID: gid, UserID: "u-rv", Roles: []string{}, JoinedAt: db.ISO(now)})
		db.AddMember(&model.Member{GuildID: gid, UserID: "u-zz", Roles: []string{}, JoinedAt: db.ISO(now)})
		return nil
	}); err != nil {
		t.Fatalf("seed gui store: %v", err)
	}

	baseURL := "http://" + p.gui.Addr()
	hc := &http.Client{Timeout: 5 * time.Second}
	do := func(method, path string, body any, ck *http.Cookie) (int, []byte) {
		var r io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			r = bytes.NewReader(raw)
		}
		req, _ := http.NewRequest(method, baseURL+path, r)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", baseURL)
		req.Header.Set("X-Skein-Request", "1")
		if ck != nil {
			req.AddCookie(ck)
		}
		res, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, b
	}
	login := func(user string) *http.Cookie {
		st, b := do(http.MethodPost, "/api/auth/login", map[string]string{"username": user, "password": pw}, nil)
		if st != http.StatusOK {
			t.Fatalf("login %s: %d %s", user, st, b)
		}
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/auth/login", bytes.NewReader([]byte(`{"username":"`+user+`","password":"`+pw+`"}`)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", baseURL)
		req.Header.Set("X-Skein-Request", "1")
		res, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		for _, c := range res.Cookies() {
			if c.Value != "" {
				return c
			}
		}
		t.Fatalf("login %s: no cookie", user)
		return nil
	}

	if st, b := do(http.MethodGet, "/api/node/v1/dock/custom-agents", nil, nil); st != http.StatusUnauthorized {
		t.Fatalf("unauthenticated: got %d, want 401 (%s)", st, b)
	}
	owner := login("localowner")
	if st, b := do(http.MethodGet, "/api/node/v1/dock/status", nil, owner); st != http.StatusOK {
		t.Fatalf("local GUI owner GET dock/status: got %d, want 200 (%s)", st, b)
	}
	if st, b := do(http.MethodGet, "/api/node/v1/dock/custom-agents", nil, owner); st != http.StatusOK {
		t.Fatalf("local GUI owner GET custom-agents: got %d, want 200 (%s)", st, b)
	}
	other := login("someoneelse")
	if st, b := do(http.MethodGet, "/api/node/v1/dock/custom-agents", nil, other); st != http.StatusForbidden {
		t.Fatalf("non-owner GUI account GET custom-agents: got %d, want 403 (%s)", st, b)
	}
}
