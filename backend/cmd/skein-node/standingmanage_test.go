package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/chatloop"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/store"
)

func TestPermissionsPageCreateUseAndRevoke(t *testing.T) {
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

	nowMs := time.Now().UnixMilli()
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

	var prepResp struct {
		PrepareID    string `json:"prepare_id"`
		EntryHash    string `json:"entry_hash"`
		Challenge    string `json:"challenge"`
		CredentialID string `json:"credential_id"`
	}
	var st int
	var body map[string]any
	var chalBytes, cdj, ad, sig []byte
	st, _ = postNodeJSON(t, hc, localEnrollPreparePath, popBody(t, p, sid, sPriv, localEnrollPreparePath, nil), &prepResp)
	if st != http.StatusOK || prepResp.PrepareID == "" {
		t.Fatalf("enroll prepare failed: %d", st)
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

	// Permissions page: create, list, use and revoke a signed permission.
	guiStore, err := store.OpenSQLite(dbPath, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer guiStore.Close()
	p.gui = &guiWiring{store: guiStore}
	defer func() { p.gui = nil }()
	if p.gui == nil || p.gui.store == nil {
		t.Fatal("GUI store is not attached")
	}
	owner := "u-owner"
	other := "u-other"
	if err := p.gui.store.Update(func(db *store.DB) error {
		db.AddUser(&model.User{ID: "a-perm", Username: "permbot", DisplayName: "Permission Bot", AccountType: model.Agent, OwnerID: &owner, Agent: &model.AgentInfo{}})
		db.AddUser(&model.User{ID: "a-otherbot", Username: "otherbot", DisplayName: "Other Bot", AccountType: model.Agent, OwnerID: &other, Agent: &model.AgentInfo{}})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	call := func(path, principal, user string, in any) (int, map[string]any) {
		raw, _ := json.Marshal(in)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		if principal != "" {
			req = req.WithContext(withGUIBridgeUser(withGUIBridgePrincipal(req.Context(), principal), user))
		}
		rec := httptest.NewRecorder()
		p.api.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	prepare := standingManagePath + "/prepare"
	commit := standingManagePath + "/commit"
	create := map[string]any{"action": "create", "subject": "a-perm", "tool": "write_file", "folder": "notes", "duration_minutes": 60, "max_calls": 2}
	if code, out := call(prepare, "", "", create); code != http.StatusUnauthorized {
		t.Fatalf("anonymous prepare: %d %v", code, out)
	}
	if code, out := call(prepare, "u-other", "u-other", create); code == http.StatusOK {
		t.Fatalf("other user prepare succeeded: %d %v", code, out)
	}
	if code, out := call(prepare, "u-owner", "u-owner", map[string]any{"action": "create", "subject": "a-perm", "tool": "write_file", "folder": "../outside", "duration_minutes": 60, "max_calls": 1}); code != http.StatusBadRequest {
		t.Fatalf("escaping folder: %d %v", code, out)
	}

	sign := func(in any, key *testES256Passkey) (int, map[string]any, map[string]any) {
		code, prep := call(prepare, "u-owner", "u-owner", in)
		if code != http.StatusOK {
			t.Fatalf("prepare: %d %v", code, prep)
		}
		chal, _ := base64.RawURLEncoding.DecodeString(prep["challenge"].(string))
		cdj, ad, sig := key.sign(t, chal, origin, "localhost", true)
		enc := base64.RawURLEncoding.EncodeToString
		req := map[string]any{"ticket": prep["ticket"], "assertion": map[string]string{
			"credential_id": key.id, "client_data_json": enc(cdj), "authenticator_data": enc(ad), "signature": enc(sig),
		}}
		code, out := call(commit, "u-owner", "u-owner", req)
		return code, out, req
	}
	if code, out, _ := sign(create, otherPK); code != http.StatusUnauthorized {
		t.Fatalf("wrong passkey: %d %v", code, out)
	}
	if n := len(p.committer.State().Grants); n != 0 {
		t.Fatalf("unsigned permission saved: %d", n)
	}
	code, out, req := sign(create, ownerPK)
	if code != http.StatusOK {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["grant_id"].(string)
	if code, _ := call(commit, "u-owner", "u-owner", req); code == http.StatusOK {
		t.Fatal("replayed confirmation succeeded")
	}
	code, list := call(api.StandingListPath, "u-owner", "u-owner", map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("list: %d %v", code, list)
	}
	items, _ := list["grants"].([]any)
	if len(items) != 1 {
		t.Fatalf("expected one permission: %v", list)
	}
	item := items[0].(map[string]any)
	if item["tool"] != "write_file" || item["agent"] != "a-perm" || item["calls_left"] != float64(2) {
		t.Fatalf("wrong permission details: %v", item)
	}

	var loop chatPermissionFn
	if v, ok := chatPermissionFns.Load(p); ok {
		loop = v.(chatPermissionFn)
	}
	defer chatPermissionFns.Delete(p)
	if loop == nil {
		t.Fatal("chat permissions not connected")
	}
	turn := chatloop.TurnInput{BotID: "a-perm", RequesterID: "u-owner"}
	allowed := map[string]any{"path": "notes/a.txt"}
	if got := loop(turn, "write_file", allowed, false, ""); got != id {
		t.Fatalf("permission did not cover notes/a.txt: %q", got)
	}
	if got := loop(turn, "write_file", map[string]any{"path": "notes-other/a.txt"}, false, ""); got != "" {
		t.Fatal("permission covered another folder")
	}
	if got := loop(chatloop.TurnInput{BotID: "a-otherbot", RequesterID: "u-owner"}, "write_file", allowed, false, ""); got != "" {
		t.Fatal("permission covered another bot")
	}
	if got := loop(chatloop.TurnInput{BotID: "a-perm", RequesterID: "u-other"}, "write_file", allowed, false, ""); got != "" {
		t.Fatal("permission covered another person")
	}
	if got := loop(turn, "write_file", allowed, true, id); got != id {
		t.Fatal("could not use permission")
	}
	code, out, _ = sign(map[string]any{"action": "revoke", "grant_id": id}, ownerPK)
	if code != http.StatusOK {
		t.Fatalf("revoke: %d %v", code, out)
	}
	if got := loop(turn, "write_file", allowed, false, ""); got != "" {
		t.Fatal("revoked permission still applies")
	}
	_, list = call(api.StandingListPath, "u-owner", "u-owner", map[string]any{})
	if items, _ := list["grants"].([]any); len(items) != 0 {
		t.Fatalf("revoked permission still listed: %v", list)
	}
}
