package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/auth"
	"skeinworks/shim/internal/node/dock"
	"skeinworks/shim/internal/node/egressproxy"
	"skeinworks/shim/internal/server"
	"skeinworks/shim/internal/store"
)

func startLookupDock(t *testing.T, state string) *nodeProc {
	t.Helper()
	p := &nodeProc{}
	if err := ensureLookupEgress(p); err != nil {
		t.Fatalf("egress: %v", err)
	}
	if err := registerDock(p, serveOpts{state: state}); err != nil {
		p.Close()
		t.Fatalf("registerDock: %v", err)
	}
	return p
}

func lookupCall(d *dockWiring, method, id, body, uid string) *httptest.ResponseRecorder {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, dockAPIPrefix+"/instances/"+id+"/lookups", strings.NewReader(body))
	} else {
		req = httptest.NewRequest(method, dockAPIPrefix+"/instances/"+id+"/lookups", nil)
	}
	if uid != "" {
		req = req.WithContext(context.WithValue(req.Context(), guiBridgeUserKey{}, uid))
	}
	rec := httptest.NewRecorder()
	if !d.lookupRoutes(rec, req) {
		rec.Code = -1
	}
	return rec
}

func TestLookupGrantStore_PersistsAndDeletes(t *testing.T) {
	dir := t.TempDir()
	s, err := openLookupGrantStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := egressproxy.Grant{TaskID: "agent-a", Domains: []string{"example.com", "www.example.org"}, Search: true, MaxBytes: 1 << 20, MaxRequests: 50}
	if err := s.Save(g, "owner"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := openLookupGrantStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	list, err := s2.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("reload: %v %v", list, err)
	}
	if list[0].TaskID != "agent-a" || strings.Join(list[0].Domains, ",") != "example.com,www.example.org" || !list[0].Search || list[0].MaxRequests != 50 {
		t.Fatalf("grant changed across reload: %+v", list[0])
	}
	if err := s2.Delete("agent-a"); err != nil {
		t.Fatal(err)
	}
	list, _ = s2.List()
	if len(list) != 0 {
		t.Fatalf("deleted grant still stored: %+v", list)
	}
	if _, err := filepath.Abs(dir); err != nil {
		t.Fatal(err)
	}
}

func TestLookupGrants_SurviveDockRestartAndRevokeStaysRevoked(t *testing.T) {
	state := t.TempDir()
	p := startLookupDock(t, state)
	d := p.dock
	if _, err := d.instances.Spawn(dock.SpawnRequest{AdapterType: "hermes", InstanceID: "lookup-keep", AutoStart: lookupBoolPtr(false)}); err != nil {
		t.Fatalf("spawn: %v", err)
	}
	if rec := lookupCall(d, http.MethodPost, "lookup-keep", `{"domains":["example.com"]}`, ""); rec.Code != 200 {
		t.Fatalf("grant: %d %s", rec.Code, rec.Body.String())
	}
	p.Close()

	// Restart on the same state directory: the grant must come back.
	p = startLookupDock(t, state)
	d = p.dock
	if !d.lookupGranted("lookup-keep") {
		t.Fatal("lookup grant did not survive the restart")
	}
	rec := lookupCall(d, http.MethodGet, "lookup-keep", "", "")
	var st map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if rec.Code != 200 || st["granted"] != true {
		t.Fatalf("status after restart: %d %s", rec.Code, rec.Body.String())
	}

	// Revoke, then restart again: the grant must stay gone.
	rec = lookupCall(d, http.MethodDelete, "lookup-keep", "", "")
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if rec.Code != 200 || st["granted"] != false || st["revoked"] != true {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body.String())
	}
	if d.lookupGranted("lookup-keep") {
		t.Fatal("grant still held after revoke")
	}
	// After a revoke the adult admin may allow lookups again.
	if rec := lookupCall(d, http.MethodPost, "lookup-keep", `{"domains":["example.org"]}`, ""); rec.Code != 200 {
		t.Fatalf("re-grant after revoke: %d %s", rec.Code, rec.Body.String())
	}
	if rec := lookupCall(d, http.MethodDelete, "lookup-keep", "", ""); rec.Code != 200 {
		t.Fatalf("second revoke: %d %s", rec.Code, rec.Body.String())
	}
	p.Close()

	p = startLookupDock(t, state)
	defer p.Close()
	if p.dock.lookupGranted("lookup-keep") {
		t.Fatal("revoked lookup grant came back after restart")
	}
}

func TestLookupRevoke_RemovedAgentDoesNotKeepGrant(t *testing.T) {
	state := t.TempDir()
	p := startLookupDock(t, state)
	d := p.dock
	if _, err := d.instances.Spawn(dock.SpawnRequest{AdapterType: "hermes", InstanceID: "lookup-gone", AutoStart: lookupBoolPtr(false)}); err != nil {
		t.Fatalf("spawn: %v", err)
	}
	if rec := lookupCall(d, http.MethodPost, "lookup-gone", `{"domains":["example.com"]}`, ""); rec.Code != 200 {
		t.Fatalf("grant: %d %s", rec.Code, rec.Body.String())
	}
	if err := d.instances.Remove("lookup-gone"); err != nil {
		t.Fatal(err)
	}
	d.forgetLookupGrant("lookup-gone")
	p.Close()
	p = startLookupDock(t, state)
	defer p.Close()
	list, _ := p.dock.lookupStore.List()
	if len(list) != 0 {
		t.Fatalf("removed agent's grant still saved: %+v", list)
	}
}

func TestLookupRevoke_KidAndStandardUserRefused(t *testing.T) {
	state := t.TempDir()
	st, err := store.OpenSQLite(filepath.Join(state, "gui.db"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if ok, err := server.SeedDemo(st, "DemoPassword123!", auth.Default); err != nil || !ok {
		t.Fatalf("seed: %v %v", ok, err)
	}
	srv := server.New(server.Options{Store: st})
	p := startLookupDock(t, state)
	defer p.Close()
	d := p.dock
	d.proc.gui = &guiWiring{store: st, srv: srv}
	for _, uid := range []string{"u-owner", "u-madam", "u-ym", "u-miss"} {
		info := srv.DockActorInfo(uid)
		t.Logf("%s adultAdmin=%v minor=%v", uid, info.AdultAdmin, info.Minor)
	}
	if _, err := d.instances.Spawn(dock.SpawnRequest{AdapterType: "hermes", InstanceID: "lookup-perm", AutoStart: lookupBoolPtr(false)}); err != nil {
		t.Fatalf("spawn: %v", err)
	}
	if rec := lookupCall(d, http.MethodPost, "lookup-perm", `{"domains":["example.com"]}`, "u-owner"); rec.Code != 200 {
		t.Fatalf("owner grant: %d %s", rec.Code, rec.Body.String())
	}
	for _, uid := range []string{"u-ym", "u-miss", "u-madam"} {
		if srv.DockActorInfo(uid).AdultAdmin {
			continue
		}
		rec := lookupCall(d, http.MethodDelete, "lookup-perm", "", uid)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s revoke: got %d, want 403: %s", uid, rec.Code, rec.Body.String())
		}
		if !d.lookupGranted("lookup-perm") {
			t.Fatalf("%s revoked the grant despite 403", uid)
		}
	}
	if rec := lookupCall(d, http.MethodDelete, "lookup-perm", "", "u-owner"); rec.Code != 200 || d.lookupGranted("lookup-perm") {
		t.Fatalf("owner revoke: %d %s", rec.Code, rec.Body.String())
	}
	var found bool
	_ = st.View(func(db *store.DB) error {
		for _, g := range db.GuildsOf("u-owner") {
			for _, a := range db.AuditOf(g.ID, 200) {
				if a.Action == "dock.agent.lookup_revoke" {
					found = true
				}
			}
		}
		return nil
	})
	if !found {
		t.Fatal("revocation was not written to the audit log")
	}
}

func lookupBoolPtr(b bool) *bool { return &b }
