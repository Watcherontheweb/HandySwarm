package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"skeinworks/shim/internal/auth"
	"skeinworks/shim/internal/server"
	"skeinworks/shim/internal/store"
)

// TestLANUnpairNotice_OnlyToPairingAddress checks that the removal notice is
// sent only to the address the pairing was made with, and is never retried on
// this computer's own loopback address.
func TestLANUnpairNotice_OnlyToPairingAddress(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	mgr := newLANPeerManager(t.TempDir(), &nodeProc{nodeKey: priv}, false)
	defer mgr.Close()

	var hits atomic.Int32
	loop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer loop.Close()
	port := loop.Listener.Addr().String()[strings.LastIndex(loop.Listener.Addr().String(), ":")+1:]

	// Paired over the network at an address that does not answer.
	mgr.notifyUnpaired(lanPeerRecord{NodeID: "remote", Addr: "192.0.2.10:" + port})
	if n := hits.Load(); n != 0 {
		t.Fatalf("removal notice for a network pairing was retried on loopback (%d hits)", n)
	}

	// Paired over loopback: the saved address is the loopback address itself.
	mgr.notifyUnpaired(lanPeerRecord{NodeID: "local", Addr: loop.Listener.Addr().String()})
	if n := hits.Load(); n != 1 {
		t.Fatalf("removal notice for a loopback pairing did not reach the pairing address (hits %d)", n)
	}
}

func pairingAccessWiring(t *testing.T) (*swarmWiring, *lanPeerManager, *server.Server) {
	t.Helper()
	state := t.TempDir()
	st, err := store.OpenSQLite(filepath.Join(state, "gui.db"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if ok, err := server.SeedDemo(st, "DemoPassword123!", auth.Default); err != nil || !ok {
		t.Fatalf("seed: %v %v", ok, err)
	}
	srv := server.New(server.Options{Store: st})
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	proc := &nodeProc{nodeKey: priv}
	proc.gui = &guiWiring{store: st, srv: srv}
	mgr := newLANPeerManager(state, proc, false)
	t.Cleanup(mgr.Close)
	proc.lanPeer = mgr
	return &swarmWiring{proc: proc}, mgr, srv
}

func lanCall(s *swarmWiring, uid, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, lanPrefix+path, strings.NewReader(body))
	if uid != "" {
		req = req.WithContext(withGUIBridgeUser(req.Context(), uid))
	}
	req = req.WithContext(context.WithValue(req.Context(), guiBridgePrincipalKey{}, "test"))
	rec := httptest.NewRecorder()
	s.handleLANRoutes(rec, req)
	return rec
}

// TestLANPairing_OnlyAdultOwnerOrAdmin checks that removing a computer, adding
// a computer and making a new pairing code need an adult owner or
// administrator, while the person at the computer (local socket) still can.
func TestLANPairing_OnlyAdultOwnerOrAdmin(t *testing.T) {
	s, mgr, srv := pairingAccessWiring(t)
	var denied, allowed []string
	for _, uid := range []string{"u-owner", "u-madam", "u-ym", "u-miss"} {
		info := srv.DockActorInfo(uid)
		t.Logf("%s adultAdmin=%v minor=%v human=%v", uid, info.AdultAdmin, info.Minor, info.Human)
		if info.AdultAdmin {
			allowed = append(allowed, uid)
		} else {
			denied = append(denied, uid)
		}
	}
	if len(denied) < 2 || len(allowed) == 0 {
		t.Fatalf("demo accounts do not cover both sides: allowed %v denied %v", allowed, denied)
	}
	childSeen, memberSeen := false, false
	for _, uid := range denied {
		info := srv.DockActorInfo(uid)
		if info.Minor {
			childSeen = true
		} else if info.Human {
			memberSeen = true
		}
	}
	if !childSeen || !memberSeen {
		t.Fatalf("need a child account and an ordinary adult member among %v", denied)
	}

	for _, uid := range denied {
		before := mgr.pairCode
		for _, c := range []struct{ method, path, body string }{
			{http.MethodPost, "/unpair", `{"node_id":"someone"}`},
			{http.MethodPost, "/pair", `{"addr":"127.0.0.1:9","pair_code":"AAAAAA"}`},
			{http.MethodPost, "/rotate-code", `{}`},
		} {
			rec := lanCall(s, uid, c.method, c.path, c.body)
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "pairing_manage_forbidden") {
				t.Errorf("%s %s: got %d %s, want 403 pairing_manage_forbidden", uid, c.path, rec.Code, rec.Body.String())
			}
		}
		if mgr.pairCode != before {
			t.Errorf("%s changed the pairing code", uid)
		}
		rec := lanCall(s, uid, http.MethodGet, "/discovery", "")
		var d struct {
			Local struct {
				PairCode string `json:"pair_code"`
			} `json:"local"`
			CanManage *bool `json:"can_manage_pairing"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &d)
		if rec.Code != http.StatusOK || d.Local.PairCode != "" || d.CanManage == nil || *d.CanManage {
			t.Errorf("%s discovery: %d %s", uid, rec.Code, rec.Body.String())
		}
	}

	for _, uid := range append(allowed, "") {
		rec := lanCall(s, uid, http.MethodPost, "/rotate-code", `{}`)
		if rec.Code != http.StatusOK {
			t.Errorf("%q rotate-code: %d %s", uid, rec.Code, rec.Body.String())
		}
		rec = lanCall(s, uid, http.MethodPost, "/unpair", `{"node_id":"someone"}`)
		if rec.Code != http.StatusOK {
			t.Errorf("%q unpair: %d %s", uid, rec.Code, rec.Body.String())
		}
		// Adding reaches the pairing attempt (bad address or unreachable), not a refusal.
		rec = lanCall(s, uid, http.MethodPost, "/pair", `{"addr":"127.0.0.1:9","pair_code":"AAAAAA"}`)
		if rec.Code == http.StatusForbidden {
			t.Errorf("%q pair refused: %d %s", uid, rec.Code, rec.Body.String())
		}
		rec = lanCall(s, uid, http.MethodGet, "/discovery", "")
		if !strings.Contains(rec.Body.String(), mgr.pairCode) || !strings.Contains(rec.Body.String(), `"can_manage_pairing":true`) {
			t.Errorf("%q discovery hid the code: %s", uid, rec.Body.String())
		}
	}
}
