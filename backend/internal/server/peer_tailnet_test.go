package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"skeinworks/shim/internal/store"
)

// G2-54c: the shim resolves a caller by the tailnet stable node id the whois returns, through the mirror's devices
// table. Unbound, unknown, revoked and ambiguous callers fail closed, except on the enrolment routes.

type stubDirectory struct {
	rows  map[string][]store.MirrorDevice
	err   error
	calls []string
}

func (d *stubDirectory) DevicesByTailnetID(id string) ([]store.MirrorDevice, error) {
	d.calls = append(d.calls, id)
	return d.rows[id], d.err
}

const (
	tnRaw   = "nTESTA1CNTRL"
	tnOther = "nTESTB2CNTRL"
)

func tnDevice(node, status string) store.MirrorDevice {
	return store.MirrorDevice{NodeID: node, Tier: "personal", Status: status, TailnetID: tnRaw}
}

// tnServe runs one request on path through PeerIdentity and returns the status and the peer the handler saw.
func tnServe(t *testing.T, opt func(*Options), path string) (code int, saw Peer, reached bool) {
	t.Helper()
	f := &fakeWhois{table: map[string]Peer{"100.64.0.1": {NodeID: tnRaw, User: "member"}}}
	srv := New(Options{Whois: f, Logf: func(string, ...any) {}})
	defer srv.Close()
	if opt != nil {
		opt(&srv.opt)
	}
	h := srv.PeerIdentity(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		saw, _ = peerFrom(r)
		w.WriteHeader(200)
	}))
	r := httptest.NewRequest("GET", path, nil)
	r.Header.Set("X-Forwarded-For", "100.64.0.1:40000")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	return rr.Code, saw, reached
}

func withRows(rows ...store.MirrorDevice) func(*Options) {
	return func(o *Options) { o.Devices = &stubDirectory{rows: map[string][]store.MirrorDevice{tnRaw: rows}} }
}

func TestPeerTailnet_BoundActiveCallerResolvesToItsDevice(t *testing.T) {
	code, p, reached := tnServe(t, withRows(tnDevice("node-a", "active")), "/api/auth/session")
	if code != 200 || !reached || p.NodeID != "node-a" || p.Tailnet != tnRaw || p.User != "member" {
		t.Fatalf("status %d reached %v peer %+v", code, reached, p)
	}
}

func TestPeerTailnet_FailClosed(t *testing.T) {
	cases := map[string]func(*Options){
		"unknown id":            withRows(),
		"revoked device":        withRows(tnDevice("node-a", "revoked")),
		"pending device":        withRows(tnDevice("node-a", "pending")),
		"quarantined node":      withRows(tnDevice("node-a", "quarantined")),
		"ambiguous id":          withRows(tnDevice("node-a", "active"), tnDevice("node-b", "active")),
		"no device directory":   func(o *Options) { o.Devices = nil },
		"directory read failed": func(o *Options) { o.Devices = &stubDirectory{err: errors.New("db closed")} },
		"row without a node":    withRows(tnDevice("", "active")),
	}
	for name, opt := range cases {
		code, p, reached := tnServe(t, opt, "/api/auth/session")
		if code != 403 || reached || p != (Peer{}) {
			t.Errorf("%s: status %d reached %v peer %+v", name, code, reached, p)
		}
	}
}

// A revoked row beside the one active row does not make the id ambiguous: the fold counts only active devices.
func TestPeerTailnet_RevokedBesideActiveResolvesToTheActive(t *testing.T) {
	code, p, _ := tnServe(t, withRows(tnDevice("node-old", "revoked"), tnDevice("node-new", "active")), "/api/auth/session")
	if code != 200 || p.NodeID != "node-new" {
		t.Fatalf("status %d peer %+v", code, p)
	}
}

// The enrolment routes serve a device that is not enrolled yet: any caller the mirror cannot resolve passes as
// its raw tailnet id (the ceremony token gates recovery), exactly as on the node side. A resolved caller is still
// resolved, and every other route stays closed.
func TestPeerTailnet_EnrolmentRoutesAllowTheUnresolvedAsTheirRawId(t *testing.T) {
	for _, path := range []string{"/recover/", "/recover/abc", "/static/app.js"} {
		for name, opt := range map[string]func(*Options){
			"unknown":   withRows(),
			"revoked":   withRows(tnDevice("node-a", "revoked")),
			"ambiguous": withRows(tnDevice("node-a", "active"), tnDevice("node-b", "active")),
			"no dir":    func(o *Options) { o.Devices = nil },
		} {
			code, p, reached := tnServe(t, opt, path)
			if code != 200 || !reached || p.NodeID != tnRaw || p.Tailnet != tnRaw {
				t.Errorf("%s %s: status %d reached %v peer %+v", name, path, code, reached, p)
			}
		}
		code, p, _ := tnServe(t, withRows(tnDevice("node-a", "active")), path)
		if code != 200 || p.NodeID != "node-a" {
			t.Errorf("%s: a bound caller must still resolve: %d %+v", path, code, p)
		}
	}
	for _, path := range []string{"/recover", "/recoverx/", "/api/recover/x", "/api/static/x", "/Static/x", "/", "/api/auth/session"} {
		if code, _, reached := tnServe(t, withRows(), path); code != 403 || reached {
			t.Errorf("%s: an unbound caller got %d (reached %v)", path, code, reached)
		}
	}
}

// The id the directory is asked about is the one the whois returned, never anything the client sent.
func TestPeerTailnet_OnlyTheWhoisIdIsUsed(t *testing.T) {
	d := &stubDirectory{rows: map[string][]store.MirrorDevice{tnRaw: {tnDevice("node-a", "active")}, tnOther: {tnDevice("node-evil", "active")}}}
	f := &fakeWhois{table: map[string]Peer{"100.64.0.1": {NodeID: tnRaw}}}
	srv := New(Options{Whois: f, Devices: d, Logf: func(string, ...any) {}})
	defer srv.Close()
	var saw Peer
	h := srv.PeerIdentity(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { saw, _ = peerFrom(r) }))
	r := httptest.NewRequest("GET", "/api/auth/session", nil)
	r.Header.Set("X-Forwarded-For", "100.64.0.1")
	for _, h := range []string{"X-Tailnet-Node", "X-Tailnet-Id", "X-Node-Id", "Tailscale-Node"} {
		r.Header.Set(h, tnOther)
	}
	h.ServeHTTP(httptest.NewRecorder(), r)
	if saw.NodeID != "node-a" || len(d.calls) != 1 || d.calls[0] != tnRaw {
		t.Fatalf("peer %+v, directory asked %v", saw, d.calls)
	}
}

// End to end through the real mirror: a device the node's feed bound resolves; one it never bound does not.
func TestPeerTailnet_ThroughTheRealMirror(t *testing.T) {
	st := store.NewMemory(nil)
	defer st.Close()
	if err := store.NewMirror(st).Apply(store.FeedBatch{Devices: []store.MirrorDevice{
		{NodeID: "node-a", Tier: "personal", Status: "active", TailnetID: tnRaw},
		{NodeID: "node-u", Tier: "personal", Status: "active"},
	}}, 1); err != nil {
		t.Fatal(err)
	}
	code, p, _ := tnServe(t, func(o *Options) { o.Devices = st }, "/api/auth/session")
	if code != 200 || p.NodeID != "node-a" {
		t.Fatalf("bound: %d %+v", code, p)
	}
	if code, _, _ := tnServe(t, func(o *Options) {
		o.Devices = st
		o.Whois = &fakeWhois{table: map[string]Peer{"100.64.0.1": {NodeID: tnOther}}}
	}, "/api/auth/session"); code != 403 {
		t.Fatalf("an unbound tailnet id got %d", code)
	}
}
