package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func bp(b bool) *bool { return &b }

// fakeNode serves the desktop routes like skein-node does.
func fakeNode(t *testing.T, settings NodeSettings, quit QuitCheck) (*httptest.Server, *[]string) {
	t.Helper()
	var writes []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case NodePrefsPath:
			if r.Method == http.MethodPut {
				if r.Header.Get(desktopHeader) != "1" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				b, _ := io.ReadAll(r.Body)
				writes = append(writes, string(b))
			}
			_ = json.NewEncoder(w).Encode(settings)
		case NodeQuitCheckPath:
			_ = json.NewEncoder(w).Encode(quit)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &writes
}

func TestSettingsSyncFromNodeAndFallback(t *testing.T) {
	srv, writes := fakeNode(t, NodeSettings{CloseToTray: bp(true), StartOnLogin: bp(true), BackgroundMode: "off", QuitPolicy: "approval", Source: "authority_log"}, QuitCheck{Allow: true})
	c, err := NewNodeClient(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{DeviceTier: TierMinorUsed}
	eff, err := SyncSettings(context.Background(), cfg, c)
	if err != nil {
		t.Fatal(err)
	}
	// Authority log says background off, overriding node prefs and the minor-used default.
	if eff.Source != SourceAuthority || eff.Policy.Background || eff.Policy.Quit != QuitApproval || !eff.StartOnLogin {
		t.Fatalf("effective = %+v", eff)
	}
	if _, err := c.PutSettings(context.Background(), bp(false), nil); err != nil {
		t.Fatal(err)
	}
	if len(*writes) != 1 || !strings.Contains((*writes)[0], "close_to_tray") {
		t.Fatalf("writes = %v", *writes)
	}
	srv.Close()
	eff, err = SyncSettings(context.Background(), cfg, c)
	if err == nil || eff.Source != SourceLocal || !eff.Policy.Background || eff.Policy.Quit != QuitHidden {
		t.Fatalf("offline fallback = %+v %v", eff, err)
	}
	if _, err := NewNodeClient("http://192.0.2.1:8787/"); err == nil {
		t.Fatal("non-loopback node must be refused")
	}
}

func TestResolveSettingsPrecedence(t *testing.T) {
	personal := Config{}
	if e := ResolveSettings(personal, &NodeSettings{CloseToTray: bp(true)}); e.Source != SourceNodePrefs || !e.Policy.Background {
		t.Fatalf("node prefs: %+v", e)
	}
	if e := ResolveSettings(personal, &NodeSettings{BackgroundMode: "allowed"}); e.Policy.Background {
		t.Fatalf("unknown authority value must not change policy: %+v", e)
	}
	if e := ResolveSettings(Config{StartOnLogin: true}, nil); !e.StartOnLogin || e.Source != SourceLocal {
		t.Fatalf("local: %+v", e)
	}
}

type fakeChild struct {
	stops    int
	stopErr  error
	verifyEr error
}

func (f *fakeChild) Stop() error { f.stops++; return f.stopErr }
func (f *fakeChild) VerifyStopped() error {
	if f.stops == 0 {
		return errors.New("never stopped")
	}
	return f.verifyEr
}

type fakeChecker struct {
	q   QuitCheck
	err error
}

func (f fakeChecker) CheckQuit(context.Context) (QuitCheck, error) { return f.q, f.err }

func TestQuitGuardNormalQuit(t *testing.T) {
	child := &fakeChild{}
	g := &QuitGuard{Ctrl: NewController(Policy{Background: true, Quit: QuitAllowed}), Node: fakeChecker{q: QuitCheck{Allow: true}}, Child: child}
	if r := g.Quit(context.Background(), false); r.Outcome != QuitDone || child.stops != 1 {
		t.Fatalf("normal quit: %+v stops=%d", r, child.stops)
	}
	// Node unreachable: local policy decides.
	child = &fakeChild{}
	g = &QuitGuard{Ctrl: NewController(Policy{}), Node: fakeChecker{err: errors.New("down")}, Child: child}
	if r := g.Quit(context.Background(), false); r.Outcome != QuitDone {
		t.Fatalf("offline quit: %+v", r)
	}
}

func TestQuitGuardGuardianBlockedOrDeferred(t *testing.T) {
	child := &fakeChild{}
	g := &QuitGuard{Ctrl: NewController(Policy{Background: true, Quit: QuitHidden}), Child: child}
	if r := g.Quit(context.Background(), false); r.Outcome != QuitHide || child.stops != 0 {
		t.Fatalf("hidden policy: %+v", r)
	}
	ctrl := NewController(Policy{Background: true, Quit: QuitApproval})
	g = &QuitGuard{Ctrl: ctrl, Child: child}
	if r := g.Quit(context.Background(), false); r.Outcome != QuitDeferred || child.stops != 0 || !ctrl.QuitPending() {
		t.Fatalf("approval policy: %+v", r)
	}
	// Guardian approves once: the next quit proceeds even though the node
	// reports approval required, but not if a critical operation runs.
	ctrl.ApproveQuit()
	g.Node = fakeChecker{q: QuitCheck{Allow: false, Reasons: []string{"guardian_approval_required"}}}
	if r := g.Quit(context.Background(), false); r.Outcome != QuitDone || child.stops != 1 {
		t.Fatalf("approved quit: %+v", r)
	}
	ctrl2 := NewController(Policy{Background: true, Quit: QuitApproval})
	ctrl2.OnQuit()
	ctrl2.ApproveQuit()
	child = &fakeChild{}
	g = &QuitGuard{Ctrl: ctrl2, Node: fakeChecker{q: QuitCheck{Allow: false, Reasons: []string{"guardian_approval_required", "critical_operation_running"}}}, Child: child}
	if r := g.Quit(context.Background(), false); r.Outcome != QuitDeferred || r.Reason != "critical_operation_running" || child.stops != 0 {
		t.Fatalf("approved but busy: %+v", r)
	}
	// Node-side guardian lock overrides a permissive local policy.
	child = &fakeChild{}
	g = &QuitGuard{Ctrl: NewController(Policy{}), Node: fakeChecker{q: QuitCheck{Allow: false, Reasons: []string{"guardian_quit_hidden"}}}, Child: child}
	if r := g.Quit(context.Background(), false); r.Outcome != QuitHide || child.stops != 0 {
		t.Fatalf("node hidden: %+v", r)
	}
	child = &fakeChild{}
	g = &QuitGuard{Ctrl: NewController(Policy{}), Node: fakeChecker{q: QuitCheck{Allow: false, Reasons: []string{"critical_operation_running"}, Busy: []string{"training_run"}}}, Child: child}
	if r := g.Quit(context.Background(), false); r.Outcome != QuitDeferred || child.stops != 0 {
		t.Fatalf("busy: %+v", r)
	}
}

func TestQuitGuardForcedCleanShutdown(t *testing.T) {
	child := &fakeChild{}
	g := &QuitGuard{Ctrl: NewController(Policy{Background: true, Quit: QuitHidden}), Node: fakeChecker{q: QuitCheck{Allow: false, Reasons: []string{"guardian_quit_hidden"}}}, Child: child}
	if r := g.Quit(context.Background(), true); r.Outcome != QuitDone || child.stops != 1 {
		t.Fatalf("forced: %+v", r)
	}
	child = &fakeChild{verifyEr: errors.New("orphan")}
	g.Child = child
	if r := g.Quit(context.Background(), true); r.Outcome != QuitFailed || r.Reason != "node_child_still_running" {
		t.Fatalf("orphan detected: %+v", r)
	}
}

func TestSupervisorVerifyStoppedAntiOrphan(t *testing.T) {
	s, _ := helperSupervisor(t)
	if err := s.VerifyStopped(); err != nil {
		t.Fatal("nothing started:", err)
	}
	if _, err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	pid := s.ChildPID()
	if pid <= 0 {
		t.Fatal("no child pid")
	}
	if err := s.VerifyStopped(); err == nil {
		t.Fatal("running child must fail verification")
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyStopped(); err != nil {
		t.Fatal("after stop:", err)
	}
	if processAlive(pid) {
		t.Fatalf("child pid %d still exists", pid)
	}
}

type memRunKey struct{ v map[string]string }

func (m *memRunKey) Get(n string) (string, bool, error) { v, ok := m.v[n]; return v, ok, nil }
func (m *memRunKey) Set(n, v string) error              { m.v[n] = v; return nil }
func (m *memRunKey) Delete(n string) error              { delete(m.v, n); return nil }

func checkAutostartLifecycle(t *testing.T, mgr *AutostartManager) {
	t.Helper()
	if on, err := mgr.IsInstalled(); err != nil || on {
		t.Fatalf("fresh: %v %v", on, err)
	}
	for i := 0; i < 2; i++ { // idempotent
		if err := mgr.Install(); err != nil {
			t.Fatal(err)
		}
	}
	if on, err := mgr.IsInstalled(); err != nil || !on {
		t.Fatalf("installed: %v %v", on, err)
	}
	if err := mgr.Remove(); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Remove(); err != nil {
		t.Fatal("remove twice:", err)
	}
	if on, _ := mgr.IsInstalled(); on {
		t.Fatal("still installed after remove")
	}
}

func TestAutostartInstallRemoveLinuxAndMac(t *testing.T) {
	home := t.TempDir()
	cfg := filepath.Join(t.TempDir(), "xdg")
	lx, err := NewAutostartManager(AutostartEnv{GOOS: "linux", Home: home, ConfigHome: cfg, Exe: "/opt/Skein Works/skeinworks-desktop"})
	if err != nil {
		t.Fatal(err)
	}
	if lx.Entry().Path != filepath.Join(cfg, "autostart", "handyswarm.desktop") {
		t.Fatalf("linux path %s", lx.Entry().Path)
	}
	checkAutostartLifecycle(t, lx)
	lx2, _ := NewAutostartManager(AutostartEnv{GOOS: "linux", Home: home, ConfigHome: filepath.Join(home, ".config"), Exe: "/opt/skeinworks-desktop"})
	if err := lx2.Install(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(home, ".config", "autostart", "handyswarm.desktop"))
	if err != nil || !strings.Contains(string(b), "--tray") {
		t.Fatalf("linux default path: %v %q", err, b)
	}
	// A stale entry pointing at another executable is not "installed".
	_ = os.WriteFile(lx2.Entry().Path, []byte("old"), 0o644)
	if on, _ := lx2.IsInstalled(); on {
		t.Fatal("stale entry counted as installed")
	}
	mac, err := NewAutostartManager(AutostartEnv{GOOS: "darwin", Home: home, Exe: "/Applications/SkeinWorks.app/Contents/MacOS/skeinworks-desktop"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(mac.Entry().Path, filepath.Join("Library", "LaunchAgents", "org.skeinworks.desktop.plist")) {
		t.Fatalf("mac path %s", mac.Entry().Path)
	}
	checkAutostartLifecycle(t, mac)
	if _, err := NewAutostartManager(AutostartEnv{GOOS: "linux", ConfigHome: "relative", Exe: "/x"}); err == nil {
		t.Fatal("relative config dir should fail")
	}
}

func TestAutostartInstallRemoveWindowsRunKey(t *testing.T) {
	rk := &memRunKey{v: map[string]string{}}
	w, err := NewAutostartManager(AutostartEnv{GOOS: "windows", Exe: `C:Program FilesSkeinWorksskeinworks-desktop.exe`, RunKey: rk})
	if err != nil {
		t.Fatal(err)
	}
	checkAutostartLifecycle(t, w)
	_ = w.Install()
	if rk.v["HandySwarm"] != `"C:Program FilesSkeinWorksskeinworks-desktop.exe" --tray` {
		t.Fatalf("run value %q", rk.v["HandySwarm"])
	}
}

func TestExternalSigningURLValidation(t *testing.T) {
	good := []string{
		"http://127.0.0.1:8787/signin/abc",
		"http://localhost:8787/sign/req-1",
		"http://127.0.0.1:8787/signin/abc#nonce=xyz&key=QQ",
		"http://127.0.0.1:8787/auth/passkey",
	}
	for _, g := range good {
		if _, err := ValidateExternalSigningURL(g, 8787, SigningOrigin{}); err != nil {
			t.Errorf("good %q refused: %v", g, err)
		}
	}
	bad := []string{
		"http://example.invalid:8787/signin/abc",
		"http://127.0.0.1.example.invalid:8787/signin/abc",
		"https://127.0.0.1:8787/signin/abc",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"http://127.0.0.1:9999/signin/abc",
		"http://127.0.0.1/signin/abc",
		"http://[::1]:8787/signin/abc",
		"http://user@127.0.0.1:8787/signin/abc",
		"http://127.0.0.1:8787/signin/a;rm",
		"http://127.0.0.1:8787/signin/a|b",
		"http://127.0.0.1:8787/signin/a b",
		"http://127.0.0.1:8787/signin/a&calc",
		"http://127.0.0.1:8787/signin/$(id)",
		"http://127.0.0.1:8787/signin/`id`",
		"http://127.0.0.1:8787/",
		"http://127.0.0.1:8787/api/channels",
		"http://127.0.0.1:8787/signin/../api",
		"http://127.0.0.1:8787/signin/%2e%2e",
		"http://127.0.0.1:8787/signin/a\n",
		"",
	}
	for _, b := range bad {
		if _, err := ValidateExternalSigningURL(b, 8787, SigningOrigin{}); err == nil {
			t.Errorf("bad %q accepted", b)
		}
	}
	if _, err := ValidateExternalSigningURL(good[0], 0, SigningOrigin{}); err == nil {
		t.Error("no active node port must refuse")
	}
}

func TestOpenExternalSigningURLUsesOSBrowser(t *testing.T) {
	for goos, want := range map[string]string{"linux": "xdg-open", "darwin": "open", "windows": "rundll32"} {
		var got []string
		o := &ExternalOpener{GOOS: goos, Port: func() int { return 8787 }, Run: func(name string, args ...string) error {
			got = append([]string{name}, args...)
			return nil
		}}
		if err := o.OpenExternalSigningURL("http://127.0.0.1:8787/signin/abc"); err != nil {
			t.Fatal(err)
		}
		if len(got) == 0 || got[0] != want || got[len(got)-1] != "http://127.0.0.1:8787/signin/abc" {
			t.Fatalf("%s: %v", goos, got)
		}
		if goos == "windows" && got[1] != "url.dll,FileProtocolHandler" {
			t.Fatalf("windows args %v", got)
		}
		got = nil
		if err := o.OpenExternalSigningURL("http://evil.invalid:8787/signin/abc"); err == nil || got != nil {
			t.Fatalf("%s: invalid URL launched browser: %v", goos, got)
		}
	}
}

func TestSigningHandoff(t *testing.T) {
	var opened []string
	opener := &ExternalOpener{GOOS: "linux", Port: func() int { return 8787 }, Run: func(name string, args ...string) error {
		opened = append(opened, args[len(args)-1])
		return nil
	}}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/x" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, "{}")
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<html><head><title>x</title></head><body>ui</body></html>")
	})
	h := SigningHandoff(next, opener, func() int { return 8787 })

	req := httptest.NewRequest("GET", "http://wails/signin/abc", nil)
	req.Header.Set("Sec-Fetch-Dest", "document")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if len(opened) != 1 || opened[0] != "http://127.0.0.1:8787/signin/abc" || strings.Contains(rec.Body.String(), "<body>ui") {
		t.Fatalf("navigation handoff: opened=%v body=%q", opened, rec.Body)
	}

	req = httptest.NewRequest("GET", "http://wails/", nil)
	req.Header.Set("Sec-Fetch-Dest", "document")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), SigningScriptPath) || !strings.Contains(rec.Body.String(), "<body>ui</body>") {
		t.Fatalf("script not injected: %q", rec.Body)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "http://wails/api/x", nil))
	if rec.Body.String() != "{}" {
		t.Fatalf("api passthrough: %q", rec.Body)
	}

	post := func(body string, hdr bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "http://wails"+SigningBridgePath, strings.NewReader(body))
		if hdr {
			req.Header.Set(desktopHeader, "1")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := post(`{"url":"http://127.0.0.1:8787/signin/z"}`, false); rec.Code != http.StatusForbidden {
		t.Fatalf("bridge without header = %d", rec.Code)
	}
	if rec := post(`{"url":"https://sign.example/signin/z"}`, true); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bridge external = %d", rec.Code)
	}
	if len(opened) != 1 {
		t.Fatalf("refused bridge calls opened browser: %v", opened)
	}
	opener.ClearPendingSigning()
	if rec := post(`{"url":"http://127.0.0.1:8787/signin/z#nonce=a&key=b"}`, true); rec.Code != 200 || len(opened) != 2 {
		t.Fatalf("bridge good = %d opened=%v", rec.Code, opened)
	}
}

func TestExternalSigningConfiguredHost(t *testing.T) {
	secure := "https" + "://"
	origin := SigningOrigin{Scheme: "https", Host: "sign.example"}
	for _, g := range []string{
		secure + "sign.example/signin/abc#nonce=n&key=k",
		secure + "sign.example:443/sign/req-1",
		secure + "SIGN.example/auth/passkey",
	} {
		if _, err := ValidateExternalSigningURL(g, 8787, origin); err != nil {
			t.Errorf("configured signing host %q refused: %v", g, err)
		}
	}
	withPort := SigningOrigin{Scheme: "https", Host: "sign.example:8443"}
	if _, err := ValidateExternalSigningURL(secure+"sign.example:8443/signin/a", 8787, withPort); err != nil {
		t.Errorf("configured port refused: %v", err)
	}
	bad := []string{
		secure + "evil.example/signin/abc",
		secure + "sign.example.evil.example/signin/abc",
		secure + "sign.example:8443/signin/abc",
		secure + "sign.example/api/channels",
		secure + "sign.example/signin/../admin",
		secure + "user" + "@" + "sign.example/signin/abc",
		secure + "sign.example/signin/a;b",
		"http" + "://" + "sign.example/signin/abc",
		secure + "sign.example/signin/a|b",
	}
	for _, b := range bad {
		if _, err := ValidateExternalSigningURL(b, 8787, origin); err == nil {
			t.Errorf("bad %q accepted", b)
		}
	}
	// Without a reported origin, or with a plain-http origin, https is refused.
	if _, err := ValidateExternalSigningURL(secure+"sign.example/signin/a", 8787, SigningOrigin{}); err == nil {
		t.Error("https accepted without a reported signing origin")
	}
	if _, err := ValidateExternalSigningURL(secure+"sign.example/signin/a", 8787, SigningOrigin{Scheme: "http", Host: "sign.example"}); err == nil {
		t.Error("https accepted for a plain-http reported origin")
	}
	// Loopback still works with an origin configured.
	if _, err := ValidateExternalSigningURL("http://127.0.0.1:8787/signin/abc", 8787, origin); err != nil {
		t.Errorf("loopback refused: %v", err)
	}
	var opened []string
	o := &ExternalOpener{GOOS: "linux", Port: func() int { return 8787 }, Origin: func() SigningOrigin { return origin },
		Run: func(name string, args ...string) error { opened = append(opened, args[0]); return nil }}
	if err := o.OpenExternalSigningURL(secure + "sign.example/signin/abc"); err != nil || len(opened) != 1 {
		t.Fatalf("configured host open: %v %v", err, opened)
	}
	if err := o.OpenExternalSigningURL(secure + "evil.example/signin/abc"); err == nil || len(opened) != 1 {
		t.Fatalf("external host opened: %v %v", err, opened)
	}
	o.ClearPendingSigning()
	if err := o.OpenExternalSigningURL("http://localhost:8787/signin/abc"); err != nil || len(opened) != 2 {
		t.Fatalf("loopback open: %v %v", err, opened)
	}
}

type approvalNode struct {
	state    string
	requests int
	consumed []string
	busy     bool
}

func (a *approvalNode) RequestQuitApproval(context.Context) (*QuitApprovalRecord, error) {
	a.requests++
	if a.state == "" || a.state == "consumed" || a.state == "denied" {
		a.state = "pending"
	}
	return &QuitApprovalRecord{ID: "q1", State: a.state}, nil
}

func (a *approvalNode) ConsumeQuitApproval(_ context.Context, id string) error {
	a.consumed = append(a.consumed, id)
	a.state = "consumed"
	return nil
}

func (a *approvalNode) CheckQuit(context.Context) (QuitCheck, error) {
	q := QuitCheck{Allow: true, QuitPolicy: "approval", Approval: &QuitApprovalRecord{ID: "q1", State: a.state}}
	if a.state != "approved" {
		q.Allow = false
		q.Reasons = append(q.Reasons, "guardian_approval_required")
	}
	if a.busy {
		q.Allow = false
		q.Reasons = append(q.Reasons, "critical_operation_running")
		q.Busy = []string{"training_run"}
	}
	return q, nil
}

func TestQuitGuardGuardianApprovalThroughNode(t *testing.T) {
	an := &approvalNode{}
	child := &fakeChild{}
	deferredCalls := 0
	ctrl := NewController(Policy{Background: true, Quit: QuitApproval})
	g := &QuitGuard{Ctrl: ctrl, Node: an, Approvals: an, Child: child, OnDeferred: func() { deferredCalls++ }}
	if r := g.Quit(context.Background(), false); r.Outcome != QuitDeferred || an.requests != 1 || child.stops != 0 || !g.WaitingForApproval() {
		t.Fatalf("first quit: %+v requests=%d", r, an.requests)
	}
	// Still pending.
	if r := g.Quit(context.Background(), false); r.Outcome != QuitDeferred || child.stops != 0 {
		t.Fatalf("pending poll: %+v", r)
	}
	// Guardian approves, but a training run is active: still deferred.
	an.state = "approved"
	an.busy = true
	if r := g.Quit(context.Background(), false); r.Outcome != QuitDeferred || r.Reason != "critical_operation_running" || child.stops != 0 {
		t.Fatalf("approved but busy: %+v", r)
	}
	an.busy = false
	if r := g.Quit(context.Background(), false); r.Outcome != QuitDone || child.stops != 1 {
		t.Fatalf("approved quit: %+v", r)
	}
	if len(an.consumed) != 1 || an.consumed[0] != "q1" || g.WaitingForApproval() {
		t.Fatalf("approval not consumed: %v", an.consumed)
	}
	if deferredCalls == 0 {
		t.Fatal("OnDeferred never called")
	}
	// Guardian denial keeps it deferred.
	an2 := &approvalNode{state: "denied"}
	child = &fakeChild{}
	g = &QuitGuard{Ctrl: NewController(Policy{Background: true, Quit: QuitApproval}), Node: an2, Approvals: an2, Child: child}
	if r := g.Quit(context.Background(), false); r.Outcome != QuitDeferred || child.stops != 0 {
		t.Fatalf("denied: %+v", r)
	}
}

func TestNodeClientQuitApprovalAndSigningOrigin(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case NodePrefsPath:
			_, _ = io.WriteString(w, `{"signing_host":"sign.example","signing_scheme":"https"}`)
		case NodeQuitRequestPath:
			if r.Header.Get(desktopHeader) != "1" {
				w.WriteHeader(403)
				return
			}
			b, _ := io.ReadAll(r.Body)
			got = append(got, string(b))
			_, _ = io.WriteString(w, `{"request":{"id":"q9","state":"pending"}}`)
		}
	}))
	defer srv.Close()
	c, err := NewNodeClient(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.GetSettings(context.Background())
	if err != nil || s.SigningHost != "sign.example" || s.SigningScheme != "https" {
		t.Fatalf("settings: %+v %v", s, err)
	}
	rec, err := c.RequestQuitApproval(context.Background())
	if err != nil || rec == nil || rec.ID != "q9" {
		t.Fatalf("request: %+v %v", rec, err)
	}
	if err := c.ConsumeQuitApproval(context.Background(), "q9"); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !strings.Contains(got[1], "consume") {
		t.Fatalf("posts: %v", got)
	}
}
