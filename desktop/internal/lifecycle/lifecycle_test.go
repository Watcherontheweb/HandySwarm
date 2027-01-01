package lifecycle

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func boolp(b bool) *bool { return &b }

func TestPolicyDefaults(t *testing.T) {
	cases := []struct {
		cfg  Config
		want Policy
	}{
		{Config{}, Policy{false, QuitAllowed}},
		{Config{DeviceTier: TierPersonal}, Policy{false, QuitAllowed}},
		{Config{DeviceTier: TierShared}, Policy{false, QuitAllowed}},
		{Config{DeviceTier: TierMinorUsed}, Policy{true, QuitHidden}},
		{Config{DeviceTier: TierMinorUsed, BackgroundMode: boolp(false)}, Policy{false, QuitHidden}},
		{Config{DeviceTier: TierPersonal, BackgroundMode: boolp(true)}, Policy{true, QuitAllowed}},
		{Config{DeviceTier: TierMinorUsed, QuitPolicy: QuitApproval}, Policy{true, QuitApproval}},
	}
	for i, c := range cases {
		if got := c.cfg.Policy(); got != c.want {
			t.Errorf("case %d: got %+v want %+v", i, got, c.want)
		}
	}
}

func ids(items []TrayItem) string {
	var s []string
	for _, it := range items {
		s = append(s, it.ID)
	}
	return strings.Join(s, ",")
}

func TestCloseAndQuitPolicy(t *testing.T) {
	// Background OFF: close quits, no tray.
	off := NewController(Policy{false, QuitAllowed})
	if off.OnClose() != ActionQuit || off.OnQuit() != ActionQuit || off.TrayVisible() {
		t.Fatal("background OFF should quit on close and show no tray")
	}
	// Background ON, Quit allowed (adult device).
	on := NewController(Policy{true, QuitAllowed})
	if on.OnClose() != ActionHide || on.OnQuit() != ActionQuit || !on.TrayVisible() {
		t.Fatal("background ON: close hides, Quit exits")
	}
	if got := ids(on.TrayMenu(true)); got != "open,status,quit" {
		t.Fatalf("menu = %s", got)
	}
	if on.TrayMenu(true)[1].Label != "Running in background" || on.TrayMenu(true)[1].Enabled {
		t.Fatal("status line should be greyed 'Running in background'")
	}
	// Background ON, Quit hidden (minor-used default): quit becomes hide.
	hid := NewController(Policy{true, QuitHidden})
	if hid.OnClose() != ActionHide || hid.OnQuit() != ActionHide {
		t.Fatal("hidden quit policy must turn quit into hide")
	}
	if got := ids(hid.TrayMenu(true)); got != "open,status" {
		t.Fatalf("hidden menu = %s", got)
	}
	// Background ON, approval-gated quit.
	ap := NewController(Policy{true, QuitApproval})
	if ap.OnQuit() != ActionAskApproval || !ap.QuitPending() {
		t.Fatal("approval policy should ask first")
	}
	if ap.OnClose() != ActionHide {
		t.Fatal("close still hides while approval is pending")
	}
	if ap.StatusLine(true) != "Waiting for approval to quit" {
		t.Fatal("pending status")
	}
	if !ap.ApproveQuit() || ap.OnQuit() != ActionQuit {
		t.Fatal("one approval allows one quit")
	}
	if ap.OnQuit() != ActionAskApproval {
		t.Fatal("approval is single use")
	}
	ap.DenyQuit()
	if ap.QuitPending() || ap.ApproveQuit() {
		t.Fatal("deny clears the pending request")
	}
	// Guardian turns background OFF: close exits again.
	hid.SetPolicy(Policy{false, QuitHidden})
	if hid.OnClose() != ActionQuit || hid.TrayVisible() {
		t.Fatal("background OFF after sync should exit on close")
	}
}

func TestConfigLoadAndValidate(t *testing.T) {
	dir := t.TempDir()
	missing, err := LoadConfig(filepath.Join(dir, "none.json"))
	if err != nil || missing.DeviceTier != "" {
		t.Fatalf("missing config: %+v %v", missing, err)
	}
	p := filepath.Join(dir, "desktop.json")
	os.WriteFile(p, []byte(`{"node":{"url":"http://127.0.0.1:8787/"},"device_tier":"minor-used"}`), 0o600)
	c, err := LoadConfig(p)
	if err != nil || c.Node.URL == "" || c.Policy().Quit != QuitHidden {
		t.Fatalf("load: %+v %v", c, err)
	}
	for _, bad := range []string{
		`{"device_tier":"robot"}`,
		`{"quit_policy":"maybe"}`,
		`{"node":{"url":"http://192.0.2.10:8787"}}`,
		`{"node":{"url":"https://127.0.0.1:8787"}}`,
		`{"typo":1}`,
	} {
		os.WriteFile(p, []byte(bad), 0o600)
		if _, err := LoadConfig(p); err == nil {
			t.Errorf("expected error for %s", bad)
		}
	}
	for _, ok := range []string{"http://localhost:8787/", "http://[::1]:8787/", "http://127.0.0.1:1"} {
		if _, err := LoopbackURL(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
}

func TestServeArgs(t *testing.T) {
	n := NodeConfig{State: "s", Socket: "k", SigningHost: "sign.example", Dist: "d", ExtraArgs: []string{"-hostname", "node"}}
	got := strings.Join(ServeArgs(n, "127.0.0.1:9000"), " ")
	want := "serve -state s -socket k -signing-host sign.example -gui-listen 127.0.0.1:9000 -dist d -hostname node"
	if got != want {
		t.Fatalf("args = %q", got)
	}
	if n.ShouldStart() != true || (NodeConfig{URL: "http://127.0.0.1:1/", State: "s", Socket: "k", SigningHost: "h"}).ShouldStart() {
		t.Fatal("ShouldStart")
	}
	if (NodeConfig{State: "s"}).ShouldStart() {
		t.Fatal("partial node config must not start a node")
	}
}

// TestHelperNode is not a test: it is the fake skein-node child process.
func TestHelperNode(t *testing.T) {
	if os.Getenv("SKEIN_DESKTOP_HELPER") != "1" {
		return
	}
	args := os.Args
	addr := ""
	for i, a := range args {
		if a == "-gui-listen" && i+1 < len(args) {
			addr = args[i+1]
		}
	}
	if log := os.Getenv("SKEIN_DESKTOP_HELPER_ARGS"); log != "" {
		os.WriteFile(log, []byte(strings.Join(args, " ")), 0o600)
	}
	if os.Getenv("SKEIN_DESKTOP_HELPER_EXIT") == "1" {
		os.Exit(3)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		os.Exit(4)
	}
	http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
	os.Exit(0)
}

func helperSupervisor(t *testing.T, extraEnv ...string) (*Supervisor, string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	argLog := filepath.Join(t.TempDir(), "args.txt")
	t.Setenv("SKEIN_DESKTOP_HELPER", "1")
	t.Setenv("SKEIN_DESKTOP_HELPER_ARGS", argLog)
	for i := 0; i+1 < len(extraEnv); i += 2 {
		t.Setenv(extraEnv[i], extraEnv[i+1])
	}
	s := NewSupervisor(NodeOptions{
		Node:         NodeConfig{Binary: exe, State: "st", Socket: "so", SigningHost: "sign.example", Dist: "dist", ExtraArgs: []string{"-test.run=TestHelperNode"}},
		ReadyTimeout: 15 * time.Second,
		StopTimeout:  5 * time.Second,
	})
	return s, argLog
}

func TestSupervisorStartsWaitsAndStopsChild(t *testing.T) {
	s, argLog := helperSupervisor(t)
	u, err := s.Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !s.Owned() || !s.Running() {
		t.Fatal("child should be owned and running")
	}
	pu, _ := url.Parse(u)
	if pu.Hostname() != "127.0.0.1" || pu.Port() == "" {
		t.Fatalf("child GUI must be loopback, got %s", u)
	}
	resp, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	b, _ := os.ReadFile(argLog)
	if !strings.Contains(string(b), "serve -state st -socket so -signing-host sign.example -gui-listen "+pu.Host) || !strings.Contains(string(b), "-dist dist") {
		t.Fatalf("child args = %q", b)
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if s.Running() {
		t.Fatal("child still running after Stop")
	}
	if err := s.Stop(); err != nil {
		t.Fatal("second Stop:", err)
	}
	if c, err := net.DialTimeout("tcp", pu.Host, time.Second); err == nil {
		c.Close()
		t.Fatal("child GUI port still open after Stop")
	}
}

func TestSupervisorReportsChildExit(t *testing.T) {
	s, _ := helperSupervisor(t, "SKEIN_DESKTOP_HELPER_EXIT", "1")
	start := time.Now()
	if _, err := s.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "exited") {
		t.Fatalf("want exited error, got %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("did not notice child exit promptly")
	}
	if s.Running() {
		t.Fatal("running after exit")
	}
}

func TestSupervisorAttachNeverStopsNode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer srv.Close()
	s := NewSupervisor(NodeOptions{Node: NodeConfig{URL: srv.URL + "/"}})
	u, err := s.Start(context.Background())
	if err != nil || u != srv.URL+"/" {
		t.Fatalf("attach: %s %v", u, err)
	}
	if s.Owned() {
		t.Fatal("attached node must not be owned")
	}
	s.Stop()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal("attached node was stopped:", err)
	}
	resp.Body.Close()

	none := NewSupervisor(NodeOptions{})
	if u, err := none.Start(context.Background()); u != "" || err != nil {
		t.Fatalf("no node configured: %q %v", u, err)
	}
	bad := NewSupervisor(NodeOptions{Node: NodeConfig{URL: "http://192.0.2.5:80/"}})
	if _, err := bad.Start(context.Background()); err == nil {
		t.Fatal("non-loopback attach must be refused")
	}
}

func TestProxyRewritesHostAndOrigin(t *testing.T) {
	var gotHost, gotOrigin, gotRef, gotXFF, gotPath string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost, gotOrigin, gotRef, gotXFF, gotPath = r.Host, r.Header.Get("Origin"), r.Header.Get("Referer"), r.Header.Get("X-Forwarded-For"), r.URL.Path
		io.WriteString(w, "from node")
	}))
	defer backend.Close()
	target, _ := url.Parse(backend.URL)
	h := NewUIHandler(target, fstest.MapFS{"index.html": {Data: []byte("fallback")}})

	req := httptest.NewRequest("POST", "wails://wails/api/node/v1/bench/lab/history?x=1", strings.NewReader("{}"))
	req.Header.Set("Origin", "wails://wails")
	req.Header.Set("Referer", "wails://wails/bench")
	req.Header.Set("X-Forwarded-For", "192.0.2.9")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Body.String() != "from node" {
		t.Fatalf("body = %q", rec.Body.String())
	}
	if gotHost != target.Host || gotOrigin != "http://"+target.Host || gotRef != "http://"+target.Host+"/bench" || gotXFF != "" || gotPath != "/api/node/v1/bench/lab/history" {
		t.Fatalf("host=%q origin=%q ref=%q xff=%q path=%q", gotHost, gotOrigin, gotRef, gotXFF, gotPath)
	}

	// GET without Origin stays without Origin.
	req = httptest.NewRequest("GET", "wails://wails/", nil)
	h.ServeHTTP(httptest.NewRecorder(), req)
	if gotOrigin != "" {
		t.Fatalf("origin added: %q", gotOrigin)
	}
}

func TestProxyFallbackWhenNodeDown(t *testing.T) {
	port, _ := FreeLoopbackPort()
	target, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d/", port))
	fb := fstest.MapFS{"index.html": {Data: []byte("fallback page")}}
	h := NewUIHandler(target, fb)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "wails://wails/", nil))
	if rec.Body.String() != "fallback page" {
		t.Fatalf("root fallback = %q", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "wails://wails/api/x", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("api while down = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	NewUIHandler(nil, fb).ServeHTTP(rec, httptest.NewRequest("GET", "wails://wails/", nil))
	if rec.Body.String() != "fallback page" {
		t.Fatal("no target should serve fallback")
	}
}

func TestAutostartDescriptors(t *testing.T) {
	home := filepath.Join(string(filepath.Separator), "home", "example")
	mac, err := Autostart("darwin", home, "/Applications/SkeinWorks.app/Contents/MacOS/skeinworks-desktop")
	if err != nil || mac.Kind != "file" || !strings.HasSuffix(mac.Path, filepath.Join("Library", "LaunchAgents", "org.skeinworks.desktop.plist")) {
		t.Fatalf("darwin: %+v %v", mac, err)
	}
	if !strings.Contains(mac.Content, "<string>--tray</string>") || !strings.Contains(mac.Content, "<key>RunAtLoad</key>") {
		t.Fatalf("darwin plist: %s", mac.Content)
	}
	win, err := Autostart("windows", "", `C:\Program Files\SkeinWorks\skeinworks-desktop.exe`)
	if err != nil || win.Kind != "registry" || !strings.HasSuffix(win.RegistryKey, `\CurrentVersion\Run`) || win.RegistryValue != `"C:\Program Files\SkeinWorks\skeinworks-desktop.exe" --tray` {
		t.Fatalf("windows: %+v %v", win, err)
	}
	lx, err := Autostart("linux", home, "/opt/Skein Works/skeinworks-desktop")
	if err != nil || !strings.HasSuffix(lx.Path, filepath.Join(".config", "autostart", "handyswarm.desktop")) {
		t.Fatalf("linux: %+v %v", lx, err)
	}
	if !strings.Contains(lx.Content, "Exec=\"/opt/Skein Works/skeinworks-desktop\" --tray\n") {
		t.Fatalf("linux desktop: %s", lx.Content)
	}
	lx2, _ := Autostart("linux", home, "/opt/skeinworks/skeinworks-desktop")
	if !strings.Contains(lx2.Content, "Exec=/opt/skeinworks/skeinworks-desktop --tray\n") {
		t.Fatalf("linux plain path: %s", lx2.Content)
	}
	if _, err := Autostart("plan9", home, "/x"); err == nil {
		t.Fatal("unsupported OS should fail")
	}
	if _, err := Autostart("linux", home, ""); err == nil {
		t.Fatal("empty exe should fail")
	}
	// Descriptors are plain data and serialize for review.
	if _, err := json.Marshal(lx); err != nil {
		t.Fatal(err)
	}
	// Building descriptors must not create anything.
	if _, err := os.Stat(filepath.Join(home, ".config")); !os.IsNotExist(err) {
		t.Fatal("autostart descriptor wrote to disk")
	}
}
