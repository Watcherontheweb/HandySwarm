package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStartHiddenSettingsPersistAndPreserveConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "desktop.json")
	initial := `{"node":{"binary":"/example/engine","port":12345},"device_tier":"personal","background_mode":false,"quit_policy":"allowed","start_hidden":false}`
	if err := os.WriteFile(path, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _ := LoadConfig(path)
	ctrl := NewController(cfg.Policy())
	s := NewStartHiddenSettings(path, ctrl, nil)
	h := s.Wrap(http.NotFoundHandler())
	call := func(method, body string, header bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, StartHiddenPath, strings.NewReader(body))
		if header {
			r.Header.Set(desktopHeader, "1")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	check := func(w *httptest.ResponseRecorder, want bool) {
		t.Helper()
		var a startHiddenAnswer
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &a) != nil || !a.Desktop || a.StartHidden != want {
			t.Fatalf("response %d %s, want start_hidden=%v", w.Code, w.Body.String(), want)
		}
		saved, err := LoadConfig(path)
		if err != nil || saved.StartHidden != want || saved.Node.Binary != "/example/engine" || saved.Node.Port != 12345 || saved.QuitPolicy != QuitAllowed {
			t.Fatalf("saved config %+v, %v", saved, err)
		}
	}
	check(call("GET", "", false), false)
	for _, body := range []string{"", "{}", "null", "{}", `{"start_hidden":"yes"}`, `{"start_hidden":true,"node":{}}`, `{"start_hidden":true} {}`} {
		if w := call("POST", body, true); w.Code != http.StatusBadRequest {
			t.Errorf("body %q: status %d", body, w.Code)
		}
	}
	if w := call("POST", `{"start_hidden":true}`, false); w.Code != http.StatusForbidden {
		t.Errorf("write without header: %d", w.Code)
	}
	cross := httptest.NewRequest("POST", StartHiddenPath, strings.NewReader(`{"start_hidden":true}`))
	cross.Header.Set(desktopHeader, "1")
	cross.Header.Set("Sec-Fetch-Site", "cross-site")
	cw := httptest.NewRecorder()
	h.ServeHTTP(cw, cross)
	if cw.Code != http.StatusForbidden {
		t.Errorf("cross-site write: %d", cw.Code)
	}
	if w := call("DELETE", "", true); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("DELETE: %d", w.Code)
	}
	check(call("POST", `{"start_hidden":true}`, true), true)
	saved, _ := LoadConfig(path)
	if !saved.Policy().Background || !ctrl.TrayVisible() {
		t.Fatal("enabling hidden start must enable background mode")
	}
	check(call("POST", `{"start_hidden":false}`, true), false)

	// A guardian's signed background-off policy is never overridden.
	s.get = func(context.Context) (NodeSettings, error) { return NodeSettings{BackgroundMode: "off"}, nil }
	if w := call("POST", `{"start_hidden":true}`, true); w.Code != http.StatusConflict {
		t.Errorf("authority override: %d", w.Code)
	}
	check(call("GET", "", false), false)

	// Stored node preferences take priority over the local file.
	off := false
	nodePrefs := NodeSettings{CloseToTray: &off}
	s.get = func(context.Context) (NodeSettings, error) { return nodePrefs, nil }
	s.enable = func(_ context.Context, on bool) error { nodePrefs.CloseToTray = &on; return nil }
	check(call("POST", `{"start_hidden":true}`, true), true)
	if nodePrefs.CloseToTray == nil || !*nodePrefs.CloseToTray {
		t.Fatal("node preference still disables background mode")
	}
	check(call("POST", `{"start_hidden":false}`, true), false)

	s.get = func(context.Context) (NodeSettings, error) { return NodeSettings{}, errors.New("offline") }
	if w := call("POST", `{"start_hidden":true}`, true); w.Code != http.StatusServiceUnavailable {
		t.Errorf("offline node: %d", w.Code)
	}
	check(call("GET", "", false), false)

	if err := os.WriteFile(path, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if w := call("POST", `{"start_hidden":false}`, true); w.Code == http.StatusOK {
		t.Fatal("corrupt settings should not be overwritten")
	}
	if b, _ := os.ReadFile(path); string(b) != "broken" {
		t.Fatal("corrupt settings changed")
	}

	missing := filepath.Join(t.TempDir(), "new", "desktop.json")
	if err := SaveStartHidden(missing, true, true); err != nil {
		t.Fatal(err)
	}
	if c, err := LoadConfig(missing); err != nil || !c.StartHidden {
		t.Fatalf("missing config: %+v %v", c, err)
	}
}

func TestStartHiddenPeriodicSyncKeepsNewBackgroundMode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()
	node, err := NewNodeClient(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "desktop.json")
	ctrl := NewController(Policy{})
	s := NewStartHiddenSettings(path, ctrl, node)
	r := httptest.NewRequest("POST", StartHiddenPath, strings.NewReader(`{"start_hidden":true}`))
	r.Header.Set(desktopHeader, "1")
	w := httptest.NewRecorder()
	s.Wrap(http.NotFoundHandler()).ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if err := s.Sync(context.Background(), Config{}, node); err != nil {
		t.Fatal(err)
	}
	if !ctrl.TrayVisible() {
		t.Fatal("periodic sync reverted background mode")
	}
}
