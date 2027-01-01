package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func desktopTestHandler(t *testing.T) (http.Handler, string) {
	dir := t.TempDir()
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ui")) })
	return newDesktopRoutes(&nodeProc{}, dir, next), dir
}

func desktopDo(h http.Handler, method, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://127.0.0.1:8787"+path, strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:50000"
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestDesktopPrefsReadWriteAndPersist(t *testing.T) {
	h, dir := desktopTestHandler(t)
	rec := desktopDo(h, "GET", desktopPrefsPath, "", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"source":"desktop_prefs"`) {
		t.Fatalf("initial GET: %d %s", rec.Code, rec.Body)
	}
	if rec := desktopDo(h, "PUT", desktopPrefsPath, `{"close_to_tray":true}`, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("write without desktop header = %d", rec.Code)
	}
	dh := map[string]string{desktopHeader: "1"}
	rec = desktopDo(h, "PUT", desktopPrefsPath, `{"close_to_tray":true,"start_on_login":true}`, dh)
	if rec.Code != 200 {
		t.Fatalf("PUT: %d %s", rec.Code, rec.Body)
	}
	// Partial update keeps the other field.
	rec = desktopDo(h, "PUT", desktopPrefsPath, `{"start_on_login":false}`, dh)
	var a desktopPrefsAnswer
	if err := json.Unmarshal(rec.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	if a.CloseToTray == nil || !*a.CloseToTray || a.StartOnLogin == nil || *a.StartOnLogin {
		t.Fatalf("partial update: %s", rec.Body)
	}
	if _, err := os.Stat(filepath.Join(dir, "gui", desktopPrefsFile)); err != nil {
		t.Fatal("prefs not persisted:", err)
	}
	// A new handler over the same state dir reads the stored values.
	h2 := newDesktopRoutes(&nodeProc{}, dir, http.NotFoundHandler())
	rec = desktopDo(h2, "GET", desktopPrefsPath, "", nil)
	if !strings.Contains(rec.Body.String(), `"close_to_tray":true`) {
		t.Fatalf("reload: %s", rec.Body)
	}
	if rec := desktopDo(h, "PUT", desktopPrefsPath, `{"background_mode":"off"}`, dh); rec.Code != http.StatusBadRequest {
		t.Fatalf("authority field in write must be refused, got %d", rec.Code)
	}
	if rec := desktopDo(h, "DELETE", desktopPrefsPath, "", dh); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE = %d", rec.Code)
	}
}

func TestDesktopRoutesGuards(t *testing.T) {
	h, _ := desktopTestHandler(t)
	req := httptest.NewRequest("GET", "http://example.invalid:8787"+desktopPrefsPath, nil)
	req.RemoteAddr = "127.0.0.1:1"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("foreign Host = %d", rec.Code)
	}
	req = httptest.NewRequest("GET", "http://127.0.0.1:8787"+desktopPrefsPath, nil)
	req.RemoteAddr = "192.0.2.9:1"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback peer = %d", rec.Code)
	}
	if rec := desktopDo(h, "GET", desktopPrefsPath, "", map[string]string{"Sec-Fetch-Site": "cross-site"}); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site = %d", rec.Code)
	}
	if rec := desktopDo(h, "GET", "/", "", nil); rec.Body.String() != "ui" {
		t.Fatalf("other paths must reach the UI handler, got %q", rec.Body)
	}
}

func TestDesktopQuitCheck(t *testing.T) {
	h, _ := desktopTestHandler(t)
	rec := desktopDo(h, "GET", desktopQuitCheckPath, "", nil)
	var a desktopQuitAnswer
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &a) != nil || !a.Allow || len(a.Reasons) != 0 {
		t.Fatalf("quit-check: %d %s", rec.Code, rec.Body)
	}
	if rec := desktopDo(h, "POST", desktopQuitCheckPath, "", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST quit-check = %d", rec.Code)
	}
}

func TestDesktopRoutesOnLiveGUIListener(t *testing.T) {
	cwA := newCWAuth()
	stateDir := newCWState(t, cwA)
	sockPath := filepath.Join(cwSockDir(t), "node.sock")
	distDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(distDir, "index.html"), []byte("<!doctype html><html><body>ui</body></html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	nowMs := int64(1766100000000)
	clock := func() int64 { nowMs += 1000; return nowMs }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o := serveOpts{state: stateDir, socket: sockPath, signingHost: cwHost, allowUIDs: []uint32{uint32(os.Getuid())}, guiListen: "127.0.0.1:0", dist: distDir, guiDB: filepath.Join(stateDir, "gui", "app.db")}
	p, err := buildNode(ctx, o, clock, rand.Reader, cwWhois{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.api.Start(); err != nil {
		t.Fatal(err)
	}
	if err := p.startGUI(o); err != nil {
		t.Fatal(err)
	}
	base := "http://" + p.gui.Addr()
	hc := &http.Client{Timeout: 5 * time.Second}
	get := func(path string) (int, string) {
		resp, err := hc.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get(desktopPrefsPath); code != 200 || !strings.Contains(body, "desktop_prefs") {
		t.Fatalf("GET prefs on live GUI: %d %s", code, body)
	}
	req, _ := http.NewRequest(http.MethodPut, base+desktopPrefsPath, strings.NewReader(`{"start_on_login":true}`))
	req.Header.Set(desktopHeader, "1")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(b), `"start_on_login":true`) {
		t.Fatalf("PUT prefs on live GUI: %d %s", resp.StatusCode, b)
	}
	if code, body := get(desktopQuitCheckPath); code != 200 || !strings.Contains(body, `"allow":true`) {
		t.Fatalf("quit-check on live GUI: %d %s", code, body)
	}
	if code, body := get("/"); code != 200 || !strings.Contains(body, "ui") {
		t.Fatalf("UI still served: %d %s", code, body)
	}
}
