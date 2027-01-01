package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"image"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"skeinworks/shim/internal/store"
	"skeinworks/shim/pkg/bugreport"
)

func TestAlphaWarningPreferencePerUser(t *testing.T) {
	e := newEnv(t, nil)
	owner, kid := e.login("u-owner"), e.login("u-ym")
	get := func(c string) bool {
		r := e.do("GET", "/api/users/@me/prefs", nil, reqOpt{cookie: c})
		var p struct {
			Dismissed bool   `json:"alpha_warning_dismissed"`
			Version   string `json:"app_version"`
		}
		r.json(t, &p)
		if r.status != 200 || p.Version == "" {
			t.Fatalf("prefs: %d %s", r.status, r.body)
		}
		return p.Dismissed
	}
	if get(owner) || get(kid) {
		t.Fatal("warning dismissed before first login")
	}
	if r := e.do("PUT", "/api/users/@me/prefs", map[string]any{"alpha_warning_dismissed": true}, reqOpt{cookie: kid}); r.status != 200 {
		t.Fatalf("dismiss: %d %s", r.status, r.body)
	}
	if !get(e.login("u-ym")) {
		t.Fatal("dismissal did not persist across sessions")
	}
	if get(owner) {
		t.Fatal("one user's dismissal affected another user")
	}
	_ = e.srv.view(func(db *store.DB) error {
		if v, _ := db.UserPref("u-ym", "feature_tour"); v != "" {
			t.Errorf("dismissing warning changed tour status to %q", v)
		}
		return nil
	})
}

func TestSupportReportsForEveryUser(t *testing.T) {
	e := newEnv(t, nil)
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USER", "private-test-user")
	if err := os.MkdirAll(filepath.Join(cache, "SkeinWorks"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "SkeinWorks", "desktop-node.log"), []byte("token=desktop-secret\nuser private-test-user at 198.51.100.23\n"), 0600); err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	c := e.srv.support()
	off := ""
	c.folders = []string{folder}
	c.endpoint = &off
	t.Cleanup(func() { supportConfigs.Delete(e.srv) })

	if r := e.do("POST", "/api/support/preview", map[string]any{}, reqOpt{}); r.status != 401 {
		t.Fatalf("anonymous preview: %d", r.status)
	}
	kid := e.login("u-ym")
	var shot bytes.Buffer
	_ = png.Encode(&shot, image.NewRGBA(image.Rect(0, 0, 2, 2)))
	in := map[string]any{
		"type": "bug", "what_happened": "Window froze", "trying_to_do": "Open chat",
		"include_log": true, "include_screenshot": true, "screenshot": shot.Bytes(),
		"client_log": "pairing code=PRIVATE123",
	}
	r := e.do("POST", "/api/support/preview", in, reqOpt{cookie: kid})
	if r.status != 200 {
		t.Fatalf("preview: %d %s", r.status, r.body)
	}
	var preview struct {
		Report bugreport.Report `json:"report"`
	}
	r.json(t, &preview)
	for _, secret := range []string{"desktop-secret", "private-test-user", "198.51.100.23", "PRIVATE123"} {
		if strings.Contains(preview.Report.Log, secret) {
			t.Errorf("preview contains %q", secret)
		}
	}
	if preview.Report.AppVersion == "" || preview.Report.OS == "" || preview.Report.GPU == "" {
		t.Fatalf("missing system information: %+v", preview.Report)
	}
	in["log"] = preview.Report.Log

	r = e.do("POST", "/api/support/send", in, reqOpt{cookie: kid})
	var saved struct {
		Status string `json:"status"`
		Path   string `json:"path"`
	}
	r.json(t, &saved)
	if r.status != 200 || saved.Status != "saved" || filepath.Dir(saved.Path) != folder {
		t.Fatalf("fallback: %d %s", r.status, r.body)
	}
	z, err := zip.OpenReader(saved.Path)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, f := range z.File {
		rd, _ := f.Open()
		files[f.Name], _ = io.ReadAll(rd)
		rd.Close()
	}
	z.Close()
	var archived bugreport.Report
	if err := json.Unmarshal(files["report.json"], &archived); err != nil || archived.WhatHappened != "Window froze" {
		t.Fatalf("saved report: %v %s", err, files["report.json"])
	}
	if !bytes.Equal(files["screenshot.png"], shot.Bytes()) {
		t.Fatal("saved ZIP missing screenshot")
	}

	var mu sync.Mutex
	var received []bugreport.Report
	failing := false
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if failing {
			w.WriteHeader(503)
			return
		}
		var got bugreport.Report
		_ = json.NewDecoder(r.Body).Decode(&got)
		received = append(received, got)
		w.WriteHeader(201)
		_, _ = w.Write([]byte("{\"report_number\":7}"))
	}))
	defer relay.Close()
	endpoint := relay.URL
	c.endpoint = &endpoint

	owner := e.login("u-owner")
	in["type"] = "suggestion"
	in["include_log"] = false
	in["include_screenshot"] = false
	r = e.do("POST", "/api/support/send", in, reqOpt{cookie: owner})
	var sent struct {
		Status string `json:"status"`
		Number int    `json:"report_number"`
	}
	r.json(t, &sent)
	if r.status != 200 || sent.Status != "sent" || sent.Number != 7 {
		t.Fatalf("send: %d %s", r.status, r.body)
	}
	mu.Lock()
	if len(received) != 1 || received[0].Type != "suggestion" || received[0].Log != "" || len(received[0].Screenshot) != 0 {
		t.Error("relay received incorrect report or excluded attachments")
	}
	failing = true
	mu.Unlock()

	r = e.do("POST", "/api/support/send", in, reqOpt{cookie: owner})
	r.json(t, &saved)
	if r.status != 200 || saved.Status != "saved" {
		t.Fatalf("failed send fallback: %d %s", r.status, r.body)
	}
	entries, _ := os.ReadDir(folder)
	if len(entries) != 2 {
		t.Fatalf("expected two distinct ZIP files, got %d", len(entries))
	}

	in["email"] = "not an email"
	if r := e.do("POST", "/api/support/send", in, reqOpt{cookie: owner}); r.status != 400 {
		t.Fatalf("invalid email: %d %s", r.status, r.body)
	}
}
