package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestG3NodeName_DefaultIsOSHostname(t *testing.T) {
	dir := t.TempDir()
	s, err := NewNodeNameStore(dir, func() string { return "node-a" })
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if got := s.Name(); got != "node-a" {
		t.Fatalf("default name = %q, want node-a", got)
	}
	if got := s.Default(); got != "node-a" {
		t.Fatalf("default() = %q, want node-a", got)
	}
	if s.Overridden() {
		t.Fatal("fresh store must not be overridden")
	}
}

func TestG3NodeName_OverridePersistsAndWins(t *testing.T) {
	dir := t.TempDir()
	s, err := NewNodeNameStore(dir, func() string { return "node-a" })
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	name, err := s.Set("  study node 1 ")
	if err != nil {
		t.Fatalf("set: %v", err)
	}
	if name != "study node 1" {
		t.Fatalf("set returned %q, want study node 1", name)
	}
	if !s.Overridden() {
		t.Fatal("store must report overridden after Set")
	}
	// The override survives a restart and wins over the computer name even
	// when the computer name changes.
	s2, err := NewNodeNameStore(dir, func() string { return "node-a" })
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	if got := s2.Name(); got != "study node 1" {
		t.Fatalf("reopened name = %q, want study node 1", got)
	}
	s3, err := NewNodeNameStore(dir, func() string { return "a-different-computer" })
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	if got := s3.Name(); got != "study node 1" {
		t.Fatalf("override must win, got %q", got)
	}
}

func TestG3NodeName_ResetRestoresHostname(t *testing.T) {
	dir := t.TempDir()
	s, err := NewNodeNameStore(dir, func() string { return "node-a" })
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if _, err := s.Set("study node"); err != nil {
		t.Fatalf("set: %v", err)
	}
	got := s.Reset()
	if got != "node-a" {
		t.Fatalf("reset name = %q, want node-a", got)
	}
	if s.Overridden() {
		t.Fatal("store must not be overridden after Reset")
	}
	s2, err := NewNodeNameStore(dir, func() string { return "node-a" })
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	if s2.Overridden() {
		t.Fatal("override must not survive Reset")
	}
	if got := s2.Name(); got != "node-a" {
		t.Fatalf("name after reset = %q, want node-a", got)
	}
}

func TestG3NodeName_RejectsInvalidNames(t *testing.T) {
	bad := []string{
		"",
		"   ",
		strings.Repeat("a", 65),
		"bad\nname",
		"bad\tname",
		"path/name",
		`path\name`,
		"nul\x00name",
		"semi;name",
		"quote\"name",
	}
	for _, b := range bad {
		if err := ValidateNodeName(b); err == nil {
			t.Fatalf("ValidateNodeName(%q) accepted an invalid name", b)
		}
	}
	good := []string{"node-a", "Study Node 1", "a.b_c-d", strings.Repeat("a", 64)}
	for _, g := range good {
		if err := ValidateNodeName(g); err != nil {
			t.Fatalf("ValidateNodeName(%q) refused a valid name: %v", g, err)
		}
	}
	dir := t.TempDir()
	s, err := NewNodeNameStore(dir, func() string { return "node-a" })
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if _, err := s.Set("bad\nname"); err == nil {
		t.Fatal("Set accepted an invalid name")
	}
	if s.Overridden() {
		t.Fatal("a refused Set must not change the store")
	}
}

func TestG3NodeName_HandlerLocalOnlyRefusesNonLoopback(t *testing.T) {
	dir := t.TempDir()
	s, err := NewNodeNameStore(dir, func() string { return "node-a" })
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	h := NodeNameHandler(s)
	req := httptest.NewRequest(http.MethodGet, "/v1/node/name", nil)
	req.RemoteAddr = "192.0.2.55:4321"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback GET code = %d, want 403", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "node-a") {
		t.Fatal("non-loopback client must not receive the computer name")
	}
}

func TestG3NodeName_HandlerReadRenameReset(t *testing.T) {
	dir := t.TempDir()
	s, err := NewNodeNameStore(dir, func() string { return "node-a" })
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	h := NodeNameHandler(s)

	get := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/v1/node/name", nil)
		req.RemoteAddr = "127.0.0.1:4321"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	rec := get()
	if rec.Code != http.StatusOK {
		t.Fatalf("GET code = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"name":"node-a"`) || !strings.Contains(rec.Body.String(), `"overridden":false`) {
		t.Fatalf("GET body = %s", rec.Body.String())
	}

	req := httptest.NewRequest(http.MethodPut, "/v1/node/name", strings.NewReader(`{"name":"study node"}`))
	req.RemoteAddr = "127.0.0.1:4321"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT code = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"name":"study node"`) || !strings.Contains(rec.Body.String(), `"overridden":true`) {
		t.Fatalf("PUT body = %s", rec.Body.String())
	}
	if got := s.Name(); got != "study node" {
		t.Fatalf("store name = %q, want study node", got)
	}

	req = httptest.NewRequest(http.MethodPut, "/v1/node/name", strings.NewReader(`{"name":"bad\nname"}`))
	req.RemoteAddr = "127.0.0.1:4321"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid PUT code = %d, want 400", rec.Code)
	}

	req = httptest.NewRequest(http.MethodDelete, "/v1/node/name", nil)
	req.RemoteAddr = "127.0.0.1:4321"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE code = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"name":"node-a"`) || !strings.Contains(rec.Body.String(), `"overridden":false`) {
		t.Fatalf("DELETE body = %s", rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPatch, "/v1/node/name", nil)
	req.RemoteAddr = "127.0.0.1:4321"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PATCH code = %d, want 405", rec.Code)
	}
}
