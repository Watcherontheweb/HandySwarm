package main

import (
	"bytes"
	"encoding/json"
	"image"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/pkg/bugreport"
)

func send(s *relay, body []byte, ip string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/reports", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = ip + ":1234"
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func fixture() bugreport.Report {
	return bugreport.Report{Schema: 1, Type: "bug", WhatHappened: "The window froze", TryingToDo: "Open a model", AppVersion: "0.1.0-alpha", OS: "linux", GPU: "test GPU"}
}

func encode(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func TestRelayCreatesIssueAndStoresPrivateAttachments(t *testing.T) {
	var issue struct {
		Title  string   `json:"title"`
		Body   string   `json:"body"`
		Labels []string `json:"labels"`
	}
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/repos/Watcherontheweb/HandySwarm/issues" {
			t.Errorf("unexpected GitHub request %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer test-relay-token" {
			t.Error("missing relay authentication")
		}
		_ = json.NewDecoder(r.Body).Decode(&issue)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("{\"number\":42,\"html_url\":\"https://github.com/Watcherontheweb/HandySwarm/issues/42\"}"))
	}))
	defer gh.Close()
	s := newRelay("test-relay-token", t.TempDir())
	s.apiBase = gh.URL
	r := fixture()
	r.Email = "person@example.org"
	r.Log = "password=very-private\nconnected to " + "192" + ".168.1.20 from /home/" + "alice/file"
	r.WhatHappened += " test-relay-token"
	var shot bytes.Buffer
	_ = png.Encode(&shot, image.NewRGBA(image.Rect(0, 0, 2, 2)))
	r.Screenshot = shot.Bytes()
	w := send(s, encode(r), "198.51.100.1")
	if w.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var out struct {
		Number int `json:"report_number"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out.Number != 42 || len(issue.Labels) != 2 || issue.Labels[0] != "user-report" || issue.Labels[1] != "category:crash" {
		t.Fatalf("unexpected issue or response: %+v %s", issue, w.Body.String())
	}
	for _, secret := range []string{"very-private", "192" + ".168.1.20", "/home/" + "alice", "person@example.org", "test-relay-token"} {
		if strings.Contains(issue.Body+issue.Title, secret) {
			t.Errorf("public issue contains %q", secret)
		}
	}
	entries, err := os.ReadDir(s.dataDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("private storage: %v %d", err, len(entries))
	}
	dir := filepath.Join(s.dataDir, entries[0].Name())
	got, err := os.ReadFile(filepath.Join(dir, "screenshot.png"))
	if err != nil || !bytes.Equal(got, shot.Bytes()) {
		t.Fatal("screenshot not stored")
	}
	contact, _ := os.ReadFile(filepath.Join(dir, "contact.txt"))
	if strings.TrimSpace(string(contact)) != r.Email {
		t.Fatal("contact not stored")
	}
	number, _ := os.ReadFile(filepath.Join(dir, "issue.txt"))
	if strings.TrimSpace(string(number)) != "42" {
		t.Fatal("private data not associated with issue")
	}
}

func TestRelayLimitsAndErrors(t *testing.T) {
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer gh.Close()
	s := newRelay("test", t.TempDir())
	s.apiBase = gh.URL
	now := time.Now()
	s.now = func() time.Time { return now }
	if w := send(s, encode(fixture()), "198.51.100.2"); w.Code != http.StatusBadGateway {
		t.Fatalf("GitHub failure: %d", w.Code)
	}
	if w := send(s, []byte("{"), "198.51.100.2"); w.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON: %d", w.Code)
	}
	bad := fixture()
	bad.Screenshot = []byte("not an image")
	if w := send(s, encode(bad), "198.51.100.2"); w.Code != http.StatusBadRequest {
		t.Fatalf("bad screenshot: %d", w.Code)
	}
	if w := send(s, bytes.Repeat([]byte("a"), bugreport.MaxRequest+1), "198.51.100.2"); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("large body: %d", w.Code)
	}
	send(s, []byte("{"), "198.51.100.2")
	req := httptest.NewRequest("POST", "/reports", bytes.NewReader(encode(fixture())))
	req.RemoteAddr = "198.51.100.2:1234"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("rate limit: %d", w.Code)
	}
	if w := send(s, []byte("{"), "198.51.100.3"); w.Code != http.StatusBadRequest {
		t.Fatalf("another IP was limited: %d", w.Code)
	}
	now = now.Add(rateWindow)
	if w := send(s, []byte("{"), "198.51.100.2"); w.Code != http.StatusBadRequest {
		t.Fatalf("rate limit did not reset: %d", w.Code)
	}
}

func TestRelayIssueTemplate(t *testing.T) {
	r := fixture()
	r.Category = "pairing"
	r.Screen = "Screen: /settings"
	r.Environment = "Build: abc123"
	r.Machines = "Paired computer 1: connected"
	r.Settings = "Routing mode: auto"
	r.Log = "recent log"
	r.RecordedLogs = "detailed log"
	r.Followups = []bugreport.Followup{
		{Kind: "steps", Question: "Steps?", Answer: "Opened pairing"},
		{Kind: "expected", Question: "Expected?", Answer: "Computer appears"},
		{Kind: "frequency", Question: "How often?", Answer: "Every time"},
		{Kind: "started", Question: "When?", Answer: "After an update"},
		{Kind: "error", Question: "Error?", Answer: "Pairing rejected"},
	}
	body := issueBody(r, "")
	last := -1
	for _, h := range []string{"Summary", "Steps", "Expected", "Actual", "Frequency", "Environment", "Logs"} {
		i := strings.Index(body, "## "+h+"\n")
		if i <= last {
			t.Fatalf("section %s missing or out of order:\n%s", h, body)
		}
		last = i
	}
	for _, want := range []string{"Opened pairing", "Computer appears", "Every time", "After an update", "Pairing rejected", "Screen: /settings", "Build: abc123", "Paired computer 1: connected", "Routing mode: auto", "recent log", "detailed log"} {
		if !strings.Contains(body, want) {
			t.Errorf("issue missing %q", want)
		}
	}
	if issueCategory(r) != "pairing" {
		t.Errorf("category: %s", issueCategory(r))
	}
	r.Category = ""
	if issueCategory(r) != "crash" {
		t.Errorf("inferred category: %s", issueCategory(r))
	}
	r.Log = strings.Repeat("a long log line\n", 7000)
	r.RecordedLogs = r.Log
	r.WhatHappened = strings.Repeat("description ", 600)
	if got := issueBody(r, "private"); len(got) > 62000 {
		t.Errorf("issue too large: %d", len(got))
	}
	r.Type = "suggestion"
	if issueCategory(r) != "suggestion" {
		t.Errorf("suggestion category: %s", issueCategory(r))
	}
}
