// bug-relay receives HandySwarm reports and creates GitHub issues.
// The GitHub token exists only in this service's environment.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"skeinworks/shim/pkg/bugreport"
)

type relay struct {
	token      string
	dataDir    string
	apiBase    string
	client     *http.Client
	trustProxy bool
	now        func() time.Time
	slots      chan struct{}

	mu     sync.Mutex
	limits map[string]window
}

type window struct {
	start time.Time
	count int
}

const (
	rateLimit  = 5
	rateWindow = 10 * time.Minute
	repository = "Watcherontheweb/HandySwarm"
)

func newRelay(token, dir string) *relay {
	return &relay{
		token: token, dataDir: dir, apiBase: "https://api.github.com",
		client: &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		now:    time.Now, slots: make(chan struct{}, 8), limits: map[string]window{},
	}
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func problem(w http.ResponseWriter, status int, msg string) {
	reply(w, status, map[string]string{"error": msg})
}

func (s *relay) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if s.trustProxy {
		parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
		last := strings.TrimSpace(parts[len(parts)-1])
		if _, err := netip.ParseAddr(last); err == nil {
			host = last
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.Is6() {
			// One household commonly controls an entire IPv6 /64.
			p, _ := addr.Prefix(64)
			return p.String()
		}
		return addr.String()
	}
	return host
}

func (s *relay) allow(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	w, exists := s.limits[ip]
	if exists && now.Sub(w.start) < rateWindow {
		if w.count >= rateLimit {
			return false
		}
		w.count++
		s.limits[ip] = w
		return true
	}
	if !exists && len(s.limits) >= 10000 {
		for k, v := range s.limits {
			if now.Sub(v.start) >= rateWindow {
				delete(s.limits, k)
			}
		}
		if len(s.limits) >= 10000 {
			return false
		}
	}
	s.limits[ip] = window{start: now, count: 1}
	return true
}

func fenced(s string) string {
	fence := "~~~"
	for strings.Contains(s, fence) {
		fence += "~"
	}
	return fence + "text\n" + s + "\n" + fence + "\n"
}

func title(r bugreport.Report) string {
	line := strings.Join(strings.Fields(r.WhatHappened), " ")
	// Avoid mentioning people or teams in the issue title.
	line = strings.ReplaceAll(line, "@", "＠")
	runes := []rune(line)
	if len(runes) > 90 {
		line = string(runes[:90]) + "…"
	}
	if r.Type == "suggestion" {
		return "[Suggestion] " + line
	}
	return "[Bug] " + line
}

func (s *relay) storePrivate(r bugreport.Report) (string, error) {
	if r.Email == "" && len(r.Screenshot) == 0 {
		return "", nil
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b[:])
	dir := filepath.Join(s.dataDir, id)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	if len(r.Screenshot) > 0 {
		if err := os.WriteFile(filepath.Join(dir, "screenshot.png"), r.Screenshot, 0600); err != nil {
			return "", err
		}
	}
	if r.Email != "" {
		if err := os.WriteFile(filepath.Join(dir, "contact.txt"), []byte(r.Email+"\n"), 0600); err != nil {
			return "", err
		}
	}
	return id, nil
}

func headText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n < 0 {
		n = 0
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s + "\n[Shortened]"
}

func issueCategory(r bugreport.Report) string {
	if r.Type == "suggestion" {
		return "suggestion"
	}
	if bugreport.ValidCategory(r.Category) {
		return r.Category
	}
	return bugreport.Categorize(r.WhatHappened + " " + r.TryingToDo)
}

func issueBody(r bugreport.Report, privateID string) string {
	var b strings.Builder
	section := func(name, value string, max int) {
		b.WriteString("## " + name + "\n\n")
		if strings.TrimSpace(value) == "" {
			b.WriteString("_Not provided._\n\n")
			return
		}
		b.WriteString(fenced(headText(value, max)))
		b.WriteString("\n")
	}
	grouped := map[string][]string{}
	for _, f := range r.Followups {
		if strings.TrimSpace(f.Answer) == "" {
			continue
		}
		k := f.Kind
		switch k {
		case "steps", "expected", "actual", "frequency", "started", "error":
		default:
			k = "other"
		}
		grouped[k] = append(grouped[k], f.Question+"\n"+f.Answer)
	}
	join := func(items ...string) string {
		var out []string
		for _, i := range items {
			if strings.TrimSpace(i) != "" {
				out = append(out, i)
			}
		}
		return strings.Join(out, "\n\n")
	}
	lines := join(headText(r.WhatHappened, 2000))
	summary := lines
	if r.Type == "suggestion" {
		summary = "[Suggestion] " + summary
	}
	summary += "\n\nCategory: " + issueCategory(r)

	steps := join(grouped["steps"]...)
	if r.TryingToDo != "" {
		steps = join("What the user was trying to do:\n"+r.TryingToDo, steps)
	}
	actual := join(r.WhatHappened, join(grouped["actual"]...), join(grouped["error"]...))
	frequency := join(join(grouped["frequency"]...), join(grouped["started"]...))

	env := join(
		fmt.Sprintf("App version: %s\nOS: %s\nGPU: %s", r.AppVersion, r.OS, r.GPU),
	)
	if r.Environment != "" {
		env = r.Environment
	}
	for _, item := range []struct {
		name, value string
		max         int
	}{
		{"Screen and state", r.Screen, 2500},
		{"Machines and model servers", r.Machines, 4000},
		{"Settings", r.Settings, 2000},
		{"Model connection diagnostics", r.ModelDiagnostics, 3000},
	} {
		if item.value != "" {
			env += "\n\n" + item.name + ":\n" + headText(item.value, item.max)
		}
	}

	section("Summary", summary, 2500)
	section("Steps", steps, 5000)
	section("Expected", join(grouped["expected"]...), 3000)
	section("Actual", actual, 5000)
	section("Frequency", frequency, 3000)
	if len(grouped["other"]) > 0 {
		section("Additional answers", join(grouped["other"]...), 3000)
	}
	section("Environment", env, 16000)
	b.WriteString("## Logs\n\n")
	if r.Log == "" && r.RecordedLogs == "" {
		b.WriteString("_Not provided._\n")
	}
	parts := []struct {
		name, value string
	}{
		{"Recorded detailed logs", r.RecordedLogs},
		{"Cleaned-up log", r.Log},
	}
	remaining := 60000 - b.Len() - 1000
	count := 0
	for _, p := range parts {
		if p.value != "" {
			count++
		}
	}
	for _, p := range parts {
		if p.value == "" {
			continue
		}
		limit := remaining / count
		if p.name == "Recorded detailed logs" && r.Log == "" || p.name == "Cleaned-up log" && r.RecordedLogs == "" {
			limit = remaining
		}
		value := p.value
		if len(value) > limit {
			value = "[Earlier log entries omitted]\n" + bugreport.Tail(value, limit)
		}
		written := "## " + p.name + "\n\n"
		written = "### " + p.name + "\n\n" + fenced(value) + "\n"
		b.WriteString(written)
		remaining -= len(written)
		count--
		if count == 0 {
			break
		}
	}
	if privateID != "" {
		if len(r.Screenshot) > 0 {
			b.WriteString("\nScreenshot stored privately by the report relay: ")
		} else {
			b.WriteString("\nFollow-up contact stored privately by the report relay: ")
		}
		b.WriteString("\x60" + privateID + "\x60\n")
	}
	return b.String()
}

func (s *relay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" && r.Method == http.MethodGet {
		reply(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	if r.URL.Path != "/reports" {
		problem(w, http.StatusNotFound, "Not found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		problem(w, http.StatusMethodNotAllowed, "Use POST")
		return
	}
	if !s.allow(s.clientIP(r)) {
		w.Header().Set("Retry-After", "600")
		problem(w, http.StatusTooManyRequests, "Too many reports. Try again later.")
		return
	}
	ct := strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0])
	if ct != "application/json" {
		problem(w, http.StatusUnsupportedMediaType, "Use application/json")
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		problem(w, http.StatusServiceUnavailable, "Try again later")
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, bugreport.MaxRequest))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			problem(w, http.StatusRequestEntityTooLarge, "The report is too large")
		} else {
			problem(w, http.StatusBadRequest, "Could not read report")
		}
		return
	}
	var report bugreport.Report
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&report); err != nil {
		problem(w, http.StatusBadRequest, "Malformed report")
		return
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		problem(w, http.StatusBadRequest, "Malformed report")
		return
	}
	if err := report.Validate(); err != nil {
		problem(w, http.StatusBadRequest, err.Error())
		return
	}
	report = bugreport.Clean(report, bugreport.Identity{})
	if strings.Contains(report.WhatHappened+report.TryingToDo+report.Log+report.AppVersion+report.OS+report.GPU, s.token) && s.token != "" {
		report.WhatHappened = strings.ReplaceAll(report.WhatHappened, s.token, "[secret removed]")
		report.TryingToDo = strings.ReplaceAll(report.TryingToDo, s.token, "[secret removed]")
		report.Log = strings.ReplaceAll(report.Log, s.token, "[secret removed]")
		report.AppVersion = strings.ReplaceAll(report.AppVersion, s.token, "[secret removed]")
		report.OS = strings.ReplaceAll(report.OS, s.token, "[secret removed]")
		report.GPU = strings.ReplaceAll(report.GPU, s.token, "[secret removed]")
	}
	if err := report.Validate(); err != nil {
		problem(w, http.StatusBadRequest, err.Error())
		return
	}
	privateID, err := s.storePrivate(report)
	if err != nil {
		log.Print("could not store private report data")
		problem(w, http.StatusInternalServerError, "Could not store report")
		return
	}
	// Without a GitHub token the relay keeps each report on this server instead
	// of creating a GitHub issue.
	if s.token == "" {
		n, err := s.storeLocal(report, privateID)
		if err != nil {
			log.Print("could not store report")
			problem(w, http.StatusInternalServerError, "Could not store report")
			return
		}
		reply(w, http.StatusCreated, map[string]any{"report_number": n})
		return
	}
	body, _ := json.Marshal(map[string]any{"title": title(report), "body": issueBody(report, privateID), "labels": []string{"user-report", "category:" + issueCategory(report)}})
	// Finish the request even if the app disconnects, so a created issue and its
	// private attachments can still be associated.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 25*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.apiBase+"/repos/"+repository+"/issues", bytes.NewReader(body))
	if err != nil {
		problem(w, http.StatusInternalServerError, "Could not create report")
		return
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "HandySwarm-bug-relay")
	res, err := s.client.Do(req)
	if err != nil {
		log.Print("GitHub request failed")
		problem(w, http.StatusBadGateway, "Could not create report")
		return
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		log.Printf("GitHub returned status %d", res.StatusCode)
		problem(w, http.StatusBadGateway, "Could not create report")
		return
	}
	var issue struct {
		Number int    `json:"number"`
		URL    string `json:"html_url"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&issue); err != nil || issue.Number <= 0 {
		problem(w, http.StatusBadGateway, "Could not read GitHub response")
		return
	}
	if privateID != "" {
		p := filepath.Join(s.dataDir, privateID, "issue.txt")
		if err := os.WriteFile(p, []byte(fmt.Sprintf("%d\n", issue.Number)), 0600); err != nil {
			log.Print("could not associate private report data with issue")
		}
	}
	reply(w, http.StatusCreated, map[string]any{"report_number": issue.Number, "issue_url": issue.URL})
}

func main() {
	token := strings.TrimSpace(os.Getenv("BUG_RELAY_GITHUB_TOKEN"))
	if token == "" {
		log.Print("BUG_RELAY_GITHUB_TOKEN is not set; reports will be stored on this server")
	}
	addr := os.Getenv("BUG_RELAY_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8788"
	}
	dir := os.Getenv("BUG_RELAY_DATA_DIR")
	if dir == "" {
		log.Fatal("BUG_RELAY_DATA_DIR is required")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		log.Fatal("could not create private data directory")
	}
	s := newRelay(token, dir)
	s.trustProxy = os.Getenv("BUG_RELAY_TRUST_PROXY") == "true"
	server := &http.Server{
		Addr: addr, Handler: s, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	log.Printf("bug relay listening on %s", addr)
	log.Fatal(server.ListenAndServe())
}

// storeLocal saves the whole report under the data directory and returns its number.
func (s *relay) storeLocal(r bugreport.Report, privateID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dir := filepath.Join(s.dataDir, "reports")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return 0, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range entries {
		var k int
		if _, err := fmt.Sscanf(e.Name(), "%06d", &k); err == nil && k > n {
			n = k
		}
	}
	n++
	data, err := json.MarshalIndent(map[string]any{"report_number": n, "received": s.now().UTC().Format(time.RFC3339), "private_id": privateID, "report": r}, "", "  ")
	if err != nil {
		return 0, err
	}
	if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%06d.json", n)), data, 0600); err != nil {
		return 0, err
	}
	return n, nil
}
