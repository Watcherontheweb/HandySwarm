package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/store"
	"skeinworks/shim/pkg/bugreport"
)

// Set this to the bug relay's full URL (HTTPS address ending in /reports).
// Until then, reports are saved as ZIP files on the user's computer.
const defaultBugReportEndpoint = "https://collector.handyswarm.com/bugs/reports"

type supportConfig struct {
	mu       sync.Mutex
	endpoint *string
	folders  []string
	client   *http.Client
	gpu      string
	gpuAt    time.Time
}

var supportConfigs sync.Map // *Server -> *supportConfig

func (s *Server) support() *supportConfig {
	c, _ := supportConfigs.LoadOrStore(s, &supportConfig{})
	return c.(*supportConfig)
}

func (s *Server) bugReportEndpoint() string {
	c := s.support()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.endpoint != nil {
		return *c.endpoint
	}
	if e := strings.TrimSpace(os.Getenv("HANDYSWARM_BUG_REPORT_ENDPOINT")); e != "" {
		return e
	}
	return defaultBugReportEndpoint
}

type diagnosticLogs struct {
	mu   sync.Mutex
	text string
}

var recentDiagnosticLogs diagnosticLogs

func recordDiagnostic(format string, args ...any) {
	line := time.Now().UTC().Format(time.RFC3339) + " " + fmt.Sprintf(format, args...)
	recentDiagnosticLogs.mu.Lock()
	defer recentDiagnosticLogs.mu.Unlock()
	recentDiagnosticLogs.text = bugreport.Tail(recentDiagnosticLogs.text+line+"\n", 64<<10)
}

func (s *Server) registerSupportRoutes() {
	s.handle("POST /api/support/preview", s.api(s.previewSupportReport))
	s.handle("POST /api/support/send", s.api(s.sendSupportReport))
	s.handle("POST /api/support/recording", s.api(s.supportRecording))
	s.handle("POST /api/support/followups", s.api(s.supportFollowups))
}

func (s *Server) supportIdentity(me string) bugreport.Identity {
	var id bugreport.Identity
	id.Home, _ = os.UserHomeDir()
	if u, err := user.Current(); err == nil {
		id.Usernames = append(id.Usernames, u.Username, u.Name)
		if _, short, ok := strings.Cut(u.Username, "\\"); ok {
			id.Usernames = append(id.Usernames, short)
		}
	}
	for _, k := range []string{"USER", "USERNAME", "LOGNAME"} {
		id.Usernames = append(id.Usernames, os.Getenv(k))
	}
	if h, err := os.Hostname(); err == nil {
		id.Hostnames = append(id.Hostnames, h)
	}
	id.Hostnames = append(id.Hostnames, os.Getenv("COMPUTERNAME"))
	_ = s.view(func(db *store.DB) error {
		for _, u := range db.AllUsers() {
			if u != nil {
				id.Usernames = append(id.Usernames, u.Username, u.DisplayName)
			}
		}
		return nil
	})
	return id
}

func readLogTail(path string, limit int64) string {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	truncated := info.Size() > limit
	if truncated {
		if _, err := f.Seek(-limit, io.SeekEnd); err != nil {
			return ""
		}
	}
	data, _ := io.ReadAll(io.LimitReader(f, limit))
	s := string(data)
	if truncated {
		// Drop the partial first line, which could start in the middle of a secret.
		if _, rest, ok := strings.Cut(s, "\n"); ok {
			return rest
		}
		return ""
	}
	return s
}

func supportLocalRequest(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return false
	}
	for _, h := range []string{"X-Forwarded-For", "Forwarded", "X-Real-IP", "Tailscale-User-Login"} {
		if r.Header.Get(h) != "" {
			return false
		}
	}
	return true
}

func supportCommand(ctx context.Context, name string, args ...string) string {
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, name, args...)
	cmd.WaitDelay = 200 * time.Millisecond
	hideSupportCommand(cmd)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func (s *Server) supportGPU(ctx context.Context) string {
	c := s.support()
	c.mu.Lock()
	if !c.gpuAt.IsZero() && time.Since(c.gpuAt) < 10*time.Minute {
		g := c.gpu
		c.mu.Unlock()
		return g
	}
	c.mu.Unlock()
	g := supportCommand(ctx, "nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader")
	if g == "" {
		switch runtime.GOOS {
		case "windows":
			g = supportCommand(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "(Get-CimInstance Win32_VideoController | Select-Object -ExpandProperty Name) -join '; '")
		case "darwin":
			g = supportCommand(ctx, "sh", "-c", "/usr/sbin/system_profiler SPDisplaysDataType | /usr/bin/grep -E 'Chipset Model|Total Number of Cores|VRAM'")
		case "linux":
			out := supportCommand(ctx, "lspci")
			var lines []string
			for _, l := range strings.Split(out, "\n") {
				low := strings.ToLower(l)
				if strings.Contains(low, "vga") || strings.Contains(low, "3d controller") || strings.Contains(low, "display controller") {
					if _, rest, ok := strings.Cut(l, ": "); ok {
						l = rest
					}
					lines = append(lines, l)
				}
			}
			g = strings.Join(lines, "; ")
		}
	}
	g = strings.Join(strings.Fields(g), " ")
	if len(g) > 900 {
		g = strings.ToValidUTF8(g[:900], "")
	}
	c.mu.Lock()
	c.gpu, c.gpuAt = g, time.Now()
	c.mu.Unlock()
	return g
}

func supportOS() string {
	name := runtime.GOOS
	switch runtime.GOOS {
	case "linux":
		data, _ := os.ReadFile("/etc/os-release")
		for _, l := range strings.Split(string(data), "\n") {
			if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
				name = strings.Trim(v, "\"")
				break
			}
		}
	case "windows":
		name = "Windows"
	case "darwin":
		name = "macOS"
	}
	if len(name) > 250 {
		name = strings.ToValidUTF8(name[:250], "")
	}
	return name + " (" + runtime.GOARCH + ")"
}

type supportInput struct {
	Type           string               `json:"type"`
	WhatHappened   string               `json:"what_happened"`
	TryingToDo     string               `json:"trying_to_do"`
	Email          string               `json:"email"`
	IncludeLog     bool                 `json:"include_log"`
	IncludeShot    bool                 `json:"include_screenshot"`
	Log            *string              `json:"log"`
	ClientLog      string               `json:"client_log"`
	Screenshot     []byte               `json:"screenshot"`
	GPU            string               `json:"gpu"`
	Screen         string               `json:"screen"`
	ClientSettings string               `json:"client_settings"`
	Details        *supportDetails      `json:"details"`
	Followups      []bugreport.Followup `json:"followups"`
}

func (s *Server) prepareSupportReport(r *http.Request, me string) (bugreport.Report, error) {
	var in supportInput
	if r.Body == nil {
		return bugreport.Report{}, fail(http.StatusBadRequest, "Malformed JSON body")
	}
	data, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, bugreport.MaxRequest))
	if err != nil {
		return bugreport.Report{}, fail(http.StatusRequestEntityTooLarge, "The report is too large")
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return bugreport.Report{}, fail(http.StatusBadRequest, "Malformed JSON body")
	}
	id := s.supportIdentity(me)
	out := bugreport.Report{
		Schema: 1, Type: in.Type, WhatHappened: in.WhatHappened, TryingToDo: in.TryingToDo,
		Email: strings.TrimSpace(in.Email), AppVersion: bugreport.Version, OS: supportOS(), GPU: s.supportGPU(r.Context()),
	}
	if out.GPU == "" {
		out.GPU = in.GPU
	}
	if out.GPU == "" {
		out.GPU = "Unknown"
	}
	if in.IncludeLog {
		if in.Log != nil {
			// Reuse the snapshot the user previewed.
			out.Log = *in.Log
		} else {
			var logs strings.Builder
			if supportLocalRequest(r) {
				if dir, err := os.UserCacheDir(); err == nil {
					if l := readLogTail(filepath.Join(dir, "SkeinWorks", "desktop-node.log"), 64<<10); l != "" {
						logs.WriteString(l)
						logs.WriteString("\n")
					}
				}
			}
			recentDiagnosticLogs.mu.Lock()
			logs.WriteString(recentDiagnosticLogs.text)
			recentDiagnosticLogs.mu.Unlock()
			if in.ClientLog != "" {
				logs.WriteString("\nApp window:\n")
				logs.WriteString(bugreport.Tail(in.ClientLog, 32<<10))
			}
			var warnings []string
			if supportLocalRequest(r) {
				warnings = append(warnings, bugreport.ExtractWarnings("desktop/app history", readSupportHistory())...)
				if crash := readLogTail(supportCrashPath(), 16<<10); crash != "" {
					warnings = append(warnings, "[previous crash during log recording]\n"+crash)
				}
			}
			if w := bugreport.RecentWarnings(); w != "" && supportLocalRequest(r) {
				warnings = append(warnings, strings.Split(w, "\n")...)
			}
			if in.ClientLog != "" {
				warnings = append(warnings, bugreport.ExtractWarnings("app window", in.ClientLog)...)
			}
			if len(warnings) > 200 {
				warnings = warnings[len(warnings)-200:]
			}
			if len(warnings) > 0 {
				logs.WriteString("\nRecent warnings and errors:\n")
				logs.WriteString(strings.Join(warnings, "\n"))
				logs.WriteString("\n")
			}
			out.Log = strings.TrimSpace(logs.String())
			if out.Log == "" {
				out.Log = "No log entries recorded."
			}
			out.Log = bugreport.Scrub(out.Log, id)
			out.Log = bugreport.Tail(out.Log, bugreport.MaxLog)
		}
	}
	if in.IncludeShot {
		out.Screenshot = in.Screenshot
	}
	s.collectSupportDetails(r, me, &out, in)
	out = bugreport.Clean(out, id)
	return out, nil
}

func (s *Server) previewSupportReport(r *http.Request, me string) (any, error) {
	out, err := s.prepareSupportReport(r, me)
	if err != nil {
		return nil, err
	}
	if len(out.Log) > bugreport.MaxLog {
		return nil, fail(http.StatusRequestEntityTooLarge, "The report is too large")
	}
	return map[string]any{"report": out, "can_send": s.bugReportEndpoint() != ""}, nil
}

func supportZip(r bugreport.Report) ([]byte, error) {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	shot := r.Screenshot
	r.Screenshot = nil
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	add := func(name string, content []byte) error {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate}
		h.SetMode(0600)
		h.Modified = time.Now()
		w, err := z.CreateHeader(h)
		if err != nil {
			return err
		}
		_, err = w.Write(content)
		return err
	}
	if err := add("report.json", data); err != nil {
		return nil, err
	}
	if len(shot) > 0 {
		if err := add("screenshot.png", shot); err != nil {
			return nil, err
		}
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func supportFolders() []string {
	var dirs []string
	dirs = append(dirs, supportKnownFolders()...)
	home, err := os.UserHomeDir()
	if err != nil {
		return dirs
	}
	if runtime.GOOS == "linux" {
		config, err := os.UserConfigDir()
		if err == nil {
			data, _ := os.ReadFile(filepath.Join(config, "user-dirs.dirs"))
			for _, key := range []string{"XDG_DESKTOP_DIR", "XDG_DOWNLOAD_DIR"} {
				for _, line := range strings.Split(string(data), "\n") {
					if v, ok := strings.CutPrefix(strings.TrimSpace(line), key+"="); ok {
						v = strings.Trim(v, "\"")
						if strings.HasPrefix(v, "$HOME/") || v == "$HOME" {
							v = home + strings.TrimPrefix(v, "$HOME")
						}
						// A folder set to the home directory itself means disabled.
						if filepath.IsAbs(v) && filepath.Clean(v) != filepath.Clean(home) {
							dirs = append(dirs, v)
						}
					}
				}
			}
		}
	}
	return append(dirs, filepath.Join(home, "Desktop"), filepath.Join(home, "Downloads"))
}

func saveSupportZip(data []byte, dirs []string) (string, error) {
	var random [6]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	name := "HandySwarm-report-" + time.Now().Format("20060102-150405") + "-" + hex.EncodeToString(random[:]) + ".zip"
	for _, dir := range dirs {
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			continue
		}
		path := filepath.Join(dir, name)
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			continue
		}
		_, err = f.Write(data)
		closeErr := f.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			_ = os.Remove(path)
			continue
		}
		return path, nil
	}
	return "", errors.New("no writable Desktop or Downloads folder")
}

func postSupportReport(ctx context.Context, client *http.Client, endpoint string, report bugreport.Report) (int, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || u.User != nil {
		return 0, errors.New("invalid report endpoint")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback())) {
		return 0, errors.New("report endpoint must use HTTPS")
	}
	data, err := json.Marshal(report)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if client == nil {
		client = &http.Client{
			Timeout:       30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return 0, fmt.Errorf("report endpoint returned %d", res.StatusCode)
	}
	var out struct {
		Number int `json:"report_number"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&out); err != nil {
		return 0, err
	}
	if out.Number < 0 {
		return 0, errors.New("invalid report number")
	}
	return out.Number, nil
}

func (s *Server) sendSupportReport(r *http.Request, me string) (any, error) {
	report, err := s.prepareSupportReport(r, me)
	if err != nil {
		return nil, err
	}
	report.WhatHappened = strings.TrimSpace(report.WhatHappened)
	if err := report.Validate(); err != nil {
		return nil, fail(http.StatusBadRequest, err.Error())
	}
	reason := "not_configured"
	if endpoint := s.bugReportEndpoint(); endpoint != "" {
		number, err := postSupportReport(r.Context(), s.support().client, endpoint, report)
		if err == nil {
			return map[string]any{"status": "sent", "report_number": number}, nil
		}
		reason = "send_failed"
	}
	data, err := supportZip(report)
	if err != nil {
		return nil, err
	}
	if supportLocalRequest(r) {
		c := s.support()
		c.mu.Lock()
		dirs := c.folders
		c.mu.Unlock()
		if dirs == nil {
			dirs = supportFolders()
		}
		if path, err := saveSupportZip(data, dirs); err == nil {
			return map[string]any{"status": "saved", "reason": reason, "path": path}, nil
		}
	}
	// Remote users, or users whose folders are unavailable, download the ZIP.
	return map[string]any{"status": "download", "reason": reason, "filename": "HandySwarm-report-" + time.Now().Format("20060102-150405") + ".zip", "zip": data}, nil
}

func alphaDismissed(db *store.DB, me string) bool {
	v, _ := db.UserPref(me, "alpha_warning")
	return v == "dismissed"
}

func readSupportHistory() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return readLogTail(filepath.Join(dir, "SkeinWorks", "desktop-node.log"), 128<<10)
}
