package main

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
)

// Loopback desktop-shell routes, served on the -gui-listen loopback listener
// in front of the web UI server:
//
//	GET  /desktop/prefs       desktop settings: the authority-log device
//	                          settings (background_mode, quit_policy) plus the
//	                          stored desktop preferences (close_to_tray,
//	                          start_on_login)
//	PUT  /desktop/prefs       store desktop preferences
//	GET  /desktop/quit-check  whether the desktop shell may quit now
//
// The shell has no browser session, so these routes do not use the session
// cookie. They are reachable only on the loopback GUI listener, require a
// loopback Host header and a loopback peer, refuse browser cross-site
// requests (Sec-Fetch-Site), and writes additionally need the
// X-Skein-Desktop: 1 header, which a cross-origin page cannot send without a
// CORS preflight that is never granted. The authority-log values are read
// only: they change solely through signed authority-log entries.

const (
	desktopPrefsPath     = "/desktop/prefs"
	desktopQuitCheckPath = "/desktop/quit-check"
	desktopQuitReqPath   = "/desktop/quit-request"
	desktopHeader        = "X-Skein-Desktop"
	desktopPrefsFile     = "desktop-prefs.json"
)

// desktopPrefs are the desktop shell preferences kept by the node.
type desktopPrefs struct {
	CloseToTray  *bool `json:"close_to_tray,omitempty"`
	StartOnLogin *bool `json:"start_on_login,omitempty"`
	RunHeadless  *bool `json:"run_headless,omitempty"`
}

// desktopPrefsAnswer is the GET/PUT /desktop/prefs response.
type desktopPrefsAnswer struct {
	CloseToTray    *bool  `json:"close_to_tray,omitempty"`
	StartOnLogin   *bool  `json:"start_on_login,omitempty"`
	RunHeadless    *bool  `json:"run_headless,omitempty"`
	BackgroundMode string `json:"background_mode,omitempty"`
	QuitPolicy     string `json:"quit_policy,omitempty"`
	Source         string `json:"source"`
	// SigningHost and SigningScheme are the node's configured signing
	// hostname (with port when configured) and its scheme, so the desktop
	// shell can allow signing pages on exactly that origin.
	SigningHost   string `json:"signing_host,omitempty"`
	SigningScheme string `json:"signing_scheme,omitempty"`
}

// desktopQuitAnswer is the GET /desktop/quit-check response.
type desktopQuitAnswer struct {
	Allow      bool     `json:"allow"`
	Reasons    []string `json:"reasons"`
	Busy       []string `json:"busy"`
	QuitPolicy string   `json:"quit_policy,omitempty"`
	// Approval is the state of the guardian quit request, if any.
	Approval *quitApproval `json:"approval,omitempty"`
}

type desktopRoutes struct {
	p    *nodeProc
	path string
	next http.Handler
	mu   sync.Mutex
}

// newDesktopRoutes wraps the GUI handler with the desktop routes. stateDir is
// the node state directory; preferences live in <state>/gui/desktop-prefs.json.
func newDesktopRoutes(p *nodeProc, stateDir string, next http.Handler) *desktopRoutes {
	return &desktopRoutes{p: p, path: filepath.Join(stateDir, "gui", desktopPrefsFile), next: next}
}

func desktopLoopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (d *desktopRoutes) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != desktopPrefsPath && r.URL.Path != desktopQuitCheckPath && r.URL.Path != desktopQuitReqPath {
		d.next.ServeHTTP(w, r)
		return
	}
	if !desktopLoopbackHost(r.Host) {
		writeGUIBridgeErr(w, http.StatusMisdirectedRequest, "unknown_host")
		return
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err != nil || !desktopLoopbackHost(host) {
		writeGUIBridgeErr(w, http.StatusForbidden, "loopback_only")
		return
	}
	if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
		writeGUIBridgeErr(w, http.StatusForbidden, "cross_site")
		return
	}
	switch {
	case r.URL.Path == desktopQuitReqPath:
		d.quitRequest(w, r)
	case r.URL.Path == desktopQuitCheckPath && r.Method == http.MethodGet:
		d.writeJSON(w, d.quitCheck())
	case r.URL.Path == desktopPrefsPath && r.Method == http.MethodGet:
		d.mu.Lock()
		prefs, err := d.load()
		d.mu.Unlock()
		if err != nil {
			writeGUIBridgeErr(w, http.StatusInternalServerError, "prefs_unreadable")
			return
		}
		d.writeJSON(w, d.answer(prefs))
	case r.URL.Path == desktopPrefsPath && (r.Method == http.MethodPut || r.Method == http.MethodPost):
		if r.Header.Get(desktopHeader) != "1" {
			writeGUIBridgeErr(w, http.StatusForbidden, "missing_desktop_header")
			return
		}
		var in desktopPrefs
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil && !errors.Is(err, io.EOF) {
			writeGUIBridgeErr(w, http.StatusBadRequest, "malformed_json")
			return
		}
		d.mu.Lock()
		cur, err := d.load()
		if err == nil {
			if in.CloseToTray != nil {
				cur.CloseToTray = in.CloseToTray
			}
			if in.StartOnLogin != nil {
				cur.StartOnLogin = in.StartOnLogin
			}
			if in.RunHeadless != nil {
				cur.RunHeadless = in.RunHeadless
			}
			err = d.save(cur)
		}
		d.mu.Unlock()
		if err != nil {
			writeGUIBridgeErr(w, http.StatusInternalServerError, "prefs_unwritable")
			return
		}
		d.writeJSON(w, d.answer(cur))
	default:
		w.Header().Set("Allow", "GET, PUT")
		writeGUIBridgeErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func (d *desktopRoutes) writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func (d *desktopRoutes) load() (desktopPrefs, error) {
	var p desktopPrefs
	b, err := os.ReadFile(d.path)
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return desktopPrefs{}, err
	}
	return p, nil
}

func (d *desktopRoutes) save(p desktopPrefs) error {
	if err := os.MkdirAll(filepath.Dir(d.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp := d.path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, d.path)
}

// authority returns the authority-log device settings, or empty strings.
func (d *desktopRoutes) authority() (background, quit string) {
	if d.p == nil || d.p.committer == nil {
		return "", ""
	}
	st := d.p.committer.State()
	if st == nil || st.DeviceSettings == nil {
		return "", ""
	}
	return st.DeviceSettings.BackgroundMode, st.DeviceSettings.QuitPolicy
}

func (d *desktopRoutes) answer(p desktopPrefs) desktopPrefsAnswer {
	bg, qp := d.authority()
	src := "desktop_prefs"
	if bg != "" || qp != "" {
		src = "authority_log"
	}
	a := desktopPrefsAnswer{CloseToTray: p.CloseToTray, StartOnLogin: p.StartOnLogin, RunHeadless: p.RunHeadless, BackgroundMode: bg, QuitPolicy: qp, Source: src}
	if d.p != nil && d.p.signingHost != "" {
		a.SigningHost = d.p.signingHost
		a.SigningScheme = signingSchemeFor(d.p.signingHost)
	}
	return a
}

// busy lists critical operations that a quit would interrupt.
func (d *desktopRoutes) busy() []string {
	var out []string
	if d.p != nil && d.p.training != nil && d.p.training.mgr != nil {
		for _, r := range d.p.training.mgr.Runs() {
			if r.Status == "running" {
				out = append(out, "training_run")
				break
			}
		}
	}
	return out
}

func (d *desktopRoutes) quitCheck() desktopQuitAnswer {
	_, qp := d.authority()
	a := desktopQuitAnswer{Allow: true, Reasons: []string{}, Busy: d.busy(), QuitPolicy: qp}
	if a.Busy == nil {
		a.Busy = []string{}
	}
	switch qp {
	case "hidden":
		a.Allow = false
		a.Reasons = append(a.Reasons, "guardian_quit_hidden")
	case "approval":
		d.mu.Lock()
		ap := d.loadApproval()
		d.mu.Unlock()
		a.Approval = ap
		if ap == nil || ap.State != quitApproved {
			a.Allow = false
			a.Reasons = append(a.Reasons, "guardian_approval_required")
		}
	}
	if len(a.Busy) > 0 {
		a.Allow = false
		a.Reasons = append(a.Reasons, "critical_operation_running")
	}
	return a
}
