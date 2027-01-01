package lifecycle

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CommandRunner starts an external program. Tests inject a recorder.
type CommandRunner func(name string, args ...string) error

// ExecRunner starts the program detached and does not wait for it.
func ExecRunner(name string, args ...string) error {
	path, err := exec.LookPath(name)
	if err != nil {
		return err
	}
	cmd := exec.Command(path, args...)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// signingPaths are the loopback paths that belong to a signing or sign-in
// ceremony and must open in the system browser.
var signingPaths = []string{"/sign/", "/signin/", "/sign", "/signin", "/v1/sign/", "/v1/signin/", "/auth/", "/signing/"}

// IsSigningPath reports whether p is a signing/auth ceremony path.
func IsSigningPath(p string) bool {
	for _, s := range signingPaths {
		if p == s || (strings.HasSuffix(s, "/") && strings.HasPrefix(p, s)) {
			return true
		}
	}
	return false
}

// shellMeta are characters that must never appear in a URL handed to an OS
// opener (rundll32 and shells can treat some of them specially).
const shellMeta = " \t\r\n\"'`\\<>|^$*;(){}[]&"

// SigningOrigin is the signing origin the local node reported (GET
// /desktop/prefs: signing_scheme and signing_host). An empty Host means the
// node reported none, and only loopback signing URLs are accepted.
type SigningOrigin struct {
	Scheme string
	Host   string // host or host:port, as configured on the node
}

// ValidateExternalSigningURL accepts raw when it is either
//
//	(a) a loopback http signing URL (127.0.0.1 or localhost) on the active
//	    node port, or
//	(b) a URL with the exact scheme, host and port of the signing origin the
//	    local node reported, when that scheme is https,
//
// and its path is a signing/auth path. nodePort 0 means no node is active and
// every URL is refused. Every other external host is refused.
func ValidateExternalSigningURL(raw string, nodePort int, origin SigningOrigin) (*url.URL, error) {
	if nodePort <= 0 || nodePort > 65535 {
		return nil, errors.New("external signing: no active node port")
	}
	if raw == "" || len(raw) > 4096 {
		return nil, errors.New("external signing: empty or oversized URL")
	}
	// The fragment carries the ceremony nonce and key ("#nonce=..&key=..").
	// It is never sent to a server, and the opener is started directly
	// without a shell, so "&" and "=" are allowed there only.
	before, frag, hasFrag := strings.Cut(raw, "#")
	if strings.ContainsAny(before, shellMeta) || strings.ContainsAny(frag, strings.ReplaceAll(shellMeta, "&", "")) ||
		strings.ContainsFunc(raw, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return nil, errors.New("external signing: URL contains whitespace, control or shell characters")
	}
	if hasFrag && strings.Contains(frag, "#") {
		return nil, errors.New("external signing: bad fragment")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("external signing: bad URL: %w", err)
	}
	if u.Opaque != "" || u.Host == "" {
		return nil, errors.New("external signing: bad URL form")
	}
	if u.User != nil {
		return nil, errors.New("external signing: URL must not carry user info")
	}
	host := u.Hostname()
	switch u.Scheme {
	case "http":
		if !strings.HasPrefix(raw, "http://") {
			return nil, errors.New("external signing: bad scheme form")
		}
		if host != "127.0.0.1" && host != "localhost" {
			return nil, errors.New("external signing: plain http is allowed on 127.0.0.1 or localhost only")
		}
		portStr := u.Port()
		if portStr == "" {
			return nil, errors.New("external signing: URL needs an explicit port")
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port != nodePort {
			return nil, fmt.Errorf("external signing: port %q is not the active node port %d", portStr, nodePort)
		}
		if u.Host != net.JoinHostPort(host, portStr) {
			return nil, errors.New("external signing: malformed host")
		}
	case "https":
		if !strings.HasPrefix(raw, "https"+"://") {
			return nil, errors.New("external signing: bad scheme form")
		}
		if err := matchSigningOrigin(u, origin); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("external signing: scheme not allowed")
	}
	if !strings.HasPrefix(u.Path, "/") || strings.Contains(u.Path, "..") || strings.Contains(u.EscapedPath(), "%") {
		return nil, errors.New("external signing: bad path")
	}
	if !IsSigningPath(u.Path) {
		return nil, fmt.Errorf("external signing: %q is not a signing or auth path", u.Path)
	}
	return u, nil
}

// matchSigningOrigin requires u to be on exactly the https signing origin the
// node reported. The default https port may be omitted on either side.
func matchSigningOrigin(u *url.URL, o SigningOrigin) error {
	if o.Host == "" || o.Scheme != "https" {
		return errors.New("external signing: the node reported no https signing origin")
	}
	oh, op := o.Host, "443"
	if h, p, err := net.SplitHostPort(o.Host); err == nil {
		oh, op = h, p
	} else if strings.HasPrefix(o.Host, "[") && strings.HasSuffix(o.Host, "]") {
		oh = strings.Trim(o.Host, "[]")
	}
	up := u.Port()
	if up == "" {
		up = "443"
	}
	if strings.ContainsAny(oh, "/@ ") || oh == "" {
		return errors.New("external signing: bad configured signing host")
	}
	if !strings.EqualFold(u.Hostname(), oh) || up != op {
		return errors.New("external signing: not the signing origin reported by the local node")
	}
	return nil
}

// BrowserCommand returns the OS command that opens u in the default browser.
func BrowserCommand(goos, u string) (string, []string, error) {
	switch goos {
	case "linux", "freebsd", "openbsd", "netbsd":
		return "xdg-open", []string{u}, nil
	case "darwin":
		return "open", []string{u}, nil
	case "windows":
		return "rundll32", []string{"url.dll,FileProtocolHandler", u}, nil
	}
	return "", nil, fmt.Errorf("external signing: unsupported OS %q", goos)
}

// ExternalOpener validates and opens signing URLs in the system browser.
type ExternalOpener struct {
	GOOS string
	Run  CommandRunner
	// Port returns the active node GUI port (0 when none).
	Port func() int
	// Origin returns the signing origin reported by the node (optional).
	Origin func() SigningOrigin

	mu        sync.Mutex
	pending   string
	pendingAt time.Time
	// Now is the clock used to end a pending signing tab after the request lifetime.
	// Nil means time.Now.
	Now func() time.Time
	// PendingTTL is how long a pending signing tab blocks a different request of the
	// same kind. Zero means the default signing-request lifetime of 10 minutes.
	PendingTTL time.Duration
}

const defaultPendingTTL = 10 * time.Minute

func signingKind(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	p := u.Path
	switch {
	case strings.HasPrefix(p, "/signin/unlock/"):
		return "unlock"
	case strings.HasPrefix(p, "/signin/"):
		return "signin"
	case strings.HasPrefix(p, "/sign/"):
		return "sign"
	default:
		return p
	}
}

// SigningDonePath is posted by the desktop stand-in popup when the app closes it.
const SigningDonePath = "/__skein_desktop/signing-done"

// ClearPendingSigning forgets the signing tab that is still pending, so a later
// sign-in may open the system browser again.
func (o *ExternalOpener) ClearPendingSigning() {
	if o == nil {
		return
	}
	o.mu.Lock()
	o.pending = ""
	o.mu.Unlock()
}

// OpenExternalSigningURL validates raw against the active node port and
// opens it in the system browser.
func (o *ExternalOpener) OpenExternalSigningURL(raw string) error {
	port := 0
	if o.Port != nil {
		port = o.Port()
	}
	var origin SigningOrigin
	if o.Origin != nil {
		origin = o.Origin()
	}
	u, err := ValidateExternalSigningURL(raw, port, origin)
	if err != nil {
		return err
	}
	opened := u.String()
	now := time.Now()
	if o.Now != nil {
		now = o.Now()
	}
	ttl := o.PendingTTL
	if ttl <= 0 {
		ttl = defaultPendingTTL
	}
	o.mu.Lock()
	if o.pending != "" && !o.pendingAt.IsZero() && now.Sub(o.pendingAt) >= ttl {
		o.pending = ""
	}
	if o.pending != "" && o.pending != opened && signingKind(o.pending) == signingKind(opened) {
		// A different request of the same kind is still pending. Do not open another tab.
		o.mu.Unlock()
		return nil
	}
	// The same URL while it is pending is a reopen. A different kind of request opens.
	o.pending = opened
	o.pendingAt = now
	o.mu.Unlock()
	name, args, err := BrowserCommand(o.GOOS, opened)
	if err != nil {
		return err
	}
	run := o.Run
	if run == nil {
		run = ExecRunner
	}
	return run(name, args...)
}

// SigningBridgePath is the in-app endpoint the injected page script calls to
// hand a signing URL to the system browser.
const SigningBridgePath = "/__skein_desktop/open-signing"
