package signing

import (
	_ "embed"
	"encoding/base64"
	"net"
	"net/http"
	"net/url"
	"strings"

	"skeinworks/shim/internal/node/peer"
)

// Sign-in routes on the signing hostname (G2-46). NewSignInHandler wraps G2-16's handler: it answers only paths under
// /signin/ (and its own two page scripts) and passes every other request to next unchanged. The page under /signin/
// runs the session-cert ceremony (page_signin.js) and hands the certificate back to the GUI popup opener (FX9).
//
// Its own routes get the same protections G2-16 applies: peer.Require first (whois failure 403, empty bucket 429; the
// client node only from the peer identity, forwarded headers ignored), the Host check (IP literal 421, unknown 403),
// the same security headers, never sets a cookie or clears site data, a Cookie header only logged. The wrapper leaves
// COOP to KeepSignInOpener (signin_popup.go), mounted outermost by G2-47: unsafe-none on /signin/ only, so the popup
// keeps window.opener, and same-origin everywhere else. Nothing here grants power by elapsed time; expiry belongs to
// the node's sign-in service.

//go:embed page_signin.js
var signInPageJS []byte

//go:embed page_guard.js
var pageGuardJS []byte

// SignInField is one plain-text line of a sign-in summary.
type SignInField struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// SignInView is what the node shows for one sign-in: the certificate bytes it built (session.CertPreimage: principal,
// session public key, node, client node, device tier, issued_at, scope), the session-cert challenge over them, a
// plain-text summary, and from the node's recorded request the GUI origin the result goes back to and the checked
// tier. The page never proposes a certificate field and takes the GUI origin from this answer only.
type SignInView struct {
	RequestID string
	Cert      []byte
	Challenge []byte
	Summary   []SignInField
	GUIOrigin string
	Tier      string
}

// SignInService is what this slice needs from the node's sign-in (G2-45). Every method takes the client node from the
// peer identity and the tab value the page made; an error refuses the call and says nothing about why.
type SignInService interface {
	ExchangeSignIn(nonce, clientNode, tab string) (pageCredential string, err error)
	ViewSignIn(pageCredential, clientNode, tab string) (SignInView, error)
	FinishSignIn(pageCredential, clientNode, tab string, cert, assertion []byte) error
	CancelSignIn(pageCredential, clientNode, tab string) error
}

// SignInConfig configures the sign-in wrapper.
type SignInConfig struct {
	Whois     peer.Whois
	Bucket    *peer.Bucket
	SignIns   SignInService
	Hostnames []string
	Logger    func(string)
}

const (
	signInPageAsset  = "/static/page_signin.js"
	pageGuardAsset   = "/static/page_guard.js"
	signInPathPrefix = "/signin/"
)

type signInHandler struct {
	svc   SignInService
	log   func(string)
	shell []byte
}

// NewSignInHandler returns the signing hostname's handler with the sign-in routes in front of next (G2-16's handler).
func NewSignInHandler(next http.Handler, cfg SignInConfig) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	logf := cfg.Logger
	if logf == nil {
		logf = func(string) {}
	}
	s := &signInHandler{svc: cfg.SignIns, log: logf}
	shell, err := shellAssets.ReadFile("shell.html")
	if err != nil {
		shell = nil
	}
	s.shell = shell
	// Reuse G2-16's layers on the wrapper's own routes: security headers, peer identity and flood control, host check.
	guard := &handler{hostnames: append([]string(nil), cfg.Hostnames...), log: cfg.Logger}
	own := guard.withSecurityHeaders(peer.Require(cfg.Whois, cfg.Bucket, guard.hostGuard(http.HandlerFunc(s.route))))
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, signInPathPrefix) || ((r.URL.Path == signInPageAsset || r.URL.Path == pageGuardAsset) && r.Method == http.MethodGet) {
			own.ServeHTTP(rw, r)
			return
		}
		next.ServeHTTP(rw, r)
	})
}

// DevLocalhostOrigins lets a GUI origin be plain http on localhost or a name under .localhost (this machine only).
// Only the devnode build (single-machine development) sets it; release builds take https origins only (G2-61).
var DevLocalhostOrigins bool

// validGUIOrigin accepts exactly "https://host[:port]" with a DNS host name: no path, query, fragment, user info,
// wildcard or IP literal. With DevLocalhostOrigins, "http://host[:port]" is accepted too when the host is localhost
// or under .localhost.
func validGUIOrigin(o string) (string, bool) {
	if o == "" || strings.ContainsAny(o, "*\"'<>` \\") {
		return "", false
	}
	u, err := url.Parse(o)
	devHTTP := err == nil && DevLocalhostOrigins && u.Scheme == "http" &&
		(strings.ToLower(u.Hostname()) == "localhost" || strings.HasSuffix(strings.ToLower(u.Hostname()), ".localhost"))
	if err != nil || (u.Scheme != "https" && !devHTTP) || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" ||
		u.Opaque != "" || strings.HasSuffix(o, "/") || strings.HasSuffix(o, "?") || strings.HasSuffix(o, "#") {
		return "", false
	}
	if net.ParseIP(u.Hostname()) != nil || strings.HasPrefix(u.Host, "[") {
		return "", false
	}
	if u.Scheme+"://"+u.Host != o {
		return "", false
	}
	return o, true
}

func (s *signInHandler) route(rw http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		switch r.URL.Path {
		case signInPageAsset:
			s.write(rw, r, "application/javascript; charset=utf-8", signInPageJS)
		case pageGuardAsset:
			s.write(rw, r, "application/javascript; charset=utf-8", pageGuardJS)
		default:
			// Shell-only GETs: the same static shell for every path, query and fragment.
			s.write(rw, r, "text/html; charset=utf-8", s.shell)
		}
		return
	case http.MethodPost:
		switch r.URL.Path {
		case "/signin/exchange":
			s.exchange(rw, r)
			return
		case "/signin/request":
			s.request(rw, r)
			return
		case "/signin/submit":
			s.submit(rw, r)
			return
		case "/signin/cancel":
			s.cancel(rw, r)
			return
		}
	}
	http.NotFound(rw, r)
}

func (s *signInHandler) write(rw http.ResponseWriter, r *http.Request, contentType string, b []byte) {
	rw.Header().Set("Content-Type", contentType)
	rw.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = rw.Write(b)
	}
}

// refuse answers 403 with no request data and logs which route refused, never what it was given.
func (s *signInHandler) refuse(rw http.ResponseWriter, route string) {
	s.log("signing: sign-in " + route + " refused")
	writeJSONError(rw, http.StatusForbidden, "refused")
}

func clientNode(r *http.Request) string { return peer.PeerFrom(r.Context()).NodeID }

type signInExchangeRequest struct {
	Nonce string `json:"nonce"`
	Tab   string `json:"tab"`
}

type signInCredentialRequest struct {
	Credential string `json:"credential"`
	Tab        string `json:"tab"`
}

type signInSubmitRequest struct {
	Credential string `json:"credential"`
	Tab        string `json:"tab"`
	Cert       string `json:"cert"`
	Assertion  string `json:"assertion"`
}

func (s *signInHandler) exchange(rw http.ResponseWriter, r *http.Request) {
	var req signInExchangeRequest
	if !readJSONBody(rw, r, &req) {
		return
	}
	cred, err := s.svc.ExchangeSignIn(req.Nonce, clientNode(r), req.Tab)
	if err != nil || cred == "" {
		s.refuse(rw, "exchange")
		return
	}
	writeJSON(rw, http.StatusOK, map[string]string{"credential": cred, "kind": "signin"})
}

type signInRequestResponse struct {
	Kind          string        `json:"kind"`
	RequestID     string        `json:"request_id"`
	GUIOrigin     string        `json:"gui_origin"`
	Tier          string        `json:"tier"`
	Cert          string        `json:"cert"`
	ChallengeType string        `json:"challenge_type"`
	Challenge     string        `json:"challenge"`
	Summary       []SignInField `json:"summary"`
}

func (s *signInHandler) request(rw http.ResponseWriter, r *http.Request) {
	var req signInCredentialRequest
	if !readJSONBody(rw, r, &req) {
		return
	}
	v, err := s.svc.ViewSignIn(req.Credential, clientNode(r), req.Tab)
	origin, okOrigin := validGUIOrigin(v.GUIOrigin)
	if err != nil || len(v.Cert) == 0 || len(v.Challenge) == 0 || !okOrigin || (v.Tier != "personal" && v.Tier != "shared") {
		s.refuse(rw, "request")
		return
	}
	summary := v.Summary
	if summary == nil {
		summary = []SignInField{}
	}
	writeJSON(rw, http.StatusOK, signInRequestResponse{Kind: "signin", RequestID: v.RequestID, GUIOrigin: origin, Tier: v.Tier, Cert: base64.RawURLEncoding.EncodeToString(v.Cert),
		ChallengeType: "session-cert", Challenge: base64.RawURLEncoding.EncodeToString(v.Challenge), Summary: summary})
}

func (s *signInHandler) submit(rw http.ResponseWriter, r *http.Request) {
	var req signInSubmitRequest
	if !readJSONBody(rw, r, &req) {
		return
	}
	cert, err1 := base64.RawURLEncoding.DecodeString(req.Cert)
	assertion, err2 := base64.RawURLEncoding.DecodeString(req.Assertion)
	if err1 != nil || err2 != nil || len(cert) == 0 || len(assertion) == 0 {
		writeJSONError(rw, http.StatusBadRequest, "bad request body")
		return
	}
	// The node decides; FinishSignIn also checks the certificate is byte-identical to the one it built.
	if err := s.svc.FinishSignIn(req.Credential, clientNode(r), req.Tab, cert, assertion); err != nil {
		s.refuse(rw, "submit")
		return
	}
	writeJSON(rw, http.StatusOK, map[string]bool{"done": true})
}

func (s *signInHandler) cancel(rw http.ResponseWriter, r *http.Request) {
	var req signInCredentialRequest
	if !readJSONBody(rw, r, &req) {
		return
	}
	if err := s.svc.CancelSignIn(req.Credential, clientNode(r), req.Tab); err != nil {
		s.refuse(rw, "cancel")
		return
	}
	writeJSON(rw, http.StatusOK, struct{}{})
}
