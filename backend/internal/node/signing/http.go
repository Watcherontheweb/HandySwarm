package signing

import (
	"bytes"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"

	"skeinworks/shim/internal/brand"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/peer"
	"skeinworks/shim/internal/node/wauthn"
)

//go:embed shell.html shell.js shell.css page.js page_decode.js page_ceremony.js page_recover.js page_sheet.js page_recover_sheet.js
var shellAssets embed.FS

const (
	// maxBodyBytes is the largest request body the ceremony endpoints accept.
	maxBodyBytes = 64 * 1024

	// securityPolicy is the content security policy on every response. It is
	// strict on purpose: the signing hostname loads only its own static assets
	// and may never be framed or embedded.
	securityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; " +
		"connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)

// HandlerConfig configures the signing hostname HTTP face.
type HandlerConfig struct {
	// Whois resolves the caller from the connection address only.
	Whois peer.Whois
	// Bucket is the flood control bucket; nil disables flood control.
	Bucket *peer.Bucket
	// Store is the signing request state machine.
	Store *Store
	// Hostnames are the exact Host header values accepted, compared
	// case-insensitively. A port is accepted only when it is part of a
	// configured hostname.
	Hostnames []string
	// Origins are the exact browser origins the ceremony endpoints accept.
	// The GUI origin is never listed here, so a GUI-origin ceremony is refused.
	Origins []string
	// RPID is the WebAuthn relying party id of this hostname.
	RPID string
	// Logger receives warning lines. It may be nil.
	Logger func(string)
	// Recover serves POST RecoverSheetPath, the one POST that needs no
	// credential. Nil leaves the route unrouted (404).
	Recover *RecoverSheet
	// RecoverRegister serves POST RecoverRegisterPath, the passkey registration
	// step of sheet recovery. Nil leaves the route unrouted (404).
	RecoverRegister RecoverRegistrar
	// RecoverPage serves POST RecoverPagePath, the page path of sheet recovery. It is routed only with Recover,
	// whose credentials it redeems. Nil leaves the route unrouted (404).
	RecoverPage RecoverPageCeremony
}

type handler struct {
	store     *Store
	hostnames []string
	wcfg      wauthn.Config
	log       func(string)
	recover   *RecoverSheet
	// recoverReg serves RecoverRegisterPath; nil leaves it unrouted.
	recoverReg RecoverRegistrar
	// recoverPage serves RecoverPagePath; nil leaves it unrouted.
	recoverPage RecoverPageCeremony
	// chain is the fully composed handler: security headers, peer Require,
	// host guard, then routing. ServeHTTP delegates to it so the handler
	// itself is a valid http.Handler without skipping any layer.
	chain http.Handler
}

// NewHandler returns the HTTP handler for the signing hostname. The peer
// Require middleware runs first, so every request below it is already
// identified and flood controlled. Security headers are set before anything
// else, so they are present on success and on error responses alike. The
// handler never sets a cookie and never clears site data.
func NewHandler(cfg HandlerConfig) http.Handler {
	h := &handler{
		store:      cfg.Store,
		hostnames:  append([]string(nil), cfg.Hostnames...),
		wcfg:       wauthn.Config{RPID: cfg.RPID, Origins: append([]string(nil), cfg.Origins...)},
		log:        cfg.Logger,
		recover:    cfg.Recover,
		recoverReg: cfg.RecoverRegister,
	}
	if cfg.Recover != nil {
		h.recoverPage = cfg.RecoverPage
	}
	var next http.Handler = http.HandlerFunc(h.route)
	next = h.hostGuard(next)
	next = peer.Require(cfg.Whois, cfg.Bucket, next)
	h.chain = h.withSecurityHeaders(next)
	return h
}

// ServeHTTP runs the composed chain. It exists so *handler satisfies
// http.Handler on its own without bypassing the security headers, the host
// guard or the peer middleware.
func (h *handler) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	if h == nil || h.chain == nil {
		http.NotFound(rw, r)
		return
	}
	h.chain.ServeHTTP(rw, r)
}

// WauthnConfig returns the relying party configuration the ceremony endpoints
// of this hostname use. The GUI origin is absent by construction.
func (h *handler) WauthnConfig() wauthn.Config {
	return h.wcfg
}

func (h *handler) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		hdr := rw.Header()
		hdr.Set("Content-Security-Policy", securityPolicy)
		hdr.Set("Cross-Origin-Opener-Policy", "same-origin")
		hdr.Set("Cache-Control", "no-store")
		hdr.Set("X-Content-Type-Options", "nosniff")
		hdr.Set("Referrer-Policy", "no-referrer")
		if r.Header.Get("Cookie") != "" && h.log != nil {
			h.log("signing: request carried a Cookie header; ignored")
		}
		next.ServeHTTP(rw, r)
	})
}

// hostGuard refuses IP-literal hosts with 421 and any Host that is not exactly
// one of the configured hostnames. Tailnet names only.
func (h *handler) hostGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		host := r.Host
		if host == "" {
			writeJSONError(rw, http.StatusBadRequest, "missing host")
			return
		}
		name := host
		if stripped, _, err := net.SplitHostPort(host); err == nil {
			name = stripped
		} else if len(host) >= 2 && host[0] == '[' && host[len(host)-1] == ']' {
			// A bracketed IPv6 literal with no port: strip the brackets so
			// the literal is recognised and refused.
			name = host[1 : len(host)-1]
		}
		if net.ParseIP(name) != nil {
			writeJSONError(rw, http.StatusMisdirectedRequest, "ip literal host refused")
			return
		}
		if !h.hostAllowed(host) {
			writeJSONError(rw, http.StatusForbidden, "host not accepted")
			return
		}
		next.ServeHTTP(rw, r)
	})
}

func (h *handler) hostAllowed(host string) bool {
	lower := strings.ToLower(host)
	for _, name := range h.hostnames {
		if strings.ToLower(name) == lower {
			return true
		}
	}
	return false
}

func (h *handler) route(rw http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if r.Method == http.MethodPost {
		switch path {
		case "/sign/exchange":
			h.postExchange(rw, r)
			return
		case "/sign/request":
			h.postRequest(rw, r)
			return
		case "/sign/submit":
			h.postSubmit(rw, r)
			return
		case "/sign/cancel":
			h.postCancel(rw, r)
			return
		case RecoverSheetPath:
			// Unauthenticated by design (plan 3.2): the page proves the sheet
			// key instead. Same layers as every route above.
			if h.recover != nil {
				h.recover.serve(rw, r)
				return
			}
		case RecoverRegisterPath:
			if h.recoverReg != nil {
				h.serveRecoverRegister(rw, r)
				return
			}
		case RecoverPagePath:
			if h.recoverPage != nil {
				h.serveRecoverPage(rw, r)
				return
			}
		}
		http.NotFound(rw, r)
		return
	}
	if r.Method == http.MethodGet {
		switch path {
		case "/static/shell.js":
			h.serveAsset(rw, "shell.js", "application/javascript; charset=utf-8")
			return
		case "/static/shell.css":
			h.serveAsset(rw, "shell.css", "text/css; charset=utf-8")
			return
		case "/static/page.js", "/static/page_decode.js", "/static/page_ceremony.js":
			// G2-42's page modules; the name is one of the three above, never client-chosen
			h.serveAsset(rw, strings.TrimPrefix(path, "/static/"), "application/javascript; charset=utf-8")
			return
		case recoverRegisterAsset:
			h.serveAsset(rw, "page_recover.js", "application/javascript; charset=utf-8")
			return
		case recoverPageAsset:
			h.serveAsset(rw, "page_recover_sheet.js", "application/javascript; charset=utf-8")
			return
		case recoverPageSheetAsset:
			h.serveAsset(rw, "page_sheet.js", "application/javascript; charset=utf-8")
			return
		case recoverPageWordsAsset:
			rw.Header().Set("Content-Type", "application/javascript; charset=utf-8")
			rw.Header().Set("Cache-Control", "no-store")
			rw.WriteHeader(http.StatusOK)
			_, _ = rw.Write(pageSheetWordsJS())
			return
		}
		if isShellPath(path) {
			h.serveAsset(rw, "shell.html", "text/html; charset=utf-8")
			return
		}
	}
	http.NotFound(rw, r)
}

func isShellPath(path string) bool {
	for _, prefix := range []string{"/sign/", "/register/", "/recover/"} {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func (h *handler) serveAsset(rw http.ResponseWriter, name, contentType string) {
	data, err := shellAssets.ReadFile(name)
	if err != nil {
		writeJSONError(rw, http.StatusNotFound, "not found")
		return
	}
	rw.Header().Set("Content-Type", contentType)
	rw.WriteHeader(http.StatusOK)
	_, _ = rw.Write(brand.Script(data))
}

type exchangeRequest struct {
	Nonce string `json:"nonce"`
	Tab   string `json:"tab"`
}

type exchangeResponse struct {
	Credential string `json:"credential"`
}

func (h *handler) postExchange(rw http.ResponseWriter, r *http.Request) {
	var req exchangeRequest
	if !readJSONBody(rw, r, &req) {
		return
	}
	cred, err := h.store.Exchange(req.Nonce, peer.PeerFrom(r.Context()).NodeID, req.Tab)
	if err != nil {
		writeStoreError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, exchangeResponse{Credential: cred})
}

type requestRequest struct {
	Credential string `json:"credential"`
	Tab        string `json:"tab"`
}

// requestResponse is the /sign/request answer. ChallengeType is always
// entry-sign here; EntryHash and Challenge (wauthn.Challenge over the hash) are
// set when the request bytes decode as an entry, and omitted otherwise.
type requestResponse struct {
	RequestID     string `json:"request_id"`
	Entry         string `json:"entry"`
	Confirm       string `json:"confirm"`
	NotAfterMs    int64  `json:"not_after_ms"`
	ChallengeType string `json:"challenge_type"`
	EntryHash     string `json:"entry_hash,omitempty"`
	Challenge     string `json:"challenge,omitempty"`
}

// entrySignChallenge returns the entry hash and the base64 entry-sign
// challenge of canonical entry bytes, or two empty strings.
func entrySignChallenge(raw []byte) (string, string) {
	var e entry.Entry
	if json.Unmarshal(raw, &e) != nil || e.Kind == "" {
		return "", ""
	}
	hash, err := entry.Hash(e)
	if err != nil {
		return "", ""
	}
	return hash, base64.StdEncoding.EncodeToString(wauthn.Challenge(wauthn.EntrySign, []byte(hash)))
}

func (h *handler) postRequest(rw http.ResponseWriter, r *http.Request) {
	var req requestRequest
	if !readJSONBody(rw, r, &req) {
		return
	}
	view, err := h.store.Request(req.Credential, peer.PeerFrom(r.Context()).NodeID, req.Tab)
	if err != nil {
		writeStoreError(rw, err)
		return
	}
	hash, chal := entrySignChallenge(view.Entry)
	writeJSON(rw, http.StatusOK, requestResponse{
		RequestID:     view.RequestID,
		Entry:         base64.StdEncoding.EncodeToString(view.Entry),
		Confirm:       view.Confirm,
		NotAfterMs:    view.NotAfterMs,
		ChallengeType: string(wauthn.EntrySign),
		EntryHash:     hash,
		Challenge:     chal,
	})
}

type submitRequest struct {
	Credential string `json:"credential"`
	Tab        string `json:"tab"`
	Signed     string `json:"signed"`
}

type cancelRequest struct {
	Credential string `json:"credential"`
	Tab        string `json:"tab"`
}

type okResponse struct {
	OK bool `json:"ok"`
}

func (h *handler) postSubmit(rw http.ResponseWriter, r *http.Request) {
	var req submitRequest
	if !readJSONBody(rw, r, &req) {
		return
	}
	signed, err := base64.StdEncoding.DecodeString(req.Signed)
	if err != nil {
		writeJSONError(rw, http.StatusBadRequest, "signed entry is not base64")
		return
	}
	if err := h.store.Submit(req.Credential, peer.PeerFrom(r.Context()).NodeID, req.Tab, signed); err != nil {
		writeStoreError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, okResponse{OK: true})
}

func (h *handler) postCancel(rw http.ResponseWriter, r *http.Request) {
	var req cancelRequest
	if !readJSONBody(rw, r, &req) {
		return
	}
	if err := h.store.Cancel(req.Credential, peer.PeerFrom(r.Context()).NodeID, req.Tab); err != nil {
		writeStoreError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, okResponse{OK: true})
}

// readJSONBody reads at most maxBodyBytes, refuses unknown fields and refuses
// trailing content. On refusal it has already written the error response.
func readJSONBody(rw http.ResponseWriter, r *http.Request, dst any) bool {
	body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, maxBodyBytes))
	if err != nil {
		writeJSONError(rw, http.StatusRequestEntityTooLarge, "request body too large")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeJSONError(rw, http.StatusBadRequest, "bad request body")
		return false
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		writeJSONError(rw, http.StatusBadRequest, "bad request body")
		return false
	}
	return true
}

func writeStoreError(rw http.ResponseWriter, err error) {
	if errors.Is(err, ErrNoCredential) {
		writeJSONError(rw, http.StatusForbidden, "no credential")
		return
	}
	writeJSONError(rw, http.StatusBadRequest, "bad request")
}

func writeJSONError(rw http.ResponseWriter, status int, msg string) {
	writeJSON(rw, status, map[string]string{"error": msg})
}

func writeJSON(rw http.ResponseWriter, status int, v any) {
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(status)
	_ = json.NewEncoder(rw).Encode(v)
}

var _ http.Handler = (*handler)(nil)
