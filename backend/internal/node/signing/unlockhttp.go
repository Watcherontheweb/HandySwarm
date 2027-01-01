package signing

import (
	"context"
	_ "embed"
	"encoding/base64"
	"net/http"
	"strings"

	"skeinworks/shim/internal/node/peer"
	"skeinworks/shim/internal/node/session"
)

// Unlock routes on the signing hostname (G2-50). A GUI window that the node locked after its idle limit gets back in
// only with a fresh, user-verified passkey assertion of the same person. The locked window never navigates: on a user
// click it opens https://<signing host>/signin/unlock/<request id>#nonce=<nonce> in a popup (the FX9 flow). The page
// (page_unlock.js) reads the node's view of the request, shows whom it unlocks, runs navigator.credentials.get with
// userVerification "required" over the unlock challenge, submits the assertion, and then posts
// {t:"skein-unlock", request_id, nonce} (or {t:"cancel", ...}) to its opener, addressed only to the exact GUI origin
// the node recorded when the request was opened. The GUI then asks its backend for the result; the message itself
// unlocks nothing.
//
// NewUnlockHandler wraps the sign-in wrapper (G2-46): it answers only paths under /signin/unlock/ and its page script,
// and passes everything else to next unchanged. Its routes get the protections G2-16 and G2-46 apply: peer.Require
// first (whois failure 403, empty bucket 429; the client node only from the peer identity), the Host check (IP literal
// 421, unknown 403), the same security headers, no cookie set or read. Because the paths are under /signin/,
// KeepSignInOpener (mounted outermost, G2-47) sends COOP unsafe-none so the popup keeps window.opener. Mount order for
// G2-47: KeepSignInOpener(NewUnlockHandler(NewSignInHandler(G2-16 handler))). Nothing here grants power by time; the
// request's expiry belongs to the node and only ends a request.
//
// G2-50b: the same popup also carries an idle-limit change that needs the person's passkey (a raise, or never). The
// node's view then has kind "idle-limit", the new limit and one unsigned session.idle_limit entry per active
// credential of the person (the entry hash covers the signer credential). The page decodes each entry strictly with
// page_decode.js (served at /static/page_decode.js by the inner G2-16 handler), checks kind, signer, body and hash, and
// has the chosen passkey answer the entry-sign challenge over that hash, userVerification "required" (G2-52's format).
// It then posts {t:"skein-idle-limit", request_id, nonce} to the exact GUI origin; the GUI asks for the result.

//go:embed page_unlock.js
var unlockPageJS []byte

const (
	unlockPathPrefix = "/signin/unlock/"
	unlockPageAsset  = "/static/page_unlock.js"
	unlockChalType   = "session-unlock"
)

// unlockShell is the unlock page: the shared return helpers (page_signin_return.js, served by KeepSignInOpener) and
// the unlock script. The sign-in ceremony script is deliberately absent.
var unlockShell = []byte(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Confirm with your passkey</title>
<link rel="stylesheet" href="/static/shell.css">
</head>
<body>
<main id="app">
<h1>Confirm with your passkey</h1>
</main>
<script src="/static/page_signin_return.js"></script>
<script src="/static/page_decode.js"></script>
<script src="/static/page_unlock.js"></script>
</body>
</html>
`)

// UnlockService is what the unlock routes need from the node (*session.Locks satisfies it). Each method takes the
// client node from the peer identity; an error refuses the call and says nothing about why. SubmitRequest's
// credential names the draft a limit change was signed over (empty for an unlock).
type UnlockService interface {
	ViewRequest(requestID, nonce, clientNode string) (session.RequestView, error)
	SubmitRequest(ctx context.Context, requestID, nonce, clientNode, credential string, assertion []byte) error
	CancelUnlock(requestID, nonce, clientNode string) error
}

// UnlockConfig configures the unlock wrapper.
type UnlockConfig struct {
	Whois     peer.Whois
	Bucket    *peer.Bucket
	Unlocks   UnlockService
	Hostnames []string
	Logger    func(string)
}

type unlockHandler struct {
	svc UnlockService
	log func(string)
}

// NewUnlockHandler returns next with the unlock routes in front of it.
func NewUnlockHandler(next http.Handler, cfg UnlockConfig) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	logf := cfg.Logger
	if logf == nil {
		logf = func(string) {}
	}
	u := &unlockHandler{svc: cfg.Unlocks, log: logf}
	guard := &handler{hostnames: append([]string(nil), cfg.Hostnames...), log: cfg.Logger}
	own := guard.withSecurityHeaders(peer.Require(cfg.Whois, cfg.Bucket, guard.hostGuard(http.HandlerFunc(u.route))))
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, unlockPathPrefix) || (r.URL.Path == unlockPageAsset && (r.Method == http.MethodGet || r.Method == http.MethodHead)) {
			own.ServeHTTP(rw, r)
			return
		}
		next.ServeHTTP(rw, r)
	})
}

func (u *unlockHandler) route(rw http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		ct, body := "text/html; charset=utf-8", unlockShell
		if r.URL.Path == unlockPageAsset {
			ct, body = "application/javascript; charset=utf-8", unlockPageJS
		}
		rw.Header().Set("Content-Type", ct)
		rw.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = rw.Write(body)
		}
		return
	case http.MethodPost:
		switch r.URL.Path {
		case unlockPathPrefix + "view":
			u.view(rw, r)
			return
		case unlockPathPrefix + "submit":
			u.submit(rw, r)
			return
		case unlockPathPrefix + "cancel":
			u.cancel(rw, r)
			return
		}
	}
	http.NotFound(rw, r)
}

// refuse answers 403 with no request data and logs which route refused, never what it was given.
func (u *unlockHandler) refuse(rw http.ResponseWriter, route string) {
	u.log("signing: unlock " + route + " refused")
	writeJSONError(rw, http.StatusForbidden, "refused")
}

type unlockRequest struct {
	RequestID string `json:"request_id"`
	Nonce     string `json:"nonce"`
}

type unlockSubmitRequest struct {
	RequestID  string `json:"request_id"`
	Nonce      string `json:"nonce"`
	Credential string `json:"credential,omitempty"`
	Assertion  string `json:"assertion"`
}

const (
	limitChalType = "entry-sign"
	maxDrafts     = 8
)

type limitDraftView struct {
	Credential string `json:"credential"`
	Device     string `json:"device"`
	Entry      string `json:"entry"`
	Hash       string `json:"hash"`
	Challenge  string `json:"challenge"`
}

type limitViewResponse struct {
	Kind          string           `json:"kind"`
	RequestID     string           `json:"request_id"`
	Principal     string           `json:"principal"`
	GUIOrigin     string           `json:"gui_origin"`
	ChallengeType string           `json:"challenge_type"`
	LimitMs       int64            `json:"limit_ms"`
	Never         bool             `json:"never"`
	Drafts        []limitDraftView `json:"drafts"`
}

type unlockViewResponse struct {
	Kind          string `json:"kind"`
	RequestID     string `json:"request_id"`
	Principal     string `json:"principal"`
	GUIOrigin     string `json:"gui_origin"`
	ChallengeType string `json:"challenge_type"`
	Preimage      string `json:"preimage"`
	Challenge     string `json:"challenge"`
}

func (u *unlockHandler) view(rw http.ResponseWriter, r *http.Request) {
	var req unlockRequest
	if !readJSONBody(rw, r, &req) {
		return
	}
	v, err := u.svc.ViewRequest(req.RequestID, req.Nonce, clientNode(r))
	origin, ok := validGUIOrigin(v.GUIOrigin)
	if err != nil || !ok || v.Principal == "" {
		u.refuse(rw, "view")
		return
	}
	enc := base64.RawURLEncoding.EncodeToString
	switch v.Kind {
	case session.RequestUnlock:
		if len(v.Preimage) == 0 || len(v.Challenge) == 0 {
			break
		}
		writeJSON(rw, http.StatusOK, unlockViewResponse{Kind: "unlock", RequestID: req.RequestID, Principal: v.Principal, GUIOrigin: origin,
			ChallengeType: unlockChalType, Preimage: enc(v.Preimage), Challenge: enc(v.Challenge)})
		return
	case session.RequestLimitChange:
		if len(v.Drafts) == 0 || len(v.Drafts) > maxDrafts {
			break
		}
		out := limitViewResponse{Kind: "idle-limit", RequestID: req.RequestID, Principal: v.Principal, GUIOrigin: origin,
			ChallengeType: limitChalType, LimitMs: v.LimitMs, Never: v.Never}
		for _, d := range v.Drafts {
			out.Drafts = append(out.Drafts, limitDraftView{Credential: d.Credential, Device: d.Device, Entry: enc(d.Entry), Hash: d.Hash, Challenge: enc(d.Challenge)})
		}
		writeJSON(rw, http.StatusOK, out)
		return
	}
	u.refuse(rw, "view")
}

func (u *unlockHandler) submit(rw http.ResponseWriter, r *http.Request) {
	var req unlockSubmitRequest
	if !readJSONBody(rw, r, &req) {
		return
	}
	assertion, err := base64.RawURLEncoding.Strict().DecodeString(req.Assertion)
	if err != nil || len(assertion) == 0 {
		writeJSONError(rw, http.StatusBadRequest, "bad request body")
		return
	}
	// The node decides: the assertion must answer this request's challenge, by the session's principal, verified.
	if err := u.svc.SubmitRequest(r.Context(), req.RequestID, req.Nonce, clientNode(r), req.Credential, assertion); err != nil {
		u.refuse(rw, "submit")
		return
	}
	writeJSON(rw, http.StatusOK, map[string]bool{"done": true})
}

func (u *unlockHandler) cancel(rw http.ResponseWriter, r *http.Request) {
	var req unlockRequest
	if !readJSONBody(rw, r, &req) {
		return
	}
	if err := u.svc.CancelUnlock(req.RequestID, req.Nonce, clientNode(r)); err != nil {
		u.refuse(rw, "cancel")
		return
	}
	writeJSON(rw, http.StatusOK, struct{}{})
}
