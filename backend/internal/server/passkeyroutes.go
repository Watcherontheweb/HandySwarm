package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/auth"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/store"
)

// Passkey sign-in routes (plan 3.6). The pending sign-in is tied to the browser by an HttpOnly cookie, the browser
// instance by a second one; neither value is ever logged.
const (
	signinCookie      = "__Host-skein_signin"
	instanceCookie    = "__Host-skein_instance"
	passkeyStartMax   = 4 << 10
	passkeyFinishMax  = 64 << 10
	pendingSignInCap  = 256
	defaultPendingMax = 10 * time.Minute
	instanceMaxAge    = 400 * 24 * 60 * 60 // seconds; the longest lifetime browsers keep
)

// pendingSignIn is one opened sign-in, kept in memory only.
type pendingSignIn struct {
	requestID  string
	sessionPub []byte
	clientNode string
	instance   string
	tier       string
	created    time.Time
}

// signinTable holds the pending sign-ins by the hash of their cookie, capped; past the cap the oldest is dropped.
// Expiry is lazy, by the injected clock: no timer.
type signinTable struct {
	mu    sync.Mutex
	recs  map[string]*pendingSignIn
	order []string
}

func newSigninTable() *signinTable { return &signinTable{recs: map[string]*pendingSignIn{}} }

func (t *signinTable) put(key string, p *pendingSignIn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for len(t.order) >= pendingSignInCap {
		delete(t.recs, t.order[0])
		t.order = t.order[1:]
	}
	t.recs[key] = p
	t.order = append(t.order, key)
}

func (t *signinTable) get(key string) *pendingSignIn {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.recs[key]
}

func (t *signinTable) drop(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.recs[key]; !ok {
		return
	}
	delete(t.recs, key)
	for i, k := range t.order {
		if k == key {
			t.order = append(t.order[:i], t.order[i+1:]...)
			break
		}
	}
}

// pendingMax is how long a pending sign-in lives: Options.PasskeyPendingMax, 10 minutes when unset, no limit when
// negative. It only ends a sign-in; it never grants anything.
func (s *Server) pendingMax() time.Duration {
	switch {
	case s.opt.PasskeyPendingMax == 0:
		return defaultPendingMax
	case s.opt.PasskeyPendingMax < 0:
		return 0
	}
	return s.opt.PasskeyPendingMax
}

func randomID() (string, error) {
	b := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func validID(v string) bool {
	if len(v) != 32 {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil && strings.ToLower(v) == v
}

func signinKey(v string) string {
	h := sha256.Sum256([]byte(v))
	return hex.EncodeToString(h[:])
}

func hostCookie(name, value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: maxAge}
}

func cookieValue(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}

// passkeyRoutes registers the passkey routes. With Options.Passkey nil they are not registered at all, so each answers
// the router's JSON 404 and the route table is exactly what it was before passkey sign-in.
func (s *Server) passkeyRoutes() {
	if s.opt.Passkey == nil {
		return
	}
	s.handle("POST /api/auth/passkey/start", s.passkeyOnly(s.passkeyStart))
	s.handle("GET /api/auth/passkey/result", s.passkeyOnly(s.passkeyResult))
	s.handle("POST /api/auth/passkey/result", s.passkeyOnly(s.passkeyFinish))
	s.handle("GET /api/auth/pop-nonce", s.passkeyOnly(s.popNonce))
	s.handle("POST /api/auth/passkey/reload", s.passkeyOnly(s.passkeyReload))
}

func (s *Server) passkeyOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.opt.Passkey == nil {
			writeErr(w, http.StatusNotFound, "Not found")
			return
		}
		if st, msg := s.checkRequest(r, false); st != 0 {
			writeErr(w, st, msg)
			return
		}
		h(w, r)
	}
}

// decodeStrict reads one JSON object of at most max bytes into dst: unknown fields and trailing data are refused.
func decodeStrict(w http.ResponseWriter, r *http.Request, max int64, dst any) (int, string) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, max))
	if err != nil {
		return http.StatusRequestEntityTooLarge, "Request too large"
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil || dec.More() {
		return http.StatusBadRequest, "Malformed sign-in request"
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return http.StatusBadRequest, "Malformed sign-in request"
	}
	return 0, ""
}

// passkeyStart: POST /api/auth/passkey/start {session_pub, tier} -> {signing_host, request_id, nonce}. The tier is the
// one the user picked on the GUI ("personal" or "shared"); the node checks it against the device registration.
func (s *Server) passkeyStart(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFrom(r)
	if !ok || peer.NodeID == "" {
		writeErr(w, http.StatusForbidden, "No tailnet peer")
		return
	}
	// Every start is an event for this device (a refused body counts too); the limit only ever refuses.
	if allowed, wait := s.starts.allow(peer.NodeID); !allowed {
		tooMany(w, wait)
		return
	}
	var body struct {
		SessionPub string `json:"session_pub"`
		Tier       string `json:"tier"`
	}
	if st, msg := decodeStrict(w, r, passkeyStartMax, &body); st != 0 {
		writeErr(w, st, msg)
		return
	}
	if body.Tier != TierPersonal && body.Tier != TierShared {
		writeErr(w, http.StatusBadRequest, "Choose personal or shared device")
		return
	}
	origin := r.Header.Get("Origin") // checked against AllowedOrigins by passkeyOnly
	if !s.originAllowed(origin) {
		writeErr(w, http.StatusForbidden, "Origin not allowed")
		return
	}
	pub, err := base64.RawURLEncoding.Strict().DecodeString(body.SessionPub)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		writeErr(w, http.StatusBadRequest, "The session key must be a base64url Ed25519 public key")
		return
	}
	instance := cookieValue(r, instanceCookie)
	newInstance := !validID(instance)
	if newInstance {
		if instance, err = randomID(); err != nil {
			writeErr(w, http.StatusInternalServerError, "Internal error")
			return
		}
	}
	signin, err := randomID()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Internal error")
		return
	}
	ticket, err := s.opt.Passkey.OpenSignIn(r.Context(), SignInOpen{SessionPub: pub, ClientNode: peer.NodeID, BrowserInstance: instance,
		Tier: body.Tier, GUIOrigin: strings.TrimSuffix(origin, "/")})
	if errors.Is(err, ErrTierMismatch) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "This device is not registered as a " + body.Tier + " device", "code": "tier_mismatch"})
		return
	}
	if err != nil {
		s.opt.Logf("passkey: the node could not open a sign-in")
		writeErr(w, http.StatusServiceUnavailable, "Sign-in is unavailable")
		return
	}
	host, requestID, nonce := ticket.SigningHost, ticket.RequestID, ticket.Nonce
	host = s.popupSigningHost(r, host)
	s.signins.put(signinKey(signin), &pendingSignIn{requestID: requestID, sessionPub: pub, clientNode: peer.NodeID, instance: instance,
		tier: body.Tier, created: s.opt.Now()})
	maxAge := int(s.pendingMax() / time.Second)
	http.SetCookie(w, hostCookie(signinCookie, signin, maxAge))
	if newInstance {
		http.SetCookie(w, hostCookie(instanceCookie, instance, instanceMaxAge))
	}
	writeJSON(w, http.StatusOK, map[string]string{"signing_host": host, "request_id": requestID, "nonce": nonce})
}

func signInAnswer(w http.ResponseWriter, signedIn bool, state string) {
	writeJSON(w, http.StatusOK, map[string]any{"signed_in": signedIn, "state": state})
}

// certMatches is the backend's double check of the node's answer against what it opened.
func certMatches(c VerifiedCert, p *pendingSignIn) bool {
	if c.Principal == "" || !bytes.Equal(c.SessionPub, p.sessionPub) || c.ClientNode != p.clientNode {
		return false
	}
	if c.SharedDevice != (p.tier == TierShared) { // the tier the user picked, as the node checked it
		return false
	}
	cert := session.Certificate{Scope: c.Scope}
	for _, k := range c.Scope {
		if !cert.ScopeAllows(k) {
			return false
		}
	}
	return true
}

// passkeyResult: GET /api/auth/passkey/result -> {signed_in, state}. Asks the node what became of the sign-in.
func (s *Server) passkeyResult(w http.ResponseWriter, r *http.Request) {
	key, p, ok := s.pendingFor(w, r)
	if !ok {
		return
	}
	res, err := s.opt.Passkey.SignInResult(r.Context(), p.requestID, p.clientNode)
	if err != nil {
		s.opt.Logf("passkey: the node could not report a sign-in")
		writeErr(w, http.StatusServiceUnavailable, "Sign-in is unavailable")
		return
	}
	s.settleSignIn(w, r, key, p, res)
}

// passkeyFinish: POST /api/auth/passkey/result {cert} -> {signed_in, state}. cert (base64url) is the certificate the
// signing page posted back to the GUI page; the node checks it is exactly the one it built for this sign-in. The
// value is never logged.
func (s *Server) passkeyFinish(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Cert string `json:"cert"`
	}
	if st, msg := decodeStrict(w, r, passkeyFinishMax, &body); st != 0 {
		writeErr(w, st, msg)
		return
	}
	cert, err := base64.RawURLEncoding.Strict().DecodeString(body.Cert)
	if err != nil || len(cert) == 0 {
		writeErr(w, http.StatusBadRequest, "The certificate must be base64url")
		return
	}
	key, p, ok := s.pendingFor(w, r)
	if !ok {
		return
	}
	res, err := s.opt.Passkey.CompleteSignIn(r.Context(), p.requestID, p.clientNode, cert)
	if err != nil {
		s.opt.Logf("passkey: the node could not check a certificate")
		writeErr(w, http.StatusServiceUnavailable, "Sign-in is unavailable")
		return
	}
	s.settleSignIn(w, r, key, p, res)
}

// pendingFor finds this browser's pending sign-in. When there is none, or it expired, or the peer moved, it answers
// and returns false.
func (s *Server) pendingFor(w http.ResponseWriter, r *http.Request) (string, *pendingSignIn, bool) {
	cv := cookieValue(r, signinCookie)
	var key string
	var p *pendingSignIn
	if validID(cv) {
		key = signinKey(cv)
		p = s.signins.get(key)
	}
	if p == nil {
		if _, _, ok := s.sessionFrom(r); ok {
			signInAnswer(w, true, string(SignInDone))
			return "", nil, false
		}
		signInAnswer(w, false, string(SignInExpired))
		return "", nil, false
	}
	if max := s.pendingMax(); max > 0 && !s.opt.Now().Before(p.created.Add(max)) {
		s.signins.drop(key)
		signInAnswer(w, false, string(SignInExpired))
		return "", nil, false
	}
	if peer, ok := peerFrom(r); !ok || peer.NodeID != p.clientNode {
		signInAnswer(w, false, string(SignInExpired))
		return "", nil, false
	}
	return key, p, true
}

// settleSignIn turns the node's answer into the GUI session: a done sign-in whose certificate matches what was
// opened gets a session; anything else is answered and, when final, dropped.
func (s *Server) settleSignIn(w http.ResponseWriter, r *http.Request, key string, p *pendingSignIn, res SignInResult) {
	now := s.opt.Now()
	switch res.State {
	case SignInPending:
		signInAnswer(w, false, string(SignInPending))
		return
	case SignInRefused, SignInExpired:
		s.signins.drop(key)
		signInAnswer(w, false, string(res.State))
		return
	case SignInDone:
	default:
		s.signins.drop(key)
		signInAnswer(w, false, string(SignInRefused))
		return
	}
	cert := res.Cert
	if !certMatches(cert, p) {
		s.signins.drop(key)
		s.opt.Logf("passkey: a sign-in was refused: the certificate does not match the request")
		signInAnswer(w, false, string(SignInRefused))
		return
	}
	// The principal must already be a Human user of the GUI database. When it is not, the sign-in stays waiting: the
	// node-side identity path supplies the record, nothing is looked up through a feed any more (G3-55m).
	isHuman := func() bool {
		ok := false
		_ = s.view(func(db *store.DB) error {
			u := db.User(cert.Principal)
			ok = u != nil && u.AccountType == model.Human
			return nil
		})
		return ok
	}
	if !isHuman() {
		signInAnswer(w, false, "waiting") // no session yet, the record stays
		return
	}
	expires := now.Add(s.opt.SessionTTL)
	if !cert.SharedDevice && cert.EndsAtMs > 0 {
		expires = time.UnixMilli(cert.EndsAtMs)
	}
	if expires.Sub(now) < time.Second {
		s.signins.drop(key)
		signInAnswer(w, false, string(SignInExpired))
		return
	}
	var idle time.Time
	if cert.SharedDevice && cert.IdleLimitMs > 0 {
		idle = now.Add(time.Duration(cert.IdleLimitMs) * time.Millisecond)
	}
	token := auth.Token()
	sid := auth.HashToken(token)
	replaced, err := s.opt.Passkey.BeginSession(r.Context(), p.requestID, sid, p.instance)
	if err != nil {
		s.opt.Logf("passkey: the node could not begin a session")
		writeErr(w, http.StatusServiceUnavailable, "Sign-in is unavailable")
		return
	}
	var old string
	if c, err := r.Cookie(s.cookieName()); err == nil && c.Value != "" {
		old = auth.HashToken(c.Value)
	}
	err = s.opt.Store.Update(func(db *store.DB) error {
		db.PutSession(&store.Session{IDHash: sid, UserID: cert.Principal, CreatedAt: now, ExpiresAt: expires, AuthMethod: "passkey",
			DeviceID: cert.DeviceID, SharedDevice: cert.SharedDevice, IdleExpiresAt: idle,
			SessionPubKey: base64.RawURLEncoding.EncodeToString(cert.SessionPub), ClientPeerID: cert.ClientNode})
		for _, id := range append(replaced, old) {
			if id != "" && id != sid {
				db.DeleteSession(id)
			}
		}
		return nil
	})
	if err != nil {
		_ = s.opt.Passkey.End(r.Context(), sid)
		s.opt.Logf("passkey: the session could not be stored: %v", err)
		writeErr(w, http.StatusInternalServerError, "Internal error")
		return
	}
	for _, id := range append(replaced, old) {
		if id != "" && id != sid {
			s.hub.CloseSession(id)
		}
	}
	s.signins.drop(key)
	s.openTrustWindow(sid, cert.Principal, "passkey sign-in")
	http.SetCookie(w, hostCookie(signinCookie, "", -1))
	sc := &http.Cookie{Name: s.cookieName(), Value: token, Path: "/", HttpOnly: true, Secure: s.opt.SecureCookie, SameSite: http.SameSiteStrictMode}
	if !cert.SharedDevice {
		sc.MaxAge = int(expires.Sub(now) / time.Second) // never longer than the time left
	}
	http.SetCookie(w, sc)
	signInAnswer(w, true, string(SignInDone))
}

// popNonce: GET /api/auth/pop-nonce -> {nonce}. The only authenticated GET that needs no proof.
func (s *Server) popNonce(w http.ResponseWriter, r *http.Request) {
	_, sid, ok := s.sessionFrom(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "Sign in first")
		return
	}
	se := s.passkeySession(sid)
	if se == nil { // only a passkey session has a node session; a password session has nothing to prove
		writeErr(w, http.StatusNotFound, "No proof is needed for this session")
		return
	}
	if !peerOwnsSession(r, se) {
		writeErr(w, http.StatusForbidden, popWrongDevice)
		return
	}
	n, err := s.opt.Passkey.IssueNonce(r.Context(), sid)
	if err != nil {
		if errors.Is(err, ErrSessionGone) {
			st, msg := s.sessionGone(w, sid)
			writeErr(w, st, msg)
			return
		}
		writeErr(w, http.StatusServiceUnavailable, "Session check unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"nonce": n})
}

// passkeyReload: POST /api/auth/passkey/reload -> {ended}. It only removes power.
func (s *Server) passkeyReload(w http.ResponseWriter, r *http.Request) {
	_, sid, ok := s.sessionFrom(r)
	if !ok || s.passkeySession(sid) == nil {
		writeJSON(w, http.StatusOK, map[string]bool{"ended": false})
		return
	}
	ended, err := s.opt.Passkey.Reload(r.Context(), sid)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "Session check unavailable")
		return
	}
	if ended {
		s.endSession(sid)
		s.clearSessionCookie(w)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ended": ended})
}

// passkeyLogout wraps sign-out: a passkey session is ended at the node first (once). A node error keeps the session
// (503); sign-out needs no proof.
func (s *Server) passkeyLogout(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.opt.Passkey != nil {
			if st, msg := s.checkRequest(r, false); st != 0 {
				writeErr(w, st, msg)
				return
			}
			if _, sid, ok := s.sessionFrom(r); ok && s.passkeySession(sid) != nil {
				if err := s.opt.Passkey.End(r.Context(), sid); err != nil {
					writeErr(w, http.StatusServiceUnavailable, "Sign-out is unavailable")
					return
				}
			}
		}
		next(w, r)
	}
}

// passkeyProbe wraps the session probe: a passkey session is reported only with a valid proof; without one the probe
// answers as for a signed-out browser.
func (s *Server) passkeyProbe(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.opt.Passkey != nil {
			if _, sid, ok := s.sessionFrom(r); ok && s.passkeySession(sid) != nil {
				if st, _ := s.checkPoP(w, r, sid); st != 0 {
					r = s.withoutSessionCookie(r)
				}
			}
		}
		next(w, r)
	}
}

func (s *Server) withoutSessionCookie(r *http.Request) *http.Request {
	r2 := r.Clone(r.Context())
	r2.Header.Del("Cookie")
	for _, c := range r.Cookies() {
		if c.Name != s.cookieName() {
			r2.AddCookie(c)
		}
	}
	return r2
}
