package session

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/expiry"
)

// SignInPolicy carries the sign-in request lifetime and the two session limits.
// Zero means "no limit of that kind".
type SignInPolicy struct {
	SigningRequestTTLMs  int64
	SessionPersonalMaxMs int64
	SessionSharedIdleMs  int64
}

// DefaultSignInPolicy returns the Gate 2 policy values.
func DefaultSignInPolicy() SignInPolicy {
	return SignInPolicy{
		SigningRequestTTLMs:  10 * 60 * 1000,
		SessionPersonalMaxMs: DefaultPersonalMaxMs,
		SessionSharedIdleMs:  DefaultSharedIdleMs,
	}
}

// TierRegistry resolves the registered device tier of a client node.
type TierRegistry interface {
	DeviceTier(clientNode string) (string, bool)
}

// SignInsConfig builds a SignIns registry.
type SignInsConfig struct {
	Clock       Clock
	Policy      SignInPolicy
	NodeID      string
	Registry    ClientRegistry
	TierReg     TierRegistry
	Verifier    AssertionVerifier
	Zeroer      KeyZeroer
	Folds       FoldRevocations
	SigningHost string
}

// SignIns is the in-memory sign-in and session registry.
type SignIns struct {
	mu          sync.Mutex
	clock       Clock
	policy      SignInPolicy
	nodeID      string
	reg         ClientRegistry
	tierReg     TierRegistry
	verifier    AssertionVerifier
	zero        KeyZeroer
	folds       FoldRevocations
	signingHost string
	nonces      *NonceIssuer
	pending     map[string]*signInRecord
	byNonce     map[string]string
	order       []string
	sessions    map[string]*sessionRecord
	byBrowser   map[string]string
	revoked     map[string]bool
	revokedAll  map[string]uint64 // principal -> the pin sequence at the revoke_all; pinned certificates up to it are revoked
	pinSeq      uint64
	foldPos     uint64
}

type signInRecord struct {
	requestID       string
	nonce           string
	sessionPub      []byte
	clientNode      string
	browserInstance string
	tier            string
	guiOrigin       string
	openedAtMs      int64
	state           string
	cert            Certificate
	certBytes       []byte
	assertion       []byte
	assertionOK     bool
	pageCred        string
	pageTab         string
	exchanged       bool
	// pinned is the certificate the node built when the signing page first viewed the sign-in; FinishSignIn compares
	// the page's bytes with exactly these, so the issued_at the page showed is the one signed.
	pinned      *Certificate
	pinnedBytes []byte
	// pinSeq orders the pinned certificates: a session.revoke_all of the principal ends every certificate pinned
	// at or before the sequence it latched, so a sign-in that was under way when it landed cannot start a session.
	pinSeq uint64
}

type sessionRecord struct {
	id                string
	cert              Certificate
	shared            bool
	keyInMemoryOnly   bool
	lastActiveMs      int64
	lastHeartbeatMs   int64
	ended             bool
	endReason         string
	rotationRequired  bool
	deviceNodeID      string
	browserInstanceID string
}

// Refusals of the sign-in registry. Compare with errors.Is.
var (
	ErrSignInUnknown    = errors.New("session: no such sign-in")
	ErrSignInExpired    = errors.New("session: sign-in has expired")
	ErrSignInRefused    = errors.New("session: sign-in was refused")
	ErrSignInPending    = errors.New("session: sign-in is still pending")
	ErrTierMismatch     = errors.New("session: device tier does not match the registration")
	ErrBadOrigin        = errors.New("session: gui origin is not valid")
	ErrBadSessionPub    = errors.New("session: session public key is not valid")
	ErrExchangeRefused  = errors.New("session: sign-in exchange refused")
	ErrCertMismatch     = errors.New("session: certificate does not match the sign-in")
	ErrAssertionMissing = errors.New("session: no verified passkey assertion")
)

// NewSignIns builds a sign-in registry from cfg.
func NewSignIns(cfg SignInsConfig) *SignIns {
	clock := cfg.Clock
	if clock == nil {
		clock = DefaultClock()
	}
	zero := cfg.Zeroer
	if zero == nil {
		zero = noopZeroer{}
	}
	policy := cfg.Policy
	if policy.SigningRequestTTLMs == 0 && policy.SessionPersonalMaxMs == 0 && policy.SessionSharedIdleMs == 0 {
		policy = DefaultSignInPolicy()
	}
	return &SignIns{
		clock:       clock,
		policy:      policy,
		nodeID:      cfg.NodeID,
		reg:         cfg.Registry,
		tierReg:     cfg.TierReg,
		verifier:    cfg.Verifier,
		zero:        zero,
		folds:       cfg.Folds,
		signingHost: cfg.SigningHost,
		nonces:      NewNonceIssuer(),
		pending:     map[string]*signInRecord{},
		byNonce:     map[string]string{},
		sessions:    map[string]*sessionRecord{},
		byBrowser:   map[string]string{},
		revoked:     map[string]bool{},
		revokedAll:  map[string]uint64{},
	}
}

// SigningHost returns the configured signing hostname.
func (s *SignIns) SigningHost() string { return s.signingHost }

// OpenSignIn opens a session-certificate sign-in.
func (s *SignIns) OpenSignIn(ctx context.Context, sessionPub []byte, clientNode, browserInstance, tier, guiOrigin string) (requestID, nonce string, err error) {
	if len(sessionPub) != ed25519.PublicKeySize {
		return "", "", fmt.Errorf("%w: key must be %d bytes", ErrBadSessionPub, ed25519.PublicKeySize)
	}
	if clientNode == "" || browserInstance == "" {
		return "", "", errors.New("session: client node and browser instance are required")
	}
	if tier != TierPersonal && tier != TierShared {
		return "", "", fmt.Errorf("%w: unknown tier %q", ErrTierMismatch, tier)
	}
	// local-client is the loopback identity injected in local-only mode. It is
	// not a registered tailnet device, and the person may choose either tier.
	if s.tierReg != nil && clientNode != "local-client" {
		regTier, ok := s.tierReg.DeviceTier(clientNode)
		if !ok {
			return "", "", fmt.Errorf("%w: client node %q is not registered", ErrTierMismatch, clientNode)
		}
		if regTier != tier {
			return "", "", fmt.Errorf("%w: requested %q, registered %q", ErrTierMismatch, tier, regTier)
		}
	}
	if err := validateGUIOrigin(guiOrigin); err != nil {
		return "", "", err
	}

	requestID, err = randomHex(16)
	if err != nil {
		return "", "", err
	}
	nonce, err = randomHex(32)
	if err != nil {
		return "", "", err
	}

	now := s.clock()
	rec := &signInRecord{
		requestID:       requestID,
		nonce:           nonce,
		sessionPub:      append([]byte(nil), sessionPub...),
		clientNode:      clientNode,
		browserInstance: browserInstance,
		tier:            tier,
		guiOrigin:       guiOrigin,
		openedAtMs:      now,
		state:           string(SignInPending),
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.order) >= 256 {
		oldID := s.order[0]
		s.order = s.order[1:]
		if old := s.pending[oldID]; old != nil {
			delete(s.byNonce, old.nonce)
		}
		delete(s.pending, oldID)
	}
	s.pending[requestID] = rec
	s.byNonce[nonce] = requestID
	s.order = append(s.order, requestID)

	return requestID, nonce, nil
}

// ExchangeSignIn exchanges a sign-in nonce for a page credential.
func (s *SignIns) ExchangeSignIn(nonce, clientNode, tab string) (pageCredential string, err error) {
	if nonce == "" || clientNode == "" || tab == "" {
		return "", fmt.Errorf("%w: nonce, client node and tab are required", ErrExchangeRefused)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	requestID, ok := s.byNonce[nonce]
	if !ok {
		return "", fmt.Errorf("%w: unknown nonce", ErrExchangeRefused)
	}
	rec := s.pending[requestID]
	if rec == nil {
		return "", fmt.Errorf("%w: sign-in record missing", ErrExchangeRefused)
	}
	if s.signInExpired(rec) {
		rec.state = string(SignInExpired)
		return "", fmt.Errorf("%w: sign-in expired", ErrExchangeRefused)
	}
	if rec.clientNode != clientNode {
		return "", fmt.Errorf("%w: client node mismatch", ErrExchangeRefused)
	}
	if rec.exchanged {
		if rec.pageTab != tab {
			return "", fmt.Errorf("%w: tab mismatch", ErrExchangeRefused)
		}
		return rec.pageCred, nil
	}
	if rec.pageCred != "" {
		if rec.pageTab != tab {
			return "", fmt.Errorf("%w: tab mismatch", ErrExchangeRefused)
		}
		return rec.pageCred, nil
	}

	pageCred, err := randomHex(16)
	if err != nil {
		return "", err
	}
	rec.pageCred = pageCred
	rec.pageTab = tab
	rec.exchanged = true
	return pageCred, nil
}

// FinishSignIn finishes a sign-in with a certificate and assertion.
func (s *SignIns) FinishSignIn(pageCredential, clientNode, tab string, certBytes, assertion []byte) error {
	if pageCredential == "" || clientNode == "" || tab == "" {
		return fmt.Errorf("%w: page credential, client node and tab are required", ErrSignInRefused)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var rec *signInRecord
	for _, r := range s.pending {
		if r.pageCred == pageCredential {
			rec = r
			break
		}
	}
	if rec == nil {
		return fmt.Errorf("%w: unknown page credential", ErrSignInRefused)
	}
	if s.signInExpired(rec) {
		rec.state = string(SignInExpired)
		return fmt.Errorf("%w: sign-in expired", ErrSignInRefused)
	}
	if rec.clientNode != clientNode {
		rec.state = string(SignInRefused)
		return fmt.Errorf("%w: client node mismatch", ErrSignInRefused)
	}
	if rec.pageTab != tab {
		rec.state = string(SignInRefused)
		return fmt.Errorf("%w: tab mismatch", ErrSignInRefused)
	}
	if rec.state != string(SignInPending) {
		return fmt.Errorf("%w: sign-in is not pending", ErrSignInRefused)
	}

	if s.reg == nil {
		rec.state = string(SignInRefused)
		return fmt.Errorf("%w: no client registry", ErrClientUnregistered)
	}
	rec2, ok := s.reg.Client(clientNode)
	if !ok || !rec2.Registered {
		rec.state = string(SignInRefused)
		return fmt.Errorf("%w: %s", ErrClientUnregistered, clientNode)
	}
	if rec2.MinorUsed {
		rec.state = string(SignInRefused)
		return fmt.Errorf("%w: %s", ErrClientMinorUsed, clientNode)
	}

	cert, certBytesExpected := s.pinCertLocked(rec, rec2.Principal)
	if s.pinRevokedLocked(rec) {
		rec.state = string(SignInRefused)
		return fmt.Errorf("%w: the sign-in was revoked", ErrSignInRefused)
	}
	if !equalBytes(certBytes, certBytesExpected) {
		rec.state = string(SignInRefused)
		return fmt.Errorf("%w: certificate bytes do not match", ErrCertMismatch)
	}

	if s.verifier == nil {
		rec.state = string(SignInRefused)
		return fmt.Errorf("%w: no assertion verifier", ErrAssertionMissing)
	}
	challenge := CertChallenge(cert)
	if err := s.verifier.VerifyAssertion(WithPrincipal(context.Background(), cert.Principal), challenge, assertion); err != nil {
		rec.state = string(SignInRefused)
		return fmt.Errorf("%w: assertion verification failed", ErrAssertionMissing)
	}

	rec.cert = cert
	rec.certBytes = certBytesExpected
	rec.assertion = append([]byte(nil), assertion...)
	rec.assertionOK = true
	rec.state = string(SignInDone)
	return nil
}

// CompleteSignIn checks a certificate submitted by the GUI.
func (s *SignIns) CompleteSignIn(requestID, clientNode string, cert []byte) (state string, outCert Certificate, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec := s.pending[requestID]
	if rec == nil {
		return string(SignInExpired), Certificate{}, fmt.Errorf("%w: unknown sign-in", ErrSignInUnknown)
	}
	if s.signInExpired(rec) {
		rec.state = string(SignInExpired)
		return string(SignInExpired), Certificate{}, fmt.Errorf("%w: sign-in expired", ErrSignInExpired)
	}
	if rec.clientNode != clientNode {
		return string(SignInRefused), Certificate{}, fmt.Errorf("%w: client node mismatch", ErrSignInRefused)
	}
	if !equalBytes(cert, rec.certBytes) {
		return string(SignInRefused), Certificate{}, fmt.Errorf("%w: certificate mismatch", ErrCertMismatch)
	}
	if !rec.assertionOK {
		return string(SignInRefused), Certificate{}, fmt.Errorf("%w: no verified assertion", ErrAssertionMissing)
	}
	return rec.state, rec.cert, nil
}

// Result returns the state and certificate of a sign-in.
func (s *SignIns) Result(requestID, clientNode string) (state string, cert Certificate, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec := s.pending[requestID]
	if rec == nil {
		return string(SignInExpired), Certificate{}, fmt.Errorf("%w: unknown sign-in", ErrSignInUnknown)
	}
	if s.signInExpired(rec) {
		rec.state = string(SignInExpired)
		return string(SignInExpired), Certificate{}, nil
	}
	if rec.clientNode != clientNode {
		return string(SignInRefused), Certificate{}, fmt.Errorf("%w: client node mismatch", ErrSignInRefused)
	}
	if rec.state == string(SignInDone) {
		return string(SignInDone), rec.cert, nil
	}
	return rec.state, Certificate{}, nil
}

// BeginSession creates a session from a done sign-in.
func (s *SignIns) BeginSession(requestID, sessionID, browserInstance string) (replaced []string, err error) {
	if sessionID == "" || browserInstance == "" {
		return nil, errors.New("session: session id and browser instance are required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rec := s.pending[requestID]
	if rec == nil {
		return nil, fmt.Errorf("%w: unknown sign-in", ErrSignInUnknown)
	}
	if s.signInExpired(rec) {
		rec.state = string(SignInExpired)
		return nil, fmt.Errorf("%w: sign-in expired", ErrSignInExpired)
	}
	if rec.state != string(SignInDone) {
		return nil, fmt.Errorf("%w: sign-in is not done", ErrSignInPending)
	}
	if rec.browserInstance != browserInstance {
		return nil, fmt.Errorf("%w: browser instance mismatch", ErrSignInRefused)
	}
	// G2-47R: a revoke_all (or a session.revoke of this id) that landed after the certificate was issued ends it
	// here, whether or not the push path reached this sign-in.
	if s.pinRevokedLocked(rec) || s.revoked[sessionID] ||
		(s.folds != nil && s.folds.SessionRevoked(rec.cert.Principal, sessionID, rec.cert.FoldPos)) {
		rec.state = string(SignInRefused)
		return nil, fmt.Errorf("%w: the certificate was revoked before the session began", ErrSessionRevoked)
	}

	cert := rec.cert
	cert.SessionID = sessionID
	shared := IsShared(cert.DeviceTier, "", cert.Principal)

	var ended []string
	key := s.browserKey(cert.ClientNode, browserInstance)
	if key != "" {
		if oldID, ok := s.byBrowser[key]; ok {
			if old := s.sessions[oldID]; old != nil && !old.ended {
				s.endSession(old, ReasonReplaced, false)
				ended = append(ended, oldID)
			}
		}
	}

	sess := &sessionRecord{
		id:                sessionID,
		cert:              cert,
		shared:            shared,
		keyInMemoryOnly:   shared,
		lastActiveMs:      s.clock(),
		lastHeartbeatMs:   s.clock(),
		deviceNodeID:      cert.ClientNode,
		browserInstanceID: browserInstance,
	}
	s.sessions[sessionID] = sess
	if key != "" {
		s.byBrowser[key] = sessionID
	}

	delete(s.pending, requestID)
	delete(s.byNonce, rec.nonce)
	for i, id := range s.order {
		if id == requestID {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}

	return ended, nil
}

// Cancel marks a sign-in as refused.
func (s *SignIns) Cancel(requestID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.pending[requestID]
	if rec == nil {
		return fmt.Errorf("%w: unknown sign-in", ErrSignInUnknown)
	}
	rec.state = string(SignInRefused)
	return nil
}

// IssueNonce returns a single-use proof-of-possession nonce for a session.
func (s *SignIns) IssueNonce(sessionID string) (string, error) {
	s.mu.Lock()
	sess := s.sessions[sessionID]
	if sess == nil {
		s.mu.Unlock()
		return "", ErrSessionUnknown
	}
	s.foldRevokedLocked(sess)
	if sess.ended {
		err := s.sessionEndError(sess)
		s.mu.Unlock()
		return "", err
	}
	s.mu.Unlock()
	return s.nonces.IssueNonce(sessionID)
}

// VerifyPoP checks a proof of possession and spends the nonce.
func (s *SignIns) VerifyPoP(sessionID string, nonce, method, target string, sig []byte) error {
	s.mu.Lock()
	sess := s.sessions[sessionID]
	if sess == nil {
		s.mu.Unlock()
		return ErrSessionUnknown
	}
	s.foldRevokedLocked(sess)
	if sess.ended {
		err := s.sessionEndError(sess)
		s.mu.Unlock()
		return err
	}
	s.mu.Unlock()
	req := PoPRequest{
		SessionID:  sessionID,
		SessionPub: sess.cert.SessionPub,
		Nonce:      nonce,
		Method:     method,
		Path:       target,
		Sig:        sig,
	}
	return s.nonces.VerifyPoP(req)
}

// Touch records user activity for a session.
func (s *SignIns) Touch(sessionID string) (SessionStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[sessionID]
	if sess == nil {
		return SessionStatus{Ended: true, Reason: "unknown"}, ErrSessionUnknown
	}
	s.foldRevokedLocked(sess)
	if sess.ended {
		return SessionStatus{Ended: true, Reason: sess.endReason}, s.sessionEndError(sess)
	}
	if s.sessionExpired(sess) {
		s.endSession(sess, s.sessionExpiryReason(sess), false)
		return SessionStatus{Ended: true, Reason: sess.endReason}, s.sessionEndError(sess)
	}
	sess.lastActiveMs = s.clock()
	return SessionStatus{Ended: false}, nil
}

// Heartbeat is a background liveness ping. It never extends anything.
func (s *SignIns) Heartbeat(sessionID string) (SessionStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[sessionID]
	if sess == nil {
		return SessionStatus{Ended: true, Reason: "unknown"}, ErrSessionUnknown
	}
	s.foldRevokedLocked(sess)
	if sess.ended {
		return SessionStatus{Ended: true, Reason: sess.endReason}, s.sessionEndError(sess)
	}
	sess.lastHeartbeatMs = s.clock()
	return SessionStatus{Ended: false}, nil
}

// End ends a session at the user's request.
func (s *SignIns) End(sessionID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[sessionID]
	if sess == nil {
		return ErrSessionUnknown
	}
	if sess.ended {
		return s.sessionEndError(sess)
	}
	s.endSession(sess, ReasonSignOut, false)
	return nil
}

// Reload ends a shared-device session.
func (s *SignIns) Reload(sessionID string) (ended bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[sessionID]
	if sess == nil {
		return false, ErrSessionUnknown
	}
	if sess.ended {
		return true, s.sessionEndError(sess)
	}
	if !sess.shared {
		return false, nil
	}
	s.endSession(sess, ReasonReload, false)
	return true, nil
}

// ApplyRevocation ends sessions for cause.
func (s *SignIns) ApplyRevocation(principal string, all bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if principal == "" {
		return ErrSessionUnknown
	}
	if all {
		s.revokedAll[principal] = s.pinSeq
		for _, sess := range s.sessions {
			if sess.cert.Principal != principal || sess.ended {
				continue
			}
			s.endSession(sess, ReasonRevokeAl, true)
		}
		return nil
	}
	for _, sess := range s.sessions {
		if sess.cert.Principal != principal || sess.ended {
			continue
		}
		s.revoked[sess.id] = true
		s.endSession(sess, ReasonRevoke, true)
	}
	return nil
}

// NoteFoldPos records the fold position a certificate pinned from now on lands at: the position after the latest
// committed entry. The caller notes it after every commit (and once at start from the folded log), so a
// session.revoke_all committed later at that position or after ends the certificate (fold.SessionRevoked).
// A stale value only makes a certificate end sooner, never later.
func (s *SignIns) NoteFoldPos(pos uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if pos > s.foldPos {
		s.foldPos = pos
	}
}

// pinRevokedLocked reports whether a revoke_all of the principal landed after rec's certificate was pinned. The
// caller holds s.mu.
func (s *SignIns) pinRevokedLocked(rec *signInRecord) bool {
	if rec.pinned == nil {
		return false
	}
	at, ok := s.revokedAll[rec.pinned.Principal]
	return ok && rec.pinSeq <= at
}

// foldRevokedLocked ends a live session whose id, or whose certificate position, the fold now lists as revoked.
// It is the pull side of revocation: it catches anything the push path (the bridge) did not deliver. The caller
// holds s.mu.
func (s *SignIns) foldRevokedLocked(sess *sessionRecord) {
	if sess.ended || s.folds == nil {
		return
	}
	if s.folds.SessionRevoked(sess.cert.Principal, sess.id, sess.cert.FoldPos) {
		s.revoked[sess.id] = true
		s.endSession(sess, ReasonRevoke, true)
	}
}

func (s *SignIns) signInExpired(rec *signInRecord) bool {
	if s.policy.SigningRequestTTLMs <= 0 {
		return false
	}
	limit := expiry.Limit{NotAfterMs: rec.openedAtMs + s.policy.SigningRequestTTLMs}
	return expiry.Expired(limit, s.clock(), rec.openedAtMs)
}

func (s *SignIns) sessionExpired(sess *sessionRecord) bool {
	var limit expiry.Limit
	if sess.shared {
		if s.policy.SessionSharedIdleMs <= 0 {
			return false
		}
		limit = expiry.Limit{IdleMs: s.policy.SessionSharedIdleMs}
	} else {
		if s.policy.SessionPersonalMaxMs <= 0 {
			return false
		}
		limit = expiry.Limit{NotAfterMs: sess.cert.IssuedAtMs + s.policy.SessionPersonalMaxMs}
	}
	return expiry.Expired(limit, s.clock(), sess.lastActiveMs)
}

func (s *SignIns) sessionExpiryReason(sess *sessionRecord) string {
	if sess.shared {
		return ReasonIdle
	}
	return ReasonExpiry
}

func (s *SignIns) endSession(sess *sessionRecord, reason string, rotationRequired bool) {
	if sess.ended {
		return
	}
	sess.ended = true
	sess.endReason = reason
	if rotationRequired {
		sess.rotationRequired = true
	}
	delete(s.byBrowser, s.browserKey(sess.deviceNodeID, sess.browserInstanceID))
	if s.zero != nil {
		s.zero.Zero(sess.id)
	}
}

func (s *SignIns) sessionEndError(sess *sessionRecord) error {
	switch sess.endReason {
	case ReasonRevoke, ReasonRevokeAl:
		return ErrSessionRevoked
	case ReasonReplaced:
		return ErrSessionReplaced
	case ReasonExpiry, ReasonIdle:
		return ErrSessionExpired
	default:
		return ErrSessionEnded
	}
}

func (s *SignIns) browserKey(node, browser string) string {
	if node == "" || browser == "" {
		return ""
	}
	return node + "\x00" + browser
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// DevLocalhostOrigins lets a GUI origin use plain http when its host is localhost or a name under .localhost (both
// resolve to this machine only). Only the devnode build (single-machine development) sets it; release builds always
// require https.
var DevLocalhostOrigins bool

func localhostName(h string) bool {
	h = strings.ToLower(h)
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

func validateGUIOrigin(origin string) error {
	if origin == "" {
		return fmt.Errorf("%w: origin is required", ErrBadOrigin)
	}
	if origin == "*" {
		return fmt.Errorf("%w: wildcard origin is not allowed", ErrBadOrigin)
	}
	u, err := url.Parse(origin)
	if err != nil {
		return fmt.Errorf("%w: malformed origin", ErrBadOrigin)
	}
	if u.Scheme != "https" && !(DevLocalhostOrigins && u.Scheme == "http" && localhostName(u.Hostname())) {
		return fmt.Errorf("%w: origin must use https", ErrBadOrigin)
	}
	if u.Path != "" && u.Path != "/" {
		return fmt.Errorf("%w: origin must not have a path", ErrBadOrigin)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%w: origin must not have query or fragment", ErrBadOrigin)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("%w: origin must have a host", ErrBadOrigin)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return fmt.Errorf("%w: origin must not be an IP literal", ErrBadOrigin)
	}
	return nil
}

// SignInRequestRecord is the read-only view of a sign-in request for G2-46.
type SignInRequestRecord struct {
	RequestID       string
	SessionPub      []byte
	ClientNode      string
	BrowserInstance string
	Tier            string
	GUIOrigin       string
	OpenedAtMs      int64
	State           string
}

// GetSignInRequest returns the read-only record of a sign-in request.
func (s *SignIns) GetSignInRequest(requestID string) (SignInRequestRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.pending[requestID]
	if rec == nil {
		return SignInRequestRecord{}, false
	}
	return SignInRequestRecord{
		RequestID:       rec.requestID,
		SessionPub:      append([]byte(nil), rec.sessionPub...),
		ClientNode:      rec.clientNode,
		BrowserInstance: rec.browserInstance,
		Tier:            rec.tier,
		GUIOrigin:       rec.guiOrigin,
		OpenedAtMs:      rec.openedAtMs,
		State:           rec.state,
	}, true
}

// SessionStatus is the node's view of a session.
type SessionStatus struct {
	Ended  bool
	Reason string
}

// VerifiedCert is a session certificate the node has verified.
type VerifiedCert struct {
	Principal    string
	SessionPub   []byte
	Node         string
	ClientNode   string
	DeviceID     string
	SharedDevice bool
	IssuedAtMs   int64
	EndsAtMs     int64
	IdleLimitMs  int64
	Scope        []string
}

// SignInState is where a passkey sign-in stands at the node.
type SignInState string

// The sign-in states.
const (
	SignInPending SignInState = "pending"
	SignInDone    SignInState = "done"
	SignInRefused SignInState = "refused"
	SignInExpired SignInState = "expired"
)

// SignInResult is the node's answer about one sign-in.
type SignInResult struct {
	State SignInState
	Cert  VerifiedCert
}

// pinCertLocked returns the certificate the node builds for rec, building and pinning it on first use. The caller
// holds s.mu.
func (s *SignIns) pinCertLocked(rec *signInRecord, principal string) (Certificate, []byte) {
	if rec.pinned != nil && rec.pinned.Principal == principal {
		return *rec.pinned, rec.pinnedBytes
	}
	cert := Certificate{
		Principal:  principal,
		SessionPub: append([]byte(nil), rec.sessionPub...),
		Node:       s.nodeID,
		ClientNode: rec.clientNode,
		DeviceTier: rec.tier,
		IssuedAtMs: s.clock(),
		FoldPos:    s.foldPos,
		Scope:      []string{ScopeContent, ScopeChat, ScopeToolLow, ScopeToolMedium},
	}
	rec.pinned = &cert
	rec.pinnedBytes = CertPreimage(cert)
	s.pinSeq++
	rec.pinSeq = s.pinSeq
	return cert, rec.pinnedBytes
}

// pageRecordLocked finds the pending sign-in a signing page holds the credential of, for that client node and tab.
func (s *SignIns) pageRecordLocked(pageCredential, clientNode, tab string) (*signInRecord, error) {
	if pageCredential == "" || clientNode == "" || tab == "" {
		return nil, fmt.Errorf("%w: page credential, client node and tab are required", ErrSignInRefused)
	}
	for _, r := range s.pending {
		if r.pageCred == pageCredential {
			if s.signInExpired(r) {
				r.state = string(SignInExpired)
				return nil, fmt.Errorf("%w: sign-in expired", ErrSignInRefused)
			}
			if r.clientNode != clientNode || r.pageTab != tab {
				return nil, fmt.Errorf("%w: client node or tab mismatch", ErrSignInRefused)
			}
			if r.state != string(SignInPending) {
				return nil, fmt.Errorf("%w: sign-in is not pending", ErrSignInRefused)
			}
			return r, nil
		}
	}
	return nil, fmt.Errorf("%w: unknown page credential", ErrSignInRefused)
}

// PageSignIn is what the signing page shows for one pending sign-in (G2-46's SignInView is built from it).
type PageSignIn struct {
	RequestID string
	Cert      Certificate
	CertBytes []byte // CertPreimage(Cert): the exact bytes FinishSignIn accepts
	Challenge []byte // CertChallenge(Cert)
	GUIOrigin string
	Tier      string
}

// ViewPageSignIn returns the certificate the node built for the sign-in the page credential belongs to, pinning it,
// so the bytes the page shows are exactly the bytes FinishSignIn accepts. An unregistered or minor-used client is
// refused, as FinishSignIn refuses it.
func (s *SignIns) ViewPageSignIn(pageCredential, clientNode, tab string) (PageSignIn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, err := s.pageRecordLocked(pageCredential, clientNode, tab)
	if err != nil {
		return PageSignIn{}, err
	}
	if s.reg == nil {
		return PageSignIn{}, fmt.Errorf("%w: no client registry", ErrClientUnregistered)
	}
	c, ok := s.reg.Client(clientNode)
	if !ok || !c.Registered {
		return PageSignIn{}, fmt.Errorf("%w: %s", ErrClientUnregistered, clientNode)
	}
	if c.MinorUsed {
		return PageSignIn{}, fmt.Errorf("%w: %s", ErrClientMinorUsed, clientNode)
	}
	cert, b := s.pinCertLocked(rec, c.Principal)
	return PageSignIn{RequestID: rec.requestID, Cert: cert, CertBytes: append([]byte(nil), b...), Challenge: CertChallenge(cert),
		GUIOrigin: rec.guiOrigin, Tier: rec.tier}, nil
}

// CancelPageSignIn refuses the sign-in the page credential belongs to (the person pressed Cancel on the signing page).
func (s *SignIns) CancelPageSignIn(pageCredential, clientNode, tab string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, err := s.pageRecordLocked(pageCredential, clientNode, tab)
	if err != nil {
		return err
	}
	rec.state = string(SignInRefused)
	return nil
}

type principalKey struct{}

// WithPrincipal tells the AssertionVerifier whose passkey must have signed: FinishSignIn passes the principal of the
// client record the certificate names.
func WithPrincipal(ctx context.Context, principal string) context.Context {
	return context.WithValue(ctx, principalKey{}, principal)
}

// PrincipalFrom returns the principal WithPrincipal set, or "".
func PrincipalFrom(ctx context.Context) string {
	p, _ := ctx.Value(principalKey{}).(string)
	return p
}

// LiveSessionInfo is a read-only snapshot of a live session for API handlers
// that need the session's certificate fields after proof-of-possession checks.
type LiveSessionInfo struct {
	Principal  string
	CertPos    uint64
	Node       string
	SessionPub []byte
	ClientNode string
}

// LiveSession returns the live session snapshot or the session-end error if
// the session is unknown, revoked, ended, or expired.
func (s *SignIns) LiveSession(sessionID string) (LiveSessionInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[sessionID]
	if sess == nil {
		return LiveSessionInfo{}, ErrSessionUnknown
	}
	s.foldRevokedLocked(sess)
	if sess.ended {
		return LiveSessionInfo{}, s.sessionEndError(sess)
	}
	if s.sessionExpired(sess) {
		s.endSession(sess, s.sessionExpiryReason(sess), false)
		return LiveSessionInfo{}, s.sessionEndError(sess)
	}
	pub := append([]byte(nil), sess.cert.SessionPub...)
	return LiveSessionInfo{
		Principal:  sess.cert.Principal,
		CertPos:    sess.cert.FoldPos,
		Node:       sess.cert.Node,
		SessionPub: pub,
		ClientNode: sess.cert.ClientNode,
	}, nil
}

// RevokeSession ends exactly one session for cause. The session is marked
// revoked and its keys must be rotated before it is used again. An unknown
// session id is refused with ErrSessionUnknown and changes nothing.
func (s *SignIns) RevokeSession(sessionID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[sessionID]
	if sess == nil {
		return ErrSessionUnknown
	}
	if sess.ended {
		return s.sessionEndError(sess)
	}
	s.revoked[sessionID] = true
	s.endSession(sess, ReasonRevoke, true)
	return nil
}
