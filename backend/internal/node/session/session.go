// Package session holds the Gate 2 session certificate, proof of possession and
// the rules that end a session.
//
// Nothing here grants power by the passage of time. The limits in this package
// only end sessions (owner ruling item 7): a personal-device session ends at
// its expiry, a shared-device session ends after idle time, a sign-out ends it,
// a revocation from the fold ends it, and a second sign-in in the same browser
// instance replaces it. Elapsed time never starts, extends or restores a
// session, and no check can revive one that has ended.
package session

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"skeinworks/shim/internal/node/expiry"
	"skeinworks/shim/internal/node/wauthn"
)

// Device tiers. TierPersonal is the only tier a session may treat as personal;
// every other tier makes the session a shared-device session.
const (
	TierPersonal = "personal"
	TierShared   = "shared"
	TierTrusted  = "trusted"
)

// The scope kinds a session certificate may carry. A certificate never carries
// an authority, approval, grant or recovery kind: those are not session scope.
const (
	ScopeContent    = "content"
	ScopeChat       = "chat"
	ScopeToolLow    = "tool.low"
	ScopeToolMedium = "tool.medium"
)

// authorityKinds are never session scope, whatever a certificate lists.
var authorityKinds = map[string]bool{
	"authority": true, "approval": true, "grant": true, "recovery": true,
	"authority.grant": true, "approval.request": true, "recovery.sheet": true,
	"owner.recover": true, "class.change": true, "node.enrol": true,
}

// scopeKinds is the table of kinds a certificate may hold.
var scopeKinds = map[string]bool{
	ScopeContent: true, ScopeChat: true, ScopeToolLow: true, ScopeToolMedium: true,
}

// Default policy values of Gate 2: eight hours for a personal-device session,
// thirty minutes of no user activity for a shared-device session.
const (
	DefaultPersonalMaxMs = 8 * 60 * 60 * 1000
	DefaultSharedIdleMs  = 30 * 60 * 1000
)

// Policy carries the two session limits. Zero means "no limit of that kind".
type Policy struct {
	SessionPersonalMaxMs int64
	SessionSharedIdleMs  int64
}

// DefaultPolicy returns the Gate 2 policy values.
func DefaultPolicy() Policy {
	return Policy{SessionPersonalMaxMs: DefaultPersonalMaxMs, SessionSharedIdleMs: DefaultSharedIdleMs}
}

// Clock returns node time in milliseconds. Tests inject one; nothing here
// reads the wall clock except the default constructor.
type Clock func() int64

// DefaultClock is the injected default constructor and the only place in this
// package that reads the wall clock.
func DefaultClock() Clock { return func() int64 { return time.Now().UnixMilli() } }

// KeyZeroer wipes the key material of a session that has ended. Gate 2 has no
// content keys yet, so the real implementation is a no-op.
type KeyZeroer interface {
	Zero(sessionID string)
}

// AssertionSigner produces a passkey assertion over a challenge.
type AssertionSigner interface {
	SignAssertion(ctx context.Context, challenge []byte) ([]byte, error)
}

// AssertionVerifier checks a passkey assertion over a challenge. The session
// package never verifies WebAuthn itself: the ceremony is injected.
type AssertionVerifier interface {
	VerifyAssertion(ctx context.Context, challenge, sig []byte) error
}

// ClientRecord is the countersigned client record of fold-devices.
type ClientRecord struct {
	ClientID   string
	Principal  string
	Registered bool
	MinorUsed  bool
}

// ClientRegistry resolves the countersigned client record of a client node.
type ClientRegistry interface {
	Client(clientID string) (ClientRecord, bool)
}

// FoldRevocations is the fold-side view of session revocation. An adapter
// passes fold.SessionRevoked, which needs the certificate's fold position.
type FoldRevocations interface {
	SessionRevoked(principal, sessionID string, certPos uint64) bool
}

// Certificate is a session certificate. FoldPos is the fold position at which
// the certificate was issued, so a session.revoke_all of the principal can end
// every session certified up to that point.
type Certificate struct {
	SessionID  string
	Principal  string
	SessionPub []byte
	Node       string
	ClientNode string
	DeviceTier string
	PersonalTo string
	IssuedAtMs int64
	FoldPos    uint64
	Scope      []string
}

// certPrefix starts every certificate preimage so a later format can never
// collide with this one.
const certPrefix = "skein-session-cert-v1"

// CertPreimage is the canonical, length-prefixed encoding of a certificate.
// Scope is sorted, so two certificates with the same fields in a different
// scope order sign the same bytes.
func CertPreimage(c Certificate) []byte {
	scope := append([]string{}, c.Scope...)
	sort.Strings(scope)
	parts := [][]byte{
		[]byte(c.SessionID), c.SessionPub, []byte(c.Principal), []byte(c.Node),
		[]byte(c.ClientNode), []byte(c.DeviceTier), []byte(c.PersonalTo),
	}
	out := make([]byte, 0, len(certPrefix)+1+7*9+16+len(scope)*9)
	out = append(out, certPrefix...)
	out = append(out, 0)
	for _, p := range parts {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(len(p)))
		out = append(out, b[:]...)
		out = append(out, p...)
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(c.IssuedAtMs))
	out = append(out, b[:]...)
	binary.BigEndian.PutUint64(b[:], c.FoldPos)
	out = append(out, b[:]...)
	for _, s := range scope {
		binary.BigEndian.PutUint64(b[:], uint64(len(s)))
		out = append(out, b[:]...)
		out = append(out, s...)
	}
	return out
}

// CertChallenge is the SessionCert challenge the passkey signs. wauthn hashes
// the type into the challenge, so an assertion answered for another purpose
// never verifies as a session certificate.
func CertChallenge(c Certificate) []byte {
	return wauthn.Challenge(wauthn.SessionCert, CertPreimage(c))
}

// IsAuthorityKind reports whether a kind is an authority, approval, grant or
// recovery kind. Such a kind is never session scope.
func IsAuthorityKind(kind string) bool { return authorityKinds[kind] }

// ScopeAllows reports whether the certificate covers kind. It is false for
// every authority, approval, grant and recovery kind, for a kind the
// certificate does not list, and for a kind no certificate may ever carry.
func (c Certificate) ScopeAllows(kind string) bool {
	if authorityKinds[kind] || !scopeKinds[kind] {
		return false
	}
	for _, s := range c.Scope {
		if s == kind {
			return true
		}
	}
	return false
}

// IsShared reports whether a device is a shared device for a principal: any
// tier that is not personal, or a personal device that belongs to somebody
// else.
func IsShared(tier, personalTo, principal string) bool {
	if tier != TierPersonal {
		return true
	}
	return personalTo != "" && personalTo != principal
}

// End reasons.
const (
	ReasonSignOut  = "sign-out"
	ReasonRevoke   = "revoked"
	ReasonRevokeAl = "revoked-all"
	ReasonExpiry   = "expired"
	ReasonIdle     = "idle"
	ReasonReplaced = "replaced"
	ReasonReload   = "reload"
)

// Refusals and end errors. Compare with errors.Is.
var (
	ErrSessionUnknown     = errors.New("session: no such session")
	ErrSessionEnded       = errors.New("session: session has ended")
	ErrSessionExpired     = errors.New("session: session expired")
	ErrSessionRevoked     = errors.New("session: session revoked")
	ErrSessionReplaced    = errors.New("session: session replaced")
	ErrClientUnregistered = errors.New("session: client is not registered")
	ErrClientMinorUsed    = errors.New("session: client was used by a minor")
	ErrBadCertificate     = errors.New("session: certificate is not valid")
	ErrBadScope           = errors.New("session: scope kind is not session scope")
)

// Result says what happened to a session. Ended and Rotated are separate: a
// replacement ends the old session and never rotates it.
type Result struct {
	Ended             bool
	Rotated           bool
	RotationRequired  bool
	Reason            string
	KeyInMemoryOnly   bool
	StorageUseAllowed bool
}

// PagePolicy is what the page is told about a session. StorageUseAllowed is
// always false: session key material is never handed to page storage, and for
// a shared-device session the key is in memory only.
type PagePolicy struct {
	KeyInMemoryOnly   bool
	StorageUseAllowed bool
}

// Session is one live or ended session record.
type Session struct {
	ID                string
	Cert              Certificate
	Shared            bool
	KeyInMemoryOnly   bool
	LastActiveMs      int64
	LastHeartbeatMs   int64
	Ended             bool
	EndReason         string
	DeviceNodeID      string
	BrowserInstanceID string
}

// PagePolicy reports what the page may do with this session.
func (s *Session) PagePolicy() PagePolicy {
	return PagePolicy{KeyInMemoryOnly: s.KeyInMemoryOnly, StorageUseAllowed: false}
}

// StartRequest describes a sign-in. Adult says the signing principal is
// adult-or-above: the minor-used refusal applies to an adult sign-in.
type StartRequest struct {
	SessionID       string
	Principal       string
	Adult           bool
	SessionPub      []byte
	Node            string
	ClientNode      string
	DeviceTier      string
	PersonalTo      string
	BrowserInstance string
	FoldPos         uint64
	Scope           []string
}

// StartResult is what a sign-in yields.
type StartResult struct {
	Session *Session
	Cert    Certificate
	Sig     []byte
	Result  Result
}

// Manager holds the session records, the nonce issuer and the two limits.
type Manager struct {
	mu         sync.Mutex
	clock      Clock
	policy     Policy
	zero       KeyZeroer
	folds      FoldRevocations
	nonces     *NonceIssuer
	sessions   map[string]*Session
	byBrowser  map[string]string
	revoked    map[string]bool
	revokedAll map[string]uint64
	foldPos    uint64
}

// NewManager builds a manager. A nil clock falls back to DefaultClock and a
// nil zeroer to a no-op.
func NewManager(policy Policy, clock Clock, zero KeyZeroer) *Manager {
	if clock == nil {
		clock = DefaultClock()
	}
	if zero == nil {
		zero = noopZeroer{}
	}
	return &Manager{
		clock: clock, policy: policy, zero: zero, nonces: NewNonceIssuer(),
		sessions: map[string]*Session{}, byBrowser: map[string]string{},
		revoked: map[string]bool{}, revokedAll: map[string]uint64{},
	}
}

type noopZeroer struct{}

func (noopZeroer) Zero(string) {}

// SetFoldRevocations installs the fold-side revocation view.
func (m *Manager) SetFoldRevocations(f FoldRevocations) { m.folds = f }

// NoteFoldPos records the fold position of the latest admission checkpoint.
func (m *Manager) NoteFoldPos(pos uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if pos > m.foldPos {
		m.foldPos = pos
	}
}

// Nonces returns the session's nonce issuer.
func (m *Manager) Nonces() *NonceIssuer { return m.nonces }

// Start signs and verifies a session certificate, then opens the session. A
// sign-in in the same browser instance ends the session already there: that is
// a session end, never a rotation.
func (m *Manager) Start(ctx context.Context, req StartRequest, signer AssertionSigner, verifier AssertionVerifier, reg ClientRegistry) (StartResult, error) {
	if err := validStart(req); err != nil {
		return StartResult{}, err
	}
	if signer == nil || verifier == nil {
		return StartResult{}, fmt.Errorf("%w: no passkey signer or verifier", ErrBadCertificate)
	}
	cert := Certificate{
		SessionID: req.SessionID, Principal: req.Principal,
		SessionPub: append([]byte(nil), req.SessionPub...),
		Node:       req.Node, ClientNode: req.ClientNode, DeviceTier: req.DeviceTier,
		PersonalTo: req.PersonalTo, IssuedAtMs: m.clock(), FoldPos: req.FoldPos,
		Scope: append([]string{}, req.Scope...),
	}
	chal := CertChallenge(cert)
	sig, err := signer.SignAssertion(ctx, chal)
	if err != nil {
		return StartResult{}, err
	}
	if err := verifier.VerifyAssertion(ctx, chal, sig); err != nil {
		return StartResult{}, err
	}
	if err := checkClient(cert, req.Adult, reg); err != nil {
		return StartResult{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	shared := IsShared(cert.DeviceTier, cert.PersonalTo, cert.Principal)
	out := StartResult{Cert: cert, Sig: sig}
	if key := m.browserKey(cert.ClientNode, req.BrowserInstance); key != "" {
		if oldID, ok := m.byBrowser[key]; ok {
			if old := m.sessions[oldID]; old != nil && !old.Ended {
				m.endLocked(old, ReasonReplaced, false)
				out.Result = Result{Ended: true, Reason: ReasonReplaced, KeyInMemoryOnly: old.KeyInMemoryOnly}
			}
		}
	}
	s := &Session{
		ID: cert.SessionID, Cert: cert, Shared: shared, KeyInMemoryOnly: shared,
		LastActiveMs: m.clock(), DeviceNodeID: cert.ClientNode,
		BrowserInstanceID: req.BrowserInstance,
	}
	m.sessions[s.ID] = s
	if key := m.browserKey(cert.ClientNode, req.BrowserInstance); key != "" {
		m.byBrowser[key] = s.ID
	}
	cp := *s
	out.Session = &cp
	out.Result.KeyInMemoryOnly = shared
	return out, nil
}

func validStart(req StartRequest) error {
	if req.SessionID == "" || req.Principal == "" || req.ClientNode == "" {
		return fmt.Errorf("%w: session needs ids", ErrBadCertificate)
	}
	if len(req.SessionPub) == 0 {
		return fmt.Errorf("%w: session needs a public key", ErrBadCertificate)
	}
	switch req.DeviceTier {
	case TierPersonal, TierShared, TierTrusted:
	default:
		return fmt.Errorf("%w: unknown device tier", ErrBadCertificate)
	}
	for _, s := range req.Scope {
		if authorityKinds[s] || !scopeKinds[s] {
			return fmt.Errorf("%w: %q", ErrBadScope, s)
		}
	}
	return nil
}

// checkClient requires the countersigned client record. An unregistered client
// is always refused; a client already used by a minor is refused for an
// adult sign-in.
func checkClient(cert Certificate, adult bool, reg ClientRegistry) error {
	if reg == nil {
		return fmt.Errorf("%w: no client registry", ErrClientUnregistered)
	}
	rec, ok := reg.Client(cert.ClientNode)
	if !ok || !rec.Registered {
		return fmt.Errorf("%w: %s", ErrClientUnregistered, cert.ClientNode)
	}
	if adult && rec.MinorUsed {
		return fmt.Errorf("%w: %s", ErrClientMinorUsed, cert.ClientNode)
	}
	return nil
}

func (m *Manager) browserKey(node, browser string) string {
	if node == "" || browser == "" {
		return ""
	}
	return node + "\x00" + browser
}

// Touch records user activity. Only an authenticated user request may call it;
// it never extends a session that has ended.
func (m *Manager) Touch(sessionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[sessionID]
	if s == nil {
		return ErrSessionUnknown
	}
	if s.Ended {
		return m.endErrorLocked(s)
	}
	if m.expiredLocked(s) {
		m.endLocked(s, m.expiryReasonLocked(s), false)
		return m.endErrorLocked(s)
	}
	s.LastActiveMs = m.clock()
	return nil
}

// Heartbeat is a background liveness ping. It never touches and never extends
// anything: the idle clock keeps running.
func (m *Manager) Heartbeat(sessionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[sessionID]
	if s == nil {
		return ErrSessionUnknown
	}
	if s.Ended {
		return m.endErrorLocked(s)
	}
	s.LastHeartbeatMs = m.clock()
	return nil
}

// Check reports whether the session is still in force. An expired session is
// ended here and stays ended: no later check can revive it.
func (m *Manager) Check(sessionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[sessionID]
	if s == nil {
		return ErrSessionUnknown
	}
	if s.Ended {
		return m.endErrorLocked(s)
	}
	if m.revokedLocked(s) {
		m.endLocked(s, ReasonRevoke, true)
		return ErrSessionRevoked
	}
	if m.expiredLocked(s) {
		m.endLocked(s, m.expiryReasonLocked(s), false)
		return m.endErrorLocked(s)
	}
	return nil
}

// State returns a copy of the session record.
func (m *Manager) State(sessionID string) (Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[sessionID]
	if s == nil {
		return Session{}, false
	}
	return *s, true
}

// Limit is the deadline that may end this session. Zero fields mean no limit.
func (m *Manager) Limit(s *Session) expiry.Limit {
	if s == nil {
		return expiry.Limit{}
	}
	if s.Shared {
		return expiry.Limit{IdleMs: m.policy.SessionSharedIdleMs}
	}
	if m.policy.SessionPersonalMaxMs <= 0 {
		return expiry.Limit{}
	}
	return expiry.Limit{NotAfterMs: s.Cert.IssuedAtMs + m.policy.SessionPersonalMaxMs}
}

func (m *Manager) expiredLocked(s *Session) bool {
	return expiry.Expired(m.Limit(s), m.clock(), s.LastActiveMs)
}

func (m *Manager) expiryReasonLocked(s *Session) string {
	if s.Shared {
		return ReasonIdle
	}
	return ReasonExpiry
}

func (m *Manager) revokedLocked(s *Session) bool {
	if m.revoked[s.ID] {
		return true
	}
	if at, ok := m.revokedAll[s.Cert.Principal]; ok && s.Cert.FoldPos <= at {
		return true
	}
	return m.folds != nil && m.folds.SessionRevoked(s.Cert.Principal, s.ID, s.Cert.FoldPos)
}

func (m *Manager) endErrorLocked(s *Session) error {
	switch s.EndReason {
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

func (m *Manager) endLocked(s *Session, reason string, rotationRequired bool) {
	if s.Ended {
		return
	}
	s.Ended = true
	s.EndReason = reason
	delete(m.byBrowser, m.browserKey(s.DeviceNodeID, s.BrowserInstanceID))
	if m.zero != nil {
		m.zero.Zero(s.ID)
	}
}

// SignOut ends a session at the user's request. It never requires a rotation.
func (m *Manager) SignOut(sessionID string) (Result, error) {
	return m.end(sessionID, ReasonSignOut, false)
}

// Reload ends a shared-device session: a reload of a shared page is a session
// end. A personal-device session is untouched.
func (m *Manager) Reload(sessionID string) (Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[sessionID]
	if s == nil {
		return Result{}, ErrSessionUnknown
	}
	if s.Ended {
		return Result{Ended: true, Reason: s.EndReason, KeyInMemoryOnly: s.KeyInMemoryOnly}, m.endErrorLocked(s)
	}
	if !s.Shared {
		return Result{KeyInMemoryOnly: false}, nil
	}
	m.endLocked(s, ReasonReload, false)
	return Result{Ended: true, Reason: ReasonReload, KeyInMemoryOnly: true}, nil
}

// Revoke ends one session for cause. A revocation for cause is the only end
// that sets RotationRequired.
func (m *Manager) Revoke(sessionID string) (Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[sessionID]
	if s == nil {
		return Result{}, ErrSessionUnknown
	}
	m.revoked[s.ID] = true
	if s.Ended {
		return Result{Ended: true, RotationRequired: true, Reason: s.EndReason, KeyInMemoryOnly: s.KeyInMemoryOnly}, nil
	}
	m.endLocked(s, ReasonRevoke, true)
	return Result{Ended: true, RotationRequired: true, Reason: ReasonRevoke, KeyInMemoryOnly: s.KeyInMemoryOnly}, nil
}

// RevokeAll ends every session of a principal certified up to the latest fold
// position. It is a revocation for cause.
func (m *Manager) RevokeAll(principal string) (Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if principal == "" {
		return Result{}, ErrSessionUnknown
	}
	m.revokedAll[principal] = m.foldPos + 1
	var ended int
	for _, s := range m.sessions {
		if s.Cert.Principal != principal || s.Ended {
			continue
		}
		m.endLocked(s, ReasonRevokeAl, true)
		ended++
	}
	return Result{Ended: ended > 0, RotationRequired: true, Reason: ReasonRevokeAl}, nil
}

func (m *Manager) end(sessionID, reason string, rotationRequired bool) (Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[sessionID]
	if s == nil {
		return Result{}, ErrSessionUnknown
	}
	if s.Ended {
		return Result{Ended: true, RotationRequired: rotationRequired, Reason: s.EndReason, KeyInMemoryOnly: s.KeyInMemoryOnly}, m.endErrorLocked(s)
	}
	m.endLocked(s, reason, rotationRequired)
	return Result{Ended: true, RotationRequired: rotationRequired, Reason: reason, KeyInMemoryOnly: s.KeyInMemoryOnly}, nil
}

// Ed25519SessionSigner signs session certificate challenges with an Ed25519
// key. It is the shape a real passkey adapter would take; Gate 2 wires no
// device, so tests use a fake.
type Ed25519SessionSigner struct {
	Priv ed25519.PrivateKey
}

// SignAssertion signs the challenge bytes.
func (s Ed25519SessionSigner) SignAssertion(_ context.Context, challenge []byte) ([]byte, error) {
	if len(s.Priv) == 0 {
		return nil, errors.New("session: signer has no key")
	}
	return ed25519.Sign(s.Priv, challenge), nil
}
