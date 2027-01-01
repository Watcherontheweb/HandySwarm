package api

// The node socket side of the idle screen lock (G2-50): the GUI backend asks the serving node whether a GUI window
// session is locked, reports user activity, opens unlock requests, reads their result and reads or sets the
// per-principal idle limit. Plus three production pieces the serving node wires (G2-47): a guard that refuses
// proof-of-possession nonces and proofs of a locked session, the passkey verifier of an unlock over wauthn, and the
// idle limit as the session.idle_limit ledger entry. Nothing here starts a timer or reads a clock; nothing unlocks,
// approves or grants by elapsed time.

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/wauthn"
)

// IdleLockService is the node's idle lock; *session.Locks satisfies it.
type IdleLockService interface {
	Check(sessionID string) (bool, error)
	Activity(sessionID string) error
	OpenUnlock(sessionID, clientNode, guiOrigin string) (requestID, nonce string, err error)
	UnlockResult(sessionID, requestID, clientNode string) (session.UnlockState, error)
	IdleLimit(principal string) (ms int64, never bool, err error)
	NeverAllowed() (bool, error)
	SetIdleLimit(sessionID string, ms int64, never bool) error
	OpenLimitChange(sessionID, clientNode, guiOrigin string, ms int64, never bool) (requestID, nonce string, err error)
	LimitChangeResult(sessionID, requestID, clientNode string) (session.UnlockState, error)
	SigningHost() string
}

var idleLockRegistry sync.Map // *Server -> IdleLockService

// RegisterIdleLock wires svc into s, like RegisterPasskey. Server.ServeHTTP must hand IsIdleLockPath paths to
// IdleLockHandler(s) (G2-47).
func RegisterIdleLock(s *Server, svc IdleLockService) { idleLockRegistry.Store(s, svc) }

// IdleLockHandler returns the idle lock handler wired into s; without one every call answers 503.
func IdleLockHandler(s *Server) http.Handler {
	v, _ := idleLockRegistry.Load(s)
	svc, _ := v.(IdleLockService)
	return NewIdleLockHandler(svc)
}

// IsIdleLockPath reports whether path is one of the idle lock endpoints.
func IsIdleLockPath(path string) bool { return strings.HasPrefix(path, "/v1/lock/") }

// NewIdleLockHandler serves POST /v1/lock/{state,activity,open,result,limit,set_limit} over svc. Bodies are strict
// JSON. A locked session answers 423 {"error":"locked"} where it matters.
func NewIdleLockHandler(svc IdleLockService) http.Handler { return &idleLockAPI{svc: svc} }

type idleLockAPI struct{ svc IdleLockService }

// lockErr maps a lock refusal to the socket's answer.
func lockErr(err error) *passkeyError {
	switch {
	case errors.Is(err, session.ErrSessionLocked):
		return &passkeyError{code: "locked", stat: http.StatusLocked}
	case errors.Is(err, session.ErrSessionUnknown):
		return &passkeyError{code: "unknown_session", stat: http.StatusNotFound}
	case errors.Is(err, session.ErrNotLocked):
		return &passkeyError{code: "not_locked", stat: http.StatusConflict}
	case errors.Is(err, session.ErrUnlockUnknown):
		return &passkeyError{code: "unknown", stat: http.StatusNotFound}
	case errors.Is(err, fold.ErrIdleNeverNeedsOneUser):
		return &passkeyError{code: "never_not_allowed", stat: http.StatusForbidden}
	case errors.Is(err, session.ErrIdleNeedsPasskey), errors.Is(err, fold.ErrIdleNodeMayOnlyLower):
		return &passkeyError{code: "needs_passkey", stat: http.StatusConflict}
	case errors.Is(err, session.ErrIdleLimit):
		return &passkeyError{code: "bad_limit", stat: http.StatusBadRequest}
	case errors.Is(err, session.ErrSessionEnded), errors.Is(err, session.ErrSessionExpired), errors.Is(err, session.ErrSessionRevoked),
		errors.Is(err, session.ErrSessionReplaced):
		return &passkeyError{code: "session_ended", stat: http.StatusUnauthorized}
	case errors.Is(err, session.ErrUnlockRefused), errors.Is(err, session.ErrBadOrigin):
		return &passkeyError{code: "refused", stat: http.StatusForbidden}
	}
	return &passkeyError{code: "unavailable", stat: http.StatusServiceUnavailable}
}

func (a *idleLockAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePasskeyErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if a.svc == nil {
		writePasskeyErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	var err *passkeyError
	switch r.URL.Path {
	case "/v1/lock/state":
		err = a.state(w, r)
	case "/v1/lock/activity":
		err = a.activity(w, r)
	case "/v1/lock/open":
		err = a.open(w, r)
	case "/v1/lock/result":
		err = a.result(w, r)
	case "/v1/lock/limit":
		err = a.limit(w, r)
	case "/v1/lock/set_limit":
		err = a.setLimit(w, r)
	case "/v1/lock/limit_open":
		err = a.limitOpen(w, r)
	case "/v1/lock/limit_result":
		err = a.limitResult(w, r)
	default:
		err = &passkeyError{code: "not_found", stat: http.StatusNotFound}
	}
	if err != nil {
		writePasskeyErr(w, err.stat, err.code)
	}
}

type lockSessionBody struct {
	SessionID string `json:"session_id"`
}

func (a *idleLockAPI) state(w http.ResponseWriter, r *http.Request) *passkeyError {
	var b lockSessionBody
	if e := decodePasskeyBody(r, &b); e != nil {
		return e
	}
	locked, err := a.svc.Check(b.SessionID)
	if err != nil {
		return lockErr(err)
	}
	writeJSON(w, map[string]bool{"locked": locked})
	return nil
}

func (a *idleLockAPI) activity(w http.ResponseWriter, r *http.Request) *passkeyError {
	var b lockSessionBody
	if e := decodePasskeyBody(r, &b); e != nil {
		return e
	}
	if err := a.svc.Activity(b.SessionID); err != nil {
		return lockErr(err)
	}
	writeJSON(w, struct{}{})
	return nil
}

func (a *idleLockAPI) open(w http.ResponseWriter, r *http.Request) *passkeyError {
	var b struct {
		SessionID  string `json:"session_id"`
		ClientNode string `json:"client_node"`
		GUIOrigin  string `json:"gui_origin"`
	}
	if e := decodePasskeyBody(r, &b); e != nil {
		return e
	}
	rid, nonce, err := a.svc.OpenUnlock(b.SessionID, b.ClientNode, b.GUIOrigin)
	if err != nil {
		return lockErr(err)
	}
	writeJSON(w, map[string]string{"signing_host": a.svc.SigningHost(), "request_id": rid, "nonce": nonce})
	return nil
}

func (a *idleLockAPI) result(w http.ResponseWriter, r *http.Request) *passkeyError {
	var b struct {
		SessionID  string `json:"session_id"`
		RequestID  string `json:"request_id"`
		ClientNode string `json:"client_node"`
	}
	if e := decodePasskeyBody(r, &b); e != nil {
		return e
	}
	st, err := a.svc.UnlockResult(b.SessionID, b.RequestID, b.ClientNode)
	if err != nil {
		return lockErr(err)
	}
	writeJSON(w, map[string]string{"state": string(st)})
	return nil
}

func (a *idleLockAPI) limit(w http.ResponseWriter, r *http.Request) *passkeyError {
	var b struct {
		Principal string `json:"principal"`
	}
	if e := decodePasskeyBody(r, &b); e != nil {
		return e
	}
	ms, never, err := a.svc.IdleLimit(b.Principal)
	if err != nil {
		return lockErr(err)
	}
	allowed, err := a.svc.NeverAllowed()
	if err != nil {
		return lockErr(err)
	}
	writeJSON(w, map[string]any{"limit_ms": ms, "never": never, "never_allowed": allowed})
	return nil
}

// limitOpen opens a passkey limit change (a raise or never, G2-50b) for the GUI's popup.
func (a *idleLockAPI) limitOpen(w http.ResponseWriter, r *http.Request) *passkeyError {
	var b struct {
		SessionID  string `json:"session_id"`
		ClientNode string `json:"client_node"`
		GUIOrigin  string `json:"gui_origin"`
		LimitMs    int64  `json:"limit_ms"`
		Never      bool   `json:"never"`
	}
	if e := decodePasskeyBody(r, &b); e != nil {
		return e
	}
	rid, nonce, err := a.svc.OpenLimitChange(b.SessionID, b.ClientNode, b.GUIOrigin, b.LimitMs, b.Never)
	if err != nil {
		return lockErr(err)
	}
	writeJSON(w, map[string]string{"signing_host": a.svc.SigningHost(), "request_id": rid, "nonce": nonce})
	return nil
}

func (a *idleLockAPI) limitResult(w http.ResponseWriter, r *http.Request) *passkeyError {
	var b struct {
		SessionID  string `json:"session_id"`
		RequestID  string `json:"request_id"`
		ClientNode string `json:"client_node"`
	}
	if e := decodePasskeyBody(r, &b); e != nil {
		return e
	}
	st, err := a.svc.LimitChangeResult(b.SessionID, b.RequestID, b.ClientNode)
	if err != nil {
		return lockErr(err)
	}
	writeJSON(w, map[string]string{"state": string(st)})
	return nil
}

func (a *idleLockAPI) setLimit(w http.ResponseWriter, r *http.Request) *passkeyError {
	var b struct {
		SessionID string `json:"session_id"`
		LimitMs   int64  `json:"limit_ms"`
		Never     bool   `json:"never"`
	}
	if e := decodePasskeyBody(r, &b); e != nil {
		return e
	}
	if err := a.svc.SetIdleLimit(b.SessionID, b.LimitMs, b.Never); err != nil {
		return lockErr(err)
	}
	writeJSON(w, struct{}{})
	return nil
}

// LockChecker is what the proof-of-possession guard needs of the lock.
type LockChecker interface {
	Check(sessionID string) (bool, error)
}

// NewLockingPasskey wraps the node's passkey service so a locked session gets no proof-of-possession nonce and no
// proof is accepted for it (session.ErrSessionLocked). Everything else passes through unchanged; in particular Touch
// is never refused for a lock (a refused touch reads as an ended session at the GUI). G2-47 registers the wrapped
// service with RegisterPasskey.
func NewLockingPasskey(inner PasskeyService, locks LockChecker) PasskeyService {
	return &lockingPasskey{PasskeyService: inner, locks: locks}
}

type lockingPasskey struct {
	PasskeyService
	locks LockChecker
}

func (l *lockingPasskey) locked(sessionID string) bool {
	locked, err := l.locks.Check(sessionID)
	return err == nil && locked
}

func (l *lockingPasskey) IssueNonce(sessionID string) (string, error) {
	if l.locked(sessionID) {
		return "", session.ErrSessionLocked
	}
	return l.PasskeyService.IssueNonce(sessionID)
}

func (l *lockingPasskey) VerifyPoP(sessionID, nonce, method, target string, sig []byte) error {
	if l.locked(sessionID) {
		return session.ErrSessionLocked
	}
	return l.PasskeyService.VerifyPoP(sessionID, nonce, method, target, sig)
}

// UnlockVerifier is the production session.UnlockVerifier: the unlock page's navigator.credentials.get answer must
// verify under the public key of an ACTIVE credential of the session's principal in the live fold (signature), for
// the configured RP id with the user present and verified flags (RP id, UV), answer exactly the unlock challenge as a
// webauthn.get from an allowed origin (challenge), and present a sign counter above the last one this verifier
// accepted for the credential whenever either is non-zero (counter). The counters are kept in memory; a restart
// starts them again from the next assertion, which only matters for authenticators that keep a counter.
type UnlockVerifier struct {
	cfg   wauthn.Config
	state func() *fold.State
	mu    sync.Mutex
	last  map[string]uint32
	// shared, when set, is the process's PasskeyVerifier: the unlock counter is then the same per-credential counter
	// entry signatures and sign-ins use (G2-47), and last is unused.
	shared *PasskeyVerifier
}

// ShareCounters makes v use the per-credential sign counter of p (G2-47: one counter per credential per process).
func (v *UnlockVerifier) ShareCounters(p *PasskeyVerifier) { v.shared = p }

var _ session.UnlockVerifier = (*UnlockVerifier)(nil)

// NewUnlockVerifier returns the verifier for the signing hostname's relying party over the live fold state (for
// example LogCommitter.State).
func NewUnlockVerifier(cfg wauthn.Config, state func() *fold.State) (*UnlockVerifier, error) {
	if cfg.RPID == "" || len(cfg.Origins) == 0 || state == nil {
		return nil, ErrPasskeyConfig
	}
	cfg.Origins = append([]string(nil), cfg.Origins...)
	return &UnlockVerifier{cfg: cfg, state: state, last: map[string]uint32{}}, nil
}

// unlockAssertion is what the unlock page submits: {"type":"session-unlock","result":{...}}, base64url fields.
type unlockAssertion struct {
	Type   string `json:"type"`
	Result struct {
		CredID            string `json:"credId"`
		ClientDataJSON    string `json:"clientDataJSON"`
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
		UserHandle        string `json:"userHandle"`
	} `json:"result"`
}

// ErrUnlockAssertion refuses an unlock assertion; the reason is in the wrapped text only.
var ErrUnlockAssertion = errors.New("api: unlock assertion refused")

// VerifyUnlock implements session.UnlockVerifier.
func (v *UnlockVerifier) VerifyUnlock(_ context.Context, principal string, challenge, assertion []byte) error {
	var a unlockAssertion
	if err := json.Unmarshal(assertion, &a); err != nil || a.Type != string(session.UnlockChallengeType) {
		return fmt.Errorf("%w: malformed", ErrUnlockAssertion)
	}
	dec := base64.RawURLEncoding.Strict().DecodeString
	rawID, err1 := dec(a.Result.CredID)
	cd, err2 := dec(a.Result.ClientDataJSON)
	ad, err3 := dec(a.Result.AuthenticatorData)
	sig, err4 := dec(a.Result.Signature)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || len(rawID) == 0 || len(sig) == 0 {
		return fmt.Errorf("%w: malformed", ErrUnlockAssertion)
	}
	credID := base64.RawURLEncoding.EncodeToString(rawID)
	st := v.state()
	if st == nil {
		return fmt.Errorf("%w: no fold state", ErrUnlockAssertion)
	}
	c := st.Credentials[credID]
	if c == nil || c.Status != fold.CredActive || principal == "" || c.Principal != principal {
		return fmt.Errorf("%w: not an active credential of the principal", ErrUnlockAssertion)
	}
	key, err := wauthn.ParseKey(c.PubCOSE)
	if err != nil || (c.Alg != 0 && key.Alg != c.Alg) {
		return fmt.Errorf("%w: credential key", ErrUnlockAssertion)
	}
	count, err := wauthn.VerifyAssertion(v.cfg, wauthn.AssertionInput{ClientDataJSON: cd, AuthenticatorData: ad, Signature: sig,
		ExpectedChallenge: challenge}, wauthn.Credential{Key: key})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnlockAssertion, err)
	}
	if v.shared != nil {
		if err := v.shared.AcceptLive(st.Household, credID, st.Applied, count); err != nil {
			return fmt.Errorf("%w: the sign counter did not increase", ErrUnlockAssertion)
		}
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	last := v.last[credID]
	if (last != 0 || count != 0) && count <= last {
		return fmt.Errorf("%w: the sign counter did not increase", ErrUnlockAssertion)
	}
	v.last[credID] = count
	return nil
}

// IdleLimitCommitter is the commit path the ledger idle limit needs; *LogCommitter satisfies it.
type IdleLimitCommitter interface {
	State() *fold.State
	Commit(e entry.Entry) (string, uint64, error)
}

// LedgerIdleLimitsConfig wires the ledger idle limit: the authority log (for the next envelope), the committer and
// the serving node's key, which signs only a LOWER limit it relays for a proof-of-possession checked GUI session.
type LedgerIdleLimitsConfig struct {
	Log       *authlog.Log
	Committer IdleLimitCommitter
	NodeKey   ed25519.PrivateKey
}

// LedgerIdleLimits is the production session.IdleLimits: reads come from the live fold (State.IdleLimitOf), a lower
// limit is one session.idle_limit entry signed by the serving node, and a raise or never is one entry signed by the
// person's own passkey in G2-52's format (PasskeySignature over the entry-sign challenge of the entry hash), which the
// committer's fold verifier (PasskeyVerifier) checks: user verified, active credential, counter.
type LedgerIdleLimits struct {
	cfg    LedgerIdleLimitsConfig
	signer entry.Signer
	mu     sync.Mutex
}

var _ session.IdleLimits = (*LedgerIdleLimits)(nil)

// NewLedgerIdleLimits returns the ledger idle limit.
func NewLedgerIdleLimits(cfg LedgerIdleLimitsConfig) (*LedgerIdleLimits, error) {
	if cfg.Log == nil || cfg.Committer == nil || len(cfg.NodeKey) != ed25519.PrivateKeySize {
		return nil, errors.New("api: the ledger idle limit needs the log, the committer and the node key")
	}
	pub := cfg.NodeKey.Public().(ed25519.PublicKey)
	return &LedgerIdleLimits{cfg: cfg, signer: entry.Signer{Kind: entry.SignerNode, ID: hex.EncodeToString(pub)}}, nil
}

func (l *LedgerIdleLimits) state() (*fold.State, error) {
	st := l.cfg.Committer.State()
	if st == nil {
		return nil, errors.New("api: no fold state")
	}
	return st, nil
}

// IdleLimit implements session.IdleLimits.
func (l *LedgerIdleLimits) IdleLimit(principal string) (int64, bool, error) {
	st, err := l.state()
	if err != nil {
		return 0, false, err
	}
	lim := st.IdleLimitOf(principal)
	return lim.Ms, lim.Never, nil
}

// ActiveUsers implements session.IdleLimits.
func (l *LedgerIdleLimits) ActiveUsers() (int, error) {
	st, err := l.state()
	if err != nil {
		return 0, err
	}
	return st.ActiveUsers(), nil
}

// draft is the unsigned session.idle_limit entry by signer.
func (l *LedgerIdleLimits) draft(signer entry.Signer, principal string, ms int64, never bool) (entry.Entry, error) {
	body, err := json.Marshal(fold.IdleLimitBody{Principal: principal, LimitMs: ms, Never: never})
	if err != nil {
		return entry.Entry{}, err
	}
	env, err := l.cfg.Log.NextEnvelope(signer)
	if err != nil {
		return entry.Entry{}, err
	}
	parents := env.Parents
	if parents == nil {
		parents = []string{}
	}
	return entry.Entry{V: 1, Kind: fold.KindSessionIdleLimit, Household: env.Household, Signer: signer, SignerSeq: env.SignerSeq,
		PrevSignerHash: env.PrevSignerHash, Parents: parents, Body: body}, nil
}

// LowerIdleLimit implements session.IdleLimits: one node-signed session.idle_limit entry. The fold refuses it unless
// ms is strictly lower than the limit in effect (fold.ErrIdleNodeMayOnlyLower).
func (l *LedgerIdleLimits) LowerIdleLimit(principal string, ms int64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	st, err := l.state()
	if err != nil {
		return err
	}
	// The API check; the fold makes the same one at the entry's position (the committer reports it as text only).
	if !fold.IdleLimitLowers(st.IdleLimitOf(principal), ms, false) {
		return fold.ErrIdleNodeMayOnlyLower
	}
	e, err := l.draft(l.signer, principal, ms, false)
	if err != nil {
		return err
	}
	if err := entry.SignEd25519(&e, l.signer, l.cfg.NodeKey); err != nil {
		return err
	}
	_, _, err = l.cfg.Committer.Commit(e)
	return err
}

// maxIdleDrafts bounds the drafts of one limit change (one per active credential).
const maxIdleDrafts = 8

// DraftIdleLimit implements session.IdleLimits: one unsigned entry per active credential of principal, sorted by id.
func (l *LedgerIdleLimits) DraftIdleLimit(principal string, ms int64, never bool) ([]session.IdleLimitDraft, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	st, err := l.state()
	if err != nil {
		return nil, err
	}
	var ids []string
	for id, c := range st.Credentials {
		if c != nil && c.Principal == principal && c.Status == fold.CredActive {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) > maxIdleDrafts {
		ids = ids[:maxIdleDrafts]
	}
	out := []session.IdleLimitDraft{}
	for _, id := range ids {
		e, err := l.draft(entry.Signer{Kind: entry.SignerCredential, ID: id}, principal, ms, never)
		if err != nil {
			return nil, err
		}
		raw, err := canon.Marshal(e)
		if err != nil {
			return nil, err
		}
		h, err := entry.Hash(e)
		if err != nil {
			return nil, err
		}
		out = append(out, session.IdleLimitDraft{Credential: id, Device: st.Credentials[id].Device, Entry: raw, Hash: h,
			Challenge: wauthn.Challenge(wauthn.EntrySign, []byte(h))})
	}
	return out, nil
}

// ErrIdleLimitAssertion refuses a limit-change assertion before it reaches the committer.
var ErrIdleLimitAssertion = errors.New("api: idle limit assertion refused")

// CommitIdleLimit implements session.IdleLimits: the page's {"type":"entry-sign","result":{credId,...}} assertion
// becomes the draft's PasskeySignature and the entry is committed. The committer's fold verifier decides whether it
// verifies (signature, RP id, UV, challenge over the hash, active credential, counter) and the fold whether the
// person may set it (their own credential, never only with one active user).
func (l *LedgerIdleLimits) CommitIdleLimit(_ context.Context, d session.IdleLimitDraft, assertion []byte) error {
	var a unlockAssertion
	if err := json.Unmarshal(assertion, &a); err != nil || a.Type != string(wauthn.EntrySign) {
		return fmt.Errorf("%w: malformed", ErrIdleLimitAssertion)
	}
	dec := base64.RawURLEncoding.Strict().DecodeString
	rawID, err1 := dec(a.Result.CredID)
	cd, err2 := dec(a.Result.ClientDataJSON)
	ad, err3 := dec(a.Result.AuthenticatorData)
	sig, err4 := dec(a.Result.Signature)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || len(sig) == 0 || base64.RawURLEncoding.EncodeToString(rawID) != d.Credential {
		return fmt.Errorf("%w: not the draft's passkey", ErrIdleLimitAssertion)
	}
	var e entry.Entry
	if err := json.Unmarshal(d.Entry, &e); err != nil {
		return err
	}
	if h, err := entry.Hash(e); err != nil || h != d.Hash || e.Signer.Kind != entry.SignerCredential || e.Signer.ID != d.Credential {
		return fmt.Errorf("%w: draft", ErrIdleLimitAssertion)
	}
	s, err := PasskeySignature(d.Credential, cd, ad, sig)
	if err != nil {
		return err
	}
	e.Signatures = []entry.Signature{s}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _, err = l.cfg.Committer.Commit(e)
	return err
}
