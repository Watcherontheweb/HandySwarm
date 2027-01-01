package session

// The idle screen lock of a GUI window (G2-50). A passkey session of a GUI window is alive, SUSPENDED (locked) or
// ended. The node locks a session once it has seen no user input for the principal's idle limit, and only a
// user-verified passkey assertion of that same principal, answering a single-use unlock request bound to the session,
// unlocks it again.
//
// Everything here only TAKES POWER AWAY (gate2-shared R1). The idle clock moves a session from unlocked to locked and
// never back; the latch is persisted (LockStore), so a reload, a later check, a clock moving backward or a node
// restart cannot clear it. No timer runs (R5): locking is evaluated lazily, whenever the session is checked (every
// GUI request, every websocket client frame and the websocket's existing recheck), through internal/node/expiry. A
// pending unlock request holds no power; its expiry only ends it. Nothing in this file approves, resolves or expires
// a pending change.
//
// Window-scoped: the lock is per session id (one GUI window). Other windows of the same person, other people and
// agents (no GUI session at all) are untouched.
//
// The idle limit itself (G2-50b): a window may LOWER its person's limit at once (a node-signed session.idle_limit,
// which the fold accepts only when strictly lower than the limit in effect). Raising it, or choosing never, needs
// that person's own passkey: the window opens a limit-change request, the signing page shows it and has the passkey
// sign the drafted entry (the entry-sign challenge over its hash, G2-52's format), and the node commits the signed
// entry through the fold verifier. Never is only offered while the household has exactly one active user.

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"skeinworks/shim/internal/node/expiry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/wauthn"
)

// Refusals of the idle lock. Compare with errors.Is.
var (
	ErrSessionLocked = errors.New("session: the session is locked")
	ErrNotLocked     = errors.New("session: the session is not locked")
	ErrUnlockUnknown = errors.New("session: no such unlock request")
	ErrUnlockRefused = errors.New("session: unlock refused")
	ErrIdleLimit     = errors.New("session: idle limit refused")
	// ErrIdleNeedsPasskey refuses a node-signed raise or never: the person's passkey must sign it (OpenLimitChange).
	ErrIdleNeedsPasskey = errors.New("session: raising the idle limit needs the passkey")
)

// Request kinds of the signing page's idle-lock requests.
const (
	RequestUnlock      = "unlock"
	RequestLimitChange = "idle-limit"
)

// IdleLimitDraft is one unsigned session.idle_limit entry drafted for one active credential of the person: the
// canonical entry bytes, its hash and the entry-sign challenge over that hash. The hash covers the signer, so there is
// one draft per credential; the page signs the one whose passkey answers.
type IdleLimitDraft struct {
	Credential string
	Device     string
	Entry      []byte
	Hash       string
	Challenge  []byte
}

// RequestView is the signing page's read of a pending request. An unlock carries the preimage and challenge; a limit
// change carries the new limit and the drafts.
type RequestView struct {
	Kind      string
	Principal string
	GUIOrigin string
	Preimage  []byte
	Challenge []byte
	LimitMs   int64
	Never     bool
	Drafts    []IdleLimitDraft
}

// UnlockState is where an unlock request stands.
type UnlockState string

// The unlock states. They are the sign-in states' words, so the GUI reads them the same way.
const (
	UnlockPending UnlockState = "pending"
	UnlockDone    UnlockState = "done"
	UnlockRefused UnlockState = "refused"
	UnlockExpired UnlockState = "expired"
)

// UnlockChallengeType is the WebAuthn challenge type of an unlock. wauthn hashes the type into the challenge, so an
// assertion answered for an unlock never verifies as a session certificate or an entry signature, and back.
const UnlockChallengeType = wauthn.ChallengeType("session-unlock")

const (
	unlockPrefix       = "skein-session-unlock-v1"
	defaultUnlockTTLMs = 10 * 60 * 1000
	unlockRequestCap   = 256
)

// UnlockPreimage is what an unlock assertion signs: the prefix and 0x00, then the request id, the request nonce, the
// session's principal, its client node and its session public key, each as a big-endian uint64 length and the bytes.
// It binds the assertion to one request of one session on one device.
func UnlockPreimage(requestID, nonce, principal, clientNode string, sessionPub []byte) []byte {
	out := append([]byte(unlockPrefix), 0)
	var n [8]byte
	for _, f := range [][]byte{[]byte(requestID), []byte(nonce), []byte(principal), []byte(clientNode), sessionPub} {
		binary.BigEndian.PutUint64(n[:], uint64(len(f)))
		out = append(out, n[:]...)
		out = append(out, f...)
	}
	return out
}

// UnlockChallenge is the WebAuthn challenge over an unlock preimage.
func UnlockChallenge(preimage []byte) []byte { return wauthn.Challenge(UnlockChallengeType, preimage) }

// IdleLimits is the per-principal idle limit as the ledger holds it (fold.IdleLimitOf; the session.idle_limit entry).
type IdleLimits interface {
	// IdleLimit returns principal's limit in effect, in milliseconds, or never.
	IdleLimit(principal string) (ms int64, never bool, err error)
	// LowerIdleLimit commits a node-signed session.idle_limit for principal. The fold refuses it unless ms is strictly
	// lower than the limit in effect.
	LowerIdleLimit(principal string, ms int64) error
	// ActiveUsers counts the household's active users (fold.State.ActiveUsers).
	ActiveUsers() (int, error)
	// DraftIdleLimit drafts the unsigned entry for each active credential of principal.
	DraftIdleLimit(principal string, ms int64, never bool) ([]IdleLimitDraft, error)
	// CommitIdleLimit attaches the page's assertion to the draft as its credential's passkey signature and commits it.
	CommitIdleLimit(ctx context.Context, draft IdleLimitDraft, assertion []byte) error
}

// UnlockVerifier checks an unlock assertion: a passkey assertion over challenge, with the user-verified flag, by an
// active credential of principal, for the relying party, with a sign counter moving forward.
type UnlockVerifier interface {
	VerifyUnlock(ctx context.Context, principal string, challenge, assertion []byte) error
}

// LockStore keeps the latched session ids across restarts.
type LockStore interface {
	LoadLocks() ([]string, error)
	SaveLocks(ids []string) error
}

// MemoryLockStore is a LockStore in memory (tests, and a node that keeps sessions in memory only).
type MemoryLockStore struct {
	mu  sync.Mutex
	ids []string
}

// NewMemoryLockStore returns an empty store.
func NewMemoryLockStore() *MemoryLockStore { return &MemoryLockStore{} }

// LoadLocks implements LockStore.
func (m *MemoryLockStore) LoadLocks() ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.ids...), nil
}

// SaveLocks implements LockStore.
func (m *MemoryLockStore) SaveLocks(ids []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ids = append([]string(nil), ids...)
	return nil
}

// FileLockStore keeps the latched session ids in one JSON file (mode 0600), replaced atomically on every change.
// The ids are GUI session ids (hashes of the cookie token), never a token or a key.
type FileLockStore struct {
	mu   sync.Mutex
	path string
}

// NewFileLockStore returns a store over path (for example <state dir>/session-locks.json).
func NewFileLockStore(path string) *FileLockStore { return &FileLockStore{path: path} }

type lockFile struct {
	V      int      `json:"v"`
	Locked []string `json:"locked"`
}

// LoadLocks implements LockStore. A missing file is no lock.
func (f *FileLockStore) LoadLocks() ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, err := os.ReadFile(f.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var lf lockFile
	if err := json.Unmarshal(raw, &lf); err != nil || lf.V != 1 {
		return nil, fmt.Errorf("session: lock file is not readable")
	}
	return lf.Locked, nil
}

// SaveLocks implements LockStore.
func (f *FileLockStore) SaveLocks(ids []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, err := json.Marshal(lockFile{V: 1, Locked: ids})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.path), ".session-locks-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	return os.Rename(name, f.path)
}

// LocksConfig builds a lock registry over the sign-in registry.
type LocksConfig struct {
	SignIns  *SignIns
	Clock    Clock
	Limits   IdleLimits
	Verifier UnlockVerifier
	Store    LockStore
	// UnlockTTLMs ends a pending unlock request; 0 = 10 minutes. It only ends a request.
	UnlockTTLMs int64
}

// Locks is the idle lock registry of the GUI window sessions. Safe for concurrent use.
type Locks struct {
	mu       sync.Mutex
	signins  *SignIns
	clock    Clock
	limits   IdleLimits
	verifier UnlockVerifier
	store    LockStore
	ttlMs    int64
	recs     map[string]*idleRec
	latched  map[string]bool
	reqs     map[string]*unlockReq
	order    []string
}

// idleRec is one session's idle period: the last user input and the limit the period started with.
type idleRec struct {
	lastMs int64
	limit  int64
	never  bool
}

type unlockReq struct {
	kind                                                   string
	id, nonce, sessionID, principal, clientNode, guiOrigin string
	sessionPub                                             []byte
	openedMs                                               int64
	state                                                  UnlockState
	limitMs                                                int64
	never                                                  bool
	drafts                                                 []IdleLimitDraft
}

// sessionView is what the lock needs of a session record.
type sessionView struct {
	principal, clientNode string
	pub                   []byte
	issuedMs              int64
	ended                 bool
}

// NewLocks builds the registry and loads the persisted latches.
func NewLocks(cfg LocksConfig) (*Locks, error) {
	if cfg.SignIns == nil || cfg.Limits == nil || cfg.Store == nil {
		return nil, errors.New("session: locks need the sign-in registry, the idle limits and a lock store")
	}
	clock := cfg.Clock
	if clock == nil {
		clock = DefaultClock()
	}
	ttl := cfg.UnlockTTLMs
	if ttl <= 0 {
		ttl = defaultUnlockTTLMs
	}
	ids, err := cfg.Store.LoadLocks()
	if err != nil {
		return nil, err
	}
	l := &Locks{signins: cfg.SignIns, clock: clock, limits: cfg.Limits, verifier: cfg.Verifier, store: cfg.Store, ttlMs: ttl,
		recs: map[string]*idleRec{}, latched: map[string]bool{}, reqs: map[string]*unlockReq{}}
	for _, id := range ids {
		l.latched[id] = true
	}
	return l, nil
}

// SigningHost is the signing hostname the unlock page runs on.
func (l *Locks) SigningHost() string { return l.signins.SigningHost() }

func (l *Locks) view(sessionID string) (sessionView, bool) {
	s := l.signins
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[sessionID]
	if sess == nil {
		return sessionView{}, false
	}
	return sessionView{principal: sess.cert.Principal, clientNode: sess.cert.ClientNode, pub: append([]byte(nil), sess.cert.SessionPub...),
		issuedMs: sess.cert.IssuedAtMs, ended: sess.ended}, true
}

// effectiveLimit is the limit of the current idle period: the one it started with, or the current one when that is
// lower (lowering applies at once, raising from the next period). 0 = no limit.
func effectiveLimit(r *idleRec, ms int64, never bool) int64 {
	switch {
	case r.never && never:
		return 0
	case r.never:
		return ms
	case never:
		return r.limit
	}
	return min(r.limit, ms)
}

// rec returns the idle record of a live session, starting its first period at the certificate's issue time.
func (l *Locks) rec(sessionID string, v sessionView) (*idleRec, int64, bool, error) {
	ms, never, err := l.limits.IdleLimit(v.principal)
	if err != nil {
		return nil, 0, false, err
	}
	r := l.recs[sessionID]
	if r == nil {
		start := v.issuedMs
		if start <= 0 {
			start = l.clock()
		}
		r = &idleRec{lastMs: start, limit: ms, never: never}
		l.recs[sessionID] = r
	}
	return r, ms, never, nil
}

// Check evaluates the lock of a session now and latches it when the idle limit is reached. It is the only way the
// lock is ever set, and it never clears one. An ended session is not locked (it is ended).
func (l *Locks) Check(sessionID string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.checkLocked(sessionID)
}

func (l *Locks) checkLocked(sessionID string) (bool, error) {
	if l.latched[sessionID] {
		return true, nil
	}
	v, ok := l.view(sessionID)
	if !ok {
		return false, ErrSessionUnknown
	}
	if v.ended {
		delete(l.recs, sessionID)
		return false, nil
	}
	r, ms, never, err := l.rec(sessionID, v)
	if err != nil {
		return false, err
	}
	limit := effectiveLimit(r, ms, never)
	if limit <= 0 || !expiry.Expired(expiry.Limit{IdleMs: limit}, l.clock(), r.lastMs) {
		return false, nil
	}
	return true, l.latch(sessionID)
}

// latch locks the session for good until an unlock: the latch is persisted and every proof-of-possession nonce the
// session holds is dropped, so none issued before the lock is honoured after it.
func (l *Locks) latch(sessionID string) error {
	l.latched[sessionID] = true
	l.signins.nonces.dropSession(sessionID)
	return l.save()
}

func (l *Locks) save() error {
	ids := make([]string, 0, len(l.latched))
	for id := range l.latched {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return l.store.SaveLocks(ids)
}

// dropSession forgets every nonce issued to a session.
func (n *NonceIssuer) dropSession(sessionID string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, rec := range n.live {
		if rec.sessionID == sessionID {
			delete(n.live, k)
		}
	}
}

// Activity records real user input of a session (the activity report, a state-changing request or a user frame):
// the idle period starts again, with the principal's current limit. A locked session answers ErrSessionLocked and
// stays locked.
func (l *Locks) Activity(sessionID string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	locked, err := l.checkLocked(sessionID)
	if err != nil {
		return err
	}
	if locked {
		return ErrSessionLocked
	}
	v, ok := l.view(sessionID)
	if !ok || v.ended {
		return ErrSessionEnded
	}
	r, ms, never, err := l.rec(sessionID, v)
	if err != nil {
		return err
	}
	r.lastMs = max(r.lastMs, l.clock())
	r.limit, r.never = ms, never
	return nil
}

// IdleLimit is principal's idle limit.
func (l *Locks) IdleLimit(principal string) (int64, bool, error) {
	return l.limits.IdleLimit(principal)
}

// NeverAllowed reports whether never may be chosen: the household has exactly one active user.
func (l *Locks) NeverAllowed() (bool, error) {
	n, err := l.limits.ActiveUsers()
	return n == 1, err
}

// checkLimit checks the shape of a new limit for the household (fold.ValidIdleLimit).
func (l *Locks) checkLimit(ms int64, never bool) error {
	users, err := l.limits.ActiveUsers()
	if err != nil {
		return err
	}
	if err := fold.ValidIdleLimit(ms, never, users); err != nil {
		return fmt.Errorf("%w: %w", ErrIdleLimit, err)
	}
	return nil
}

// SetIdleLimit LOWERS the idle limit of the session's principal: 1 to 240 whole minutes, strictly below the limit in
// effect, as a node-signed entry. It applies to the current idle period at once. A raise or never answers
// ErrIdleNeedsPasskey (open a limit change instead). A locked session cannot change it.
func (l *Locks) SetIdleLimit(sessionID string, ms int64, never bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	locked, err := l.checkLocked(sessionID)
	if err != nil {
		return err
	}
	if locked {
		return ErrSessionLocked
	}
	v, ok := l.view(sessionID)
	if !ok || v.ended {
		return ErrSessionEnded
	}
	if err := l.checkLimit(ms, never); err != nil {
		return err
	}
	curMs, curNever, err := l.limits.IdleLimit(v.principal)
	if err != nil {
		return err
	}
	if !fold.IdleLimitLowers(fold.IdleLimit{Ms: curMs, Never: curNever}, ms, never) {
		return ErrIdleNeedsPasskey
	}
	if _, _, _, err := l.rec(sessionID, v); err != nil {
		return err
	}
	return l.limits.LowerIdleLimit(v.principal, ms)
}

// OpenLimitChange opens a single-use request for the session's person to set the limit with their passkey (a raise,
// never, or any value). The session must be live, unlocked and on clientNode. A newer request ends an older pending
// one of the same kind.
func (l *Locks) OpenLimitChange(sessionID, clientNode, guiOrigin string, ms int64, never bool) (requestID, nonce string, err error) {
	if err := validateGUIOrigin(guiOrigin); err != nil {
		return "", "", err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	v, err := l.liveOn(sessionID, clientNode)
	if err != nil {
		return "", "", err
	}
	locked, err := l.checkLocked(sessionID)
	if err != nil {
		return "", "", err
	}
	if locked {
		return "", "", ErrSessionLocked
	}
	if err := l.checkLimit(ms, never); err != nil {
		return "", "", err
	}
	drafts, err := l.limits.DraftIdleLimit(v.principal, ms, never)
	if err != nil {
		return "", "", err
	}
	if len(drafts) == 0 {
		return "", "", fmt.Errorf("%w: no active passkey", ErrIdleLimit)
	}
	r, err := l.newReq(RequestLimitChange, sessionID, v, clientNode, guiOrigin)
	if err != nil {
		return "", "", err
	}
	r.limitMs, r.never, r.drafts = ms, never, drafts
	return r.id, r.nonce, nil
}

// liveOn returns the view of a live session on clientNode.
func (l *Locks) liveOn(sessionID, clientNode string) (sessionView, error) {
	v, ok := l.view(sessionID)
	if !ok {
		return sessionView{}, ErrSessionUnknown
	}
	if v.ended {
		return sessionView{}, ErrSessionEnded
	}
	if clientNode == "" || v.clientNode != clientNode {
		return sessionView{}, fmt.Errorf("%w: client node", ErrUnlockRefused)
	}
	return v, nil
}

// newReq records a new pending request, ending the session's older pending one of the same kind.
func (l *Locks) newReq(kind, sessionID string, v sessionView, clientNode, guiOrigin string) (*unlockReq, error) {
	for _, r := range l.reqs {
		if r.sessionID == sessionID && r.kind == kind && r.state == UnlockPending {
			r.state = UnlockRefused
		}
	}
	id, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	nonce, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	for len(l.order) >= unlockRequestCap {
		delete(l.reqs, l.order[0])
		l.order = l.order[1:]
	}
	r := &unlockReq{kind: kind, id: id, nonce: nonce, sessionID: sessionID, principal: v.principal, clientNode: clientNode,
		guiOrigin: guiOrigin, sessionPub: v.pub, openedMs: l.clock(), state: UnlockPending}
	l.reqs[id] = r
	l.order = append(l.order, id)
	return r, nil
}

// OpenUnlock opens a single-use unlock request for a locked session, from the client node the session belongs to.
// guiOrigin is where the unlock page reports back (postMessage target). A newer request ends an older pending one.
func (l *Locks) OpenUnlock(sessionID, clientNode, guiOrigin string) (requestID, nonce string, err error) {
	if err := validateGUIOrigin(guiOrigin); err != nil {
		return "", "", err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	v, err := l.liveOn(sessionID, clientNode)
	if err != nil {
		return "", "", err
	}
	locked, err := l.checkLocked(sessionID)
	if err != nil {
		return "", "", err
	}
	if !locked {
		return "", "", ErrNotLocked
	}
	r, err := l.newReq(RequestUnlock, sessionID, v, clientNode, guiOrigin)
	if err != nil {
		return "", "", err
	}
	return r.id, r.nonce, nil
}

// pendingReq finds a pending request for the page: the nonce and the client node must match, and it must not have
// expired (an expiry only ends it).
func (l *Locks) pendingReq(requestID, nonce, clientNode string) (*unlockReq, error) {
	r := l.reqs[requestID]
	if r == nil {
		return nil, ErrUnlockUnknown
	}
	if nonce == "" || subtle.ConstantTimeCompare([]byte(nonce), []byte(r.nonce)) != 1 || clientNode == "" || clientNode != r.clientNode {
		return nil, ErrUnlockRefused
	}
	l.expire(r)
	if r.state != UnlockPending {
		return nil, fmt.Errorf("%w: request is %s", ErrUnlockRefused, r.state)
	}
	return r, nil
}

func (l *Locks) expire(r *unlockReq) {
	if r.state == UnlockPending && expiry.Expired(expiry.Limit{NotAfterMs: r.openedMs + l.ttlMs}, l.clock(), r.openedMs) {
		r.state = UnlockExpired
	}
}

// ViewRequest is the signing page's read of a pending request of either kind.
func (l *Locks) ViewRequest(requestID, nonce, clientNode string) (RequestView, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, err := l.pendingReq(requestID, nonce, clientNode)
	if err != nil {
		return RequestView{}, err
	}
	out := RequestView{Kind: r.kind, Principal: r.principal, GUIOrigin: r.guiOrigin}
	switch r.kind {
	case RequestUnlock:
		out.Preimage = UnlockPreimage(r.id, r.nonce, r.principal, r.clientNode, r.sessionPub)
		out.Challenge = UnlockChallenge(out.Preimage)
	case RequestLimitChange:
		out.LimitMs, out.Never = r.limitMs, r.never
		for _, d := range r.drafts {
			d.Entry = append([]byte(nil), d.Entry...)
			d.Challenge = append([]byte(nil), d.Challenge...)
			out.Drafts = append(out.Drafts, d)
		}
	}
	return out, nil
}

// ViewUnlock is the signing page's read of a pending unlock request: the principal it is for, the GUI origin to
// report to, and the preimage and challenge the passkey signs.
func (l *Locks) ViewUnlock(requestID, nonce, clientNode string) (principal, guiOrigin string, preimage, challenge []byte, err error) {
	v, err := l.ViewRequest(requestID, nonce, clientNode)
	if err == nil && v.Kind != RequestUnlock {
		err = ErrUnlockRefused
	}
	if err != nil {
		return "", "", nil, nil, err
	}
	return v.Principal, v.GUIOrigin, v.Preimage, v.Challenge, nil
}

// SubmitRequest takes the page's assertion for a pending request of either kind. credential names the draft a limit
// change signs (the credential whose passkey answered); an unlock ignores it.
func (l *Locks) SubmitRequest(ctx context.Context, requestID, nonce, clientNode, credential string, assertion []byte) error {
	l.mu.Lock()
	r, err := l.pendingReq(requestID, nonce, clientNode)
	kind := ""
	if r != nil {
		kind = r.kind
	}
	l.mu.Unlock()
	if err != nil {
		return err
	}
	if kind == RequestLimitChange {
		return l.submitLimitChange(ctx, requestID, nonce, clientNode, credential, assertion)
	}
	return l.SubmitUnlock(ctx, requestID, nonce, clientNode, assertion)
}

// submitLimitChange commits the passkey-signed limit. The request is used up whatever the outcome. The session must
// still be live and unlocked; the current idle period keeps the limit it started with when the new one is higher.
func (l *Locks) submitLimitChange(ctx context.Context, requestID, nonce, clientNode, credential string, assertion []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, err := l.pendingReq(requestID, nonce, clientNode)
	if err != nil {
		return err
	}
	if r.kind != RequestLimitChange {
		return ErrUnlockRefused
	}
	r.state = UnlockRefused
	var draft *IdleLimitDraft
	for i := range r.drafts {
		if r.drafts[i].Credential == credential {
			draft = &r.drafts[i]
		}
	}
	if draft == nil || len(assertion) == 0 {
		return fmt.Errorf("%w: no draft for that passkey", ErrUnlockRefused)
	}
	v, ok := l.view(r.sessionID)
	if !ok || v.ended || v.principal != r.principal || subtle.ConstantTimeCompare(v.pub, r.sessionPub) != 1 {
		return fmt.Errorf("%w: session", ErrUnlockRefused)
	}
	locked, err := l.checkLocked(r.sessionID)
	if err != nil {
		return err
	}
	if locked {
		return ErrSessionLocked
	}
	if _, _, _, err := l.rec(r.sessionID, v); err != nil {
		return err
	}
	if err := l.limits.CommitIdleLimit(ctx, *draft, assertion); err != nil {
		return fmt.Errorf("%w: %w", ErrUnlockRefused, err)
	}
	r.state = UnlockDone
	return nil
}

// SubmitUnlock checks the page's assertion. The request is used up whatever the outcome: a refused assertion ends it
// (the user may open another), never unlocks and never locks further. A verified one unlocks the session and starts
// a new idle period at the injected now.
func (l *Locks) SubmitUnlock(ctx context.Context, requestID, nonce, clientNode string, assertion []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, err := l.pendingReq(requestID, nonce, clientNode)
	if err != nil {
		return err
	}
	if r.kind != RequestUnlock {
		return ErrUnlockRefused
	}
	r.state = UnlockRefused
	if l.verifier == nil || len(assertion) == 0 {
		return fmt.Errorf("%w: no verifier", ErrUnlockRefused)
	}
	chal := UnlockChallenge(UnlockPreimage(r.id, r.nonce, r.principal, r.clientNode, r.sessionPub))
	if err := l.verifier.VerifyUnlock(ctx, r.principal, chal, assertion); err != nil {
		return fmt.Errorf("%w: assertion", ErrUnlockRefused)
	}
	v, ok := l.view(r.sessionID)
	if !ok || v.ended || v.principal != r.principal || subtle.ConstantTimeCompare(v.pub, r.sessionPub) != 1 {
		return fmt.Errorf("%w: session", ErrUnlockRefused)
	}
	ms, never, err := l.limits.IdleLimit(v.principal)
	if err != nil {
		return err
	}
	delete(l.latched, r.sessionID)
	l.recs[r.sessionID] = &idleRec{lastMs: l.clock(), limit: ms, never: never}
	r.state = UnlockDone
	return l.save()
}

// CancelUnlock ends a pending request of either kind at the page's cancel. A locked session stays locked; a limit
// change changes nothing.
func (l *Locks) CancelUnlock(requestID, nonce, clientNode string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, err := l.pendingReq(requestID, nonce, clientNode)
	if err != nil {
		return err
	}
	r.state = UnlockRefused
	return nil
}

// UnlockResult answers the GUI about its unlock request: only for the session and client node that opened it.
func (l *Locks) UnlockResult(sessionID, requestID, clientNode string) (UnlockState, error) {
	return l.result(RequestUnlock, sessionID, requestID, clientNode)
}

// LimitChangeResult answers the GUI about its limit-change request, likewise.
func (l *Locks) LimitChangeResult(sessionID, requestID, clientNode string) (UnlockState, error) {
	return l.result(RequestLimitChange, sessionID, requestID, clientNode)
}

func (l *Locks) result(kind, sessionID, requestID, clientNode string) (UnlockState, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r := l.reqs[requestID]
	if r == nil || r.kind != kind || r.sessionID != sessionID || clientNode == "" || r.clientNode != clientNode {
		return "", ErrUnlockUnknown
	}
	l.expire(r)
	return r.state, nil
}
