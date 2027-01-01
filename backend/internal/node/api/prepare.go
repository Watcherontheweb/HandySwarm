package api

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"sync"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/wauthn"
)

// G4-20 (CONTRACT D119): the node prepares the approval entry and returns its
// entry-hash challenge. The popup signs exactly that challenge with the
// approver's own passkey, WebAuthn user verification "required". The node
// verifies the assertion against the entry hash and commits the entry. Any
// mismatch, missing UV or failure means refused and nothing is written.
//
// No timers, sleeps or wall-clock reads live in this file (CONTRACT R5): a
// prepared entry is held only until it is used, until its session ends, or
// until the per-session cap pushes out the oldest (a count, not a clock).

// preparePath is the prepare endpoint and the proof-of-possession target it is
// bound to.
const preparePath = "/v1/pending/prepare"

// preparePoPMethod is the proof-of-possession method label of the prepare
// route. The route fixes both the method and the target, so a proof made for
// another endpoint is refused here.
const preparePoPMethod = "POST"

// prepareBodyMax caps the request body at 1 MiB.
const prepareBodyMax = 1 << 20

// prepareIDBytes is the size of a prepare id: 128 random bits.
const prepareIDBytes = 16

// defaultPreparedPerSession is how many prepared entries one session may hold.
// The cap is a count, never a duration: pushing out the oldest prepared entry
// removes power and approves nothing.
const defaultPreparedPerSession = 8

// The prepare refusals. Each is a named error so the route maps it to one
// status and code, and so a test can name the rule it drives.
var (
	// ErrPrepareNotPending refuses a prepare for a change that is not open.
	ErrPrepareNotPending = errors.New("api: the change is not pending")
	// ErrPrepareOwnChange refuses a prepare by the author of the change while
	// an eligible peer exists: the fold's own rule decides who approves.
	ErrPrepareOwnChange = errors.New("api: the author does not approve its own change while an eligible peer exists")
	// ErrPrepareNoCredential refuses a prepare for a principal with no active
	// credential to sign the approval entry.
	ErrPrepareNoCredential = errors.New("api: the approver holds no active credential")
	// ErrPrepareNoCredentialEligible refuses a prepare the fold offers to
	// nobody.
	ErrPrepareNoCredentialEligible = errors.New("api: no eligible credential for this change")
	// ErrPrepareSpent refuses a second use of a prepared entry.
	ErrPrepareSpent = errors.New("api: the prepared entry is already spent")
	// ErrPrepareNotFound refuses an unknown prepare id.
	ErrPrepareNotFound = errors.New("api: no such prepared entry")
	// ErrPrepareForeign refuses a prepare id that belongs to another session or
	// principal, or names another change.
	ErrPrepareForeign = errors.New("api: the prepared entry belongs to another session")
	// ErrPrepareCredential refuses an assertion from a credential other than
	// the one the prepare named.
	ErrPrepareCredential = errors.New("api: the assertion is not from the prepared credential")
	// ErrPrepareUserVerification refuses an assertion whose authenticator data
	// carries no user verification. Nothing is written.
	ErrPrepareUserVerification = errors.New("api: the assertion carries no user verification")
	// ErrPrepareConflict reports a commit the fold refused: a stale signer
	// sequence or a change that is no longer open. The page asks for a new
	// prepare.
	ErrPrepareConflict = errors.New("api: the approval commit conflicted")
)

// ApprovalPreparer builds the unsigned approval entry of a pending change and
// commits it once the human's assertion over its entry hash is attached. The
// production implementation is the committer-backed one in decide_decider.go;
// the node itself never authors or signs an approval.
type ApprovalPreparer interface {
	// Prepare builds the unsigned approval entry of pending entryHash for
	// approver and returns it with its entry hash and the credential whose
	// passkey must sign it.
	Prepare(approver, entryHash string) (preparedApproval, error)
	// Commit attaches the human's assertion and commits the prepared entry.
	Commit(p preparedApproval, assertion VerifiedAssertion) (string, error)
	// DropSession forgets every prepared entry of sessionID. It is called when
	// a session ends; no timer is involved.
	DropSession(sessionID string)
}

// preparedApproval is one unsigned approval entry the node built, bound to the
// session and principal that prepared it. It carries no secret: the entry body
// names a pending change hash and nothing else.
type preparedApproval struct {
	// ID is the opaque prepare id the popup carries back.
	ID string
	// Session and Principal bind the entry to the session that prepared it.
	Session   string
	Principal string
	// Pending is the pending change hash the approval names.
	Pending string
	// Credential is the credential whose passkey must sign the entry.
	Credential string
	// Entry is the unsigned approval entry and Hash its entry hash, the
	// challenge payload of the popup's assertion.
	Entry entry.Entry
	Hash  string
	// Spent is set once the entry has been used, whether the commit succeeded
	// or failed after the signature check.
	Spent bool
}

// PrepareApprovalInput is what the prepare route hands the builder.
type PrepareApprovalInput struct {
	Approver string
	Pending  string
}

// PrepareApprovalResult is what the builder answers the prepare route.
type PrepareApprovalResult struct {
	Entry      entry.Entry
	Hash       string
	Credential string
}

// ApprovalBuilder builds the unsigned approval entry of a pending change. The
// production builder lives beside the committer-backed preparer; a test may
// stand a fake in front of it.
type ApprovalBuilder interface {
	BuildApproval(in PrepareApprovalInput) (PrepareApprovalResult, error)
}

// ApprovalCommitter commits a prepared approval entry with the human's
// assertion attached. *api.LogCommitter satisfies it.
type ApprovalCommitter interface {
	Commit(e entry.Entry) (string, uint64, error)
}

// PrepareConfig wires the prepare route.
type PrepareConfig struct {
	Service    PendingService
	Builder    ApprovalBuilder
	Committer  ApprovalCommitter
	PerSession int
}

var prepareRegistry sync.Map // *Server -> *prepareAPI

// RegisterPrepare wires cfg into s beside the decide route. One registry, one
// handler: an unwired server answers 503.
func RegisterPrepare(s *Server, cfg PrepareConfig) {
	if s == nil {
		return
	}
	limit := cfg.PerSession
	if limit <= 0 {
		limit = defaultPreparedPerSession
	}
	table := newPreparedTable(limit)
	if v, ok := decideRegistry.Load(s); ok {
		// One table per server: what prepare puts in, decide takes out.
		if d, ok := v.(*decideAPI); ok && d.table != nil {
			table = d.table
		}
	}
	prepareRegistry.Store(s, &prepareAPI{
		svc:       cfg.Service,
		builder:   cfg.Builder,
		committer: cfg.Committer,
		table:     table,
	})
}

// PrepareHandler returns the prepare handler wired into s, or a handler that
// answers 503 when nothing is wired.
func PrepareHandler(s *Server) http.Handler {
	if s != nil {
		if v, ok := prepareRegistry.Load(s); ok {
			if a, ok := v.(*prepareAPI); ok {
				return a
			}
		}
	}
	return &prepareAPI{}
}

// PrepareTable returns the prepared-entry table wired into s, or nil. The
// session registry uses it to drop a session's prepared entries when the
// session ends; no timer is involved.
func PrepareTable(s *Server) *preparedTable {
	if s != nil {
		if v, ok := prepareRegistry.Load(s); ok {
			if a, ok := v.(*prepareAPI); ok {
				return a.table
			}
		}
	}
	return nil
}

type prepareAPI struct {
	svc       PendingService
	builder   ApprovalBuilder
	committer ApprovalCommitter
	table     *preparedTable
}

type prepareBody struct {
	SessionID string `json:"session_id"`
	Nonce     string `json:"nonce"`
	Sig       string `json:"sig"`
	Entry     string `json:"entry"`
	Decision  string `json:"decision"`
}

type prepareAnswer struct {
	PrepareID    string `json:"prepare_id"`
	EntryHash    string `json:"entry_hash"`
	Challenge    string `json:"challenge"`
	CredentialID string `json:"credential_id"`
	RPID         string `json:"rp_id,omitempty"`
}

func (a *prepareAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePasskeyErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if a.svc == nil || a.builder == nil || a.table == nil {
		writePasskeyErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	if r.URL.Path != preparePath {
		writePasskeyErr(w, http.StatusNotFound, "not_found")
		return
	}
	a.prepare(w, r)
}

func (a *prepareAPI) prepare(w http.ResponseWriter, r *http.Request) {
	var body prepareBody
	if e := decodePrepareBody(r, &body); e != nil {
		writePasskeyErr(w, e.stat, e.code)
		return
	}
	if body.SessionID == "" || body.Nonce == "" || body.Sig == "" || body.Entry == "" {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	// Only "approve" exists in this version (D120): a decline is not sent to
	// the node, the popup just closes and the change stays pending.
	if body.Decision != "approve" {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	sig, err := b64decode(body.Sig)
	if err != nil {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	// The proof of possession is checked first, over the method "POST" and the
	// exact node path of this route, and the nonce is spent once by the service.
	if err := a.svc.VerifyPoP(body.SessionID, body.Nonce, preparePoPMethod, preparePath, sig); err != nil {
		writePasskeyErr(w, preparePoPStatus(err), preparePoPCode(err))
		return
	}
	principal, ok := a.svc.PendingPrincipal(body.SessionID)
	if !ok || principal == "" {
		writePasskeyErr(w, http.StatusUnauthorized, "session_ended")
		return
	}
	st := a.svc.PendingState()
	if st == nil {
		writePasskeyErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	p := st.Pending[body.Entry]
	if p == nil || p.Status != fold.PendingOpen {
		writePasskeyErr(w, http.StatusForbidden, "not_pending")
		return
	}
	// The fold's own rule decides who approves: the author's own passkey when
	// no eligible peer exists, a peer's otherwise. No second rule is written
	// here; fold.Eligible is the rule the pending list uses.
	view := fold.HeadView(st)
	if principal == p.Author {
		if anyEligibleApprover(view, p) {
			writePasskeyErr(w, http.StatusForbidden, "own_change")
			return
		}
	} else if ok, _ := prepareEligible(view, principal, p); !ok {
		writePasskeyErr(w, http.StatusForbidden, "not_pending")
		return
	}
	res, err := a.builder.BuildApproval(PrepareApprovalInput{Approver: principal, Pending: body.Entry})
	if err != nil {
		writePasskeyErr(w, prepareBuildStatus(err), prepareBuildCode(err))
		return
	}
	id, err := newPrepareID()
	if err != nil {
		writePasskeyErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	a.table.put(&preparedApproval{
		ID:         id,
		Session:    body.SessionID,
		Principal:  principal,
		Pending:    body.Entry,
		Credential: res.Credential,
		Entry:      res.Entry,
		Hash:       res.Hash,
	})
	writeJSON(w, prepareAnswer{
		PrepareID:    id,
		EntryHash:    res.Hash,
		Challenge:    b64encode(entrySignChallenge(res.Hash)),
		CredentialID: res.Credential,
	})
}

// decodePrepareBody reads one strict JSON object of at most prepareBodyMax
// bytes. Unknown fields are refused with 400.
func decodePrepareBody(r *http.Request, dst any) *passkeyError {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, prepareBodyMax))
	if err != nil {
		return &passkeyError{code: "too_large", stat: http.StatusRequestEntityTooLarge}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil || dec.More() {
		return &passkeyError{code: "bad_request", stat: http.StatusBadRequest}
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return &passkeyError{code: "bad_request", stat: http.StatusBadRequest}
	}
	return nil
}

// entrySignChallenge is the passkey challenge of an approval: the entry-sign
// challenge type over the bytes of the entry hash. The popup checks that its
// own challenge equals this, byte for byte, before it signs.
func entrySignChallenge(entryHash string) []byte {
	return wauthn.Challenge(wauthn.EntrySign, []byte(entryHash))
}

// anyEligibleApprover reports whether anyone at the view may approve p. It is
// the fold's rule applied over the fold's own principals: no second eligibility
// rule is written here.
func anyEligibleApprover(view *fold.View, p *fold.PendingChange) bool {
	if view == nil || p == nil {
		return false
	}
	st := view.State()
	if st == nil {
		return false
	}
	ids := make([]string, 0, len(st.Principals))
	for id := range st.Principals {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if ok, _ := prepareEligible(view, id, p); ok {
			return true
		}
	}
	return false
}

// prepareEligible is the fold's own rule for who may approve a pending change. It is a variable only so a test can
// drive the route over a hand-built state without a whole fold; production never replaces it.
var prepareEligible = func(v *fold.View, approver string, p *fold.PendingChange) (bool, string) {
	return fold.Eligible(v, approver, p)
}

// newPrepareID returns 128 random bits, hex encoded.
func newPrepareID() (string, error) {
	b := make([]byte, prepareIDBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// preparePoPStatus maps a proof-of-possession failure to a refusal status.
func preparePoPStatus(err error) int {
	if errors.Is(err, session.ErrSessionUnknown) {
		return http.StatusNotFound
	}
	return http.StatusUnauthorized
}

// preparePoPCode maps a proof-of-possession failure to a refusal code. The code
// never says which check failed.
func preparePoPCode(err error) string {
	switch {
	case errors.Is(err, session.ErrSessionUnknown):
		return "unknown_session"
	case errors.Is(err, session.ErrSessionEnded), errors.Is(err, session.ErrSessionExpired),
		errors.Is(err, session.ErrSessionRevoked), errors.Is(err, session.ErrSessionReplaced):
		return "session_ended"
	default:
		return "pop_refused"
	}
}

// prepareBuildStatus maps a builder refusal to a status.
func prepareBuildStatus(err error) int {
	switch {
	case errors.Is(err, ErrPrepareNotPending), errors.Is(err, ErrPrepareOwnChange),
		errors.Is(err, ErrPrepareNoCredential), errors.Is(err, ErrPrepareNoCredentialEligible):
		return http.StatusForbidden
	default:
		return http.StatusConflict
	}
}

// prepareBuildCode maps a builder refusal to a code.
func prepareBuildCode(err error) string {
	switch {
	case errors.Is(err, ErrPrepareNotPending):
		return "not_pending"
	case errors.Is(err, ErrPrepareOwnChange):
		return "own_change"
	case errors.Is(err, ErrPrepareNoCredential), errors.Is(err, ErrPrepareNoCredentialEligible):
		return "no_eligible_credential"
	default:
		return "refused"
	}
}

// preparedTable is the small in-memory table of prepared entries. It is keyed
// by prepare id, capped per session by count and dropped whole when a session
// ends. No entry is held by a timer.
type preparedTable struct {
	mu         sync.Mutex
	perSession int
	byID       map[string]*preparedApproval
	order      []string
}

func newPreparedTable(perSession int) *preparedTable {
	if perSession <= 0 {
		perSession = defaultPreparedPerSession
	}
	return &preparedTable{perSession: perSession, byID: map[string]*preparedApproval{}}
}

// put stores one prepared entry and pushes out the session's oldest prepared
// entry when the per-session count is over the cap.
func (t *preparedTable) put(p *preparedApproval) {
	if t == nil || p == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.byID[p.ID] = p
	t.order = append(t.order, p.ID)
	t.trimLocked(p.Session)
}

// trimLocked drops the session's oldest prepared entries until it is within the
// cap. The caller holds the lock.
func (t *preparedTable) trimLocked(sessionID string) {
	var held []string
	for _, id := range t.order {
		if p, ok := t.byID[id]; ok && p.Session == sessionID {
			held = append(held, id)
		}
	}
	if len(held) <= t.perSession {
		return
	}
	for _, id := range held[:len(held)-t.perSession] {
		t.removeLocked(id)
	}
}

func (t *preparedTable) removeLocked(id string) {
	delete(t.byID, id)
	kept := t.order[:0]
	for _, x := range t.order {
		if x != id {
			kept = append(kept, x)
		}
	}
	t.order = kept
}

// claim returns the prepared entry of id and marks it spent. A prepared entry
// is single use whether the commit succeeds or fails after the signature check.
func (t *preparedTable) claim(id string) *preparedApproval {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	p, ok := t.byID[id]
	if !ok {
		return nil
	}
	p.Spent = true
	t.removeLocked(id)
	return p
}

// DropSession forgets every prepared entry of sessionID. The session registry
// calls it when a session ends; no timer is involved.
func (t *preparedTable) DropSession(sessionID string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	kept := t.order[:0]
	for _, id := range t.order {
		if p, ok := t.byID[id]; ok && p.Session == sessionID {
			delete(t.byID, id)
			continue
		}
		kept = append(kept, id)
	}
	t.order = kept
}

// Len is the number of prepared entries held. It exists for the tests.
func (t *preparedTable) Len() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.byID)
}
