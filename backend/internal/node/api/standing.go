package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"sync"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/wauthn"
)

// G5-14: standing approvals read and revoke, node side.
//
// The list route is a POST that carries a proof of possession of the method
// "standing" and returns the live tool grants the caller may see under its own
// household rules. The revoke route prepares a grant.revoke entry exactly like
// G5-07 prepares a grant.issue entry: the node builds the unsigned entry, the
// caller's passkey signs the entry-hash challenge with user verification, and
// the node verifies and commits. Revoking only takes power away, so it never
// needs more than the issuer's level (R1).
//
// No timers, sleeps or wall-clock reads live in this file (CONTRACT R5). No
// error string carries a secret, a code or a plaintext body (CONTRACT 6).
// Ed25519 only. Default deny.

// StandingEnabled is true only while this slice's exit tests are present. It is
// the constant G5-05 and G5-07 read to decide whether the "always" and
// "modified" options are available.
const StandingEnabled = true

const (
	// StandingListPath is the list endpoint and the proof-of-possession target
	// it is bound to.
	StandingListPath = "/v1/tool/standing/list"
	// StandingRevokePath is the revoke-prepare endpoint and the
	// proof-of-possession target it is bound to.
	StandingRevokePath = "/v1/tool/standing/revoke"
	// StandingDecidePath is the revoke-decide endpoint. It is mounted at its own
	// full path so it is never a plain string prefix of, or prefixed by, another
	// mounted route.
	StandingDecidePath = "/v1/tool/standing/decide"
	// standingPoPMethod is the proof-of-possession method the standing routes
	// bind to.
	standingPoPMethod = "standing"
)

// The standing refusals. Each is a named error so the route maps it to one
// status and code, and so a test can name the rule it drives.
var (
	// ErrStandingGrantUnknown refuses a revoke of a grant that is not on record:
	// 404.
	ErrStandingGrantUnknown = errors.New("api: no such standing grant")
	// ErrStandingGrantRevoked refuses a revoke of a grant that is already
	// revoked: 409.
	ErrStandingGrantRevoked = errors.New("api: the standing grant is already revoked")
	// ErrStandingNotVisible refuses a caller that may not see or revoke the
	// grant: 403.
	ErrStandingNotVisible = errors.New("api: the caller may not see this standing grant")
	// ErrStandingAssertion refuses a bad assertion: 401.
	ErrStandingAssertion = errors.New("api: the assertion is refused")
)

// StandingGrantItem is one live tool grant as the list route returns it. It
// names the agent, the tool, an argv summary, the option, the calls left, the
// expiry and the hash of the entry that issued it. It never carries a secret.
type StandingGrantItem struct {
	ID          string   `json:"id"`
	Agent       string   `json:"agent"`
	Tool        string   `json:"tool"`
	ArgvSummary []string `json:"argv_summary"`
	Option      string   `json:"option"`
	CallsLeft   int      `json:"calls_left"`
	ExpiresAtMs int64    `json:"expires_at_ms"`
	IssuedIn    string   `json:"issued_in"`
}

// StandingListAnswer is the body of a successful list.
type StandingListAnswer struct {
	Grants []StandingGrantItem `json:"grants"`
}

// StandingRevokeAnswer is the body of a successful revoke-prepare.
type StandingRevokeAnswer struct {
	PrepareID    string `json:"prepare_id"`
	EntryHash    string `json:"entry_hash"`
	Challenge    string `json:"challenge"`
	CredentialID string `json:"credential_id"`
}

// StandingRevokePrepared is one unsigned grant.revoke entry the node built,
// with its entry hash and the credential whose passkey must sign it.
type StandingRevokePrepared struct {
	Entry      entry.Entry
	Hash       string
	Credential string
}

// StandingRevokeBuilder builds the unsigned grant.revoke entry of a grant. The
// production builder lives in cmd/skein-node; a test may stand a fake in front
// of it.
type StandingRevokeBuilder interface {
	BuildStandingRevokeEntry(principal, grantID string) (StandingRevokePrepared, error)
}

// StandingLister returns the live tool grants principal may see. The production
// implementation reads the fold state; a test may stand a fake in front of it.
type StandingLister interface {
	StandingGrants(principal string) ([]StandingGrantItem, error)
}

// StandingService is the slice of the pending sign-in service the standing
// routes need: a proof of possession of the method "standing", the principal a
// session belongs to, and the fold state the grants live in. It is deliberately
// narrower than PendingService so the standing routes depend on exactly what
// they use; the node's pending service satisfies it.
type StandingService interface {
	VerifyPoP(sessionID, nonce, method, target string, sig []byte) error
	PendingPrincipal(sessionID string) (string, bool)
	PendingState() *fold.State
}

// StandingConfig wires the standing routes.
type StandingConfig struct {
	Service    StandingService
	Lister     StandingLister
	Builder    StandingRevokeBuilder
	Verifier   DecideAssertionVerifier
	Committer  ApprovalCommitter
	Table      *preparedTable
	PerSession int
}

var standingRegistry sync.Map // *Server -> *standingAPI

// RegisterStanding wires cfg into s. It reuses the shared prepared-entry table
// of the pending routes when one is wired, so a prepared entry is single use
// across the family and dropped when a session ends.
func RegisterStanding(s *Server, cfg StandingConfig) {
	if s == nil {
		return
	}
	table := cfg.Table
	if table == nil {
		if v, ok := prepareRegistry.Load(s); ok {
			if p, ok := v.(*prepareAPI); ok && p.table != nil {
				table = p.table
			}
		}
	}
	if table == nil {
		if v, ok := decideRegistry.Load(s); ok {
			if d, ok := v.(*decideAPI); ok && d.table != nil {
				table = d.table
			}
		}
	}
	if table == nil {
		if v, ok := toolGrantRegistry.Load(s); ok {
			if a, ok := v.(*toolGrantAPI); ok && a.table != nil {
				table = a.table
			}
		}
	}
	if table == nil {
		limit := cfg.PerSession
		if limit <= 0 {
			limit = defaultPreparedPerSession
		}
		table = newPreparedTable(limit)
	}
	standingRegistry.Store(s, &standingAPI{
		svc:       cfg.Service,
		lister:    cfg.Lister,
		builder:   cfg.Builder,
		verifier:  cfg.Verifier,
		committer: cfg.Committer,
		table:     table,
	})
}

// StandingHandler returns the standing handler wired into s, or a handler that
// answers 503 when nothing is wired.
func StandingHandler(s *Server) http.Handler {
	if s != nil {
		if v, ok := standingRegistry.Load(s); ok {
			if a, ok := v.(*standingAPI); ok {
				return a
			}
		}
	}
	return &standingAPI{}
}

type standingAPI struct {
	svc       StandingService
	lister    StandingLister
	builder   StandingRevokeBuilder
	verifier  DecideAssertionVerifier
	committer ApprovalCommitter
	table     *preparedTable
}

type standingListBody struct {
	SessionID string `json:"session_id"`
	Nonce     string `json:"nonce"`
	Sig       string `json:"sig"`
}

type standingRevokeBody struct {
	SessionID string `json:"session_id"`
	Nonce     string `json:"nonce"`
	Sig       string `json:"sig"`
	GrantID   string `json:"grant_id"`
}

type standingDecideBody struct {
	SessionID string              `json:"session_id"`
	Nonce     string              `json:"nonce"`
	Sig       string              `json:"sig"`
	PrepareID string              `json:"prepare_id"`
	GrantID   string              `json:"grant_id"`
	Assertion decideAssertionBody `json:"assertion"`
}

func (a *standingAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePasskeyErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if a.svc == nil || a.table == nil {
		writePasskeyErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	switch r.URL.Path {
	case StandingListPath:
		a.list(w, r)
	case StandingRevokePath:
		a.revoke(w, r)
	case StandingDecidePath:
		a.decide(w, r)
	default:
		writePasskeyErr(w, http.StatusNotFound, "not_found")
	}
}

func (a *standingAPI) list(w http.ResponseWriter, r *http.Request) {
	var body standingListBody
	if e := decodePrepareBody(r, &body); e != nil {
		writePasskeyErr(w, e.stat, e.code)
		return
	}
	if body.SessionID == "" || body.Nonce == "" || body.Sig == "" {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	sig, err := b64decode(body.Sig)
	if err != nil {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	if err := a.svc.VerifyPoP(body.SessionID, body.Nonce, standingPoPMethod, StandingListPath, sig); err != nil {
		writePasskeyErr(w, preparePoPStatus(err), preparePoPCode(err))
		return
	}
	principal, ok := a.svc.PendingPrincipal(body.SessionID)
	if !ok || principal == "" {
		writePasskeyErr(w, http.StatusUnauthorized, "session_ended")
		return
	}
	if a.lister == nil {
		writePasskeyErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	items, err := a.lister.StandingGrants(principal)
	if err != nil {
		writeStandingErr(w, err)
		return
	}
	if items == nil {
		items = []StandingGrantItem{}
	}
	writeJSON(w, StandingListAnswer{Grants: items})
}

func (a *standingAPI) revoke(w http.ResponseWriter, r *http.Request) {
	var body standingRevokeBody
	if e := decodePrepareBody(r, &body); e != nil {
		writePasskeyErr(w, e.stat, e.code)
		return
	}
	if body.SessionID == "" || body.Nonce == "" || body.Sig == "" || body.GrantID == "" {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	sig, err := b64decode(body.Sig)
	if err != nil {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	if err := a.svc.VerifyPoP(body.SessionID, body.Nonce, standingPoPMethod, StandingRevokePath, sig); err != nil {
		writePasskeyErr(w, preparePoPStatus(err), preparePoPCode(err))
		return
	}
	principal, ok := a.svc.PendingPrincipal(body.SessionID)
	if !ok || principal == "" {
		writePasskeyErr(w, http.StatusUnauthorized, "session_ended")
		return
	}
	if a.builder == nil {
		writePasskeyErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	st := a.svc.PendingState()
	if st == nil {
		writePasskeyErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	g := st.Grants[body.GrantID]
	if g == nil {
		writePasskeyErr(w, http.StatusNotFound, "grant_not_found")
		return
	}
	if g.RevokedIn != "" {
		writePasskeyErr(w, http.StatusConflict, "grant_revoked")
		return
	}
	if !StandingMayRevoke(st, principal, g) {
		writePasskeyErr(w, http.StatusForbidden, "refused")
		return
	}
	res, err := a.builder.BuildStandingRevokeEntry(principal, body.GrantID)
	if err != nil {
		writeStandingErr(w, err)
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
		Pending:    body.GrantID,
		Credential: res.Credential,
		Entry:      res.Entry,
		Hash:       res.Hash,
	})
	writeJSON(w, StandingRevokeAnswer{
		PrepareID:    id,
		EntryHash:    res.Hash,
		Challenge:    b64encode(entrySignChallenge(res.Hash)),
		CredentialID: res.Credential,
	})
}

func (a *standingAPI) decide(w http.ResponseWriter, r *http.Request) {
	var body standingDecideBody
	if e := decodeDecideBody(r, &body); e != nil {
		writePasskeyErr(w, e.stat, e.code)
		return
	}
	if body.SessionID == "" || body.Nonce == "" || body.Sig == "" || body.PrepareID == "" || body.GrantID == "" {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	ab := body.Assertion
	if ab.CredentialID == "" || ab.AuthenticatorData == "" || ab.ClientDataJSON == "" || ab.Signature == "" {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	popSig, err := b64decode(body.Sig)
	if err != nil {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	ad, err := b64decode(ab.AuthenticatorData)
	if err != nil {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	cdj, err := b64decode(ab.ClientDataJSON)
	if err != nil {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	sig, err := b64decode(ab.Signature)
	if err != nil {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	if err := a.svc.VerifyPoP(body.SessionID, body.Nonce, standingPoPMethod, StandingDecidePath, popSig); err != nil {
		writePasskeyErr(w, preparePoPStatus(err), preparePoPCode(err))
		return
	}
	principal, ok := a.svc.PendingPrincipal(body.SessionID)
	if !ok || principal == "" {
		writePasskeyErr(w, http.StatusUnauthorized, "session_ended")
		return
	}
	p := a.table.claim(body.PrepareID)
	if p == nil {
		writePasskeyErr(w, http.StatusNotFound, "unknown_prepare")
		return
	}
	if p.Session != body.SessionID || p.Principal != principal || p.Pending != body.GrantID {
		writePasskeyErr(w, http.StatusForbidden, "stale_prepare")
		return
	}
	if ab.CredentialID != p.Credential {
		writePasskeyErr(w, http.StatusUnauthorized, "assertion_refused")
		return
	}
	parsed, err := wauthn.ParseAuthData(ad)
	if err != nil || !wauthn.UserVerified(parsed) {
		writePasskeyErr(w, http.StatusUnauthorized, "assertion_refused")
		return
	}
	challenge := entrySignChallenge(p.Hash)
	in := DecideAssertionInput{
		CredentialID:      ab.CredentialID,
		AuthenticatorData: ad,
		ClientDataJSON:    cdj,
		Signature:         sig,
	}
	if err := a.verifier.VerifyDecision(principal, in.CredentialID, challenge, in); err != nil {
		writePasskeyErr(w, http.StatusUnauthorized, "assertion_refused")
		return
	}
	hash, _, err := a.committer.Commit(p.Entry)
	if err != nil {
		if errors.Is(err, ErrPrepareConflict) {
			writePasskeyErr(w, http.StatusConflict, "refused")
			return
		}
		writePasskeyErr(w, http.StatusUnauthorized, "assertion_refused")
		return
	}
	writeJSON(w, decideAnswer{EntryHash: hash})
}

// StandingMayRevoke reports whether principal may revoke g. Revoking only takes
// power away, so it never needs more than the issuer's level (R1): the owner,
// the principal the grant acts for, or any approver of the household may. The
// fold enforces the same rule on commit; this is the early route check.
func StandingMayRevoke(st *fold.State, principal string, g *fold.GrantRecord) bool {
	if st == nil || g == nil || g.RevokedIn != "" {
		return false
	}
	if principal == st.Owner {
		return true
	}
	if g.ActingFor == principal {
		return true
	}
	p := st.Principals[principal]
	if p == nil {
		return false
	}
	return st.CanApprove(principal)
}

// StandingGrants returns the live tool grants principal may see under its own
// household rules. A solo owner sees all; any other caller sees only the grants
// that act for it. Revoked and expired grants are never live. nowMs is the
// caller's confirmed time; a zero nowMs skips the expiry filter.
func StandingGrants(st *fold.State, principal string, nowMs int64) []StandingGrantItem {
	out := []StandingGrantItem{}
	if st == nil {
		return out
	}
	ids := fold.GrantScopeList(st)
	sort.Strings(ids)
	for _, id := range ids {
		g := st.Grants[id]
		if g == nil || g.RevokedIn != "" {
			continue
		}
		if !StandingMaySee(st, principal, g) {
			continue
		}
		scope, ok := fold.GrantScopeOf(st, id)
		if !ok {
			continue
		}
		if nowMs > 0 && scope.ExpiresAtMs > 0 && scope.ExpiresAtMs <= nowMs {
			continue
		}
		item := StandingGrantItem{
			ID:          g.ID,
			Agent:       g.ActingFor,
			IssuedIn:    g.IssuedIn,
			ExpiresAtMs: scope.ExpiresAtMs,
		}
		var raw map[string]json.RawMessage
		if json.Unmarshal(scope.Canonical, &raw) == nil {
			item.Tool = jsonString(raw["tool"])
			item.Option = jsonString(raw["option"])
			item.ArgvSummary = jsonStrings(raw["argv"])
			item.CallsLeft = jsonInt(raw["calls"])
		}
		if rawTool, ok := raw["tool_call"]; ok {
			var tc struct {
				Tool   string   `json:"tool"`
				Argv   []string `json:"argv"`
				Agent  string   `json:"agent"`
				Root   string   `json:"root"`
				Option string   `json:"option"`
			}
			if json.Unmarshal(rawTool, &tc) == nil {
				item.Tool = tc.Tool
				item.Option = tc.Option
				item.ArgvSummary = tc.Argv
				if item.ArgvSummary == nil {
					item.ArgvSummary = []string{}
				}
				if tc.Agent != "" {
					item.Agent = tc.Agent
				}
				item.CallsLeft = jsonInt(raw["max_calls"])
			}
		}
		if used, ok := st.GrantUsage[id]; ok && used != nil {
			left := item.CallsLeft
			for _, n := range used.Uses {
				left -= int(n)
			}
			if left < 0 {
				left = 0
			}
			item.CallsLeft = left
		}
		out = append(out, item)
	}
	return out
}

// StandingMaySee reports whether principal may see g under its own household
// rules. A solo owner sees all; any other caller sees only the grants that act
// for it. A revoked grant is never live. Default deny.
func StandingMaySee(st *fold.State, principal string, g *fold.GrantRecord) bool {
	if st == nil || g == nil {
		return false
	}
	if g.RevokedIn != "" {
		return false
	}
	if principal == st.Owner && !fold.Multi(st) {
		return true
	}
	return g.ActingFor == principal
}

func writeStandingErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrStandingGrantUnknown):
		writePasskeyErr(w, http.StatusNotFound, "grant_not_found")
	case errors.Is(err, ErrStandingGrantRevoked):
		writePasskeyErr(w, http.StatusConflict, "grant_revoked")
	case errors.Is(err, ErrStandingNotVisible):
		writePasskeyErr(w, http.StatusForbidden, "refused")
	case errors.Is(err, ErrStandingAssertion):
		writePasskeyErr(w, http.StatusUnauthorized, "assertion_refused")
	default:
		writePasskeyErr(w, http.StatusConflict, "refused")
	}
}

func jsonString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return ""
}

func jsonStrings(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return []string{}
	}
	var out []string
	if json.Unmarshal(raw, &out) == nil {
		return out
	}
	return []string{}
}

func jsonInt(raw json.RawMessage) int {
	if len(raw) == 0 {
		return 0
	}
	var n int
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	return 0
}
