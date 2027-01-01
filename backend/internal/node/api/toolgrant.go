package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"skeinworks/shim/internal/node/grant"
	"sync"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/toolpolicy"
	"skeinworks/shim/internal/node/wauthn"
)

// G5-07: the approval card's options become grant.issue entries over the Gate 3
// grant kinds, signed exactly as G4-20 approvals are. The node prepares the
// entry and returns its entry-hash challenge; the approver's passkey signs it
// with user verification required; the node verifies and applies. The prepare
// and decide routes reuse the shared prepared-entry table and the shared
// assertion verifier of the pending routes: no new signing path, and the server
// never signs.
//
// No timers, sleeps or wall-clock reads live in this file (CONTRACT R5). No
// error string carries a secret, a code or a plaintext body (CONTRACT 6).

const (
	// ToolGrantPreparePath is the prepare endpoint and the proof-of-possession
	// target it is bound to.
	ToolGrantPreparePath = "/v1/tool-grant/prepare"
	// ToolGrantDecidePath is the decide endpoint and the proof-of-possession
	// target it is bound to.
	ToolGrantDecidePath = "/v1/tool-grant/decide"
	// ToolGrantMaxMinutes is the most the approver may pick for the time option.
	ToolGrantMaxMinutes = 15
)

// The tool-grant refusals. Each is a named error so the route maps it to one
// status and code, and so a test can name the rule it drives.
var (
	// ErrToolGrantProposalUnknown refuses an unknown proposal id: 404.
	ErrToolGrantProposalUnknown = errors.New("api: no such tool grant proposal")
	// ErrToolGrantProposalUsed refuses a proposal that was already used: 404.
	ErrToolGrantProposalUsed = errors.New("api: the tool grant proposal is already used")
	// ErrToolGrantOption refuses an option that is not available: 400.
	ErrToolGrantOption = errors.New("api: the option is not available")
	// ErrToolGrantMinutes refuses a time option outside 1..15 minutes: 400.
	ErrToolGrantMinutes = errors.New("api: the time option needs 1 to 15 minutes")
	// ErrToolGrantStanding refuses "always" or "modified" while standing
	// approvals are disabled: 403.
	ErrToolGrantStanding = errors.New("api: standing approvals are not enabled")
	// ErrToolGrantAgent refuses a grant for an agent that is not in the room's
	// channel agents: 403.
	ErrToolGrantAgent = errors.New("api: the agent is not in the room's channel agents")
	// ErrToolGrantStalePrepare refuses a decide whose prepare is stale: 403.
	ErrToolGrantStalePrepare = errors.New("api: the prepared entry is stale")
	// ErrToolGrantAssertion refuses a bad assertion: 401.
	ErrToolGrantAssertion = errors.New("api: the assertion is refused")
	// ErrToolGrantNeedsActivation refuses prepare when the local owner has not activated their passkey for approvals yet: 409.
	ErrToolGrantNeedsActivation = errors.New("api: the approver passkey is not activated for approvals yet")
	// ErrToolGrantNoCredential refuses prepare when the approver holds no active passkey in the authority log: 409.
	ErrToolGrantNoCredential = errors.New("api: the approver holds no active approving passkey")
	// ErrToolGrantNoPersonalDevice refuses prepare when this computer is not registered as the approver's personal device: 409.
	ErrToolGrantNoPersonalDevice = errors.New("api: this computer is not registered as a personal device")
)

// ToolGrantProposalRecord is one proposal as the G5-23 table keeps it. Room is
// the channel the agent belongs to; the grant names exactly one agent member.
type ToolGrantProposalRecord struct {
	ID    string
	Tool  string
	Agent string
	Root  string
	Argv  []string
	Room  string
}

// ToolGrantProposals is the proposal table G5-23 keeps. Use marks a proposal
// used and reports false when it is unknown or already used.
type ToolGrantProposals interface {
	Proposal(id string) (ToolGrantProposalRecord, bool)
	Use(id string) bool
}

// ToolGrantEntryRequest is what the prepare route hands the builder. The
// builder fills the entry times from the node's own clock; the route reads no
// clock (CONTRACT R5).
type ToolGrantEntryRequest struct {
	Approver string
	Proposal ToolGrantProposalRecord
	Option   string
	Minutes  int
	Calls    int
	Scope    json.RawMessage
}

// ToolGrantPrepared is one unsigned grant.issue entry the node built, with its
// entry hash and the credential whose passkey must sign it.
type ToolGrantPrepared struct {
	Entry      entry.Entry
	Hash       string
	Credential string
}

// ToolGrantEntryBuilder builds the unsigned grant.issue entry of a proposal.
// The production builder lives in cmd/skein-node; a test may stand a fake in
// front of it.
type ToolGrantEntryBuilder interface {
	BuildToolGrantEntry(req ToolGrantEntryRequest) (ToolGrantPrepared, error)
}

// ToolGrantConfig wires the tool-grant routes.
type ToolGrantConfig struct {
	Service         PendingService
	Proposals       ToolGrantProposals
	Builder         ToolGrantEntryBuilder
	Verifier        DecideAssertionVerifier
	Committer       ApprovalCommitter
	StandingEnabled bool
	Table           *preparedTable
	PerSession      int
}

var toolGrantRegistry sync.Map // *Server -> *toolGrantAPI

// RegisterToolGrant wires cfg into s. It reuses the shared prepared-entry
// table of the pending routes when one is wired, so a prepared entry is single
// use across the family and dropped when a session ends.
func RegisterToolGrant(s *Server, cfg ToolGrantConfig) {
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
		limit := cfg.PerSession
		if limit <= 0 {
			limit = defaultPreparedPerSession
		}
		table = newPreparedTable(limit)
	}
	toolGrantRegistry.Store(s, &toolGrantAPI{
		svc:       cfg.Service,
		proposals: cfg.Proposals,
		builder:   cfg.Builder,
		verifier:  cfg.Verifier,
		committer: cfg.Committer,
		standing:  cfg.StandingEnabled,
		table:     table,
	})
}

// ToolGrantHandler returns the tool-grant handler wired into s, or a handler
// that answers 503 when nothing is wired.
func ToolGrantHandler(s *Server) http.Handler {
	if s != nil {
		if v, ok := toolGrantRegistry.Load(s); ok {
			if a, ok := v.(*toolGrantAPI); ok {
				return a
			}
		}
	}
	return &toolGrantAPI{}
}

type toolGrantAPI struct {
	svc       PendingService
	proposals ToolGrantProposals
	builder   ToolGrantEntryBuilder
	verifier  DecideAssertionVerifier
	committer ApprovalCommitter
	standing  bool
	table     *preparedTable
}

type toolGrantPrepareBody struct {
	SessionID  string `json:"session_id"`
	Nonce      string `json:"nonce"`
	Sig        string `json:"sig"`
	ProposalID string `json:"proposal_id"`
	Option     string `json:"option"`
	Minutes    int    `json:"minutes"`
}

type toolGrantDecideBody struct {
	SessionID  string              `json:"session_id"`
	Nonce      string              `json:"nonce"`
	Sig        string              `json:"sig"`
	PrepareID  string              `json:"prepare_id"`
	ProposalID string              `json:"proposal_id"`
	Option     string              `json:"option"`
	Minutes    int                 `json:"minutes"`
	Assertion  decideAssertionBody `json:"assertion"`
}

type toolGrantAnswer struct {
	PrepareID    string `json:"prepare_id"`
	EntryHash    string `json:"entry_hash"`
	Challenge    string `json:"challenge"`
	CredentialID string `json:"credential_id"`
}

func (a *toolGrantAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePasskeyErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if a.svc == nil || a.proposals == nil || a.builder == nil || a.verifier == nil || a.committer == nil || a.table == nil {
		writePasskeyErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	switch r.URL.Path {
	case ToolGrantPreparePath:
		a.prepare(w, r)
	case ToolGrantDecidePath:
		a.decide(w, r)
	default:
		writePasskeyErr(w, http.StatusNotFound, "not_found")
	}
}

func (a *toolGrantAPI) prepare(w http.ResponseWriter, r *http.Request) {
	var body toolGrantPrepareBody
	if e := decodePrepareBody(r, &body); e != nil {
		writePasskeyErr(w, e.stat, e.code)
		return
	}
	if body.SessionID == "" || body.Nonce == "" || body.Sig == "" || body.ProposalID == "" || body.Option == "" {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	sig, err := b64decode(body.Sig)
	if err != nil {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	if err := a.svc.VerifyPoP(body.SessionID, body.Nonce, preparePoPMethod, ToolGrantPreparePath, sig); err != nil {
		writePasskeyErr(w, preparePoPStatus(err), preparePoPCode(err))
		return
	}
	principal, ok := a.svc.PendingPrincipal(body.SessionID)
	if !ok || principal == "" {
		writePasskeyErr(w, http.StatusUnauthorized, "session_ended")
		return
	}
	rec, ok := a.proposals.Proposal(body.ProposalID)
	if !ok {
		writePasskeyErr(w, http.StatusNotFound, "proposal_not_found")
		return
	}
	option, calls, minutes, err := a.toolGrantOption(rec, body.Option, body.Minutes)
	if err != nil {
		writeToolGrantErr(w, err)
		return
	}
	// "deny" makes no entry and asks for no passkey: the proposal is dropped.
	if option == toolpolicy.OptionDeny {
		if !a.proposals.Use(rec.ID) {
			writePasskeyErr(w, http.StatusNotFound, "proposal_used")
			return
		}
		writeJSON(w, toolGrantAnswer{})
		return
	}
	st := a.svc.PendingState()
	if st == nil {
		writePasskeyErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	// A person's own call has no agent and no room: only an agent member's call
	// is held to the room it was made in (G5-25).
	if rec.Agent != "" && !toolGrantAgentInRoom(st, rec.Room, rec.Agent) {
		writePasskeyErr(w, http.StatusForbidden, "agent_not_in_room")
		return
	}
	scope, err := toolGrantScope(rec, option, calls)
	if err != nil {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	res, err := a.builder.BuildToolGrantEntry(ToolGrantEntryRequest{
		Approver: principal,
		Proposal: rec,
		Option:   option,
		Minutes:  minutes,
		Calls:    calls,
		Scope:    scope,
	})
	if err != nil {
		writeToolGrantErr(w, err)
		return
	}
	// The proposal stays open until a valid signature is accepted, so cancelling
	// the passkey prompt does not use it up. Decide spends it, once.
	id, err := newPrepareID()
	if err != nil {
		writePasskeyErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	a.table.put(&preparedApproval{
		ID:         id,
		Session:    body.SessionID,
		Principal:  principal,
		Pending:    rec.ID,
		Credential: res.Credential,
		Entry:      res.Entry,
		Hash:       res.Hash,
	})
	writeJSON(w, toolGrantAnswer{
		PrepareID:    id,
		EntryHash:    res.Hash,
		Challenge:    b64encode(entrySignChallenge(res.Hash)),
		CredentialID: res.Credential,
	})
}

func (a *toolGrantAPI) decide(w http.ResponseWriter, r *http.Request) {
	var body toolGrantDecideBody
	if e := decodeDecideBody(r, &body); e != nil {
		writePasskeyErr(w, e.stat, e.code)
		return
	}
	if body.SessionID == "" || body.Nonce == "" || body.Sig == "" || body.PrepareID == "" || body.ProposalID == "" {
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
	if err := a.svc.VerifyPoP(body.SessionID, body.Nonce, decidePoPMethod, ToolGrantDecidePath, popSig); err != nil {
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
	if p.Session != body.SessionID || p.Principal != principal || p.Pending != body.ProposalID {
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
	// G5-30: the approver's assertion is the entry's signature; an entry
	// committed without it never folds.
	ps, err := PasskeySignature(p.Credential, cdj, ad, sig)
	if err != nil {
		writePasskeyErr(w, http.StatusUnauthorized, "assertion_refused")
		return
	}
	// Spend the proposal only after the signature is accepted, and before the
	// grant is committed, so two windows or a replay cannot both approve it.
	if a.proposals == nil || !a.proposals.Use(p.Pending) {
		writePasskeyErr(w, http.StatusNotFound, "proposal_used")
		return
	}
	signed := p.Entry
	signed.Signatures = append(append([]entry.Signature(nil), p.Entry.Signatures...), ps)
	hash, _, err := a.committer.Commit(signed)
	if err != nil {
		if errors.Is(err, ErrPrepareConflict) {
			writePasskeyErr(w, http.StatusConflict, "refused")
			return
		}
		writePasskeyErr(w, http.StatusUnauthorized, "assertion_refused")
		return
	}
	// S7: a chat proposal's waiting turn is told once the signed grant is committed.
	if n, ok := a.proposals.(interface{ Approved(id, approver string) }); ok {
		n.Approved(p.Pending, p.Principal)
	}
	writeJSON(w, decideAnswer{EntryHash: hash})
}

// toolGrantOption applies the option rules of plan 6.3 and returns the option,
// the call cap and the minutes (time option only).
func (a *toolGrantAPI) toolGrantOption(rec ToolGrantProposalRecord, option string, minutes int) (string, int, int, error) {
	switch option {
	case toolpolicy.OptionDeny:
		return toolpolicy.OptionDeny, 0, 0, nil
	case toolpolicy.OptionOnce:
		return toolpolicy.OptionOnce, 1, 0, nil
	case toolpolicy.OptionTime:
		if minutes < 1 || minutes > ToolGrantMaxMinutes {
			return "", 0, 0, ErrToolGrantMinutes
		}
		return toolpolicy.OptionTime, toolpolicy.DefaultCallCap, minutes, nil
	case toolpolicy.OptionAlways, toolpolicy.OptionModified:
		if !a.standing {
			return "", 0, 0, ErrToolGrantStanding
		}
		return option, toolpolicy.DefaultCallCap, 0, nil
	default:
		return "", 0, 0, ErrToolGrantOption
	}
}

// toolGrantScope builds the canonical scope JSON of a tool grant.
func toolGrantScope(rec ToolGrantProposalRecord, option string, calls int) (json.RawMessage, error) {
	// G5-30: the scope is a grant.Scope the fold and the reduce verifier
	// read. ExpiresAtMs is a placeholder the node's builder replaces with the
	// expiry it computes from its own clock; this route reads no clock.
	sc := grant.Scope{
		ExpiresAtMs: 1,
		MaxCalls:    int64(calls),
		ToolCall: &grant.ToolScope{
			Tool:   rec.Tool,
			Argv:   append([]string{}, rec.Argv...),
			Agent:  rec.Agent,
			Root:   rec.Root,
			Option: option,
		},
	}
	out, err := sc.Canonical()
	if err != nil {
		return nil, err
	}
	return json.RawMessage(out), nil
}

// toolGrantAgentInRoom is the fold's own rule for whether an agent is in the
// room's channel agents. It is a variable only so a test can drive the route
// over a hand-built state; production never replaces it.
var toolGrantAgentInRoom = fold.AgentInChannel

// writeToolGrantErr maps a tool-grant refusal to a status and code.
func writeToolGrantErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrToolGrantProposalUnknown), errors.Is(err, ErrToolGrantProposalUsed):
		writePasskeyErr(w, http.StatusNotFound, "proposal_not_found")
	case errors.Is(err, ErrToolGrantMinutes), errors.Is(err, ErrToolGrantOption):
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
	case errors.Is(err, ErrToolGrantStanding), errors.Is(err, ErrToolGrantAgent):
		writePasskeyErr(w, http.StatusForbidden, "refused")
	case errors.Is(err, ErrToolGrantNeedsActivation):
		writePasskeyErr(w, http.StatusConflict, "needs_passkey_activation")
	case errors.Is(err, ErrToolGrantNoCredential):
		writePasskeyErr(w, http.StatusConflict, "no_approving_passkey")
	case errors.Is(err, ErrToolGrantNoPersonalDevice):
		writePasskeyErr(w, http.StatusConflict, "no_personal_device")
	default:
		writePasskeyErr(w, http.StatusConflict, "refused")
	}
}
