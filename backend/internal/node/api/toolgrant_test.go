package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"skeinworks/shim/internal/node/grant"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/toolpolicy"
	"skeinworks/shim/internal/node/wauthn"
)

type tgProposal struct {
	rec  ToolGrantProposalRecord
	used bool
}

type tgProposals struct {
	byID map[string]*tgProposal
}

func (p *tgProposals) Proposal(id string) (ToolGrantProposalRecord, bool) {
	t, ok := p.byID[id]
	if !ok || t.used {
		return ToolGrantProposalRecord{}, false
	}
	return t.rec, true
}

func (p *tgProposals) Use(id string) bool {
	t, ok := p.byID[id]
	if !ok || t.used {
		return false
	}
	t.used = true
	return true
}

type tgBuilder struct {
	last ToolGrantEntryRequest
	err  error
}

func (b *tgBuilder) BuildToolGrantEntry(req ToolGrantEntryRequest) (ToolGrantPrepared, error) {
	b.last = req
	if b.err != nil {
		return ToolGrantPrepared{}, b.err
	}
	return ToolGrantPrepared{Entry: entry.Entry{}, Hash: "hash-" + req.Proposal.ID, Credential: "cred-1"}, nil
}

type tgVerifier struct {
	err error
}

func (v *tgVerifier) VerifyDecision(string, string, []byte, DecideAssertionInput) error {
	return v.err
}

type tgCommitter struct {
	hash string
	err  error
}

func (c *tgCommitter) Commit(entry.Entry) (string, uint64, error) {
	if c.err != nil {
		return "", 0, c.err
	}
	return c.hash, 1, nil
}

type tgService struct {
	principal string
	state     *fold.State
}

func (s *tgService) PendingState() *fold.State { return s.state }
func (s *tgService) PendingNotices(string) []PendingNotice {
	return []PendingNotice{}
}
func (s *tgService) PendingPrincipal(string) (string, bool) {
	if s.principal == "" {
		return "", false
	}
	return s.principal, true
}
func (s *tgService) SessionTier(string) (string, bool) { return "admin", true }
func (s *tgService) VerifyPoP(string, string, string, string, []byte) error {
	return nil
}

func tgTestAPI(t *testing.T, standing bool) (*toolGrantAPI, *tgProposals, *tgBuilder, *tgVerifier, *tgCommitter) {
	t.Helper()
	proposals := &tgProposals{byID: map[string]*tgProposal{
		"prop-1": {rec: ToolGrantProposalRecord{
			ID: "prop-1", Tool: "git", Agent: "ws:agent-1", Root: "/repo",
			Argv: []string{"status"}, Room: "room-1",
		}},
	}}
	builder := &tgBuilder{}
	verifier := &tgVerifier{}
	committer := &tgCommitter{hash: "entry-hash-1"}
	svc := &tgService{principal: "owner-1", state: fold.NewState()}
	toolGrantAgentInRoom = func(*fold.State, string, string) bool { return true }
	a := &toolGrantAPI{
		svc:       svc,
		proposals: proposals,
		builder:   builder,
		verifier:  verifier,
		committer: committer,
		standing:  standing,
		table:     newPreparedTable(defaultPreparedPerSession),
	}
	return a, proposals, builder, verifier, committer
}

func tgDo(t *testing.T, a *toolGrantAPI, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	return w
}

func tgPrepare(t *testing.T, a *toolGrantAPI, option string, minutes int) toolGrantAnswer {
	t.Helper()
	w := tgDo(t, a, ToolGrantPreparePath, toolGrantPrepareBody{
		SessionID: "s1", Nonce: "n1", Sig: b64encode([]byte("sig")),
		ProposalID: "prop-1", Option: option, Minutes: minutes,
	})
	if w.Code != http.StatusOK {
		t.Fatalf("prepare: got %d, want 200", w.Code)
	}
	var ans toolGrantAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &ans); err != nil {
		t.Fatal(err)
	}
	return ans
}

func tgDecideBody(prepareID, proposalID, credID string, uv bool) toolGrantDecideBody {
	ad := make([]byte, 37)
	if uv {
		ad[32] = wauthn.FlagUserVerified
	}
	return toolGrantDecideBody{
		SessionID: "s1", Nonce: "n1", Sig: b64encode([]byte("sig")),
		PrepareID: prepareID, ProposalID: proposalID,
		Assertion: decideAssertionBody{
			CredentialID:      credID,
			AuthenticatorData: b64encode(ad),
			ClientDataJSON:    b64encode([]byte("{}")),
			Signature:         b64encode([]byte("sig")),
		},
	}
}

func TestG5ToolGrant_OnceBuildsEntry(t *testing.T) {
	a, proposals, builder, _, _ := tgTestAPI(t, false)
	ans := tgPrepare(t, a, toolpolicy.OptionOnce, 0)
	if ans.PrepareID == "" || ans.EntryHash == "" || ans.Challenge == "" {
		t.Fatalf("prepare answer incomplete: %+v", ans)
	}
	if ans.CredentialID != "cred-1" {
		t.Fatalf("credential id: got %q, want cred-1", ans.CredentialID)
	}
	if builder.last.Option != toolpolicy.OptionOnce {
		t.Fatalf("option: got %q, want once", builder.last.Option)
	}
	if builder.last.Calls != 1 {
		t.Fatalf("once must cap calls at 1, got %d", builder.last.Calls)
	}
	var scope grant.Scope
	if err := json.Unmarshal(builder.last.Scope, &scope); err != nil || scope.ToolCall == nil {
		t.Fatalf("scope %s: %v", builder.last.Scope, err)
	}
	if scope.ToolCall.Agent != "ws:agent-1" {
		t.Fatalf("scope must name exactly one agent member, got %v", scope.ToolCall.Agent)
	}
	if scope.ToolCall.Option != toolpolicy.OptionOnce || scope.MaxCalls != 1 {
		t.Fatalf("scope option/calls: %+v", scope)
	}
	// The scope is one the fold's reduce verifier reads.
	if err := grant.VerifyReduceBody(builder.last.Scope, builder.last.Scope); err != nil {
		t.Fatalf("scope refused by the reduce verifier: %v", err)
	}
	if proposals.byID["prop-1"].used {
		t.Fatal("prepare used the proposal before a signature was accepted")
	}
	w := tgDo(t, a, ToolGrantDecidePath, tgDecideBody(ans.PrepareID, "prop-1", "cred-1", true))
	if w.Code != http.StatusOK {
		t.Fatalf("decide: got %d, want 200", w.Code)
	}
	if !proposals.byID["prop-1"].used {
		t.Fatal("proposal not marked used after a valid signature")
	}
}

func TestG5ToolGrant_TimeFifteenMinutesOK(t *testing.T) {
	a, _, builder, _, _ := tgTestAPI(t, false)
	ans := tgPrepare(t, a, toolpolicy.OptionTime, 15)
	if ans.PrepareID == "" {
		t.Fatal("no prepare id")
	}
	if builder.last.Minutes != 15 {
		t.Fatalf("minutes: got %d, want 15", builder.last.Minutes)
	}
	if builder.last.Calls != toolpolicy.DefaultCallCap {
		t.Fatalf("calls: got %d, want %d", builder.last.Calls, toolpolicy.DefaultCallCap)
	}
}

func TestG5ToolGrant_TimeSixteenMinutesRefused(t *testing.T) {
	a, _, _, _, _ := tgTestAPI(t, false)
	w := tgDo(t, a, ToolGrantPreparePath, toolGrantPrepareBody{
		SessionID: "s1", Nonce: "n1", Sig: b64encode([]byte("sig")),
		ProposalID: "prop-1", Option: toolpolicy.OptionTime, Minutes: 16,
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("16 minutes: got %d, want 400", w.Code)
	}
}

func TestG5ToolGrant_TimeZeroMinutesRefused(t *testing.T) {
	a, _, _, _, _ := tgTestAPI(t, false)
	w := tgDo(t, a, ToolGrantPreparePath, toolGrantPrepareBody{
		SessionID: "s1", Nonce: "n1", Sig: b64encode([]byte("sig")),
		ProposalID: "prop-1", Option: toolpolicy.OptionTime, Minutes: 0,
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("0 minutes: got %d, want 400", w.Code)
	}
}

func TestG5ToolGrant_AlwaysRefusedWhileStandingDisabled(t *testing.T) {
	a, _, _, _, _ := tgTestAPI(t, false)
	w := tgDo(t, a, ToolGrantPreparePath, toolGrantPrepareBody{
		SessionID: "s1", Nonce: "n1", Sig: b64encode([]byte("sig")),
		ProposalID: "prop-1", Option: toolpolicy.OptionAlways,
	})
	if w.Code != http.StatusForbidden {
		t.Fatalf("always while disabled: got %d, want 403", w.Code)
	}
}

func TestG5ToolGrant_AlwaysAllowedWhenStandingEnabled(t *testing.T) {
	a, _, builder, _, _ := tgTestAPI(t, true)
	ans := tgPrepare(t, a, toolpolicy.OptionAlways, 0)
	if ans.PrepareID == "" {
		t.Fatal("no prepare id")
	}
	if builder.last.Calls != toolpolicy.DefaultCallCap {
		t.Fatalf("calls: got %d, want %d", builder.last.Calls, toolpolicy.DefaultCallCap)
	}
}

func TestG5ToolGrant_ModifiedRefusedWhileStandingDisabled(t *testing.T) {
	a, _, _, _, _ := tgTestAPI(t, false)
	w := tgDo(t, a, ToolGrantPreparePath, toolGrantPrepareBody{
		SessionID: "s1", Nonce: "n1", Sig: b64encode([]byte("sig")),
		ProposalID: "prop-1", Option: toolpolicy.OptionModified,
	})
	if w.Code != http.StatusForbidden {
		t.Fatalf("modified while disabled: got %d, want 403", w.Code)
	}
}

func TestG5ToolGrant_DenyDropsProposalWithoutEntry(t *testing.T) {
	a, proposals, builder, _, _ := tgTestAPI(t, false)
	w := tgDo(t, a, ToolGrantPreparePath, toolGrantPrepareBody{
		SessionID: "s1", Nonce: "n1", Sig: b64encode([]byte("sig")),
		ProposalID: "prop-1", Option: toolpolicy.OptionDeny,
	})
	if w.Code != http.StatusOK {
		t.Fatalf("deny: got %d, want 200", w.Code)
	}
	if builder.last.Option != "" {
		t.Fatal("deny must not build an entry")
	}
	if !proposals.byID["prop-1"].used {
		t.Fatal("deny must drop the proposal")
	}
}

func TestG5ToolGrant_UnknownProposalRefused(t *testing.T) {
	a, _, _, _, _ := tgTestAPI(t, false)
	w := tgDo(t, a, ToolGrantPreparePath, toolGrantPrepareBody{
		SessionID: "s1", Nonce: "n1", Sig: b64encode([]byte("sig")),
		ProposalID: "nope", Option: toolpolicy.OptionOnce,
	})
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown proposal: got %d, want 404", w.Code)
	}
}

func TestG5ToolGrant_UsedProposalRefused(t *testing.T) {
	a, _, _, _, _ := tgTestAPI(t, false)
	ans := tgPrepare(t, a, toolpolicy.OptionOnce, 0)
	// A second prepare is still allowed: cancelling the passkey must not spend the proposal.
	w := tgDo(t, a, ToolGrantPreparePath, toolGrantPrepareBody{
		SessionID: "s1", Nonce: "n1", Sig: b64encode([]byte("sig")),
		ProposalID: "prop-1", Option: toolpolicy.OptionOnce,
	})
	if w.Code != http.StatusOK {
		t.Fatalf("second prepare before a signature: got %d, want 200", w.Code)
	}
	w = tgDo(t, a, ToolGrantDecidePath, tgDecideBody(ans.PrepareID, "prop-1", "cred-1", true))
	if w.Code != http.StatusOK {
		t.Fatalf("decide: got %d, want 200", w.Code)
	}
	w = tgDo(t, a, ToolGrantPreparePath, toolGrantPrepareBody{
		SessionID: "s1", Nonce: "n1", Sig: b64encode([]byte("sig")),
		ProposalID: "prop-1", Option: toolpolicy.OptionOnce,
	})
	if w.Code != http.StatusNotFound {
		t.Fatalf("used proposal: got %d, want 404", w.Code)
	}
}

func TestG5ToolGrant_TwoPreparesOnlyOneDecide(t *testing.T) {
	a, proposals, _, _, _ := tgTestAPI(t, false)
	first := tgPrepare(t, a, toolpolicy.OptionOnce, 0)
	second := tgPrepare(t, a, toolpolicy.OptionOnce, 0)
	if first.PrepareID == "" || second.PrepareID == "" || first.PrepareID == second.PrepareID {
		t.Fatalf("expected two prepares, got %q and %q", first.PrepareID, second.PrepareID)
	}
	w := tgDo(t, a, ToolGrantDecidePath, tgDecideBody(first.PrepareID, "prop-1", "cred-1", true))
	if w.Code != http.StatusOK {
		t.Fatalf("first decide: got %d, want 200", w.Code)
	}
	w = tgDo(t, a, ToolGrantDecidePath, tgDecideBody(second.PrepareID, "prop-1", "cred-1", true))
	if w.Code != http.StatusNotFound {
		t.Fatalf("second decide: got %d, want 404", w.Code)
	}
	if !proposals.byID["prop-1"].used {
		t.Fatal("proposal should be used after the first accepted signature")
	}
}

func TestG5ToolGrant_BadSignatureLeavesProposal(t *testing.T) {
	a, proposals, _, _, _ := tgTestAPI(t, false)
	ans := tgPrepare(t, a, toolpolicy.OptionOnce, 0)
	w := tgDo(t, a, ToolGrantDecidePath, tgDecideBody(ans.PrepareID, "prop-1", "cred-1", false))
	if w.Code == http.StatusOK {
		t.Fatal("a signature without user verification was accepted")
	}
	if proposals.byID["prop-1"].used {
		t.Fatal("a refused signature used up the proposal")
	}
	again := tgPrepare(t, a, toolpolicy.OptionOnce, 0)
	if again.PrepareID == "" {
		t.Fatal("proposal could not be prepared again after a refused signature")
	}
}

func TestG5ToolGrant_AgentNotInRoomRefused(t *testing.T) {
	a, _, _, _, _ := tgTestAPI(t, false)
	toolGrantAgentInRoom = func(*fold.State, string, string) bool { return false }
	defer func() { toolGrantAgentInRoom = fold.AgentInChannel }()
	w := tgDo(t, a, ToolGrantPreparePath, toolGrantPrepareBody{
		SessionID: "s1", Nonce: "n1", Sig: b64encode([]byte("sig")),
		ProposalID: "prop-1", Option: toolpolicy.OptionOnce,
	})
	if w.Code != http.StatusForbidden {
		t.Fatalf("agent not in room: got %d, want 403", w.Code)
	}
}

func TestG5ToolGrant_UnknownOptionRefused(t *testing.T) {
	a, _, _, _, _ := tgTestAPI(t, false)
	w := tgDo(t, a, ToolGrantPreparePath, toolGrantPrepareBody{
		SessionID: "s1", Nonce: "n1", Sig: b64encode([]byte("sig")),
		ProposalID: "prop-1", Option: "later",
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("unknown option: got %d, want 400", w.Code)
	}
}

func TestG5ToolGrant_DecideCommitsEntry(t *testing.T) {
	a, _, _, _, committer := tgTestAPI(t, false)
	ans := tgPrepare(t, a, toolpolicy.OptionOnce, 0)
	w := tgDo(t, a, ToolGrantDecidePath, tgDecideBody(ans.PrepareID, "prop-1", "cred-1", true))
	if w.Code != http.StatusOK {
		t.Fatalf("decide: got %d, want 200", w.Code)
	}
	var out decideAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.EntryHash != committer.hash {
		t.Fatalf("entry hash: got %q, want %q", out.EntryHash, committer.hash)
	}
}

func TestG5ToolGrant_BadAssertionRefused(t *testing.T) {
	a, _, _, verifier, _ := tgTestAPI(t, false)
	verifier.err = ErrToolGrantAssertion
	ans := tgPrepare(t, a, toolpolicy.OptionOnce, 0)
	w := tgDo(t, a, ToolGrantDecidePath, tgDecideBody(ans.PrepareID, "prop-1", "cred-1", true))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("bad assertion: got %d, want 401", w.Code)
	}
}

func TestG5ToolGrant_MissingUserVerificationRefused(t *testing.T) {
	a, _, _, _, _ := tgTestAPI(t, false)
	ans := tgPrepare(t, a, toolpolicy.OptionOnce, 0)
	w := tgDo(t, a, ToolGrantDecidePath, tgDecideBody(ans.PrepareID, "prop-1", "cred-1", false))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("missing UV: got %d, want 401", w.Code)
	}
}

func TestG5ToolGrant_WrongCredentialRefused(t *testing.T) {
	a, _, _, _, _ := tgTestAPI(t, false)
	ans := tgPrepare(t, a, toolpolicy.OptionOnce, 0)
	w := tgDo(t, a, ToolGrantDecidePath, tgDecideBody(ans.PrepareID, "prop-1", "cred-2", true))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong credential: got %d, want 401", w.Code)
	}
}

func TestG5ToolGrant_StalePrepareRefused(t *testing.T) {
	a, _, _, _, _ := tgTestAPI(t, false)
	ans := tgPrepare(t, a, toolpolicy.OptionOnce, 0)
	body := tgDecideBody(ans.PrepareID, "prop-1", "cred-1", true)
	body.SessionID = "s2"
	w := tgDo(t, a, ToolGrantDecidePath, body)
	if w.Code != http.StatusForbidden {
		t.Fatalf("stale prepare: got %d, want 403", w.Code)
	}
}

func TestG5ToolGrant_PrepareSingleUse(t *testing.T) {
	a, _, _, _, _ := tgTestAPI(t, false)
	ans := tgPrepare(t, a, toolpolicy.OptionOnce, 0)
	w := tgDo(t, a, ToolGrantDecidePath, tgDecideBody(ans.PrepareID, "prop-1", "cred-1", true))
	if w.Code != http.StatusOK {
		t.Fatalf("first decide: got %d, want 200", w.Code)
	}
	w = tgDo(t, a, ToolGrantDecidePath, tgDecideBody(ans.PrepareID, "prop-1", "cred-1", true))
	if w.Code != http.StatusNotFound {
		t.Fatalf("second decide: got %d, want 404", w.Code)
	}
}

// G5-25: a person's own call has no agent and no room, so the room rule does
// not apply to it; an agent member's call is still held to its room.
func TestG525ToolGrant_PersonCallNeedsNoRoom(t *testing.T) {
	a, props, _, _, _ := tgTestAPI(t, false)
	props.byID["prop-1"].rec.Agent = ""
	props.byID["prop-1"].rec.Room = ""
	toolGrantAgentInRoom = func(*fold.State, string, string) bool { return false }
	defer func() { toolGrantAgentInRoom = fold.AgentInChannel }()
	ans := tgPrepare(t, a, toolpolicy.OptionOnce, 0)
	if ans.PrepareID == "" {
		t.Fatal("a person's call was refused for want of a room")
	}
}
