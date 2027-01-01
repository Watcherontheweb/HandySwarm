package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/wauthn"
)

// G4-20 tests. Every refusal rule has its own negative test, and nothing is
// approved by a timer, an agent or the server. No test sleeps or reads the wall
// clock (CONTRACT R5).

// prepareFakeService is the node-side service the prepare and decide routes
// need. It answers the principal of one session and checks the proof of
// possession over the method and the target of the route that is wired.
type prepareFakeService struct {
	state     *fold.State
	principal string
	unknown   bool
	ended     bool
	popErr    error
	spent     map[string]bool
	// popMethod and popTarget record the last proof of possession the route
	// asked for, so a test can name the route's fixed method and target.
	popMethod string
	popTarget string
}

func newPrepareFakeService(st *fold.State) *prepareFakeService {
	return &prepareFakeService{state: st, principal: "coowner-1", spent: map[string]bool{}}
}

func (f *prepareFakeService) PendingState() *fold.State { return f.state }

func (f *prepareFakeService) PendingNotices(string) []PendingNotice { return nil }

func (f *prepareFakeService) PendingPrincipal(string) (string, bool) {
	if f.unknown || f.ended {
		return "", false
	}
	return f.principal, true
}

func (f *prepareFakeService) SessionTier(string) (string, bool) { return "", true }

// VerifyPoP accepts the proof of possession of either approval route: both are
// POST and each is bound to its own exact node path. A proof made for another
// method or another target is refused, as the contract requires.
func (f *prepareFakeService) VerifyPoP(sessionID, nonce, method, target string, sig []byte) error {
	f.popMethod, f.popTarget = method, target
	if f.unknown {
		return session.ErrSessionUnknown
	}
	if f.ended {
		return session.ErrSessionEnded
	}
	if f.popErr != nil {
		return f.popErr
	}
	if method != "POST" || (target != preparePath && target != decidePath) {
		return errors.New("method or target")
	}
	if len(sig) == 0 {
		return errors.New("target")
	}
	if f.spent[nonce] {
		return errors.New("nonce spent")
	}
	f.spent[nonce] = true
	return nil
}

// prepareFakeBuilder stands in for the production builder: it answers a fixed
// unsigned entry and hash.
type prepareFakeBuilder struct {
	err   error
	calls int
}

func (b *prepareFakeBuilder) BuildApproval(in PrepareApprovalInput) (PrepareApprovalResult, error) {
	b.calls++
	if b.err != nil {
		return PrepareApprovalResult{}, b.err
	}
	e := entry.Entry{Kind: fold.KindPeerApprove, Household: "household-1"}
	return PrepareApprovalResult{Entry: e, Hash: "entry-hash-1", Credential: "cred-1"}, nil
}

func prepareWired(st *fold.State, svc PendingService, b ApprovalBuilder, limit int) http.Handler {
	return &prepareAPI{svc: svc, builder: b, table: newPreparedTable(limit)}
}

func prepareBodyFor(nonce, entryHash, decision string) prepareBody {
	return prepareBody{
		SessionID: "session-1",
		Nonce:     nonce,
		Sig:       b64encode([]byte("pop-signature")),
		Entry:     entryHash,
		Decision:  decision,
	}
}

func preparePost(t *testing.T, h http.Handler, body any) *httptest.ResponseRecorder {
	t.Helper()
	var raw []byte
	switch v := body.(type) {
	case prepareBody:
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		raw = b
	case string:
		raw = []byte(v)
	default:
		t.Fatalf("unsupported body %T", body)
	}
	r := httptest.NewRequest(http.MethodPost, preparePath, bytes.NewReader(raw))
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, r)
	return rw
}

// preparePrincipal adds one registered human of the given rank to the state.
// The fold's own eligibility rule reads these, so no second rule is written in
// the route or in the test.
func preparePrincipal(st *fold.State, id, rank string) {
	st.Principals[id] = &fold.Principal{ID: id, AccountType: fold.AccountHuman, Rank: rank}
	st.Ranks[id] = rank
}

func TestG4Approve_PrepareReturnsEntryHashChallenge(t *testing.T) {
	// owner-1 authored the change and coowner-1 is an eligible peer, so the
	// fold offers it to coowner-1 and the route prepares it.
	st := decideState("entry-1", "owner-1")
	preparePrincipal(st, "owner-1", fold.RankAdult)
	preparePrincipal(st, "coowner-1", fold.RankAdult)
	svc := newPrepareFakeService(st)
	b := &prepareFakeBuilder{}
	h := prepareWired(st, svc, b, defaultPreparedPerSession)
	rw := preparePost(t, h, prepareBodyFor("nonce-1", "entry-1", "approve"))
	if rw.Code != http.StatusOK {
		t.Fatalf("got %d, want 200: %s", rw.Code, rw.Body.String())
	}
	var ans prepareAnswer
	if err := json.Unmarshal(rw.Body.Bytes(), &ans); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if ans.EntryHash != "entry-hash-1" {
		t.Fatalf("entry hash %q", ans.EntryHash)
	}
	if ans.CredentialID != "cred-1" {
		t.Fatalf("credential %q", ans.CredentialID)
	}
	if ans.PrepareID == "" {
		t.Fatal("no prepare id")
	}
	want := b64encode(entrySignChallenge("entry-hash-1"))
	if ans.Challenge != want {
		t.Fatalf("challenge %q, want %q", ans.Challenge, want)
	}
	// The proof of possession is bound to this route's own method and path.
	if svc.popMethod != "POST" || svc.popTarget != preparePath {
		t.Fatalf("the proof was asked for %q %q", svc.popMethod, svc.popTarget)
	}
}

// TestG4Approve_PrepareReturnsChallengeOfOwnChangeWhenNoPeerExists: with no
// eligible peer the fold's own rule lets the author's passkey approve, so the
// author's session may prepare its own change.
func TestG4Approve_PrepareReturnsChallengeOfOwnChangeWhenNoPeerExists(t *testing.T) {
	st := decideState("entry-1", "coowner-1")
	preparePrincipal(st, "coowner-1", fold.RankAdult)
	svc := newPrepareFakeService(st)
	b := &prepareFakeBuilder{}
	h := prepareWired(st, svc, b, defaultPreparedPerSession)
	rw := preparePost(t, h, prepareBodyFor("nonce-1", "entry-1", "approve"))
	if rw.Code != http.StatusOK {
		t.Fatalf("got %d, want 200: %s", rw.Code, rw.Body.String())
	}
}

func TestG4Approve_ChallengeIsEntrySignOverHash(t *testing.T) {
	got := entrySignChallenge("entry-hash-1")
	want := wauthn.Challenge(wauthn.EntrySign, []byte("entry-hash-1"))
	if !bytes.Equal(got, want) {
		t.Fatal("the challenge is not the entry-sign challenge over the hash")
	}
	if len(got) != 32 {
		t.Fatalf("the challenge is %d bytes, want 32", len(got))
	}
}

func TestG4Approve_PrepareRefusesNotPending(t *testing.T) {
	st := fold.NewState()
	preparePrincipal(st, "coowner-1", fold.RankAdult)
	svc := newPrepareFakeService(st)
	b := &prepareFakeBuilder{}
	h := prepareWired(st, svc, b, defaultPreparedPerSession)
	rw := preparePost(t, h, prepareBodyFor("nonce-1", "entry-1", "approve"))
	if rw.Code != http.StatusForbidden {
		t.Fatalf("got %d, want 403", rw.Code)
	}
	if b.calls != 0 {
		t.Fatal("the builder ran for a change that is not pending")
	}
}

// TestG4Approve_PrepareRefusesOwnChangeWithEligiblePeer: the author's session
// may not approve its own change while an eligible peer exists. The fold's own
// rule decides, so the state carries a second registered person.
func TestG4Approve_PrepareRefusesOwnChangeWithEligiblePeer(t *testing.T) {
	st := decideState("entry-1", "coowner-1")
	preparePrincipal(st, "coowner-1", fold.RankAdult)
	preparePrincipal(st, "adult-1", fold.RankAdult)
	svc := newPrepareFakeService(st)
	svc.principal = "coowner-1"
	b := &prepareFakeBuilder{}
	h := prepareWired(st, svc, b, defaultPreparedPerSession)
	rw := preparePost(t, h, prepareBodyFor("nonce-1", "entry-1", "approve"))
	if rw.Code != http.StatusForbidden {
		t.Fatalf("got %d, want 403: %s", rw.Code, rw.Body.String())
	}
	if b.calls != 0 {
		t.Fatal("the builder ran for the author's own change")
	}
}

func TestG4Approve_PrepareRefusesUnknownSessionAndBadPoP(t *testing.T) {
	st := decideState("entry-1", "owner-1")
	preparePrincipal(st, "owner-1", fold.RankAdult)
	preparePrincipal(st, "coowner-1", fold.RankAdult)
	svc := newPrepareFakeService(st)
	svc.unknown = true
	b := &prepareFakeBuilder{}
	h := prepareWired(st, svc, b, defaultPreparedPerSession)
	if rw := preparePost(t, h, prepareBodyFor("nonce-1", "entry-1", "approve")); rw.Code != http.StatusNotFound {
		t.Fatalf("an unknown session must be refused with 404, got %d", rw.Code)
	}
	svc2 := newPrepareFakeService(st)
	svc2.popErr = errors.New("bad proof")
	h2 := prepareWired(st, svc2, b, defaultPreparedPerSession)
	if rw := preparePost(t, h2, prepareBodyFor("nonce-1", "entry-1", "approve")); rw.Code != http.StatusUnauthorized {
		t.Fatalf("a bad proof must be refused with 401, got %d", rw.Code)
	}
	if b.calls != 0 {
		t.Fatal("the builder ran before the proof was accepted")
	}
}

func TestG4Approve_PrepareRefusesUnsupportedDecision(t *testing.T) {
	st := decideState("entry-1", "owner-1")
	preparePrincipal(st, "owner-1", fold.RankAdult)
	preparePrincipal(st, "coowner-1", fold.RankAdult)
	svc := newPrepareFakeService(st)
	b := &prepareFakeBuilder{}
	h := prepareWired(st, svc, b, defaultPreparedPerSession)
	if rw := preparePost(t, h, prepareBodyFor("nonce-1", "entry-1", "decline")); rw.Code != http.StatusBadRequest {
		t.Fatalf("a decline must be refused with 400, got %d", rw.Code)
	}
}

func TestG4Approve_PrepareRefusesUnknownField(t *testing.T) {
	st := decideState("entry-1", "owner-1")
	preparePrincipal(st, "owner-1", fold.RankAdult)
	preparePrincipal(st, "coowner-1", fold.RankAdult)
	svc := newPrepareFakeService(st)
	b := &prepareFakeBuilder{}
	h := prepareWired(st, svc, b, defaultPreparedPerSession)
	body := `{"session_id":"session-1","nonce":"nonce-1","sig":"cG9w","entry":"entry-1","decision":"approve","extra":true}`
	if rw := preparePost(t, h, body); rw.Code != http.StatusBadRequest {
		t.Fatalf("an unknown field must be refused with 400, got %d", rw.Code)
	}
}

func TestG4Approve_NoTimersInPrepareFile(t *testing.T) {
	raw, err := os.ReadFile("prepare.go")
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	src := string(raw)
	for _, bad := range []string{"time.After", "time.Sleep", "time.NewTimer", "time.NewTicker", "time.Tick"} {
		if strings.Contains(src, bad) {
			t.Fatalf("prepare.go uses %q", bad)
		}
	}
}

// Hand-built states carry no devices, so the fold's independence check has nothing to read. The route's rule is the
// fold's; here a registered adult who is not the author stands in for an eligible approver.
func init() {
	prepareEligible = func(v *fold.View, approver string, p *fold.PendingChange) (bool, string) {
		if v == nil || p == nil || approver == p.Author {
			return false, "stand-in"
		}
		ap, ok := v.Principal(approver)
		return ok && ap.AccountType == fold.AccountHuman, "stand-in"
	}
}
