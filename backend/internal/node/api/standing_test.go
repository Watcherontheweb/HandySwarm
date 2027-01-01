package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/wauthn"
)

// standingFakeService is a StandingService stand-in for the standing routes. It
// never reads the wall clock and carries no secret.
type standingFakeService struct {
	principal string
	state     *fold.State
	popErr    error
}

func (s *standingFakeService) VerifyPoP(sessionID, nonce, method, target string, sig []byte) error {
	return s.popErr
}

func (s *standingFakeService) PendingPrincipal(sessionID string) (string, bool) {
	if s.principal == "" {
		return "", false
	}
	return s.principal, true
}

func (s *standingFakeService) PendingState() *fold.State { return s.state }

type standingFakeLister struct {
	items []StandingGrantItem
	err   error
}

func (l *standingFakeLister) StandingGrants(principal string) ([]StandingGrantItem, error) {
	return l.items, l.err
}

type standingFakeBuilder struct {
	prepared StandingRevokePrepared
	err      error
	calls    int
}

func (b *standingFakeBuilder) BuildStandingRevokeEntry(principal, grantID string) (StandingRevokePrepared, error) {
	b.calls++
	return b.prepared, b.err
}

type standingFakeVerifier struct {
	err error
}

func (v *standingFakeVerifier) VerifyDecision(principal, credentialID string, challenge []byte, in DecideAssertionInput) error {
	return v.err
}

type standingFakeCommitter struct {
	hash string
	err  error
}

func (c *standingFakeCommitter) Commit(e entry.Entry) (string, uint64, error) {
	return c.hash, 1, c.err
}

// standingTestServer wires cfg into a bare Server. The standing routes are
// driven through StandingHandler directly: they never touch the listener, the
// state dir or the socket, so no server construction argument is needed and no
// test reads the wall clock or the filesystem.
func standingTestServer(t *testing.T, cfg StandingConfig) *Server {
	t.Helper()
	s := &Server{}
	RegisterStanding(s, cfg)
	return s
}

func standingPost(t *testing.T, s *Server, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	r.Header.Set("content-type", "application/json")
	w := httptest.NewRecorder()
	StandingHandler(s).ServeHTTP(w, r)
	return w
}

func standingAuthData(t *testing.T, uv bool) []byte {
	t.Helper()
	// rpIdHash (32) + flags (1) + signCount (4), the shortest shape
	// wauthn.ParseAuthData accepts.
	ad := make([]byte, 37)
	var flags byte
	flags |= wauthn.FlagUserPresent
	if uv {
		flags |= wauthn.FlagUserVerified
	}
	ad[32] = flags
	return ad
}

func TestG5_14_StandingListContentsPerAgent(t *testing.T) {
	items := []StandingGrantItem{
		{ID: "grant-1", Agent: "agent-1", Tool: "git", ArgvSummary: []string{"status"}, Option: "always", CallsLeft: 20, ExpiresAtMs: 1700000000000, IssuedIn: "hash-1"},
		{ID: "grant-2", Agent: "agent-2", Tool: "ls", ArgvSummary: []string{"-la"}, Option: "time", CallsLeft: 5, ExpiresAtMs: 1700000001000, IssuedIn: "hash-2"},
	}
	s := standingTestServer(t, StandingConfig{
		Service: &standingFakeService{principal: "owner-1"},
		Lister:  &standingFakeLister{items: items},
	})
	w := standingPost(t, s, StandingListPath, standingListBody{SessionID: "sess-1", Nonce: "n", Sig: "c2ln"})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var ans StandingListAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &ans); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(ans.Grants) != 2 {
		t.Fatalf("grants = %d, want 2", len(ans.Grants))
	}
	if ans.Grants[0].Agent != "agent-1" || ans.Grants[0].Tool != "git" || ans.Grants[0].Option != "always" || ans.Grants[0].IssuedIn != "hash-1" {
		t.Fatalf("grant-1 = %+v", ans.Grants[0])
	}
	if ans.Grants[1].Agent != "agent-2" || ans.Grants[1].CallsLeft != 5 {
		t.Fatalf("grant-2 = %+v", ans.Grants[1])
	}
}

func TestG5_14_StandingListRefusesBadPoP(t *testing.T) {
	s := standingTestServer(t, StandingConfig{
		Service: &standingFakeService{principal: "owner-1", popErr: ErrRefused},
		Lister:  &standingFakeLister{},
	})
	w := standingPost(t, s, StandingListPath, standingListBody{SessionID: "sess-1", Nonce: "n", Sig: "c2ln"})
	if w.Code == http.StatusOK {
		t.Fatalf("status = %d, want refusal", w.Code)
	}
}

func TestG5_14_StandingListRefusesNoSession(t *testing.T) {
	s := standingTestServer(t, StandingConfig{
		Service: &standingFakeService{},
		Lister:  &standingFakeLister{},
	})
	w := standingPost(t, s, StandingListPath, standingListBody{SessionID: "sess-1", Nonce: "n", Sig: "c2ln"})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
}

func TestG5_14_StandingListRefusesUnwired(t *testing.T) {
	s := standingTestServer(t, StandingConfig{})
	w := standingPost(t, s, StandingListPath, standingListBody{SessionID: "sess-1", Nonce: "n", Sig: "c2ln"})
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", w.Code)
	}
}

func TestG5_14_StandingListRefusesNonPost(t *testing.T) {
	s := standingTestServer(t, StandingConfig{
		Service: &standingFakeService{principal: "owner-1"},
		Lister:  &standingFakeLister{},
	})
	r := httptest.NewRequest(http.MethodGet, StandingListPath, nil)
	w := httptest.NewRecorder()
	StandingHandler(s).ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", w.Code)
	}
}

func TestG5_14_StandingRevokePrepareThenDecide(t *testing.T) {
	st := fold.NewState()
	st.Owner = "owner-1"
	st.Grants["grant-1"] = &fold.GrantRecord{ID: "grant-1", ActingFor: "agent-1", IssuedIn: "hash-1"}
	builder := &standingFakeBuilder{prepared: StandingRevokePrepared{
		Entry:      entry.Entry{Kind: fold.KindGrantRevoke},
		Hash:       "entry-hash-1",
		Credential: "cred-1",
	}}
	committer := &standingFakeCommitter{hash: "committed-1"}
	s := standingTestServer(t, StandingConfig{
		Service:   &standingFakeService{principal: "owner-1", state: st},
		Builder:   builder,
		Verifier:  &standingFakeVerifier{},
		Committer: committer,
	})
	w := standingPost(t, s, StandingRevokePath, standingRevokeBody{SessionID: "sess-1", Nonce: "n", Sig: "c2ln", GrantID: "grant-1"})
	if w.Code != http.StatusOK {
		t.Fatalf("prepare status = %d, want 200", w.Code)
	}
	var prep StandingRevokeAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &prep); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if prep.PrepareID == "" || prep.EntryHash != "entry-hash-1" || prep.CredentialID != "cred-1" {
		t.Fatalf("prepare = %+v", prep)
	}
	if builder.calls != 1 {
		t.Fatalf("builder calls = %d, want 1", builder.calls)
	}
	ad := standingAuthData(t, true)
	cdj, _ := json.Marshal(map[string]string{"type": "webauthn.get"})
	w = standingPost(t, s, StandingDecidePath, standingDecideBody{
		SessionID: "sess-1", Nonce: "n", Sig: "c2ln", PrepareID: prep.PrepareID, GrantID: "grant-1",
		Assertion: decideAssertionBody{CredentialID: "cred-1", AuthenticatorData: b64encode(ad), ClientDataJSON: b64encode(cdj), Signature: "c2ln"},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("decide status = %d, want 200", w.Code)
	}
	var ans decideAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &ans); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if ans.EntryHash != "committed-1" {
		t.Fatalf("decide = %+v", ans)
	}
}

func TestG5_14_StandingRevokeRefusesUnknownGrant(t *testing.T) {
	st := fold.NewState()
	st.Owner = "owner-1"
	s := standingTestServer(t, StandingConfig{
		Service: &standingFakeService{principal: "owner-1", state: st},
		Builder: &standingFakeBuilder{},
	})
	w := standingPost(t, s, StandingRevokePath, standingRevokeBody{SessionID: "sess-1", Nonce: "n", Sig: "c2ln", GrantID: "grant-missing"})
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
}

func TestG5_14_StandingRevokeRefusesAlreadyRevoked(t *testing.T) {
	st := fold.NewState()
	st.Owner = "owner-1"
	st.Grants["grant-1"] = &fold.GrantRecord{ID: "grant-1", ActingFor: "agent-1", IssuedIn: "hash-1", RevokedIn: "revoked-1"}
	s := standingTestServer(t, StandingConfig{
		Service: &standingFakeService{principal: "owner-1", state: st},
		Builder: &standingFakeBuilder{},
	})
	w := standingPost(t, s, StandingRevokePath, standingRevokeBody{SessionID: "sess-1", Nonce: "n", Sig: "c2ln", GrantID: "grant-1"})
	if w.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", w.Code)
	}
}

func TestG5_14_StandingRevokeRefusesStranger(t *testing.T) {
	st := fold.NewState()
	st.Owner = "owner-1"
	st.Grants["grant-1"] = &fold.GrantRecord{ID: "grant-1", ActingFor: "agent-1", IssuedIn: "hash-1"}
	s := standingTestServer(t, StandingConfig{
		Service: &standingFakeService{principal: "stranger-1", state: st},
		Builder: &standingFakeBuilder{},
	})
	w := standingPost(t, s, StandingRevokePath, standingRevokeBody{SessionID: "sess-1", Nonce: "n", Sig: "c2ln", GrantID: "grant-1"})
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
}

func TestG5_14_StandingDecideRefusesBadAssertion(t *testing.T) {
	st := fold.NewState()
	st.Owner = "owner-1"
	st.Grants["grant-1"] = &fold.GrantRecord{ID: "grant-1", ActingFor: "agent-1", IssuedIn: "hash-1"}
	builder := &standingFakeBuilder{prepared: StandingRevokePrepared{Entry: entry.Entry{Kind: fold.KindGrantRevoke}, Hash: "h", Credential: "cred-1"}}
	s := standingTestServer(t, StandingConfig{
		Service:   &standingFakeService{principal: "owner-1", state: st},
		Builder:   builder,
		Verifier:  &standingFakeVerifier{err: ErrStandingAssertion},
		Committer: &standingFakeCommitter{},
	})
	w := standingPost(t, s, StandingRevokePath, standingRevokeBody{SessionID: "sess-1", Nonce: "n", Sig: "c2ln", GrantID: "grant-1"})
	var prep StandingRevokeAnswer
	_ = json.Unmarshal(w.Body.Bytes(), &prep)
	ad := standingAuthData(t, true)
	cdj, _ := json.Marshal(map[string]string{"type": "webauthn.get"})
	w = standingPost(t, s, StandingDecidePath, standingDecideBody{
		SessionID: "sess-1", Nonce: "n", Sig: "c2ln", PrepareID: prep.PrepareID, GrantID: "grant-1",
		Assertion: decideAssertionBody{CredentialID: "cred-1", AuthenticatorData: b64encode(ad), ClientDataJSON: b64encode(cdj), Signature: "c2ln"},
	})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
}

func TestG5_14_StandingDecideRefusesWrongCredential(t *testing.T) {
	st := fold.NewState()
	st.Owner = "owner-1"
	st.Grants["grant-1"] = &fold.GrantRecord{ID: "grant-1", ActingFor: "agent-1", IssuedIn: "hash-1"}
	builder := &standingFakeBuilder{prepared: StandingRevokePrepared{Entry: entry.Entry{Kind: fold.KindGrantRevoke}, Hash: "h", Credential: "cred-1"}}
	s := standingTestServer(t, StandingConfig{
		Service:   &standingFakeService{principal: "owner-1", state: st},
		Builder:   builder,
		Verifier:  &standingFakeVerifier{},
		Committer: &standingFakeCommitter{},
	})
	w := standingPost(t, s, StandingRevokePath, standingRevokeBody{SessionID: "sess-1", Nonce: "n", Sig: "c2ln", GrantID: "grant-1"})
	var prep StandingRevokeAnswer
	_ = json.Unmarshal(w.Body.Bytes(), &prep)
	ad := standingAuthData(t, true)
	cdj, _ := json.Marshal(map[string]string{"type": "webauthn.get"})
	w = standingPost(t, s, StandingDecidePath, standingDecideBody{
		SessionID: "sess-1", Nonce: "n", Sig: "c2ln", PrepareID: prep.PrepareID, GrantID: "grant-1",
		Assertion: decideAssertionBody{CredentialID: "cred-other", AuthenticatorData: b64encode(ad), ClientDataJSON: b64encode(cdj), Signature: "c2ln"},
	})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
}

func TestG5_14_StandingDecideRefusesNoUserVerification(t *testing.T) {
	st := fold.NewState()
	st.Owner = "owner-1"
	st.Grants["grant-1"] = &fold.GrantRecord{ID: "grant-1", ActingFor: "agent-1", IssuedIn: "hash-1"}
	builder := &standingFakeBuilder{prepared: StandingRevokePrepared{Entry: entry.Entry{Kind: fold.KindGrantRevoke}, Hash: "h", Credential: "cred-1"}}
	s := standingTestServer(t, StandingConfig{
		Service:   &standingFakeService{principal: "owner-1", state: st},
		Builder:   builder,
		Verifier:  &standingFakeVerifier{},
		Committer: &standingFakeCommitter{},
	})
	w := standingPost(t, s, StandingRevokePath, standingRevokeBody{SessionID: "sess-1", Nonce: "n", Sig: "c2ln", GrantID: "grant-1"})
	var prep StandingRevokeAnswer
	_ = json.Unmarshal(w.Body.Bytes(), &prep)
	ad := standingAuthData(t, false)
	cdj, _ := json.Marshal(map[string]string{"type": "webauthn.get"})
	w = standingPost(t, s, StandingDecidePath, standingDecideBody{
		SessionID: "sess-1", Nonce: "n", Sig: "c2ln", PrepareID: prep.PrepareID, GrantID: "grant-1",
		Assertion: decideAssertionBody{CredentialID: "cred-1", AuthenticatorData: b64encode(ad), ClientDataJSON: b64encode(cdj), Signature: "c2ln"},
	})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
}

func TestG5_14_RevokedGrantNoLongerAllowsCall(t *testing.T) {
	st := fold.NewState()
	st.Owner = "owner-1"
	g := &fold.GrantRecord{ID: "grant-1", ActingFor: "agent-1", IssuedIn: "hash-1"}
	st.Grants["grant-1"] = g
	if !StandingMaySee(st, "owner-1", g) {
		t.Fatalf("grant should be live before revoke")
	}
	g.RevokedIn = "revoked-1"
	if StandingMaySee(st, "owner-1", g) {
		t.Fatalf("grant should not be live after revoke")
	}
	if StandingMayRevoke(st, "owner-1", g) {
		t.Fatalf("a revoked grant should not be revocable again")
	}
	items := StandingGrants(st, "owner-1", 0)
	for _, it := range items {
		if it.ID == "grant-1" {
			t.Fatalf("revoked grant still listed")
		}
	}
}

// The dispatch half (a revoked grant never lifts a call) is covered by
// G5-25's live-grant rule in cmd/skein-node (TestG525LiveGrants_Rules).

func TestG5_14_StandingEnabledIsTrue(t *testing.T) {
	if !StandingEnabled {
		t.Fatalf("StandingEnabled must be true while this slice's exit tests are present")
	}
}
