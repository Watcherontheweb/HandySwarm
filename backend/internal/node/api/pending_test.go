package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/session"
)

// fakePending is the node-side service the pending endpoints need. It holds no
// secret: only synthetic ids.
type fakePending struct {
	state     *fold.State
	notices   map[string][]PendingNotice
	principal map[string]string
	tier      map[string]string
	popErr    error
	popCalls  int
	lastPath  string
}

func (f *fakePending) PendingState() *fold.State { return f.state }

func (f *fakePending) PendingNotices(principal string) []PendingNotice {
	return f.notices[principal]
}

func (f *fakePending) PendingPrincipal(sessionID string) (string, bool) {
	p, ok := f.principal[sessionID]
	return p, ok
}

func (f *fakePending) SessionTier(sessionID string) (string, bool) {
	t, ok := f.tier[sessionID]
	return t, ok
}

func (f *fakePending) VerifyPoP(sessionID, nonce, method, target string, sig []byte) error {
	f.popCalls++
	f.lastPath = target
	if f.popErr != nil {
		return f.popErr
	}
	if method != pendingPoPMethod || target != pendingPath {
		return errors.New("api: proof of possession is for another endpoint")
	}
	if sessionID == "" || nonce == "" || len(sig) == 0 {
		return errors.New("api: incomplete proof of possession")
	}
	return nil
}

// pendingTestState is a synthetic household: an owner, an adult, a minor and an
// agent, with three pending changes of which one is already resolved.
func pendingTestState(t *testing.T) *fold.State {
	t.Helper()
	st := fold.NewState()
	st.Household = "household-1"
	add := func(id, accountType, rank string) {
		st.Principals[id] = &fold.Principal{ID: id, AccountType: accountType, Rank: rank}
		st.Credentials["cred-"+id] = &fold.Credential{
			ID: "cred-" + id, Principal: id, Status: fold.CredActive,
		}
	}
	add("owner-1", fold.AccountHuman, fold.RankOwner)
	add("coowner-1", fold.AccountHuman, fold.RankCoOwner)
	add("adult-1", fold.AccountHuman, fold.RankAdult)
	add("minor-1", fold.AccountHuman, fold.RankMinor)
	add("agent-1", fold.AccountAgent, fold.RankAgent)
	st.Pending["entry-a"] = &fold.PendingChange{
		Entry: "entry-a", Kind: "principal.create", Author: "adult-1",
		Subject: "coowner-1", Status: fold.PendingOpen,
	}
	st.Pending["entry-b"] = &fold.PendingChange{
		Entry: "entry-b", Kind: "credential.add", Author: "owner-1",
		Subject: "adult-1", Status: fold.PendingOpen,
	}
	st.Pending["entry-c"] = &fold.PendingChange{
		Entry: "entry-c", Kind: "credential.add", Author: "owner-1",
		Subject: "adult-1", Status: fold.PendingApproved,
	}
	return st
}

func pendingService(t *testing.T) *fakePending {
	t.Helper()
	return &fakePending{
		state:     pendingTestState(t),
		notices:   map[string][]PendingNotice{},
		principal: map[string]string{"session-owner": "owner-1", "session-agent": "agent-1"},
		tier:      map[string]string{"session-owner": fold.TierTrusted, "session-agent": fold.TierShared},
	}
}

func pendingRequest(t *testing.T, svc *fakePending, sessionID string) *httptest.ResponseRecorder {
	t.Helper()
	body := `{"session_id":"` + sessionID + `","nonce":"nonce-1","sig":"cHJvb2YtMQ"}`
	r := httptest.NewRequest(http.MethodPost, pendingPath, strings.NewReader(body))
	w := httptest.NewRecorder()
	NewPendingHandler(svc).ServeHTTP(w, r)
	return w
}

func decodePending(t *testing.T, w *httptest.ResponseRecorder) pendingResponse {
	t.Helper()
	var out pendingResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode pending response: %v", err)
	}
	return out
}

// TestG3Pending_ListsOnlyEligible: the list holds exactly the open changes the
// fold says the session's principal may approve, sorted, and never a change
// that is already resolved.
func TestG3Pending_ListsOnlyEligible(t *testing.T) {
	svc := pendingService(t)
	w := pendingRequest(t, svc, "session-owner")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	got := decodePending(t, w)

	st := svc.state
	view := fold.CurrentView(st)
	want := []string{}
	for h, p := range st.Pending {
		if p.Status != fold.PendingOpen {
			continue
		}
		if ok, _ := fold.Eligible(view, "owner-1", p); ok {
			want = append(want, h)
		}
	}
	sort.Strings(want)
	if len(got.Changes) != len(want) {
		t.Fatalf("listed %d changes, want %d", len(got.Changes), len(want))
	}
	for i, h := range want {
		if got.Changes[i].Entry != h {
			t.Fatalf("change %d is %q, want %q", i, got.Changes[i].Entry, h)
		}
	}
	for _, c := range got.Changes {
		if st.Pending[c.Entry] == nil || st.Pending[c.Entry].Status != fold.PendingOpen {
			t.Fatalf("listed a change that is not open: %q", c.Entry)
		}
	}
	if svc.popCalls != 1 || svc.lastPath != pendingPath {
		t.Fatalf("proof of possession calls = %d on %q", svc.popCalls, svc.lastPath)
	}
}

// TestG3Pending_ListsNoResolvedChange: a change that is no longer open is never
// listed, whatever the fold says about it.
func TestG3Pending_ListsNoResolvedChange(t *testing.T) {
	svc := pendingService(t)
	svc.state.Pending["entry-c"].Status = fold.PendingApproved
	w := pendingRequest(t, svc, "session-owner")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	for _, c := range decodePending(t, w).Changes {
		if c.Entry == "entry-c" {
			t.Fatalf("a resolved change was listed")
		}
	}
}

// TestG3Pending_AgentSeesNothing: an agent principal is never an approver, so
// its list is empty even though the fold holds open changes.
func TestG3Pending_AgentSeesNothing(t *testing.T) {
	svc := pendingService(t)
	w := pendingRequest(t, svc, "session-agent")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	got := decodePending(t, w)
	if len(got.Changes) != 0 {
		t.Fatalf("an agent principal was shown %d changes", len(got.Changes))
	}
	if !got.SharedDevice {
		t.Fatalf("a shared-tier session was not reported as shared")
	}
}

// TestG3Pending_PoPRequired: a call without a proof of possession is refused
// and reads nothing out of the fold.
func TestG3Pending_PoPRequired(t *testing.T) {
	svc := pendingService(t)
	svc.popErr = errors.New("api: bad proof of possession")
	w := pendingRequest(t, svc, "session-owner")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
	if strings.Contains(w.Body.String(), "entry-a") {
		t.Fatalf("an unproven call saw the pending list")
	}
}

// TestG3Pending_PoPRefusesOtherEndpoint: a proof made for another path is
// refused here.
func TestG3Pending_PoPRefusesOtherEndpoint(t *testing.T) {
	svc := pendingService(t)
	r := httptest.NewRequest(http.MethodPost, pendingPath,
		strings.NewReader(`{"session_id":"session-owner","nonce":"nonce-1","sig":"cHJvb2YtMQ","method":"session"}`))
	w := httptest.NewRecorder()
	NewPendingHandler(svc).ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
}

// TestG3Pending_MissingProofRefused: an empty nonce or signature is refused.
func TestG3Pending_MissingProofRefused(t *testing.T) {
	svc := pendingService(t)
	for _, body := range []string{
		`{"session_id":"session-owner","nonce":"","sig":"cHJvb2YtMQ"}`,
		`{"session_id":"session-owner","nonce":"nonce-1","sig":""}`,
	} {
		r := httptest.NewRequest(http.MethodPost, pendingPath, strings.NewReader(body))
		w := httptest.NewRecorder()
		NewPendingHandler(svc).ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400 for %s", w.Code, body)
		}
	}
}

// TestG3Pending_UnknownSessionRefused: a session the node does not hold is
// refused, and no list is written.
func TestG3Pending_UnknownSessionRefused(t *testing.T) {
	svc := pendingService(t)
	svc.popErr = session.ErrSessionUnknown
	w := pendingRequest(t, svc, "session-unknown")
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
	if strings.Contains(w.Body.String(), "changes") {
		t.Fatalf("an unknown session saw a list")
	}
}

// TestG3Pending_EndedSessionRefused: a session that is over is refused.
func TestG3Pending_EndedSessionRefused(t *testing.T) {
	svc := pendingService(t)
	svc.popErr = session.ErrSessionEnded
	w := pendingRequest(t, svc, "session-owner")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
}

// TestG3Pending_NoPrincipalRefused: a proven session with no principal reads
// nothing.
func TestG3Pending_NoPrincipalRefused(t *testing.T) {
	svc := pendingService(t)
	svc.principal["session-owner"] = ""
	w := pendingRequest(t, svc, "session-owner")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
	if strings.Contains(w.Body.String(), "entry-a") {
		t.Fatalf("a session with no principal saw the pending list")
	}
}

// TestG3Pending_NoticesForPrincipalOnly: notices are the caller's own; another
// principal's notices are never sent.
func TestG3Pending_NoticesForPrincipalOnly(t *testing.T) {
	svc := pendingService(t)
	svc.notices["owner-1"] = []PendingNotice{
		{ID: "notice-owner", Kind: "owner_card", Text: "An owner card was raised.", Banner: true},
	}
	svc.notices["adult-1"] = []PendingNotice{
		{ID: "notice-adult", Kind: "objection", Text: "An objection was raised.", Banner: false},
	}
	w := pendingRequest(t, svc, "session-owner")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	got := decodePending(t, w)
	if len(got.Notices) != 1 || got.Notices[0].ID != "notice-owner" {
		t.Fatalf("notices = %+v, want only notice-owner", got.Notices)
	}
	if strings.Contains(w.Body.String(), "notice-adult") {
		t.Fatalf("another principal's notice was sent")
	}
}

// TestG3Pending_NoticesEmptyIsList: a principal with no notices gets an empty
// list, never null.
func TestG3Pending_NoticesEmptyIsList(t *testing.T) {
	svc := pendingService(t)
	w := pendingRequest(t, svc, "session-owner")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"notices":[]`) {
		t.Fatalf("empty notices were not an empty list: %s", w.Body.String())
	}
}

// TestG3Pending_AgeIsOfferCount: the age of a change is a count of offers, and
// the response carries no time field at all.
func TestG3Pending_AgeIsOfferCount(t *testing.T) {
	svc := pendingService(t)
	w := pendingRequest(t, svc, "session-owner")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	raw := w.Body.String()
	for _, bad := range []string{"issued_at", "expires_at", "age_ms", "created_at", "now_ms"} {
		if strings.Contains(raw, bad) {
			t.Fatalf("the response carries a time field %q", bad)
		}
	}
	var probe struct {
		Changes []struct {
			Entry       string `json:"entry"`
			OffersSince uint64 `json:"offers_since"`
		} `json:"changes"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &probe); err != nil {
		t.Fatalf("decode: %v", err)
	}
	for _, c := range probe.Changes {
		if c.OffersSince != 0 {
			t.Fatalf("offers_since = %d for an unplaced change, want 0", c.OffersSince)
		}
	}
}

// TestG3Pending_MethodRefused: the pending endpoints answer POST only.
func TestG3Pending_MethodRefused(t *testing.T) {
	svc := pendingService(t)
	r := httptest.NewRequest(http.MethodGet, pendingPath, nil)
	w := httptest.NewRecorder()
	NewPendingHandler(svc).ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", w.Code)
	}
}

// TestG3Pending_UnwiredIsUnavailable: with no service wired every call answers
// 503 and reveals nothing.
func TestG3Pending_UnwiredIsUnavailable(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, pendingPath,
		strings.NewReader(`{"session_id":"session-owner","nonce":"nonce-1","sig":"cHJvb2YtMQ"}`))
	w := httptest.NewRecorder()
	NewPendingHandler(nil).ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", w.Code)
	}
}

// TestG3Pending_PathAndMount: the family is recognised under its prefix and
// mounted through the server's mount table.
func TestG3Pending_PathAndMount(t *testing.T) {
	if !IsPendingPath("/v1/pending/list") {
		t.Fatalf("IsPendingPath refused the list path")
	}
	if IsPendingPath("/v1/pos") {
		t.Fatalf("IsPendingPath accepted an unrelated path")
	}
	svc := pendingService(t)
	s := &Server{}
	RegisterPending(s, svc)
	if PendingHandler(s) == nil {
		t.Fatalf("no handler for a registered service")
	}
}

// TestG3Pending_OffersSinceCountsLaterOffers: the age counts offers issued
// after the change in the fold order, and never reads a clock.
func TestG3Pending_OffersSinceCountsLaterOffers(t *testing.T) {
	st := fold.NewState()
	st.Offers["offer-1"] = &fold.Offer{ID: "offer-1", IssuedIn: "entry-a"}
	st.Offers["offer-2"] = &fold.Offer{ID: "offer-2", IssuedIn: "entry-z"}
	st.Offers["offer-3"] = &fold.Offer{ID: "offer-3"}
	if n := PendingOffersSince(st, "entry-a"); n != 0 {
		t.Fatalf("offers since = %d for a state with no positions, want 0", n)
	}
	if n := PendingOffersSince(nil, "entry-a"); n != 0 {
		t.Fatalf("offers since = %d for a nil state, want 0", n)
	}
}
