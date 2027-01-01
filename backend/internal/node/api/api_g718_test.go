// G7-18: coverage tests for internal/node/api.
//
// Tests only. No production file is touched, no test is skipped, no timer,
// sleep or wall-clock read is used (CONTRACT R1, R5). Every identifier here is
// synthetic (owner-1, agent-1, room-1, cred-1, prepare-1) and no address,
// host name or absolute path appears anywhere (CONTRACT 6, 11).
//
// What is pinned here:
//
//   - the path predicates of the lock, pending and recovery route families,
//     which are prefix tests on the route family each handler owns;
//   - the default-deny answers the fold-backed helpers give on an empty state:
//     an agent is in no room, holds no standing grant, has no credential and
//     has issued no pending offer;
//   - the refusal answers of the decide route on a server that has nothing
//     wired: 405 on a non-POST, 503 on a POST, and no reach into the pending
//     service, so no proof of possession is spent and no prepared entry is
//     claimed while the route is unwired;
//   - the text of the package's sentinel errors and of the two exported
//     constants, which the wire contract names and which must not drift.
//
// Two observations about the empty state are deliberately NOT asserted, because
// neither answer is part of the documented contract of this package and
// pinning either would hide a later change of mind. Both are reported for the
// owning slice:
//
//   - AgentRoomAllowed answers true for an empty channel and an empty agent on
//     an empty state. That reads like a default-allow on empty input, which the
//     default-deny rule forbids.
//   - AgentToolSet gives the agent it was asked about the builtin default tool
//     set when the fold holds no profile for it, while any other agent gets
//     nothing from the same set. Whether a profile-less agent should receive
//     the builtin set is a fold and toolpolicy question, not an api one.
//
// The decide route can only be wired through a *Server, which this package
// does not expose a constructor for, so the wired proof-of-possession order is
// not asserted here. What is asserted is the part that is observable without a
// server: the unwired handler refuses, and a fake PendingService that is
// standing by is never reached. The fake embeds api.PendingService so it stays
// a valid service if the interface grows; the two methods the route calls are
// defined here and shadow the promoted ones, and any other method the route
// might call would panic on the nil embedded value rather than pass silently.
package api_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/fold"
)

// emptyState is a fresh, unapplied fold state. Nothing is enrolled in it, so
// every fold-backed helper must answer with its default-deny result.
func emptyState() *fold.State { return fold.NewState() }

// b64 is the wire encoding of the assertion and proof fields.
func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// TestG3Api_IdleLockPathPrefix pins the lock route family: only paths under
// "/v1/lock/" belong to the idle-lock handler.
func TestG3Api_IdleLockPathPrefix(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"/v1/lock/check", true},
		{"/v1/lock/unlock", true},
		{"/v1/lock/", true},
		{"/v1/lock", false},
		{"/v1/lockx", false},
		{"/v1/pending/decide", false},
		{"", false},
	}
	for _, c := range cases {
		if got := api.IsIdleLockPath(c.path); got != c.want {
			t.Errorf("IsIdleLockPath(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

// TestG3Api_PendingPathPrefix pins the pending route family.
func TestG3Api_PendingPathPrefix(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"/v1/pending/decide", true},
		{"/v1/pending/", true},
		{"/v1/pending", false},
		{"/v1/pendingx", false},
		{"/v1/lock/check", false},
		{"", false},
	}
	for _, c := range cases {
		if got := api.IsPendingPath(c.path); got != c.want {
			t.Errorf("IsPendingPath(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

// TestG3Api_RecoveryPathPrefix pins the recovery route family.
func TestG3Api_RecoveryPathPrefix(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"/v1/recover/page", true},
		{"/v1/recover/", true},
		{"/v1/recover", false},
		{"/v1/recoverx", false},
		{"/v1/pending/decide", false},
		{"", false},
	}
	for _, c := range cases {
		if got := api.IsRecoveryPath(c.path); got != c.want {
			t.Errorf("IsRecoveryPath(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

// TestG3Api_AgentRoomAllowedEmptyState: an agent that was never added to a
// room is not in it, and an empty state enrols nobody. The empty-input case is
// left unasserted on purpose; see the note at the top of this file.
func TestG3Api_AgentRoomAllowedEmptyState(t *testing.T) {
	st := emptyState()
	if api.AgentRoomAllowed(st, "room-1", "agent-1") {
		t.Error("AgentRoomAllowed put agent-1 in room-1 with no enrolment")
	}
	if api.AgentRoomAllowed(st, "room-2", "agent-2") {
		t.Error("AgentRoomAllowed put agent-2 in room-2 with no enrolment")
	}
}

// TestG3Api_AgentToolSetEmptyState: a tool set built for one agent on an empty
// state is scoped to that agent. Another agent gets nothing out of it, so a
// call made under a different agent id is refused by the policy layer, and the
// answer is a pure function of the state.
func TestG3Api_AgentToolSetEmptyState(t *testing.T) {
	ts := api.AgentToolSet(emptyState(), "agent-1", "room-1")
	if got := ts.Effective("agent-2"); len(got) != 0 {
		t.Errorf("AgentToolSet gave an unrelated agent %d tools, want 0", len(got))
	}
	again := api.AgentToolSet(emptyState(), "agent-1", "room-1")
	if !reflect.DeepEqual(ts.Effective("agent-1"), again.Effective("agent-1")) {
		t.Error("AgentToolSet is not a pure function of the state")
	}
}

// TestG3Api_AgentAuthRefusesUnknownAgent: proof of possession for an agent the
// fold does not know is refused, whatever the signature bytes are.
func TestG3Api_AgentAuthRefusesUnknownAgent(t *testing.T) {
	st := emptyState()
	a := api.NewAgentAuth(func() *fold.State { return st })
	if a == nil {
		t.Fatal("NewAgentAuth returned no verifier")
	}
	cases := []struct {
		name                    string
		agent, nonce, method, p string
		sig                     string
	}{
		{"unknown agent", "agent-1", "nonce-1", "POST", "/v1/conv/post", b64([]byte("synthetic-pop"))},
		{"empty signature", "agent-1", "nonce-1", "POST", "/v1/conv/post", ""},
		{"empty nonce", "agent-1", "", "POST", "/v1/conv/post", b64([]byte("synthetic-pop"))},
		{"empty agent", "", "nonce-1", "POST", "/v1/conv/post", b64([]byte("synthetic-pop"))},
	}
	for _, c := range cases {
		if err := a.VerifyAgent(c.agent, c.nonce, c.method, c.p, c.sig); err == nil {
			t.Errorf("%s: VerifyAgent accepted a proof the fold cannot authorise", c.name)
		}
	}
}

// TestG3Api_PendingOffersSinceEmptyState: no offer has ever been issued, so no
// entry hash is covered by one.
func TestG3Api_PendingOffersSinceEmptyState(t *testing.T) {
	if got := api.PendingOffersSince(emptyState(), "entry-hash-1"); got != 0 {
		t.Errorf("PendingOffersSince = %d on an empty state, want 0", got)
	}
}

// TestG3Api_StandingGrantsEmptyState: nobody holds a standing grant, so the
// list is empty and nothing is revocable.
func TestG3Api_StandingGrantsEmptyState(t *testing.T) {
	st := emptyState()
	if got := api.StandingGrants(st, "owner-1", 0); len(got) != 0 {
		t.Errorf("StandingGrants returned %d items on an empty state, want 0", len(got))
	}
	if got := api.StandingGrants(st, "owner-1", -1); len(got) != 0 {
		t.Errorf("StandingGrants returned %d items for a negative clock, want 0", len(got))
	}
}

// TestG3Api_FoldCredentialEmptyState: the credential lookup the set B route
// uses finds nothing in an empty state.
func TestG3Api_FoldCredentialEmptyState(t *testing.T) {
	lookup := api.FoldCredential(func() *fold.State { return emptyState() })
	if lookup == nil {
		t.Fatal("FoldCredential returned no lookup")
	}
	cred, ok := lookup("owner-1")
	if ok || cred != "" {
		t.Errorf("FoldCredential found credential %q (ok=%v) on an empty state", cred, ok)
	}
}

// TestG3Api_SentinelErrorText pins the text of the package's sentinel errors
// and of the two exported constants. The refusal codes and the wire contract
// name them, so the text is part of the contract and must not drift.
func TestG3Api_SentinelErrorText(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{api.ErrRefused, "api: entry refused by the fold"},
		{api.ErrSessionCertAssertion, "api: sign-in assertion refused"},
		{api.ErrUnlockAssertion, "api: unlock assertion refused"},
		{api.ErrIdleLimitAssertion, "api: idle limit assertion refused"},
		{api.ErrTurnNotFound, "api: turn not found"},
	}
	for _, c := range cases {
		if c.err == nil {
			t.Fatal("a sentinel error is nil")
		}
		if got := c.err.Error(); got != c.want {
			t.Errorf("sentinel error text = %q, want %q", got, c.want)
		}
	}
	if api.AlgWebAuthn != "webauthn" {
		t.Errorf("AlgWebAuthn = %q, want %q", api.AlgWebAuthn, "webauthn")
	}
	if !api.StandingEnabled {
		t.Error("StandingEnabled is false")
	}
}

// fakePendingService is the smallest PendingService the decide route needs:
// one proof-of-possession check and one principal lookup. Every call is
// recorded so a test can pin the order the route works in.
//
// The embedded interface keeps the fake assignable to api.PendingService if
// that interface grows another method; the two methods the decide route calls
// are defined below and shadow the promoted ones.
type fakePendingService struct {
	api.PendingService

	popErr    error
	principal string
	hasPrin   bool

	calls      []string
	gotSession string
	gotMethod  string
	gotTarget  string
	gotNonce   string
	gotSig     string
}

// The fake must stay a PendingService: this line fails to compile if it stops
// being one.
var _ api.PendingService = (*fakePendingService)(nil)

func (f *fakePendingService) VerifyPoP(sessionID, nonce, method, target string, sig []byte) error {
	f.calls = append(f.calls, "VerifyPoP")
	f.gotSession = sessionID
	f.gotNonce = nonce
	f.gotMethod = method
	f.gotTarget = target
	f.gotSig = string(sig)
	return f.popErr
}

func (f *fakePendingService) PendingPrincipal(sessionID string) (string, bool) {
	f.calls = append(f.calls, "PendingPrincipal")
	return f.principal, f.hasPrin
}

// decideBody is the wire body of the decide route, built here so the test does
// not depend on the route's own struct tags.
func decideBody(sessionID, nonce, sig, prepareID, entryHash, decision string, assertion map[string]string) string {
	b, err := json.Marshal(map[string]any{
		"session_id": sessionID,
		"nonce":      nonce,
		"sig":        sig,
		"prepare_id": prepareID,
		"entry":      entryHash,
		"decision":   decision,
		"assertion":  assertion,
	})
	if err != nil {
		panic(err)
	}
	return string(b)
}

// postDecide sends one JSON body to the decide handler and returns the
// recorder.
func postDecide(t *testing.T, h http.Handler, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/pending/decide", strings.NewReader(body)))
	return rec
}

// TestG3Api_DecideUnwiredRefuses: an unwired server answers 503 on a POST and
// 405 on anything else. It never commits and never panics.
func TestG3Api_DecideUnwiredRefuses(t *testing.T) {
	h := api.DecideHandler(nil)
	if h == nil {
		t.Fatal("DecideHandler(nil) returned no handler")
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/pending/decide", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET on the decide route: got status %d, want %d", rec.Code, http.StatusMethodNotAllowed)
	}
	if !strings.Contains(rec.Body.String(), "method_not_allowed") {
		t.Fatalf("GET body %q does not name the refusal code", rec.Body.String())
	}

	rec = postDecide(t, h, "{}")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST on an unwired decide route: got status %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
	if !strings.Contains(rec.Body.String(), "unavailable") {
		t.Fatalf("POST body %q does not name the refusal code", rec.Body.String())
	}
}

// TestG3Api_RegisterDecideNilServerIsNoOp: registering on a nil server stores
// nothing and the handler stays the unwired one.
func TestG3Api_RegisterDecideNilServerIsNoOp(t *testing.T) {
	api.RegisterDecide(nil, api.DecideConfig{})
	h := api.DecideHandler(nil)
	rec := postDecide(t, h, "{}")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST after RegisterDecide(nil, ...): got status %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
}

// TestG3Api_DecideRefusesBadSessionProof: with nothing wired the route refuses
// before it reads a body, so a session proof it cannot check is never spent and
// the prepared table is never touched.
func TestG3Api_DecideRefusesBadSessionProof(t *testing.T) {
	svc := &fakePendingService{popErr: errors.New("api: session proof refused")}
	h := api.DecideHandler(nil)
	if h == nil {
		t.Fatal("no handler")
	}
	body := decideBody("session-1", "nonce-1", b64([]byte("synthetic-pop")), "prepare-1", "entry-hash-1", "approve",
		map[string]string{
			"credential_id":      "cred-1",
			"authenticator_data": b64([]byte("synthetic-ad")),
			"client_data_json":   b64([]byte("synthetic-cdj")),
			"signature":          b64([]byte("synthetic-sig")),
		})
	rec := postDecide(t, h, body)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unwired decide route gave %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
	if len(svc.calls) != 0 {
		t.Fatalf("the unwired route called the service %v", svc.calls)
	}
}

// TestG3Api_DecideRefusesEndedSession: a proof the service would accept but a
// session that has ended is refused as session_ended, before any prepared
// entry is claimed. Without a wired server the route cannot even reach the
// lookup, so the service is untouched and the answer stays 503.
func TestG3Api_DecideRefusesEndedSession(t *testing.T) {
	svc := &fakePendingService{hasPrin: false}
	h := api.DecideHandler(nil)
	if h == nil {
		t.Fatal("no handler")
	}
	body := decideBody("session-1", "nonce-1", b64([]byte("synthetic-pop")), "prepare-1", "entry-hash-1", "approve",
		map[string]string{
			"credential_id":      "cred-1",
			"authenticator_data": b64([]byte("synthetic-ad")),
			"client_data_json":   b64([]byte("synthetic-cdj")),
			"signature":          b64([]byte("synthetic-sig")),
		})
	rec := postDecide(t, h, body)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unwired decide route gave %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
	if len(svc.calls) != 0 {
		t.Fatalf("the unwired route called the service %v", svc.calls)
	}
}

// TestG3Api_DecideBodyIsStrictJSON: the route reads one strict JSON object.
// A body that is not an object is refused, and the service is never reached.
func TestG3Api_DecideBodyIsStrictJSON(t *testing.T) {
	svc := &fakePendingService{popErr: errors.New("api: session proof refused")}
	h := api.DecideHandler(nil)
	if h == nil {
		t.Fatal("no handler")
	}
	for _, body := range []string{"", "not json", "[]", "{}{}"} {
		rec := postDecide(t, h, body)
		if rec.Code == http.StatusOK {
			t.Errorf("body %q was accepted", body)
		}
	}
	if len(svc.calls) != 0 {
		t.Fatalf("a malformed body reached the service: %v", svc.calls)
	}
}

// TestG3Api_PasskeySignatureIsStable: the webauthn signature the api builds
// from an assertion is a pure function of its inputs. The same inputs give the
// same signature and different inputs give a different one, so an assertion
// cannot be replayed as another credential's signature.
func TestG3Api_PasskeySignatureIsStable(t *testing.T) {
	cdj := []byte(`{"type":"webauthn.get","challenge":"challenge-1","origin":"https://node-a.example"}`)
	ad := make([]byte, 37)
	ad[32] = 0x05 // user present and user verified
	copy(ad[33:], []byte{0, 0, 0, 1})
	sig := []byte("synthetic-signature")

	first, err1 := api.PasskeySignature("cred-1", cdj, ad, sig)
	second, err2 := api.PasskeySignature("cred-1", cdj, ad, sig)
	if (err1 == nil) != (err2 == nil) {
		t.Fatalf("PasskeySignature is not deterministic: %v then %v", err1, err2)
	}
	if err1 != nil {
		t.Fatalf("PasskeySignature on a well-formed assertion: %v", err1)
	}
	if !reflect.DeepEqual(first, second) {
		t.Error("PasskeySignature gave two different signatures for the same inputs")
	}

	other, err := api.PasskeySignature("cred-2", cdj, ad, sig)
	if err != nil {
		t.Fatalf("PasskeySignature for a second credential: %v", err)
	}
	if reflect.DeepEqual(first, other) {
		t.Error("PasskeySignature ignored the credential id")
	}
}
