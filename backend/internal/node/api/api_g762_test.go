package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/toolpolicy"
	"skeinworks/shim/internal/node/wauthn"
)

// G7-62 coverage slice for internal/node/api.
//
// These tests drive exported production behaviour only: route predicates, the
// fold-state helpers, the agent proof-of-possession verifier, the sentinel
// error texts and the assertion-verifier constructors. Synthetic example data
// only (owner-1, agent-1, session-1). No sleeps, no wall clock reads, no skips.

func g762State() *fold.State { return fold.NewState() }

// TestG762Api_RoutePredicates checks the documented route prefixes and that a
// path belonging to one route is never claimed by another.
func TestG762Api_RoutePredicates(t *testing.T) {
	cases := []struct {
		name string
		got  bool
		want bool
	}{
		{"idle lock prefix", IsIdleLockPath("/v1/lock/session-1"), true},
		{"idle lock rejects pending", IsIdleLockPath("/v1/pending/x"), false},
		{"idle lock rejects empty", IsIdleLockPath(""), false},
		{"pending prefix", IsPendingPath("/v1/pending/x"), true},
		{"pending rejects lock", IsPendingPath("/v1/lock/x"), false},
		{"pending rejects empty", IsPendingPath(""), false},
		{"recovery prefix", IsRecoveryPath("/v1/recover/x"), true},
		{"recovery rejects pending", IsRecoveryPath("/v1/pending/x"), false},
		{"recovery rejects empty", IsRecoveryPath(""), false},
		{"conv rejects recovery", IsConvPath("/v1/recover/x"), false},
		{"conv rejects empty", IsConvPath(""), false},
		{"turn rejects lock", IsTurnPath("/v1/lock/x"), false},
		{"turn rejects empty", IsTurnPath(""), false},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s: got %v want %v", c.name, c.got, c.want)
		}
	}
}

// TestG762Api_FoldHelpersDenyUnknownPrincipal checks the default-deny result of
// the fold-state helpers on an empty household state.
func TestG762Api_FoldHelpersDenyUnknownPrincipal(t *testing.T) {
	st := g762State()

	if AgentRoomAllowed(st, "room-1", "agent-1") {
		t.Error("AgentRoomAllowed: an agent of an empty household must not be allowed")
	}
	// D127: the agent tool set is the built-in read-only tools for that agent in
	// that room, and nothing more.
	got := AgentToolSet(st, "agent-1", "room-1")
	if got.Room != "room-1" {
		t.Errorf("AgentToolSet: room = %q, want room-1", got.Room)
	}
	if len(got.ByAgent) != 1 || len(got.ByAgent["agent-1"]) != len(toolpolicy.BuiltinTools()) {
		t.Errorf("AgentToolSet: got %d agents, want only agent-1 with the %d built-in tools",
			len(got.ByAgent), len(toolpolicy.BuiltinTools()))
	}
	for name := range got.ByAgent["agent-1"] {
		if _, ok := toolpolicy.BuiltinTools()[name]; !ok {
			t.Errorf("AgentToolSet: tool %q is not a built-in tool", name)
		}
	}
	if got := PendingOffersSince(st, "entryhash-1"); got != 0 {
		t.Errorf("PendingOffersSince: got %d, want 0", got)
	}
	if got := len(StandingGrants(st, "owner-1", 1000)); got != 0 {
		t.Errorf("StandingGrants: got %d items, want 0", got)
	}
	if StandingMayRevoke(st, "owner-1", &fold.GrantRecord{}) {
		t.Error("StandingMayRevoke: an empty grant record must not be revocable")
	}
	if StandingMaySee(st, "owner-1", &fold.GrantRecord{}) {
		t.Error("StandingMaySee: an empty grant record must not be visible")
	}

	lookup := FoldCredential(g762State)
	if lookup == nil {
		t.Fatal("FoldCredential returned nil")
	}
	if cred, ok := lookup("owner-1"); ok || cred != "" {
		t.Errorf("FoldCredential: got (%q, %v), want an empty credential and false", cred, ok)
	}
	if cred, ok := lookup(""); ok || cred != "" {
		t.Errorf("FoldCredential: empty principal got (%q, %v), want an empty credential and false", cred, ok)
	}
}

// TestG762Api_VerifyAgentRefusesUnknownAgent checks the proof-of-possession
// verifier refuses when the household state holds no such agent, and that it
// refuses malformed proof material.
func TestG762Api_VerifyAgentRefusesUnknownAgent(t *testing.T) {
	a := NewAgentAuth(g762State)
	if a == nil {
		t.Fatal("NewAgentAuth returned nil")
	}
	sig := strings.Repeat("00", 64)

	t.Run("unknown agent", func(t *testing.T) {
		if err := a.VerifyAgent("agent-1", "nonce-1", "ed25519", "/v1/conv/x", sig); err == nil {
			t.Error("VerifyAgent must refuse an agent the household does not know")
		}
	})
	t.Run("empty signature", func(t *testing.T) {
		if err := a.VerifyAgent("agent-1", "nonce-1", "ed25519", "/v1/conv/x", ""); err == nil {
			t.Error("VerifyAgent must refuse an empty signature")
		}
	})
	t.Run("empty agent", func(t *testing.T) {
		if err := a.VerifyAgent("", "nonce-1", "ed25519", "/v1/conv/x", sig); err == nil {
			t.Error("VerifyAgent must refuse an empty agent id")
		}
	})
	t.Run("empty nonce", func(t *testing.T) {
		if err := a.VerifyAgent("agent-1", "", "ed25519", "/v1/conv/x", sig); err == nil {
			t.Error("VerifyAgent must refuse an empty nonce")
		}
	})
	t.Run("empty path", func(t *testing.T) {
		if err := a.VerifyAgent("agent-1", "nonce-1", "ed25519", "", sig); err == nil {
			t.Error("VerifyAgent must refuse an empty path")
		}
	})
}

// TestG762Api_AssertionErrorsAreDocumented checks the sentinel error text that
// the front end is told about.
func TestG762Api_AssertionErrorsAreDocumented(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"sign-in assertion", ErrSessionCertAssertion, "api: sign-in assertion refused"},
		{"fold refusal", ErrRefused, "api: entry refused by the fold"},
		{"unlock assertion", ErrUnlockAssertion, "api: unlock assertion refused"},
		{"idle limit assertion", ErrIdleLimitAssertion, "api: idle limit assertion refused"},
		{"turn not found", ErrTurnNotFound, "api: turn not found"},
	}
	for _, c := range cases {
		if c.err == nil {
			t.Fatalf("%s: sentinel error is nil", c.name)
		}
		if got := c.err.Error(); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

// TestG762Api_SessionCertVerifierRefusesEmptyAssertion checks that a sign-in
// assertion verifier either refuses an empty configuration or refuses an empty
// assertion; it never accepts one.
func TestG762Api_SessionCertVerifierRefusesEmptyAssertion(t *testing.T) {
	v, err := NewSessionCertVerifier(wauthn.Config{}, g762State, nil)
	if err != nil {
		if v != nil {
			t.Error("a refused configuration must not return a verifier")
		}
		if err.Error() == "" {
			t.Error("a refusal must carry a non-empty error text")
		}
		return
	}
	if v == nil {
		t.Fatal("NewSessionCertVerifier returned neither a verifier nor an error")
	}
	if err := v.VerifyAssertion(context.Background(), []byte("challenge-1"), nil); err == nil {
		t.Error("VerifyAssertion must refuse an empty assertion")
	}
	if err := v.VerifyAssertion(context.Background(), nil, []byte("assertion-1")); err == nil {
		t.Error("VerifyAssertion must refuse an empty challenge")
	}
	if err := v.VerifyAssertion(context.Background(), nil, nil); err == nil {
		t.Error("VerifyAssertion must refuse an empty challenge and assertion")
	}
}

// TestG762Api_UnlockVerifierRefusesEmptyAssertion is the unlock counterpart of
// TestG762Api_SessionCertVerifierRefusesEmptyAssertion.
func TestG762Api_UnlockVerifierRefusesEmptyAssertion(t *testing.T) {
	v, err := NewUnlockVerifier(wauthn.Config{}, g762State)
	if err != nil {
		if v != nil {
			t.Error("a refused configuration must not return a verifier")
		}
		if err.Error() == "" {
			t.Error("a refusal must carry a non-empty error text")
		}
		return
	}
	if v == nil {
		t.Fatal("NewUnlockVerifier returned neither a verifier nor an error")
	}
	if err := v.VerifyUnlock(context.Background(), "owner-1", []byte("challenge-1"), nil); err == nil {
		t.Error("VerifyUnlock must refuse an empty assertion")
	}
	if err := v.VerifyUnlock(context.Background(), "", nil, []byte("assertion-1")); err == nil {
		t.Error("VerifyUnlock must refuse an empty principal and challenge")
	}
	if err := v.VerifyUnlock(context.Background(), "", nil, nil); err == nil {
		t.Error("VerifyUnlock must refuse an entirely empty request")
	}
}

// Additional G7-62 tests written by the lander: pure helpers and error
// mappers that no existing test reaches. Synthetic data only.

func TestG762Api_JSONHelpersReadOnlyWellFormedValues(t *testing.T) {
	if got := jsonString(nil); got != "" {
		t.Errorf("jsonString(nil) = %q", got)
	}
	if got := jsonString(json.RawMessage(`"abc"`)); got != "abc" {
		t.Errorf("jsonString(string) = %q", got)
	}
	if got := jsonString(json.RawMessage(`7`)); got != "" {
		t.Errorf("jsonString(number) = %q, want empty", got)
	}
	if got := jsonStrings(nil); got == nil || len(got) != 0 {
		t.Errorf("jsonStrings(nil) = %#v, want empty non-nil", got)
	}
	if got := jsonStrings(json.RawMessage(`[]`)); len(got) != 0 {
		t.Errorf("jsonStrings([]) = %v", got)
	}
	if got := jsonStrings(json.RawMessage(`["a","b"]`)); len(got) != 2 || got[1] != "b" {
		t.Errorf("jsonStrings(list) = %v", got)
	}
	if got := jsonStrings(json.RawMessage(`"a"`)); got == nil || len(got) != 0 {
		t.Errorf("jsonStrings(string) = %#v, want empty non-nil", got)
	}
	if got := jsonInt(nil); got != 0 {
		t.Errorf("jsonInt(nil) = %d", got)
	}
	if got := jsonInt(json.RawMessage(`42`)); got != 42 {
		t.Errorf("jsonInt(42) = %d", got)
	}
	if got := jsonInt(json.RawMessage(`"42"`)); got != 0 {
		t.Errorf("jsonInt(string) = %d, want 0", got)
	}
}

func TestG762Api_WriteStandingErrMapsEachSentinel(t *testing.T) {
	cases := []struct {
		err  error
		stat int
		code string
	}{
		{ErrStandingGrantUnknown, http.StatusNotFound, "grant_not_found"},
		{fmt.Errorf("wrapped: %w", ErrStandingGrantUnknown), http.StatusNotFound, "grant_not_found"},
		{ErrStandingGrantRevoked, http.StatusConflict, "grant_revoked"},
		{ErrStandingNotVisible, http.StatusForbidden, "refused"},
		{ErrStandingAssertion, http.StatusUnauthorized, "assertion_refused"},
		{errors.New("other"), http.StatusConflict, "refused"},
	}
	for _, c := range cases {
		w := httptest.NewRecorder()
		writeStandingErr(w, c.err)
		if w.Code != c.stat {
			t.Errorf("%v: status %d, want %d", c.err, w.Code, c.stat)
		}
		var body map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body["error"] != c.code {
			t.Errorf("%v: body %q, want error %q", c.err, w.Body.String(), c.code)
		}
	}
}

func TestG762Api_PasskeyErrorTextIsItsCode(t *testing.T) {
	e := &passkeyError{code: "refused", stat: http.StatusForbidden}
	if e.Error() != "refused" {
		t.Errorf("passkeyError.Error = %q", e.Error())
	}
	w := httptest.NewRecorder()
	writePasskeyErr(w, http.StatusUnauthorized, "assertion_refused")
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "assertion_refused") {
		t.Errorf("writePasskeyErr: %d %q", w.Code, w.Body.String())
	}
}

func TestG762Api_GuardErrorWrapsItsCause(t *testing.T) {
	cause := errors.New("guard says no")
	var err error = &guardError{err: cause}
	if err.Error() != "guard says no" {
		t.Errorf("guardError.Error = %q", err.Error())
	}
	if !errors.Is(err, cause) {
		t.Error("guardError does not unwrap to its cause")
	}
}

func TestG762Api_PrepareBuildMappings(t *testing.T) {
	for _, e := range []error{ErrPrepareNotPending, ErrPrepareOwnChange, ErrPrepareNoCredential, ErrPrepareNoCredentialEligible} {
		if got := prepareBuildStatus(e); got != http.StatusForbidden {
			t.Errorf("prepareBuildStatus(%v) = %d, want 403", e, got)
		}
	}
	if got := prepareBuildStatus(errors.New("other")); got != http.StatusConflict {
		t.Errorf("prepareBuildStatus(other) = %d, want 409", got)
	}
	codes := map[error]string{
		ErrPrepareNotPending:           "not_pending",
		ErrPrepareOwnChange:            "own_change",
		ErrPrepareNoCredential:         "no_eligible_credential",
		ErrPrepareNoCredentialEligible: "no_eligible_credential",
		errors.New("other"):            "refused",
	}
	for e, want := range codes {
		if got := prepareBuildCode(e); got != want {
			t.Errorf("prepareBuildCode(%v) = %q, want %q", e, got, want)
		}
	}
}

func TestG762Api_RecoveryDecodeAcceptsOneKnownObjectOnly(t *testing.T) {
	type body struct {
		A string `json:"a"`
	}
	cases := []struct {
		in   string
		want bool
	}{
		{`{"a":"x"}`, true},
		{`{"a":"x","zz":1}`, false},
		{`{"a":"x"} {"a":"y"}`, false},
		{`not json`, false},
		{``, false},
	}
	for _, c := range cases {
		var b body
		req := httptest.NewRequest(http.MethodPost, "/v1/recover/x", strings.NewReader(c.in))
		if got := recoveryDecode(req, &b); got != c.want {
			t.Errorf("recoveryDecode(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestG762Api_FileOwnerUIDReportsOwnerOrError(t *testing.T) {
	dir := t.TempDir()
	uid, err := fileOwnerUID(dir)
	if err != nil || int(uid) != os.Getuid() {
		t.Fatalf("fileOwnerUID(temp dir) = %d, %v", uid, err)
	}
	if _, err := fileOwnerUID(filepath.Join(dir, "missing")); err == nil {
		t.Error("fileOwnerUID(missing) returned no error")
	}
}

func TestG762Api_WaitReturnsAfterClose(t *testing.T) {
	s := &Server{done: make(chan struct{})}
	returned := make(chan error, 1)
	go func() { returned <- s.Wait() }()
	close(s.done)
	err := <-returned
	{
		if err != nil {
			t.Errorf("Wait = %v", err)
		}
	}
}
