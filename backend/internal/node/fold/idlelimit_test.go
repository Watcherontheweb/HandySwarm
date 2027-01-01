package fold

import (
	"encoding/json"
	"errors"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/genesis"
)

// Tests of the session.idle_limit fold rule (G2-50, G2-50b). The fixtures reuse newTestState and signedEntry from
// import_test.go: owner-1 and other-1, each with an active credential (two active users). singleUserState removes
// other-1's credential, leaving one active user.

func idleBody(t *testing.T, principal string, ms int64, never bool) []byte {
	t.Helper()
	b, err := json.Marshal(IdleLimitBody{Principal: principal, LimitMs: ms, Never: never})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func soloState(t *testing.T) *State {
	st := newTestState(t)
	st.Mode = genesis.ModeSolo
	st.Nodes = map[string]*Node{
		"node-key-1": {Key: "node-key-1", Tier: TierTrusted, EnrolledIn: "gen-1"},
		"node-key-2": {Key: "node-key-2", Tier: TierTrusted, EnrolledIn: "gen-1", Status: NodeRetired},
	}
	return st
}

func singleUserState(t *testing.T) *State {
	st := soloState(t)
	for id, c := range st.Credentials {
		if c.Principal == "other-1" {
			delete(st.Credentials, id)
		}
	}
	if st.ActiveUsers() != 1 {
		t.Fatalf("fixture has %d active users", st.ActiveUsers())
	}
	return st
}

func nodeSignedEntry(nodeKey string, body []byte) entry.Entry {
	signer := entry.Signer{Kind: entry.SignerNode, ID: nodeKey}
	return entry.Entry{Kind: KindSessionIdleLimit, Signer: signer, Signatures: []entry.Signature{{Signer: signer}}, Body: body}
}

func TestG2IdleLimit_DefaultIsFifteenMinutes(t *testing.T) {
	st := soloState(t)
	got := st.IdleLimitOf("owner-1")
	if got.Ms != 15*60*1000 || got.Never || got.RecordedIn != "" {
		t.Fatalf("default = %+v", got)
	}
}

func TestG2IdleLimit_OwnPasskeySetsItAtOnce(t *testing.T) {
	st := soloState(t)
	ev, err := Fold1(st, signedEntry(t, "cred-other", KindSessionIdleLimit, idleBody(t, "other-1", 5*60*1000, false)))
	if err != nil {
		t.Fatal(err)
	}
	if len(ev) != 1 || ev[0].Kind != EventIdleLimit || ev[0].Principal != "other-1" {
		t.Fatalf("events %+v", ev)
	}
	if got := st.IdleLimitOf("other-1"); got.Ms != 5*60*1000 || got.Never {
		t.Fatalf("limit %+v", got)
	}
	if got := st.IdleLimitOf("owner-1"); got.Ms != IdleLimitDefaultMs {
		t.Fatalf("another principal changed: %+v", got)
	}
}

func TestG2IdleLimit_OnlyTheirOwnSetting(t *testing.T) {
	st := soloState(t)
	_, err := Fold1(st, signedEntry(t, "cred-other", KindSessionIdleLimit, idleBody(t, "owner-1", 5*60*1000, false)))
	if !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("another principal's setting: %v", err)
	}
}

func TestG2IdleLimit_ServingNodeMayRelayASessionRequest(t *testing.T) {
	st := soloState(t)
	if _, err := Fold1(st, nodeSignedEntry("node-key-1", idleBody(t, "owner-1", 5*60*1000, false))); err != nil {
		t.Fatal(err)
	}
	if got := st.IdleLimitOf("owner-1"); got.Ms != 5*60*1000 {
		t.Fatalf("limit %+v", got)
	}
	if _, err := Fold1(st, nodeSignedEntry("node-key-2", idleBody(t, "owner-1", 60*1000, false))); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("retired node: %v", err)
	}
	if _, err := Fold1(st, nodeSignedEntry("node-unknown", idleBody(t, "owner-1", 60*1000, false))); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("unknown node: %v", err)
	}
	if _, err := Fold1(st, nodeSignedEntry("node-key-1", idleBody(t, "nobody-1", 60*1000, false))); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("unknown principal: %v", err)
	}
}

func TestG2IdleLock_NeverOnlyInSoloMode(t *testing.T) {
	st := singleUserState(t)
	if _, err := Fold1(st, signedEntry(t, "cred-owner", KindSessionIdleLimit, idleBody(t, "owner-1", 0, true))); err != nil {
		t.Fatalf("never with one active user: %v", err)
	}
	if got := st.IdleLimitOf("owner-1"); !got.Never {
		t.Fatalf("limit %+v", got)
	}
	if err := ValidIdleLimit(0, true, 2); !errors.Is(err, ErrIdleNeverNeedsOneUser) {
		t.Fatalf("ValidIdleLimit never with two users: %v", err)
	}
	if err := ValidIdleLimit(0, true, 1); err != nil {
		t.Fatalf("ValidIdleLimit never with one user: %v", err)
	}
}

// G2-50b: "never" needs exactly one active user, even signed by the principal's own passkey.
func TestG2IdleLimit50b_NeverWithTwoUsersRefused(t *testing.T) {
	st := soloState(t) // owner-1 and other-1 are both active
	if _, err := Fold1(st, signedEntry(t, "cred-owner", KindSessionIdleLimit, idleBody(t, "owner-1", 0, true))); !errors.Is(err, ErrIdleNeverNeedsOneUser) {
		t.Fatalf("never with two users: %v", err)
	}
	if got := st.IdleLimitOf("owner-1"); got.Never || got.Ms != IdleLimitDefaultMs {
		t.Fatalf("limit changed: %+v", got)
	}
	// A never recorded with one user stops counting when a second user becomes active: the default is in effect.
	one := singleUserState(t)
	if _, err := Fold1(one, signedEntry(t, "cred-owner", KindSessionIdleLimit, idleBody(t, "owner-1", 0, true))); err != nil {
		t.Fatal(err)
	}
	one.Credentials["cred-other-back"] = &Credential{ID: "cred-other-back", Principal: "other-1", Status: CredActive}
	if got := one.IdleLimitOf("owner-1"); got.Never || got.Ms != IdleLimitDefaultMs {
		t.Fatalf("never kept with two users: %+v", got)
	}
}

// G2-50b: the serving node may only lower, strictly.
func TestG2IdleLimit50b_NodeSignedRaiseRefused(t *testing.T) {
	st := soloState(t)
	for _, ms := range []int64{IdleLimitDefaultMs, 30 * 60 * 1000, IdleLimitMaxMs} {
		if _, err := Fold1(st, nodeSignedEntry("node-key-1", idleBody(t, "owner-1", ms, false))); !errors.Is(err, ErrIdleNodeMayOnlyLower) {
			t.Errorf("node-signed %d ms over the 15 minute default: %v", ms, err)
		}
	}
	if got := st.IdleLimitOf("owner-1"); got.Ms != IdleLimitDefaultMs || got.RecordedIn != "" {
		t.Fatalf("limit changed: %+v", got)
	}
}

func TestG2IdleLimit50b_NodeSignedNeverRefused(t *testing.T) {
	st := singleUserState(t) // never would be valid here, but not from the node
	if _, err := Fold1(st, nodeSignedEntry("node-key-1", idleBody(t, "owner-1", 0, true))); !errors.Is(err, ErrIdleNodeMayOnlyLower) {
		t.Fatalf("node-signed never: %v", err)
	}
	if got := st.IdleLimitOf("owner-1"); got.Never {
		t.Fatalf("never recorded: %+v", got)
	}
}

func TestG2IdleLimit50b_RaiseByAnotherPersonsCredentialRefused(t *testing.T) {
	st := soloState(t)
	if _, err := Fold1(st, signedEntry(t, "cred-other", KindSessionIdleLimit, idleBody(t, "owner-1", 60*60*1000, false))); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("raise signed by another person's credential: %v", err)
	}
	if got := st.IdleLimitOf("owner-1"); got.Ms != IdleLimitDefaultMs {
		t.Fatalf("limit changed: %+v", got)
	}
}

func TestG2IdleLimit50b_NodeSignedLowerAccepted(t *testing.T) {
	st := soloState(t)
	if _, err := Fold1(st, nodeSignedEntry("node-key-1", idleBody(t, "owner-1", 14*60*1000, false))); err != nil {
		t.Fatalf("node-signed lower: %v", err)
	}
	if got := st.IdleLimitOf("owner-1"); got.Ms != 14*60*1000 {
		t.Fatalf("limit %+v", got)
	}
	// From a never in effect, every finite limit is lower.
	one := singleUserState(t)
	if _, err := Fold1(one, signedEntry(t, "cred-owner", KindSessionIdleLimit, idleBody(t, "owner-1", 0, true))); err != nil {
		t.Fatal(err)
	}
	if _, err := Fold1(one, nodeSignedEntry("node-key-1", idleBody(t, "owner-1", IdleLimitMaxMs, false))); err != nil {
		t.Fatalf("node-signed 240 minutes under never: %v", err)
	}
}

// G2-50b edge: "lower" is against the limit in effect at the fold position, which includes a raise folded earlier
// (the session layer's next-period deferral does not count). A raise to 60 is followed by node-signed values.
func TestG2IdleLimit50b_LowerIsAgainstTheLimitAtThatFoldPosition(t *testing.T) {
	st := soloState(t)
	if _, err := Fold1(st, signedEntry(t, "cred-owner", KindSessionIdleLimit, idleBody(t, "owner-1", 60*60*1000, false))); err != nil {
		t.Fatalf("passkey raise: %v", err)
	}
	if _, err := Fold1(st, nodeSignedEntry("node-key-1", idleBody(t, "owner-1", 60*60*1000, false))); !errors.Is(err, ErrIdleNodeMayOnlyLower) {
		t.Fatalf("node-signed equal value: %v", err)
	}
	if _, err := Fold1(st, nodeSignedEntry("node-key-1", idleBody(t, "owner-1", 90*60*1000, false))); !errors.Is(err, ErrIdleNodeMayOnlyLower) {
		t.Fatalf("node-signed raise over 60: %v", err)
	}
	if _, err := Fold1(st, nodeSignedEntry("node-key-1", idleBody(t, "owner-1", 30*60*1000, false))); err != nil {
		t.Fatalf("node-signed 30 under 60 (above the old 15): %v", err)
	}
	if got := st.IdleLimitOf("owner-1"); got.Ms != 30*60*1000 {
		t.Fatalf("limit %+v", got)
	}
	// Now 30 is in effect: 20 is lower, 45 is not.
	if _, err := Fold1(st, nodeSignedEntry("node-key-1", idleBody(t, "owner-1", 45*60*1000, false))); !errors.Is(err, ErrIdleNodeMayOnlyLower) {
		t.Fatalf("node-signed 45 over 30: %v", err)
	}
	if _, err := Fold1(st, nodeSignedEntry("node-key-1", idleBody(t, "owner-1", 20*60*1000, false))); err != nil {
		t.Fatalf("node-signed 20 under 30: %v", err)
	}
}

func TestG2IdleLimit_RangeIsOneTo240Minutes(t *testing.T) {
	for _, ms := range []int64{0, 59_999, 240*60*1000 + 1, -1, 61_500} {
		st := soloState(t)
		if _, err := Fold1(st, signedEntry(t, "cred-owner", KindSessionIdleLimit, idleBody(t, "owner-1", ms, false))); !errors.Is(err, ErrInvalidBody) {
			t.Errorf("%d ms: %v", ms, err)
		}
	}
	for _, ms := range []int64{60_000, 240 * 60 * 1000} {
		if err := ValidIdleLimit(ms, false, 2); err != nil {
			t.Errorf("%d ms refused: %v", ms, err)
		}
	}
	st := soloState(t)
	if _, err := Fold1(st, signedEntry(t, "cred-owner", KindSessionIdleLimit, idleBody(t, "owner-1", 60_000, true))); !errors.Is(err, ErrInvalidBody) {
		t.Fatalf("never with a value: %v", err)
	}
	if _, err := Fold1(st, signedEntry(t, "cred-owner", KindSessionIdleLimit, []byte(`{"principal":"owner-1","limit_ms":60000,"extra":1}`))); !errors.Is(err, ErrInvalidBody) {
		t.Fatalf("unknown field: %v", err)
	}
}

func TestG2IdleLimit_LaterEntryWinsAndStatesStayApart(t *testing.T) {
	a, b := soloState(t), soloState(t)
	if _, err := Fold1(a, signedEntry(t, "cred-owner", KindSessionIdleLimit, idleBody(t, "owner-1", 10*60*1000, false))); err != nil {
		t.Fatal(err)
	}
	if _, err := Fold1(a, signedEntry(t, "cred-owner", KindSessionIdleLimit, idleBody(t, "owner-1", 20*60*1000, false))); err != nil {
		t.Fatal(err)
	}
	if got := a.IdleLimitOf("owner-1"); got.Ms != 20*60*1000 {
		t.Fatalf("a %+v", got)
	}
	if got := b.IdleLimitOf("owner-1"); got.Ms != IdleLimitDefaultMs {
		t.Fatalf("b changed with a: %+v", got)
	}
	// Same entries in the same fold order give the same answer on a rebuild.
	c := soloState(t)
	for _, ms := range []int64{10 * 60 * 1000, 20 * 60 * 1000} {
		if _, err := Fold1(c, signedEntry(t, "cred-owner", KindSessionIdleLimit, idleBody(t, "owner-1", ms, false))); err != nil {
			t.Fatal(err)
		}
	}
	if a.IdleLimitOf("owner-1") != c.IdleLimitOf("owner-1") {
		t.Fatal("rebuild differs")
	}
}
