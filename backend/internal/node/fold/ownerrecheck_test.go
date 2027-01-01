package fold

import (
	"encoding/json"
	"errors"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-27b tests. Fixtures from import_test.go: owner-1 (cred-owner) and
// other-1 (cred-other), both active.

func recheckEntry(t *testing.T, signer entry.Signer, sig []byte, heads ...string) entry.Entry {
	t.Helper()
	b, err := json.Marshal(OwnerRecheckBody{Heads: heads})
	if err != nil {
		t.Fatal(err)
	}
	e := entry.Entry{Kind: KindOwnerRecheck, Signer: signer, Body: b}
	if sig != nil {
		e.Signatures = []entry.Signature{{Signer: signer, Sig: sig}}
	}
	return e
}

func credSigner(id string) entry.Signer { return entry.Signer{Kind: entry.SignerCredential, ID: id} }

func TestG3OwnerRecheck_OwnerPasskeyRecords(t *testing.T) {
	st := causalState(t)
	st.idx["h1"], st.idx["h2"] = 1, 2
	e := recheckEntry(t, credSigner("cred-owner"), []byte{1}, "h2", "h1")
	e.Parents = []string{"h1", "h2"}
	ev, err := Fold1(st, e)
	if err != nil {
		t.Fatal(err)
	}
	if len(ev) != 1 || ev[0].Kind != EventOwnerRecheck || ev[0].Principal != "owner-1" {
		t.Fatalf("events %+v", ev)
	}
	rs := st.OwnerRechecks()
	if len(rs) != 1 || rs[0].Principal != "owner-1" || rs[0].Entry != "hash-"+KindOwnerRecheck || len(rs[0].Heads) != 2 || rs[0].Heads[0] != "h1" || rs[0].Heads[1] != "h2" {
		t.Fatalf("rechecks %+v", rs)
	}
}

func recheckRefused(t *testing.T, st *State, e entry.Entry, want error) {
	t.Helper()
	if _, err := Fold1(st, e); !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
	if n := len(st.OwnerRechecks()); n != 0 {
		t.Fatalf("a refused re-check was recorded (%d)", n)
	}
}

func TestG3OwnerRecheck_NonOwnerRefused(t *testing.T) {
	recheckRefused(t, newTestState(t), recheckEntry(t, credSigner("cred-other"), []byte{1}, "h1"), ErrNotAuthorized)
}

func TestG3OwnerRecheck_NodeSignerRefused(t *testing.T) {
	node := entry.Signer{Kind: entry.SignerNode, ID: "node-key-1"}
	recheckRefused(t, newTestState(t), recheckEntry(t, node, []byte{1}, "h1"), ErrNotAuthorized)
}

func TestG3OwnerRecheck_MissingSignatureRefused(t *testing.T) {
	recheckRefused(t, newTestState(t), recheckEntry(t, credSigner("cred-owner"), nil, "h1"), ErrNotAuthorized)
	recheckRefused(t, newTestState(t), recheckEntry(t, credSigner("cred-owner"), []byte{}, "h1"), ErrNotAuthorized)
}

func TestG3OwnerRecheck_RevokedOwnerCredentialRefused(t *testing.T) {
	st := newTestState(t)
	st.Credentials["cred-owner"].Status = CredRevoked
	recheckRefused(t, st, recheckEntry(t, credSigner("cred-owner"), []byte{1}, "h1"), ErrNotAuthorized)
}

func TestG3OwnerRecheck_NeedsHeads(t *testing.T) {
	recheckRefused(t, newTestState(t), recheckEntry(t, credSigner("cred-owner"), []byte{1}), ErrInvalidBody)
}

// D66: every head a re-check names must be in the re-check's causal past.
func causalState(t *testing.T) *State {
	t.Helper()
	st := newTestState(t)
	st.idx = map[string]int{}
	st.deps = map[string][]string{}
	st.idx["gen-1"] = 0
	st.idx["seen-head"] = 1
	st.idx["later-head"] = 2
	st.deps["seen-head"] = []string{"gen-1"}
	st.deps["later-head"] = []string{"gen-1"}
	return st
}

func TestG3OwnerRecheck_HeadOutsideCausalPastRefused(t *testing.T) {
	st := causalState(t)
	e := recheckEntry(t, credSigner("cred-owner"), []byte{1}, "later-head")
	e.Parents = []string{"seen-head"}
	if _, err := Fold1(st, e); err == nil {
		t.Fatal("a re-check naming a head outside its causal past was accepted")
	}
	if n := len(st.OwnerRechecks()); n != 0 {
		t.Fatalf("a refused re-check was recorded (%d)", n)
	}
}

func TestG3OwnerRecheck_HeadInCausalPastAccepted(t *testing.T) {
	st := causalState(t)
	e := recheckEntry(t, credSigner("cred-owner"), []byte{1}, "seen-head")
	e.Parents = []string{"seen-head"}
	if _, err := Fold1(st, e); err != nil {
		t.Fatal(err)
	}
	if n := len(st.OwnerRechecks()); n != 1 {
		t.Fatalf("rechecks recorded: %d", n)
	}
}
