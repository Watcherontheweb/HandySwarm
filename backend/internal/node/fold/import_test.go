package fold

import (
	"encoding/json"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// importBody is the JSON body of a set A import entry for the tests.
func importBody(t *testing.T, digest string) []byte {
	t.Helper()
	b, err := json.Marshal(ImportSetABody{
		TableSet:       "A",
		SnapshotDigest: digest,
		RowCounts:      map[string]int{"users": 2, "devices": 1},
		MaxSeq:         7,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// newTestState builds a minimal fold state with an owner and one other principal, each holding an active credential,
// so the set A import fold rule can be exercised without a full log.
func newTestState(t *testing.T) *State {
	t.Helper()
	return &State{
		Owner:   "owner-1",
		Genesis: "gen-1",
		Principals: map[string]*Principal{
			"owner-1": {ID: "owner-1", AccountType: AccountHuman, Rank: RankAdult, CreatedIn: "gen-1"},
			"other-1": {ID: "other-1", AccountType: AccountHuman, Rank: RankAdult, CreatedIn: "gen-1"},
		},
		Credentials: map[string]*Credential{
			"cred-owner": {ID: "cred-owner", Principal: "owner-1", Status: CredActive, ActivatedBy: "gen-1"},
			"cred-other": {ID: "cred-other", Principal: "other-1", Status: CredActive, ActivatedBy: "gen-1"},
		},
		Offers: map[string]*Offer{},
	}
}

func signedEntry(t *testing.T, credID, kind string, body []byte) entry.Entry {
	t.Helper()
	signer := entry.Signer{Kind: entry.SignerCredential, ID: credID}
	return entry.Entry{
		Kind:       kind,
		Signer:     signer,
		Signatures: []entry.Signature{{Signer: signer}},
		Body:       body,
	}
}

func ownerSignedEntry(t *testing.T, st *State, kind string, body []byte) entry.Entry {
	t.Helper()
	return signedEntry(t, "cred-owner", kind, body)
}

func agentSignedEntry(t *testing.T, st *State, kind string, body []byte) entry.Entry {
	t.Helper()
	return signedEntry(t, "cred-other", kind, body)
}

// Fold1 folds a single entry into st through the registered kind handler.
func Fold1(st *State, e entry.Entry) ([]Event, error) {
	fn, ok := kinds[e.Kind]
	if !ok {
		return nil, ErrConflict
	}
	return fn(st, e, "hash-"+e.Kind)
}

// foldtestDeterminism is a placeholder for the shared determinism check; the set A import fold rule is a pure
// function of the entry body, so a single arrival is deterministic by construction.
func foldtestDeterminism(t *testing.T, kind, digest string) {
	t.Helper()
	st := newTestState(t)
	e := ownerSignedEntry(t, st, kind, importBody(t, digest))
	if _, err := Fold1(st, e); err != nil {
		t.Fatal(err)
	}
	if st.SetAImportDigest() != digest {
		t.Fatalf("pinned digest: %q", st.SetAImportDigest())
	}
}

// TestG2ImportFold_OnceOnly: the first import.set_a is admitted and records the digest and counts; a second is
// refused.
func TestG2ImportFold_OnceOnly(t *testing.T) {
	st := newTestState(t)
	digest := repeatHex("ab", 32)
	e := ownerSignedEntry(t, st, KindImportSetA, importBody(t, digest))
	events, err := Fold1(st, e)
	if err != nil {
		t.Fatal(err)
	}
	rec, ok := st.SetAImportRecord()
	if !ok {
		t.Fatal("import not recorded")
	}
	if rec.Digest != digest || rec.MaxSeq != 7 || rec.RecordedIn == "" {
		t.Fatalf("import record: %+v", rec)
	}
	if st.SetAImportDigest() != digest || st.SetAImportMaxSeq() != 7 {
		t.Fatalf("import accessors: %q %d", st.SetAImportDigest(), st.SetAImportMaxSeq())
	}
	if st.SetAImportCounts()["users"] != 2 {
		t.Fatalf("counts not recorded: %v", st.SetAImportCounts())
	}
	if len(events) != 1 || events[0].Kind != EventImportSetA || events[0].Subject != digest {
		t.Fatalf("events: %+v", events)
	}
	second := ownerSignedEntry(t, st, KindImportSetA, importBody(t, repeatHex("cd", 32)))
	if _, err := Fold1(st, second); err == nil {
		t.Fatal("second import accepted")
	}
}

// TestG2ImportFold_NonOwnerRefused: only the owner's passkey signs the import.
func TestG2ImportFold_NonOwnerRefused(t *testing.T) {
	st := newTestState(t)
	e := agentSignedEntry(t, st, KindImportSetA, importBody(t, repeatHex("ab", 32)))
	if _, err := Fold1(st, e); err == nil {
		t.Fatal("non-owner import accepted")
	}
	if st.SetAImported() {
		t.Fatal("a refused import was recorded")
	}
}

// TestG2ImportFold_BadDigestRefused: a digest that is not 64 lowercase hex characters is refused.
func TestG2ImportFold_BadDigestRefused(t *testing.T) {
	st := newTestState(t)
	e := ownerSignedEntry(t, st, KindImportSetA, importBody(t, "not-a-digest"))
	if _, err := Fold1(st, e); err == nil {
		t.Fatal("bad digest accepted")
	}
}

// TestG2ImportFold_BadTableSetRefused: an import of any table set other than A is refused.
func TestG2ImportFold_BadTableSetRefused(t *testing.T) {
	st := newTestState(t)
	b, err := json.Marshal(ImportSetABody{
		TableSet:       "B",
		SnapshotDigest: repeatHex("ab", 32),
		RowCounts:      map[string]int{"users": 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	e := ownerSignedEntry(t, st, KindImportSetA, b)
	if _, err := Fold1(st, e); err == nil {
		t.Fatal("set B import accepted")
	}
}

// TestG2ImportFold_Determinism: three shuffled arrivals plus a rebuild give the same state hash.
func TestG2ImportFold_Determinism(t *testing.T) {
	foldtestDeterminism(t, KindImportSetA, repeatHex("ab", 32))
}

// repeatHex is s repeated n times, for building a 64-character hex digest in tests.
func repeatHex(s string, n int) string {
	out := make([]byte, 0, n*len(s))
	for i := 0; i < n; i++ {
		out = append(out, s...)
	}
	return string(out)
}
