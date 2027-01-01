package fold_test

// G3-02 causal view tests (written by the lander after the coder's test file
// was cut off). No test sleeps, reads the wall clock or writes a secret.

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	. "skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/fold/foldtest"
)

// credVisible refuses an entry signed by a credential that did not exist at
// the entry's admitted parents (the genesis owner credential always exists;
// a credential.add is signed by the credential it adds).
type credVisible struct{ allowAll }

var errNotVisible = errors.New("signing credential not visible at the admitted parents")

func (credVisible) AuthorizeAt(v *View, _ *State, e entry.Entry) error {
	if e.Signer.Kind != entry.SignerCredential || e.Kind == "genesis" || e.Kind == KindCredentialAdd {
		return nil
	}
	if v == nil {
		return errNotVisible
	}
	if _, ok := v.Credential(e.Signer.ID); !ok {
		return errNotVisible
	}
	return nil
}

// allowAllCausal allows everything through the causal path.
type allowAllCausal struct{ allowAll }

func (allowAllCausal) AuthorizeAt(*View, *State, entry.Entry) error { return nil }

func foldWith(t *testing.T, log []entry.Entry, v Verifier) *State {
	t.Helper()
	st, err := Fold(log, v)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestG3FoldCausal_AncestryBasics(t *testing.T) {
	g := genesisEntry(t)
	a := create(t, 2, "agent-a", AccountAgent, RankAgent, g)
	b := create(t, 3, "agent-b", AccountAgent, RankAgent, g)
	c := create(t, 4, "agent-c", AccountAgent, RankAgent, a, b)
	// two concurrent branches admitted by different nodes
	n := enrol(t, 5, 0x62, TierTrusted, c)
	x := admittedBy(create(t, 6, "agent-x", AccountAgent, RankAgent, n), 0x4e, "n-x")
	y := admittedBy(create(t, 7, "agent-y", AccountAgent, RankAgent, n), 0x62, "n-y")
	log := []entry.Entry{g, a, b, c, n, x, y}
	st := foldWith(t, log, allowAll{})
	for _, e := range log {
		if why, bad := st.Rejected[h(t, e)]; bad {
			t.Fatalf("fixture entry %s refused: %s", e.Kind, why)
		}
	}
	H := func(e entry.Entry) string { return h(t, e) }
	if !IsAncestor(st, H(g), H(c)) || !IsAncestor(st, H(a), H(c)) || !IsAncestor(st, H(b), H(c)) {
		t.Fatal("diamond: an ancestor was not found")
	}
	if IsAncestor(st, H(c), H(a)) || IsAncestor(st, H(a), H(b)) {
		t.Fatal("diamond: a non-ancestor was reported as an ancestor")
	}
	if !Concurrent(st, H(a), H(b)) || Concurrent(st, H(a), H(c)) || Concurrent(st, H(g), H(b)) {
		t.Fatal("diamond: concurrency is wrong")
	}
	if !Concurrent(st, H(x), H(y)) || !IsAncestor(st, H(n), H(x)) || !IsAncestor(st, H(n), H(y)) {
		t.Fatal("branches admitted by different nodes: concurrency is wrong")
	}
	foldtest.Determinism(t, log, newFolder)
}

func credAdd(t *testing.T, seq uint64, cred string, parents ...entry.Entry) entry.Entry {
	t.Helper()
	// a credential.add is signed by the new credential itself (Gate 2 rule)
	return signed(t, cred, seq, KindCredentialAdd, CredentialAddBody{
		Principal: ownerID, CredentialID: cred, PubCOSE: bytes.Repeat([]byte{9}, 40), Alg: -7, Device: "device-" + cred, AuthorPendingSeq: 1,
	}, parents...)
}

func TestG3FoldCausal_ViewIgnoresConcurrentGrant(t *testing.T) {
	g := genesisEntry(t)
	add := credAdd(t, 1, "cred-laptop", g)
	concurrent := signed(t, "cred-laptop", 2, KindPrincipalCreate, PrincipalCreateBody{ID: "agent-c", AccountType: AccountAgent, Rank: RankAgent, DisplayNameOpaque: "opaque-c"}, g)
	after := signed(t, "cred-laptop", 3, KindPrincipalCreate, PrincipalCreateBody{ID: "agent-d", AccountType: AccountAgent, Rank: RankAgent, DisplayNameOpaque: "opaque-d"}, add)
	log := []entry.Entry{g, add, concurrent, after}
	st := foldWith(t, log, credVisible{})
	if why, bad := st.Rejected[h(t, add)]; bad {
		t.Fatalf("fixture: the credential add was refused: %s", why)
	}
	if why := st.Rejected[h(t, concurrent)]; !strings.Contains(why, errNotVisible.Error()) {
		t.Fatalf("an entry concurrent with its credential's grant was not refused at its parents: %q", why)
	}
	if why := st.Rejected[h(t, after)]; strings.Contains(why, errNotVisible.Error()) {
		t.Fatal("an entry descending from its credential's grant was refused as not visible")
	}
	// whatever the arrival order (and so whatever the sort position of the grant)
	foldtest.Determinism(t, log, func() *Folder { return NewFolder(credVisible{}) })
	// the sequential state does see the credential: only the causal view hides it
	if _, ok := st.Credentials["cred-laptop"]; !ok {
		t.Fatal("fixture: the credential was not added")
	}
}

func TestG3FoldCausal_ViewIgnoresConcurrentGrant_NegativeNilView(t *testing.T) {
	if err := (credVisible{}).AuthorizeAt(nil, nil, entry.Entry{Kind: KindPrincipalCreate, Signer: entry.Signer{Kind: entry.SignerCredential, ID: "cred-x"}}); err == nil {
		t.Fatal("a missing view must refuse")
	}
}

func TestG3FoldCausal_LinearLogUnchanged(t *testing.T) {
	logs := map[string][]entry.Entry{"sample": sampleLog(t)}
	l := newCredLog(t)
	l.add(ownerID, "cred-phone", 1)
	logs["credentials"] = l.entries
	logs["quarantine"] = quarantinedLog(t)
	for name, log := range logs {
		plain, err := foldWith(t, log, allowAll{}).Hash()
		if err != nil {
			t.Fatal(err)
		}
		causal, err := foldWith(t, log, allowAllCausal{}).Hash()
		if err != nil {
			t.Fatal(err)
		}
		if plain != causal {
			t.Fatalf("%s: the causal path changed the state hash", name)
		}
	}
	// on a linear log the view at the last entry sees everything the state holds
	log := logs["credentials"]
	st := foldWith(t, log, allowAll{})
	v := AtParents(st, signed(t, ownerCred, 99, KindPrincipalCreate, PrincipalCreateBody{ID: "probe"}, log[len(log)-1]))
	if v == nil {
		t.Fatal("no view for an entry whose parents are known")
	}
	for id := range st.Credentials {
		if _, ok := v.Credential(id); !ok {
			t.Fatalf("linear log: credential %s missing from the view", id)
		}
	}
	for id := range st.Principals {
		if _, ok := v.Principal(id); !ok {
			t.Fatalf("linear log: principal %s missing from the view", id)
		}
	}
}

func selfAdmittedEntry(t *testing.T, parents ...entry.Entry) entry.Entry {
	t.Helper()
	var ps []string
	for _, p := range parents {
		ps = append(ps, h(t, p))
	}
	return entry.Entry{
		V: 1, Kind: KindPrincipalCreate, Household: household,
		Signer:    entry.Signer{Kind: entry.SignerSheet, ID: sheetSignerID()},
		SignerSeq: 1, Parents: ps,
		Body: []byte(`{"id":"agent-s","account_type":"agent","rank":"agent","self_admission":true}`),
	}
}

// probeHash hashes an entry outside a test function, for use inside a verifier
// method (a method has no *testing.T in scope).
func probeHash(e entry.Entry) string {
	x, err := entry.Hash(e)
	if err != nil {
		return ""
	}
	return x
}

// coverProbeSeen records what a self-admitted entry was evaluated against.
type coverProbeSeen struct {
	called      bool
	headsInPast bool
	selfInPast  bool
	pos         uint64
}

var errCoverProbe = errors.New("cover probe refusal")

// coverProbe is a CausalVerifier that records the view a named entry was
// evaluated against and then refuses it. Refusing keeps the test independent
// of any kind function accepting the self-admission marker in the body: what
// is proved is where the entry was judged, not what a kind does with it.
type coverProbe struct {
	hash string
	head string
	seen *coverProbeSeen
}

func (p coverProbe) Authorize(*State, entry.Entry) error { return nil }

func (p coverProbe) AuthorizeAt(v *View, _ *State, e entry.Entry) error {
	if probeHash(e) != p.hash {
		return nil
	}
	p.seen.called = true
	if v != nil {
		p.seen.headsInPast = v.InPast(p.head)
		p.seen.selfInPast = v.InPast(p.hash)
		p.seen.pos = v.Position()
	}
	return errCoverProbe
}

func TestG3FoldCausal_SelfAdmittedWaitsForCover(t *testing.T) {
	g := genesisEntry(t)
	s := selfAdmittedEntry(t, g)
	f := NewFolder(allowAll{})
	for _, e := range []entry.Entry{g, s} {
		if _, err := f.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	if f.Waiting() != 1 {
		t.Fatalf("an uncovered self-admitted entry is not held: waiting=%d", f.Waiting())
	}
	if _, placed := f.State().PosOf(h(t, s)); placed {
		t.Fatal("an uncovered self-admitted entry was applied early")
	}
	if _, rej := f.State().Rejected[h(t, s)]; rej {
		t.Fatal("an uncovered self-admitted entry was refused instead of held")
	}
	// a cover hook that has no checkpoint for it keeps it held
	f2 := NewFolder(allowAll{})
	f2.SetCoverHook(func(entry.Entry) ([]string, bool) { return nil, false })
	_, _ = f2.Add(g)
	_, _ = f2.Add(s)
	if f2.Waiting() != 1 {
		t.Fatal("a hook with no covering checkpoint released the entry")
	}
	// a marker without the sheet signature is not self-admitted
	plain := s
	plain.Signer = entry.Signer{Kind: entry.SignerCredential, ID: ownerCred}
	f3 := NewFolder(allowAll{})
	_, _ = f3.Add(g)
	_, _ = f3.Add(plain)
	if f3.Waiting() != 0 {
		t.Fatal("a credential-signed entry with the marker was held as self-admitted")
	}
	t.Run("EvaluatedAtCoveringCheckpoint", func(t *testing.T) {
		// G3-08 and G3-59 have landed: the covering-checkpoint source reaches
		// the fold through the folder's cover hook (fold.CheckpointSource,
		// CONTRACTS 13). A self-admitted entry is evaluated at the heads of its
		// first covering checkpoint, and a different checkpoint can only take
		// power away: it never lets an uncovered entry through.
		g := genesisEntry(t)
		s := selfAdmittedEntry(t, g)
		gHash, sHash := h(t, g), h(t, s)

		// 1. a checkpoint covering the entry: the entry is judged at that
		// checkpoint's heads, never against itself.
		var seen coverProbeSeen
		f1 := NewFolder(coverProbe{hash: sHash, head: gHash, seen: &seen})
		f1.SetCoverHook(func(e entry.Entry) ([]string, bool) {
			if probeHash(e) == sHash {
				return []string{gHash}, true
			}
			return nil, false
		})
		if _, err := f1.Add(g); err != nil {
			t.Fatal(err)
		}
		if _, err := f1.Add(s); err != nil {
			t.Fatal(err)
		}
		if f1.Waiting() != 0 {
			t.Fatal("a covered self-admitted entry stayed held")
		}
		if !seen.called {
			t.Fatal("a covered self-admitted entry was not evaluated at its covering checkpoint")
		}
		if !seen.headsInPast {
			t.Fatal("the entry was not evaluated at the covering checkpoint's heads")
		}
		if seen.selfInPast {
			t.Fatal("the entry was evaluated against itself instead of the covering checkpoint")
		}
		if want, ok := f1.State().PosOf(gHash); !ok || seen.pos != want {
			t.Fatalf("the entry was not evaluated at the covering checkpoint's position: got %d want %d", seen.pos, want)
		}
		if why, rej := f1.State().Rejected[sHash]; !rej || !strings.Contains(why, errCoverProbe.Error()) {
			t.Fatalf("the evaluated entry was not judged by the causal verifier: %q", why)
		}

		// 2. no checkpoint at all: the entry waits and is never evaluated.
		seen = coverProbeSeen{}
		f2 := NewFolder(coverProbe{hash: sHash, head: gHash, seen: &seen})
		f2.SetCoverHook(func(entry.Entry) ([]string, bool) { return nil, false })
		_, _ = f2.Add(g)
		_, _ = f2.Add(s)
		if f2.Waiting() != 1 {
			t.Fatal("an uncovered self-admitted entry was not held")
		}
		if seen.called {
			t.Fatal("an uncovered self-admitted entry was evaluated anyway")
		}
		if _, placed := f2.State().PosOf(sHash); placed {
			t.Fatal("an uncovered self-admitted entry was applied without a checkpoint")
		}

		// 3. a different checkpoint that does not cover the entry (its heads are
		// not in the log): power is taken away, the entry is refused as not
		// covered and is never evaluated.
		seen = coverProbeSeen{}
		f3 := NewFolder(coverProbe{hash: sHash, head: strings.Repeat("f", 64), seen: &seen})
		f3.SetCoverHook(func(e entry.Entry) ([]string, bool) {
			if probeHash(e) == sHash {
				return []string{strings.Repeat("f", 64)}, true
			}
			return nil, false
		})
		_, _ = f3.Add(g)
		_, _ = f3.Add(s)
		if seen.called {
			t.Fatal("a checkpoint that does not cover the entry still evaluated it")
		}
		if _, placed := f3.State().PosOf(sHash); placed {
			t.Fatal("a self-admitted entry was applied without a covering checkpoint")
		}
		if why, rej := f3.State().Rejected[sHash]; !rej || !strings.Contains(why, ErrNotCovered.Error()) {
			t.Fatalf("a non-covering checkpoint did not take power away: %q", why)
		}
	})
}

func TestG3FoldCausal_CoverHookIsPerFolder(t *testing.T) {
	g := genesisEntry(t)
	s := selfAdmittedEntry(t, g)
	covered := NewFolder(allowAll{})
	covered.SetCoverHook(func(entry.Entry) ([]string, bool) { return []string{h(t, g)}, true })
	bare := NewFolder(allowAll{})
	for _, f := range []*Folder{covered, bare} {
		_, _ = f.Add(g)
		_, _ = f.Add(s)
	}
	if covered.Waiting() != 0 {
		t.Fatal("a covered self-admitted entry stayed held")
	}
	if bare.Waiting() != 1 {
		t.Fatal("one Folder's cover hook leaked into another Folder")
	}
}

func TestG3FoldCausal_ThreeNode(t *testing.T) {
	// fold cannot import netsim (netsim imports fold), so the three-node check
	// here is the fold-level equivalent: three shuffled arrivals and a rebuild
	// of a two-branch log give one hash; netsim.ThreeNode runs it in exittest3.
	g := genesisEntry(t)
	left := create(t, 2, "agent-l", AccountAgent, RankAgent, g)
	right := credAdd(t, 1, "cred-tablet", g)
	join := create(t, 4, "agent-j", AccountAgent, RankAgent, left, right)
	log := []entry.Entry{g, left, right, join}
	want := foldtest.Determinism(t, log, func() *Folder { return NewFolder(credVisible{}) })
	f := NewFolder(credVisible{})
	for _, e := range log {
		_, _ = f.Add(e)
	}
	got, err := f.Rebuild().Hash()
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatal("rebuild from genesis gave a different hash")
	}
}

const registryTestKind = "g302-registry-probe"

var registryTrace []string

func init() {
	RegisterAdmissionCheck(func(_ *View, _ *State, e entry.Entry) error {
		if strings.Contains(string(e.Body), registryTestKind) {
			registryTrace = append(registryTrace, "first")
		}
		return nil
	})
	RegisterAdmissionCheck(func(_ *View, _ *State, e entry.Entry) error {
		if !strings.Contains(string(e.Body), registryTestKind) {
			return nil
		}
		registryTrace = append(registryTrace, "second")
		if strings.Contains(string(e.Body), "refuse") {
			return errors.New("refused by the second admission check")
		}
		return nil
	})
}

type tracingVerifier struct{}

func (tracingVerifier) Authorize(_ *State, e entry.Entry) error {
	if strings.Contains(string(e.Body), registryTestKind) {
		registryTrace = append(registryTrace, "verifier")
	}
	return nil
}

func TestG3FoldCausal_AdmissionCheckRegistryOrder(t *testing.T) {
	g := genesisEntry(t)
	ok := signed(t, ownerCred, 2, KindPrincipalCreate, PrincipalCreateBody{ID: "agent-r1", AccountType: AccountAgent, Rank: RankAgent, DisplayNameOpaque: registryTestKind + "-pass"}, g)
	bad := signed(t, ownerCred, 3, KindPrincipalCreate, PrincipalCreateBody{ID: "agent-r2", AccountType: AccountAgent, Rank: RankAgent, DisplayNameOpaque: registryTestKind + "-refuse"}, ok)
	registryTrace = nil
	st := foldWith(t, []entry.Entry{g, ok}, tracingVerifier{})
	if got := strings.Join(registryTrace, ","); !strings.HasPrefix(got, "first,second,verifier") {
		t.Fatalf("checks did not run in registration order before the verifier: %s", got)
	}
	registryTrace = nil
	st = foldWith(t, []entry.Entry{g, ok, bad}, tracingVerifier{})
	why, rej := st.Rejected[h(t, bad)]
	if !rej || !strings.Contains(why, "second admission check") {
		t.Fatalf("a refusing admission check was not recorded as a rejection: %q", why)
	}
	for _, step := range registryTrace[len(registryTrace)-2:] {
		if step == "verifier" && strings.HasSuffix(strings.Join(registryTrace, ","), "second,verifier") {
			t.Fatal("the verifier ran after a refusing admission check")
		}
	}
	if AdmissionCheckCount() < 2 {
		t.Fatal("registered checks not counted")
	}
}
