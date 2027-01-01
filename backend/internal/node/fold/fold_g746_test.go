package fold_test

// G7-46 fold coverage tests (written by the lander after the coder's test file
// failed). No test sleeps, reads the wall clock or writes a secret.

import (
	"reflect"
	"sort"
	"testing"

	"skeinworks/shim/internal/node/entry"
	. "skeinworks/shim/internal/node/fold"
)

// g746Diamond folds a genesis, two concurrent children and a join.
func g746Diamond(t *testing.T) (*State, map[string]string) {
	t.Helper()
	g := genesisEntry(t)
	a := create(t, 2, "agent-a", AccountAgent, RankAgent, g)
	b := create(t, 3, "agent-b", AccountAgent, RankAgent, g)
	c := create(t, 4, "agent-c", AccountAgent, RankAgent, a, b)
	st := foldWith(t, []entry.Entry{g, a, b, c}, allowAll{})
	hs := map[string]string{"g": h(t, g), "a": h(t, a), "b": h(t, b), "c": h(t, c)}
	for name, e := range map[string]entry.Entry{"g": g, "a": a, "b": b, "c": c} {
		if why, bad := st.Rejected[h(t, e)]; bad {
			t.Fatalf("fixture entry %s refused: %s", name, why)
		}
	}
	return st, hs
}

func g746Sorted(hs ...string) []string {
	out := append([]string(nil), hs...)
	sort.Strings(out)
	return out
}

func TestG7Fold46_CausalPastIterator(t *testing.T) {
	st, hs := g746Diamond(t)
	want := g746Sorted(hs["g"], hs["a"], hs["b"])
	if got := Ancestors(st, hs["c"]); !reflect.DeepEqual(got, want) {
		t.Fatalf("Ancestors(c) = %v, want %v", got, want)
	}
	if got := Ancestors(st, hs["a"]); !reflect.DeepEqual(got, []string{hs["g"]}) {
		t.Fatalf("Ancestors(a) = %v, want [%s]", got, hs["g"])
	}
	if got := Ancestors(st, hs["g"]); len(got) != 0 {
		t.Fatalf("Ancestors(genesis) = %v, want none", got)
	}
	if got := Ancestors(st, "no-such-hash"); len(got) != 0 {
		t.Fatalf("Ancestors(unknown) = %v, want none", got)
	}
	if got := Ancestors(nil, hs["c"]); len(got) != 0 {
		t.Fatalf("Ancestors(nil state) = %v, want none", got)
	}

	it := CausalPast(st, hs["c"])
	if it.Done() {
		t.Fatal("CausalPast(c) is done before any step")
	}
	var walked []string
	for n := 0; n < 10; n++ {
		x, ok := it.Next()
		if !ok {
			break
		}
		walked = append(walked, x)
	}
	if !reflect.DeepEqual(walked, want) {
		t.Fatalf("iterator walked %v, want %v", walked, want)
	}
	if !it.Done() {
		t.Fatal("iterator is not done after the last item")
	}
	if x, ok := it.Next(); ok || x != "" {
		t.Fatalf("Next after the end = (%q, %v), want (\"\", false)", x, ok)
	}

	var nilIt *CausalPastIter
	if !nilIt.Done() {
		t.Fatal("a nil iterator must report done")
	}
	if x, ok := nilIt.Next(); ok || x != "" {
		t.Fatalf("nil iterator Next = (%q, %v), want (\"\", false)", x, ok)
	}
	if !CausalPast(st, hs["g"]).Done() {
		t.Fatal("CausalPast(genesis) must be done at once")
	}
}

func TestG7Fold46_IsAncestorAndConcurrentEdges(t *testing.T) {
	st, hs := g746Diamond(t)
	if !IsAncestor(st, hs["g"], hs["c"]) || !IsAncestor(st, hs["a"], hs["c"]) {
		t.Fatal("expected ancestry missing")
	}
	if IsAncestor(st, hs["c"], hs["g"]) || IsAncestor(st, hs["a"], hs["b"]) {
		t.Fatal("a non-ancestor was reported as an ancestor")
	}
	cases := []struct {
		name string
		st   *State
		a, b string
	}{
		{"nil state", nil, hs["g"], hs["c"]},
		{"empty a", st, "", hs["c"]},
		{"empty b", st, hs["g"], ""},
		{"same", st, hs["c"], hs["c"]},
		{"unknown b", st, hs["g"], "no-such-hash"},
	}
	for _, tc := range cases {
		if IsAncestor(tc.st, tc.a, tc.b) {
			t.Fatalf("IsAncestor(%s) = true, want false", tc.name)
		}
	}
	if !Concurrent(st, hs["a"], hs["b"]) {
		t.Fatal("a and b should be concurrent")
	}
	for _, tc := range []struct {
		name string
		st   *State
		a, b string
	}{
		{"nil state", nil, hs["a"], hs["b"]},
		{"empty a", st, "", hs["b"]},
		{"empty b", st, hs["a"], ""},
		{"same", st, hs["a"], hs["a"]},
		{"unknown a", st, "no-such-hash", hs["b"]},
		{"unknown b", st, hs["a"], "no-such-hash"},
		{"ancestor", st, hs["g"], hs["a"]},
	} {
		if Concurrent(tc.st, tc.a, tc.b) {
			t.Fatalf("Concurrent(%s) = true, want false", tc.name)
		}
	}
}

func TestG7Fold46_HeadViewFacts(t *testing.T) {
	st, hs := g746Diamond(t)
	v := HeadView(st)
	if v == nil {
		t.Fatal("HeadView returned nil for a folded state")
	}
	if v.State() != st {
		t.Fatal("HeadView().State() is not the folded state")
	}
	if v.Position() != st.Applied {
		t.Fatalf("HeadView position = %d, want Applied = %d", v.Position(), st.Applied)
	}
	for _, k := range []string{"g", "a", "b", "c"} {
		if !v.InPast(hs[k]) {
			t.Fatalf("head view does not include %s", k)
		}
	}
	if v.InPast("") || v.InPast("no-such-hash") {
		t.Fatal("head view reports an empty or unknown hash in its past")
	}
	if _, ok := v.Principal(ownerID); !ok {
		t.Fatal("owner principal missing at the head view")
	}
	if _, ok := v.Principal("agent-c"); !ok {
		t.Fatal("agent-c missing at the head view")
	}
	if _, ok := v.Principal("nobody"); ok {
		t.Fatal("unknown principal found at the head view")
	}
	cred, ok := v.Credential(ownerCred)
	if !ok || cred == nil {
		t.Fatal("owner credential missing at the head view")
	}
	if got := v.CredentialStatus(ownerCred); got != cred.Status || got == "" {
		t.Fatalf("CredentialStatus = %q, want the credential status %q", got, cred.Status)
	}
	if got := v.CredentialStatus("cred-nobody"); got != "" {
		t.Fatalf("CredentialStatus(unknown) = %q, want empty", got)
	}
	if _, ok := v.Credential("cred-nobody"); ok {
		t.Fatal("unknown credential found")
	}
	if got := v.Quorum(); len(got) != 1 || got[0] != keyHex(0x4e) {
		t.Fatalf("Quorum = %v, want the genesis node", got)
	}
	if gen, ok := v.SheetGeneration(); !ok || gen != 1 {
		t.Fatalf("SheetGeneration = (%d, %v), want (1, true)", gen, ok)
	}
	if got := v.Guardians(ownerID); len(got) != 0 {
		t.Fatalf("Guardians(owner) = %v, want none", got)
	}
	if _, ok := v.Frozen(entry.SignerCredential, ownerCred); ok {
		t.Fatal("owner credential reported frozen")
	}
}

func TestG7Fold46_AtParentsView(t *testing.T) {
	g := genesisEntry(t)
	a := create(t, 2, "agent-a", AccountAgent, RankAgent, g)
	b := create(t, 3, "agent-b", AccountAgent, RankAgent, a)
	st := foldWith(t, []entry.Entry{g, a, b}, allowAll{})
	v := AtParents(st, b)
	if v == nil {
		t.Fatal("AtParents(b) returned nil")
	}
	if !v.InPast(h(t, g)) || !v.InPast(h(t, a)) {
		t.Fatal("the view at b's parents lacks genesis or a")
	}
	if v.InPast(h(t, b)) {
		t.Fatal("the view at b's parents includes b itself")
	}
	if _, ok := v.Principal("agent-b"); ok {
		t.Fatal("agent-b exists at the view of its own parents")
	}
	if _, ok := v.Principal("agent-a"); !ok {
		t.Fatal("agent-a missing at the view of b's parents")
	}
	if v.Position() == 0 {
		t.Fatal("view position is 0")
	}
	if AtParents(nil, b) != nil {
		t.Fatal("AtParents(nil state) must be nil")
	}
}

func TestG7Fold46_NilViewAccessors(t *testing.T) {
	var v *View
	if v.State() != nil || v.Position() != 0 || v.InPast("x") {
		t.Fatal("nil view accessors did not return zero values")
	}
}

func TestG7Fold46_FolderPositions(t *testing.T) {
	g := genesisEntry(t)
	a := create(t, 2, "agent-a", AccountAgent, RankAgent, g)
	f := NewFolder(allowAll{})
	if _, err := f.Add(g); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Add(a); err != nil {
		t.Fatal(err)
	}
	if f.Pos() != 2 {
		t.Fatalf("Pos = %d, want 2", f.Pos())
	}
	pg, okg := f.PosOf(h(t, g))
	pa, oka := f.PosOf(h(t, a))
	if !okg || !oka || !(pg < pa) {
		t.Fatalf("positions genesis=%d(%v) a=%d(%v), want genesis before a", pg, okg, pa, oka)
	}
	if pos, ok := f.State().PosOf(h(t, a)); !ok || pos != pa {
		t.Fatalf("State.PosOf(a) = (%d, %v), want (%d, true)", pos, ok, pa)
	}
	if f.Waiting() != 0 {
		t.Fatalf("Waiting = %d, want 0", f.Waiting())
	}
	rb := f.Rebuild()
	if rb.Applied != 2 {
		t.Fatalf("Rebuild Applied = %d, want 2", rb.Applied)
	}
}
