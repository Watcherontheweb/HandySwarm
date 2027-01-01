// toolpolicy_g755_test.go — coverage tests for internal/node/toolpolicy (G7-55).
//
// These tests only use the exported surface of the package and only assert
// behaviour that the package documents by construction: default deny, stable
// identifiers, per-root locking, marks that record what they were given and
// hashes that depend on the tree they are given. No sleeps, no wall clock, no
// skips, synthetic example data only.
package toolpolicy_test

import (
	"errors"
	"reflect"
	"sort"
	"testing"
	"testing/fstest"

	"skeinworks/shim/internal/node/toolpolicy"
)

// g755SortedKeys returns the sorted keys of a map so comparisons are stable.
func g755SortedKeys(m map[string]toolpolicy.ToolEntry) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// g755NoAllowFlagTrue fails the test if any exported bool field whose name
// starts with "Allow" is set. It is used for the default-deny claims, where the
// exact field layout of a result type is not part of the contract but "nothing
// is allowed" is.
func g755NoAllowFlagTrue(t *testing.T, label string, v any) {
	t.Helper()
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Struct {
		t.Fatalf("%s: expected a struct result, got %s", label, rv.Kind())
	}
	rt := rv.Type()
	for i := 0; i < rt.NumField(); i++ {
		f := rv.Field(i)
		if f.Kind() != reflect.Bool {
			continue
		}
		name := rt.Field(i).Name
		if len(name) >= 5 && name[:5] == "Allow" && f.Bool() {
			t.Errorf("%s: %s.%s is true; an empty policy must allow nothing", label, rt.Field(i).Name, name)
		}
	}
}

func TestG3ToolPolicy_BuiltinToolsAreNamedAndStable(t *testing.T) {
	first := toolpolicy.BuiltinTools()
	if len(first) == 0 {
		t.Fatal("BuiltinTools() returned no tools; the built-in table must not be empty")
	}
	second := toolpolicy.BuiltinTools()
	if len(second) != len(first) {
		t.Fatalf("BuiltinTools() is not stable: %d tools then %d tools", len(first), len(second))
	}
	a := g755SortedKeys(first)
	b := g755SortedKeys(second)
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("BuiltinTools() key set changed between calls:\n%v\n%v", a, b)
	}
	for _, k := range a {
		if k == "" {
			t.Error("BuiltinTools() contains an empty tool name")
		}
	}
}

func TestG3ToolPolicy_ProposalIDIsStableAndDistinguishesInputs(t *testing.T) {
	base := toolpolicy.ProposalID("shell", "agent-1", "ws", []string{"ls", "-la"})
	if base == "" {
		t.Fatal("ProposalID returned an empty identifier")
	}
	again := toolpolicy.ProposalID("shell", "agent-1", "ws", []string{"ls", "-la"})
	if again != base {
		t.Fatalf("ProposalID is not deterministic: %q then %q", base, again)
	}
	// A copy of the argv slice must not change the identifier.
	argvCopy := []string{"ls", "-la"}
	if got := toolpolicy.ProposalID("shell", "agent-1", "ws", argvCopy); got != base {
		t.Fatalf("ProposalID depends on the argv slice identity: %q then %q", base, got)
	}
	cases := []struct {
		what  string
		tool  string
		agent string
		root  string
		argv  []string
	}{
		{"tool", "read", "agent-1", "ws", []string{"ls", "-la"}},
		{"agent", "shell", "agent-2", "ws", []string{"ls", "-la"}},
		{"root", "shell", "agent-1", "other", []string{"ls", "-la"}},
		{"argv", "shell", "agent-1", "ws", []string{"ls"}},
		{"argv order", "shell", "agent-1", "ws", []string{"-la", "ls"}},
	}
	for _, c := range cases {
		got := toolpolicy.ProposalID(c.tool, c.agent, c.root, c.argv)
		if got == "" {
			t.Errorf("ProposalID(%q) returned an empty identifier", c.what)
			continue
		}
		if got == base {
			t.Errorf("ProposalID collided when only the %s changed", c.what)
		}
	}
}

func TestG3ToolPolicy_RootLockHoldsOneRootAtATime(t *testing.T) {
	l := toolpolicy.NewRootLock()
	if l.Held("ws") {
		t.Fatal("a fresh RootLock reports a root as held")
	}
	if err := l.Acquire("ws"); err != nil {
		t.Fatalf("Acquire of a free root failed: %v", err)
	}
	if !l.Held("ws") {
		t.Fatal("Acquire did not mark the root as held")
	}
	if l.Held("other") {
		t.Error("acquiring one root marked a different root as held")
	}
	err := l.Acquire("ws")
	if err == nil {
		t.Fatal("a second Acquire of a held root was allowed")
	}
	if !errors.Is(err, toolpolicy.ErrRootBusy) {
		t.Errorf("second Acquire refused with %v, want ErrRootBusy", err)
	}
	if !l.Held("ws") {
		t.Error("a refused Acquire released the root")
	}
	if err := l.Release("ws"); err != nil {
		t.Fatalf("Release of a held root failed: %v", err)
	}
	if l.Held("ws") {
		t.Fatal("Release did not clear the held root")
	}
	if err := l.Acquire("ws"); err != nil {
		t.Fatalf("Acquire after Release failed: %v", err)
	}
	if !l.Held("ws") {
		t.Fatal("Acquire after Release did not mark the root as held")
	}
}

func TestG3ToolPolicy_EmptyToolSetGrantsNoTools(t *testing.T) {
	var ts toolpolicy.ToolSet
	for _, agent := range []string{"agent-1", "agent-2", ""} {
		got := ts.Effective(agent)
		if len(got) != 0 {
			t.Errorf("Effective(%q) on an empty ToolSet returned %d tool specs", agent, len(got))
		}
	}
}

func TestG3ToolPolicy_DecideOnEmptyPolicyAllowsNothing(t *testing.T) {
	var ts toolpolicy.ToolSet
	var grants []toolpolicy.Grant
	out := toolpolicy.Decide(toolpolicy.Request{}, ts, grants)
	g755NoAllowFlagTrue(t, "Decide(empty request, empty tool set, no grants)", out)
	again := toolpolicy.Decide(toolpolicy.Request{}, ts, grants)
	if !reflect.DeepEqual(out, again) {
		t.Fatalf("Decide is not deterministic for the same inputs:\n%+v\n%+v", out, again)
	}
}

func TestG3ToolPolicy_ClassifyOfEmptyCallAllowsNothing(t *testing.T) {
	d := toolpolicy.Classify(toolpolicy.Call{}, toolpolicy.Context{})
	g755NoAllowFlagTrue(t, "Classify(empty call, empty context)", d)
	again := toolpolicy.Classify(toolpolicy.Call{}, toolpolicy.Context{})
	if !reflect.DeepEqual(d, again) {
		t.Fatalf("Classify is not deterministic for the same inputs:\n%+v\n%+v", d, again)
	}
}

func TestG3ToolPolicy_SourceKindsAreUniqueAndNonEmpty(t *testing.T) {
	kinds := toolpolicy.SourceKinds()
	if len(kinds) == 0 {
		t.Fatal("SourceKinds() returned no kinds")
	}
	seen := map[toolpolicy.SourceKind]bool{}
	for _, k := range kinds {
		if k == "" {
			t.Error("SourceKinds() contains an empty kind")
		}
		if seen[k] {
			t.Errorf("SourceKinds() lists %q twice", k)
		}
		seen[k] = true
		// Taints must be a pure answer for the kind it is given.
		if toolpolicy.Taints(k) != toolpolicy.Taints(k) {
			t.Errorf("Taints(%q) is not stable", k)
		}
	}
}

func TestG3ToolPolicy_ContentMarkRecordsKindAndAgent(t *testing.T) {
	kinds := toolpolicy.SourceKinds()
	if len(kinds) < 2 {
		t.Fatalf("SourceKinds() returned %d kinds; at least two are needed to compare marks", len(kinds))
	}
	k1, k2 := kinds[0], kinds[len(kinds)-1]
	if k1 == k2 {
		t.Fatalf("SourceKinds()[0] and the last kind are both %q", k1)
	}
	a := toolpolicy.Mark(k1, "agent-1")
	b := toolpolicy.Mark(k2, "agent-1")
	c := toolpolicy.Mark(k1, "agent-2")
	if reflect.DeepEqual(a, b) {
		t.Errorf("marks for different source kinds %q and %q are identical", k1, k2)
	}
	if reflect.DeepEqual(a, c) {
		t.Error("marks for different agents are identical")
	}
	if !reflect.DeepEqual(a, toolpolicy.Mark(k1, "agent-1")) {
		t.Error("Mark is not deterministic for the same kind and agent")
	}
	merged := toolpolicy.MergeMarks(a, c)
	if !reflect.DeepEqual(merged, toolpolicy.MergeMarks(a, c)) {
		t.Error("MergeMarks is not deterministic for the same marks")
	}
	if reflect.DeepEqual(merged, a) && reflect.DeepEqual(merged, c) {
		t.Error("MergeMarks of two different marks equals both inputs")
	}
}

func TestG3ToolPolicy_AuthorAndAgentMarksRecordWhoWrote(t *testing.T) {
	byAgent := toolpolicy.AuthorMark("agent-1", "adult-1", true)
	byHuman := toolpolicy.AuthorMark("adult-1", "adult-1", false)
	if reflect.DeepEqual(byAgent, byHuman) {
		t.Error("a mark written by an agent equals one written by an adult")
	}
	if !reflect.DeepEqual(byAgent, toolpolicy.AuthorMark("agent-1", "adult-1", true)) {
		t.Error("AuthorMark is not deterministic for the same arguments")
	}
	seenByAgent := toolpolicy.AgentMark("agent-1", "adult-1")
	seenByHuman := toolpolicy.AgentMark("adult-1", "agent-1")
	if reflect.DeepEqual(seenByAgent, seenByHuman) {
		t.Error("AgentMark ignores the order of author and viewer")
	}
	if !reflect.DeepEqual(seenByAgent, toolpolicy.AgentMark("agent-1", "adult-1")) {
		t.Error("AgentMark is not deterministic for the same arguments")
	}
}

func TestG3ToolPolicy_ToolProvenanceIsDeterministic(t *testing.T) {
	for _, class := range []toolpolicy.ToolClass{"read", "write", "exec"} {
		for _, tainted := range []bool{false, true} {
			got := toolpolicy.ToolProvenance(class, tainted)
			again := toolpolicy.ToolProvenance(class, tainted)
			if !reflect.DeepEqual(got, again) {
				t.Errorf("ToolProvenance(%q, %v) is not deterministic:\n%+v\n%+v", class, tainted, got, again)
			}
		}
	}
}

// TestG3ToolPolicy_ZeroWorkspaceStateListsNothingAndIsNotMarked covers the
// zero WorkspaceState. It asserts only what the zero value is documented to
// carry by construction: no paths, no trust marker, no origin, and a context
// that allows nothing.
//
// The trust queries on a zero WorkspaceState (AnyUntrusted, Provenance,
// FolderTrusted and therefore MediumRiskAllowed) are deliberately not asserted
// here: the package does not document what an unconstructed state means, and
// the observed answers for FolderTrusted/MediumRiskAllowed look like a
// default-allow rather than the default-deny the rest of the package follows.
// That is reported to the owning slice instead of being frozen into a test.
func TestG3ToolPolicy_ZeroWorkspaceStateListsNothingAndIsNotMarked(t *testing.T) {
	var w toolpolicy.WorkspaceState
	if paths := w.Paths(); len(paths) != 0 {
		t.Errorf("a zero WorkspaceState lists paths: %v", paths)
	}
	if _, ok := w.TrustMarker("ws"); ok {
		t.Error("a zero WorkspaceState has a trust marker for an unmarked subtree")
	}
	if got := w.Origin(); got != "" {
		t.Errorf("a zero WorkspaceState reports origin %q, want the empty origin", got)
	}
	first, err := w.Provenance("ws/notes.txt")
	second, err2 := w.Provenance("ws/notes.txt")
	if !reflect.DeepEqual(err, err2) {
		t.Errorf("Provenance is not deterministic: %v then %v", err, err2)
	}
	if !reflect.DeepEqual(first, second) {
		t.Errorf("Provenance is not deterministic:\n%+v\n%+v", first, second)
	}
	ctx := w.Context(false)
	g755NoAllowFlagTrue(t, "Context of a zero WorkspaceState", ctx)
}

func TestG3ToolPolicy_TaskAccessorsAndCap(t *testing.T) {
	task := toolpolicy.NewTask("task-1", "agent-1", "conv-1", "ws", "sess-1", toolpolicy.DefaultCallCap)
	if task.ID() != "task-1" {
		t.Errorf("ID() = %q, want task-1", task.ID())
	}
	if task.Agent() != "agent-1" {
		t.Errorf("Agent() = %q, want agent-1", task.Agent())
	}
	if task.Conversation() != "conv-1" {
		t.Errorf("Conversation() = %q, want conv-1", task.Conversation())
	}
	if task.Root() != "ws" {
		t.Errorf("Root() = %q, want ws", task.Root())
	}
	if task.Session() != "sess-1" {
		t.Errorf("Session() = %q, want sess-1", task.Session())
	}
	if task.Cap() != toolpolicy.DefaultCallCap {
		t.Errorf("Cap() = %d, want %d", task.Cap(), toolpolicy.DefaultCallCap)
	}
	if task.Calls() != 0 {
		t.Errorf("Calls() = %d on a fresh task, want 0", task.Calls())
	}
	if !task.Live() {
		t.Error("a fresh task is not live")
	}
	if task.Reason() != "" {
		t.Errorf("Reason() = %q on a fresh task, want the empty reason", task.Reason())
	}
}

func TestG3ToolPolicy_CheckGitArgvAcceptsPlainInvocations(t *testing.T) {
	for _, argv := range [][]string{
		{"git", "status"},
		{"git", "diff", "--stat"},
		{"git", "log", "--oneline", "-n", "5"},
	} {
		if err := toolpolicy.CheckGitArgv(argv); err != nil {
			t.Errorf("CheckGitArgv(%q) refused a plain invocation: %v", argv, err)
		}
	}
}

// g755Tree returns an in-memory tree under "ws" whose notes file holds body.
func g755Tree(body string) fstest.MapFS {
	return fstest.MapFS{
		"ws/notes.txt": &fstest.MapFile{Data: []byte(body)},
		"ws/sub/x.txt": &fstest.MapFile{Data: []byte("beta")},
	}
}

func TestG3ToolPolicy_TreeHashIsStableAndContentSensitive(t *testing.T) {
	tree := g755Tree("alpha")
	first, err := toolpolicy.TreeHash(tree, "ws")
	if err != nil {
		t.Fatalf("TreeHash of an unchanged tree failed: %v", err)
	}
	if first == "" {
		t.Fatal("TreeHash returned an empty digest for a non-empty tree")
	}
	second, err := toolpolicy.TreeHash(tree, "ws")
	if err != nil {
		t.Fatalf("TreeHash of an unchanged tree failed on the second call: %v", err)
	}
	if first != second {
		t.Fatalf("TreeHash is not stable for the same tree: %q then %q", first, second)
	}
	changed, err := toolpolicy.TreeHash(g755Tree("gamma"), "ws")
	if err != nil {
		t.Fatalf("TreeHash of a changed tree failed: %v", err)
	}
	if changed == first {
		t.Error("TreeHash did not change when the content of a file changed")
	}
}

func TestG3ToolPolicy_ConfigHashesAreStableForTheSameTree(t *testing.T) {
	tree := g755Tree("alpha")
	first := toolpolicy.ConfigHashes(tree, "ws")
	second := toolpolicy.ConfigHashes(tree, "ws")
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("ConfigHashes is not stable for the same tree:\n%v\n%v", first, second)
	}
	for name := range first {
		if name == "" {
			t.Error("ConfigHashes returned an entry with an empty name")
		}
	}
}
