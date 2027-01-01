package toolpolicy

import "testing"

func TestG526Builtin_ExactlyTheAllowlist(t *testing.T) {
	got := BuiltinTools()
	if len(got) != len(allowlistedTools) {
		t.Fatalf("builtin set has %d tools, allowlist %d", len(got), len(allowlistedTools))
	}
	for name, e := range got {
		if !allowlistedTools[name] || !e.Spec.Allowed || e.Schema.Shell || e.Schema.Name != name {
			t.Fatalf("bad builtin entry %q: %+v", name, e)
		}
	}
	if _, ok := got["rm"]; ok {
		t.Fatal("rm is in the builtin set")
	}
}

func TestG526Builtin_FreshMapEachCall(t *testing.T) {
	a := BuiltinTools()
	delete(a, "cat")
	if _, ok := BuiltinTools()["cat"]; !ok {
		t.Fatal("a caller's edit leaked into the builtin set")
	}
}

func TestG526Builtin_HeadLineCount(t *testing.T) {
	e := BuiltinTools()["head"]
	if _, err := Canonicalize(e.Schema, []string{"-n", "5", "notes.txt"}, "/srv/ws-a"); err != nil {
		t.Fatalf("head -n 5: %v", err)
	}
	if _, err := Canonicalize(e.Schema, []string{"-n", "0", "notes.txt"}, "/srv/ws-a"); err == nil {
		t.Fatal("head -n 0 accepted")
	}
	if _, err := Canonicalize(BuiltinTools()["cat"].Schema, []string{"-n", "notes.txt"}, "/srv/ws-a"); err == nil {
		t.Fatal("cat took an undeclared flag")
	}
}
