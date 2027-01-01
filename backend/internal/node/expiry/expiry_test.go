package expiry

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// TestG2Expiry_ExpiredMonotone checks that, with lastActiveMs fixed, Expired
// never goes from true back to false as nowMs advances. Each table entry is
// walked over 200 steps.
func TestG2Expiry_ExpiredMonotone(t *testing.T) {
	const steps = 200
	cases := []struct {
		name         string
		l            Limit
		lastActiveMs int64
	}{
		{"absolute only", Limit{NotAfterMs: 1000}, 0},
		{"idle only", Limit{IdleMs: 500}, 200},
		{"both", Limit{NotAfterMs: 1000, IdleMs: 500}, 200},
		{"absolute at the last step", Limit{NotAfterMs: 1990}, 5000},
		{"idle at the last step", Limit{IdleMs: 1900}, 0},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			seenTrue := false
			for i := 0; i < steps; i++ {
				nowMs := int64(i) * 10
				got := Expired(tc.l, nowMs, tc.lastActiveMs)
				if got {
					seenTrue = true
					continue
				}
				if seenTrue {
					t.Fatalf("step %d: Expired(%+v, nowMs=%d, lastActiveMs=%d) went from true back to false",
						i, tc.l, nowMs, tc.lastActiveMs)
				}
			}
			if !seenTrue {
				t.Fatalf("table %q never expired over %d steps; the steps are not meaningful", tc.name, steps)
			}
		})
	}
}

// TestG2Expiry_EffectiveFalseAtEveryTime is the negative test for the
// validity rule: an entry that is not valid is never in force, at any time,
// under any limit.
func TestG2Expiry_EffectiveFalseAtEveryTime(t *testing.T) {
	limits := []Limit{
		{},
		{NotAfterMs: 1},
		{IdleMs: 1},
		{NotAfterMs: 1000},
		{IdleMs: 500},
		{NotAfterMs: 1000, IdleMs: 500},
	}
	times := []int64{0, 1, 499, 500, 999, 1000, 1001, 1 << 20, 1 << 40}
	for _, l := range limits {
		for _, nowMs := range times {
			for _, lastActiveMs := range times {
				if Effective(false, l, nowMs, lastActiveMs) {
					t.Fatalf("Effective(false, %+v, nowMs=%d, lastActiveMs=%d) = true",
						l, nowMs, lastActiveMs)
				}
			}
		}
	}
	// Positive control: the same table does report an in-force entry while the
	// limit has not been reached, so the loop above is not vacuous.
	if !Effective(true, Limit{NotAfterMs: 1000, IdleMs: 500}, 0, 0) {
		t.Fatal("Effective(true, ...) = false for an entry whose limit has not been reached")
	}
}

// TestG2Expiry_ZeroLimitNeverExpires checks that a Limit with both fields
// zero is unbounded: no time value, however large, ends the entry.
func TestG2Expiry_ZeroLimitNeverExpires(t *testing.T) {
	times := []int64{0, 1, 1000, 1 << 20, 1 << 40, 1<<62 - 1}
	for _, nowMs := range times {
		for _, lastActiveMs := range times {
			if Expired(Limit{}, nowMs, lastActiveMs) {
				t.Fatalf("Expired(Limit{}, nowMs=%d, lastActiveMs=%d) = true", nowMs, lastActiveMs)
			}
			if !Effective(true, Limit{}, nowMs, lastActiveMs) {
				t.Fatalf("Effective(true, Limit{}, nowMs=%d, lastActiveMs=%d) = false", nowMs, lastActiveMs)
			}
		}
	}
	// A negative lastActiveMs is still bounded by the zero limit.
	if Expired(Limit{}, 0, -1<<40) {
		t.Fatal("Expired(Limit{}, nowMs=0, lastActiveMs<0) = true")
	}
}

// TestG2Expiry_IdleAndAbsoluteIndependent checks that the two kinds of limit
// are evaluated on their own terms: neither one borrows the other's state,
// and each fires on its own boundary.
func TestG2Expiry_IdleAndAbsoluteIndependent(t *testing.T) {
	// Absolute only: a long idle period does not end the entry.
	if Expired(Limit{NotAfterMs: 10_000}, 9_000, 0) {
		t.Error("absolute-only limit fired on idleness")
	}
	// Idle only: with no absolute deadline there is none, so time alone cannot
	// end the entry while it is still in use.
	if Expired(Limit{IdleMs: 1_000}, 1<<40, 1<<40) {
		t.Error("idle-only limit fired while the entry was in use")
	}
	// Idle boundary is inclusive and resets with activity.
	if Expired(Limit{IdleMs: 1_000}, 4_999, 4_000) {
		t.Error("idle limit fired one millisecond early")
	}
	if !Expired(Limit{IdleMs: 1_000}, 5_000, 4_000) {
		t.Error("idle limit did not fire at the boundary")
	}
	if Expired(Limit{IdleMs: 1_000}, 5_000, 4_500) {
		t.Error("idle limit fired although the entry was used again inside the window")
	}
	if !Expired(Limit{IdleMs: 1_000}, 5_000, 3_999) {
		t.Error("idle limit did not fire after the window passed")
	}
	// Absolute boundary is inclusive and ignores activity entirely.
	if Expired(Limit{NotAfterMs: 1_000}, 999, 1<<40) {
		t.Error("absolute limit fired early despite recent activity")
	}
	if !Expired(Limit{NotAfterMs: 1_000}, 1_000, 1<<40) {
		t.Error("absolute limit did not fire at the deadline")
	}
	// Both set: the idle limit can fire well before the absolute one, and the
	// absolute one still fires even if the entry keeps being used.
	both := Limit{NotAfterMs: 10_000, IdleMs: 1_000}
	if !Expired(both, 5_000, 3_000) {
		t.Error("idle limit did not fire before the absolute deadline")
	}
	if !Effective(true, both, 5_000, 4_999) {
		t.Error("Effective(true, ...) = false while both limits are unmet")
	}
	if Effective(true, both, 10_000, 9_999) {
		t.Error("Effective(true, ...) = true past the absolute deadline despite recent activity")
	}
}

// forbiddenWords is the vocabulary the guard test rejects. This test file is
// skipped by the walk, so the literals may live here. Any other test that
// needs to assert one of these words is absent must build it by
// concatenation, for example "not_"+"before", so the literal never appears in
// source.
var forbiddenWords = []string{
	"not_before",
	"notbefore",
	"unlock_at",
	"unlockat",
	"cooling",
	"cooloff",
	"delay_until",
}

// TestG2Expiry_NoTimeUnlockFields walks every .go file under internal/node
// (this package's own parent, relative path ../) and fails if any identifier,
// struct tag or string literal contains one of the forbidden words, in any
// spelling or case. Comments are not scanned. Later gates that add real
// windows must edit this test deliberately.
func TestG2Expiry_NoTimeUnlockFields(t *testing.T) {
	normalized := normalizeForbidden(forbiddenWords)
	if len(normalized) == 0 {
		t.Fatal("guard has no words to check")
	}

	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve this test file")
	}
	selfAbs, err := filepath.Abs(thisFile)
	if err != nil {
		t.Fatalf("abs(%q): %v", thisFile, err)
	}

	root := ".."
	scanned := 0
	err = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		abs, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		if samePath(abs, selfAbs) {
			return nil
		}
		scanned++
		scanFile(t, path, normalized)
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	if scanned == 0 {
		t.Fatalf("no .go files scanned under %s", root)
	}
	t.Logf("scanned %d .go files under %s", scanned, root)
}

// TestG2Expiry_GuardDetectsForbiddenVocabulary checks the matcher the guard
// test uses. The words are built by concatenation so no forbidden literal
// appears in this file's scanned vocabulary.
func TestG2Expiry_GuardDetectsForbiddenVocabulary(t *testing.T) {
	words := []string{
		"not_" + "before",
		"not" + "before",
		"unlock" + "_at",
		"unlock" + "at",
		"cool" + "ing",
		"cool" + "off",
		"delay" + "_until",
	}
	normalized := normalizeForbidden(words)
	for _, w := range words {
		for _, text := range []string{
			w,
			strings.ToUpper(w),
			strings.Title(w),
			"Field" + strings.ReplaceAll(w, "_", ""),
			`json:"` + w + `"`,
			"pkg." + w,
		} {
			if findForbidden(text, normalized) == "" {
				t.Errorf("guard did not flag %q", text)
			}
		}
	}
	benign := []string{
		"NotAfterMs",
		"IdleMs",
		"lastActiveMs",
		"nowMs",
		"Limit",
		"Expired",
		"Effective",
		"admission",
		"checkpoint",
		"expiry",
		"cooldown_period",
	}
	for _, text := range benign {
		if got := findForbidden(text, normalized); got != "" {
			t.Errorf("guard flagged benign %q as %q", text, got)
		}
	}
}

// scanFile parses one Go file and reports every identifier, struct tag and
// string literal that contains a forbidden word.
func scanFile(t *testing.T, path string, normalized []string) {
	t.Helper()
	src, err := os.ReadFile(path)
	if err != nil {
		t.Errorf("%s: read: %v", path, err)
		return
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
	if err != nil {
		t.Errorf("%s: parse: %v", path, err)
		return
	}
	report := func(what string, pos token.Pos, text string) {
		t.Helper()
		got := findForbidden(text, normalized)
		if got == "" {
			return
		}
		t.Errorf("%s:%d: %s %q contains forbidden time-granting vocabulary (matched %q)",
			path, fset.Position(pos).Line, what, text, got)
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.Ident:
			report("identifier", v.Pos(), v.Name)
		case *ast.BasicLit:
			if v.Kind != token.STRING {
				return true
			}
			text, err := strconv.Unquote(v.Value)
			if err != nil {
				text = v.Value
			}
			report("string literal", v.Pos(), text)
		case *ast.StructType:
			for _, field := range v.Fields.List {
				if field.Tag == nil {
					continue
				}
				tag, err := strconv.Unquote(field.Tag.Value)
				if err != nil {
					tag = field.Tag.Value
				}
				report("struct tag", field.Tag.Pos(), tag)
			}
		}
		return true
	})
}

// normalizeForbidden lowercases each word and removes separators, so that
// NotBefore, NOT_BEFORE and not-before all reduce to the same form.
func normalizeForbidden(words []string) []string {
	out := make([]string, 0, len(words))
	for _, w := range words {
		n := stripSeparators(strings.ToLower(w))
		if n == "" {
			continue
		}
		out = append(out, n)
	}
	return out
}

func stripSeparators(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '_', '-', ' ', '.':
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// findForbidden returns the normalized forbidden word contained in text, or
// the empty string when there is none.
func findForbidden(text string, normalized []string) string {
	got := stripSeparators(strings.ToLower(text))
	if got == "" {
		return ""
	}
	for _, w := range normalized {
		if strings.Contains(got, w) {
			return w
		}
	}
	return ""
}

func samePath(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	fi, err := os.Stat(a)
	if err != nil {
		return false
	}
	fj, err := os.Stat(b)
	if err != nil {
		return false
	}
	return os.SameFile(fi, fj)
}
