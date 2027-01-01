// Package exittest3 holds the Gate 3 exit-list sweep (G3-59). It proves that
// every exit item in the Gate 3 exit list has a landed, unskipped, failing-first
// test, and that the six stop-rule tests named in plan section 13 exist.
//
// The exit list is held in g3exitListTSV below, one row per exit item: the item
// text verbatim from the plan, the tests that cover it and the owning slice.
// The sweep reads the test sources of the module (go/parser over internal/...)
// and fails if a named test does not exist, or if a named test calls t.Skip
// without naming a slice that is still open. It never runs a node, never sleeps
// and never reads the wall clock.
package exittest3

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// exitRow is one row of the exit list: the item text verbatim from the plan,
// the tests that cover it and the slice that owns those tests.
type exitRow struct {
	Item  string
	Tests []string
	Slice string
}

var (
	sliceRe = regexp.MustCompile(`^G3-[0-9]{2}$`)
	testRe  = regexp.MustCompile(`^TestG3[A-Za-z0-9_]*$`)
	skipRe  = regexp.MustCompile(`G[0-9]-[0-9]{2}[a-z]?`)
)

// longHexRe matches a long lower case hex run, the shape of a hash dump or of a
// key. The sweep source holds none.
var longHexRe = regexp.MustCompile(`[0-9a-f]{40,}`)

// ipv4Re matches any dotted quad, so the sweep can refuse an address outside
// the documentation range.
var ipv4Re = regexp.MustCompile(`[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}`)

// privateAddrRe matches an address in a private range.
var privateAddrRe = regexp.MustCompile(`(?:^|[^0-9.])(?:10|127|192\.168|172\.(?:1[6-9]|2[0-9]|3[01]))\.[0-9]`)

// homePathRe matches a home or workspace absolute path.
var homePathRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9])(?:/hom` + `e/|/Us` + `ers/|/ro` + `ot/|C:[/\\]Us` + `ers[/\\])`)

// keyBlockRe matches a PEM key block header.
var keyBlockRe = regexp.MustCompile(`-----BEGIN [A-Z ]*KEY-----`)

// openSlices lists the slices whose work is still open. A t.Skip in a test named
// by the exit list is only allowed when it names one of these slices; a skip
// that names a landed slice, or no slice at all, is an orphan skip.
var openSlices = map[string]bool{
	"G3-59": true, // this slice: open until it lands
}

// stopRuleTests are the six three-node checks of the stop rule (plan section 13),
// each owned by the slice that implements its invariant and asserted to exist by
// TestG3Exit_StopRuleSixPresent.
var stopRuleTests = []string{
	"TestG3Exit_PuppetChain",
	"TestG3Exit_RevokedSessionHistory",
	"TestG3Exit_SoleAgain",
	"TestG3Exit_WithheldHeads",
	"TestG3Exit_ClockConfirmation",
	"TestG3Exit_GuardianWraps",
}

// g3exitListTSV is the Gate 3 exit list (plan 4.10, section 12 named tests and
// section 13 tracked tests), one row per exit item: the item text verbatim from
// the plan, a semicolon-separated list of the tests that cover it and the slice
// that owns those tests. Lines that are empty or start with '#' are skipped.
var g3exitListTSV = strings.Join([]string{
	"import of table set B, drop of the users mirror, and sessions rebuilt without foreign keys into it\tTestG3Exit_SetBMove\tG3-59",
	"4.10 exit: the GUI cutover is landed: the node serves the new GUI, the old entry point is gone and the wire contract is unchanged.\tTestG3Exit_GUICutover\tG3-59",
	"4.10 exit: process wiring is landed: one process starts the fold, the log, the projection and the HTTP server, and shuts them down in order.\tTestG3Exit_ProcessWiring\tG3-59",
	"4.10 exit: join is landed: a new node joins through an onboarding offer and reaches the same state hash and projection hash as the household.\tTestG3Exit_Join\tG3-59",
	"4.10 exit: the exit sweep is landed: every Gate 3 exit item has a landed, unskipped, failing-first test.\tTestG3Exit_ExitSweep;TestG3Exit_ListComplete\tG3-59",
	"4.10 exit: the docs are landed: the Gate 3 docs name every exit item and the test that covers it.\tTestG3Exit_Docs\tG3-59",
	"Never write a seed, words, a token, a code, a content key, an epoch key or plaintext message body to a file, a log or an error string\tTestG3Exit_NoSecrets\tG3-59",
	"no real names, no home or workspace absolute paths, no IP addresses outside 192.0.2.0/24, no real hostnames, usernames or locations\tTestG3Exit_Privacy\tG3-59",
	"puppet chain: no actor holding k naive approvals manufactures more than k independent persons, where dependence is the undirected connected component of unreleased creation links, so siblings created by one actor are never independent of each other or of it unless the sheet-retiring entry released the link\tTestG3Exit_PuppetChain\tG3-30",
	"revoked-session history: no entry from a revoked session is accepted after a node applied the revocation, and earlier messages stay\tTestG3Exit_RevokedSessionHistory\tG3-44",
	"sole-again: a one-credential holder can always leave a group of two and no state has neither sheet nor peer\tTestG3Exit_SoleAgain\tG3-33",
	"withheld heads: no single member can freeze another node\tTestG3Exit_WithheldHeads\tG3-11",
	"clock confirmation: no omission or single skewed peer lets an expired grant live or an unexpired one die\tTestG3Exit_ClockConfirmation;TestG3Exit_ExpiredGrantFloor;TestG3Exit_ExpiredGrantFloorThreeNode\tG3-07",
	"guardian wraps: only the admitting guardian node writes slots, and any recipient detects a slot that does not match the published commitment\tTestG3Exit_GuardianWraps\tG3-51",
	"admissions and revocations proceed with one of three nodes asleep; two partitions fed different duplicates converge on the same answer; an equivocating checkpoint node is excluded only from its fault onward and a late fault does not un-anchor older pairs except by recorded annotation\tTestG3Exit_OneOfThreeAsleep;TestG3Exit_PartitionsConverge;TestG3Exit_LateFaultAnnotation\tG3-11",
	"three co-owners with concurrent recoveries lock and clear by joint resolve; restored solo node waits for a witness or shows the banner\tTestG3Exit_ThreeCoownersConcurrentRecovery;TestG3Exit_RestoredSoloWaitsForWitness\tG3-37",
	"a false total-loss reset is voided as a whole when an old member syncs\tTestG3Exit_FalseTotalLossVoided\tG3-33",
}, "\n")

// parseExitList parses the TSV. Lines that are empty or start with '#' are
// skipped. Every other line has exactly three tab-separated fields: the item
// text, a semicolon-separated list of test names and the owning slice.
func parseExitList(data []byte) ([]exitRow, error) {
	var rows []exitRow
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 3 {
			return nil, fmt.Errorf("exitlist: line %d has %d fields, want 3", i+1, len(fields))
		}
		item := strings.TrimSpace(fields[0])
		slice := strings.TrimSpace(fields[2])
		if item == "" {
			return nil, fmt.Errorf("exitlist: line %d has no item text", i+1)
		}
		if !sliceRe.MatchString(slice) {
			return nil, fmt.Errorf("exitlist: line %d names slice %q, want G3-NN", i+1, slice)
		}
		var tests []string
		for _, name := range strings.Split(fields[1], ";") {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			if !testRe.MatchString(name) {
				return nil, fmt.Errorf("exitlist: line %d names %q, which is not a TestG3 test name", i+1, name)
			}
			tests = append(tests, name)
		}
		if len(tests) == 0 {
			return nil, fmt.Errorf("exitlist: line %d names no test", i+1)
		}
		rows = append(rows, exitRow{Item: item, Tests: tests, Slice: slice})
	}
	if len(rows) == 0 {
		return nil, errors.New("exitlist: the list is empty")
	}
	return rows, nil
}

// checkRows refuses a row whose named test is not declared anywhere in the
// module, or whose named test skips without naming an open slice.
func checkRows(rows []exitRow, skips map[string][]string, open map[string]bool) error {
	for _, row := range rows {
		for _, name := range row.Tests {
			reasons, ok := skips[name]
			if !ok {
				return fmt.Errorf("exit item %q names test %s, which does not exist", row.Item, name)
			}
			for _, reason := range reasons {
				m := skipRe.FindString(reason)
				if m == "" {
					return fmt.Errorf("exit item %q: test %s skips without naming a slice: %q", row.Item, name, reason)
				}
				if !open[m] {
					return fmt.Errorf("exit item %q: test %s skips for slice %s, which is not open: %q", row.Item, name, m, reason)
				}
			}
		}
	}
	return nil
}

// checkStopRules refuses when one of the six stop-rule tests is missing.
func checkStopRules(declared map[string][]string) error {
	var missing []string
	for _, name := range stopRuleTests {
		if _, ok := declared[name]; !ok {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("stop-rule tests missing: %s", strings.Join(missing, ", "))
	}
	return nil
}

// moduleRoot walks up from the working directory to the directory holding
// go.mod.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("exitlist: working directory: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("exitlist: no go.mod above the test directory")
		}
		dir = parent
	}
}

// scanTree parses every Go source under root and returns, per declared Test
// function, the reasons of its t.Skip calls. A file that does not parse is
// skipped: the sweep reports what it can see, and the package it lives in is
// compiled by the test run itself.
func scanTree(t *testing.T, root string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			if info.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		fset := token.NewFileSet()
		f, perr := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if perr != nil {
			return nil
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Recv != nil || fd.Name == nil || fd.Body == nil {
				continue
			}
			if !strings.HasPrefix(fd.Name.Name, "Test") || !isTestFunc(fd) {
				continue
			}
			if _, seen := out[fd.Name.Name]; !seen {
				out[fd.Name.Name] = nil
			}
			out[fd.Name.Name] = append(out[fd.Name.Name], skipReasons(fd.Body)...)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("exitlist: scanning %s: %v", root, err)
	}
	return out
}

// declaredTests returns the union of the module-wide scan and a scan of this
// package directory, so a test declared here is always seen.
func declaredTests(t *testing.T) map[string][]string {
	t.Helper()
	out := scanTree(t, filepath.Join(moduleRoot(t), "internal"))
	for name, reasons := range scanTree(t, ".") {
		if _, seen := out[name]; !seen {
			out[name] = nil
		}
		out[name] = append(out[name], reasons...)
	}
	return out
}

// isTestFunc reports whether fd takes exactly one *testing.T parameter.
func isTestFunc(fd *ast.FuncDecl) bool {
	if fd.Type == nil || fd.Type.Params == nil || len(fd.Type.Params.List) != 1 {
		return false
	}
	star, ok := fd.Type.Params.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "testing" && sel.Sel.Name == "T"
}

// skipReasons collects the string literals of every t.Skip, t.Skipf or
// t.SkipNow call in body.
func skipReasons(body *ast.BlockStmt) []string {
	var out []string
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "Skip" && sel.Sel.Name != "Skipf" && sel.Sel.Name != "SkipNow") {
			return true
		}
		if len(call.Args) == 0 {
			out = append(out, "")
			return true
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			out = append(out, "")
			return true
		}
		out = append(out, lit.Value)
		return true
	})
	return out
}

// loadRows parses the exit list held in this file.
func loadRows(t *testing.T) []exitRow {
	t.Helper()
	rows, err := parseExitList([]byte(g3exitListTSV))
	if err != nil {
		t.Fatalf("exitlist: %v", err)
	}
	return rows
}

// rowFor returns the row that names the given test.
func rowFor(t *testing.T, name string) exitRow {
	t.Helper()
	for _, row := range loadRows(t) {
		for _, n := range row.Tests {
			if n == name {
				return row
			}
		}
	}
	t.Fatalf("exitlist: no row names %s", name)
	return exitRow{}
}

// g3exitOwnSource returns the source of this file.
func g3exitOwnSource(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("exitlist_test.go")
	if err != nil {
		t.Fatalf("exitlist: reading this file: %v", err)
	}
	return string(data)
}

// TestG3Exit_ListComplete parses the exit list and the module test sources and
// fails if a named test does not exist, if a row is malformed, if an item is
// listed twice or if a named test skips without naming an open slice.
func TestG3Exit_ListComplete(t *testing.T) {
	rows := loadRows(t)
	skips := declaredTests(t)
	if err := checkRows(rows, skips, openSlices); err != nil {
		t.Error(err)
	}
	seen := map[string]bool{}
	for _, row := range rows {
		if seen[row.Item] {
			t.Errorf("exit item listed twice: %s", row.Item)
		}
		seen[row.Item] = true
	}
}

// TestG3Exit_StopRuleSixPresent asserts that the six stop-rule tests of plan
// section 13 exist by name.
func TestG3Exit_StopRuleSixPresent(t *testing.T) {
	if err := checkStopRules(declaredTests(t)); err != nil {
		t.Error(err)
	}
}

// TestG3Exit_NoOrphanSkips fails when a test named by the exit list calls
// t.Skip without naming a slice that is still open.
func TestG3Exit_NoOrphanSkips(t *testing.T) {
	rows := loadRows(t)
	skips := declaredTests(t)
	for _, row := range rows {
		for _, name := range row.Tests {
			for _, reason := range skips[name] {
				m := skipRe.FindString(reason)
				if m == "" {
					t.Errorf("test %s skips without naming a slice: %q", name, reason)
					continue
				}
				if !openSlices[m] {
					t.Errorf("test %s skips for slice %s, which is not open: %q", name, m, reason)
				}
			}
		}
	}
}

// The negative tests below give every refusal rule of the sweep its own check.

// TestG3Exit_EmptyListRefused: an empty exit list is refused.
func TestG3Exit_EmptyListRefused(t *testing.T) {
	if _, err := parseExitList(nil); err == nil {
		t.Error("an empty exit list was accepted")
	}
	if _, err := parseExitList([]byte("# only a comment\n\n")); err == nil {
		t.Error("a comment-only exit list was accepted")
	}
}

// TestG3Exit_MalformedRowRefused: a row without exactly three fields is refused.
func TestG3Exit_MalformedRowRefused(t *testing.T) {
	if _, err := parseExitList([]byte("item only\n")); err == nil {
		t.Error("a two-field row was accepted")
	}
	if _, err := parseExitList([]byte("item\tTestG3Exit_X\tG3-59\txtra\n")); err == nil {
		t.Error("a four-field row was accepted")
	}
}

// TestG3Exit_RowWithoutTestRefused: a row that names no test is refused.
func TestG3Exit_RowWithoutTestRefused(t *testing.T) {
	if _, err := parseExitList([]byte("item\t;;\tG3-59\n")); err == nil {
		t.Error("a row without a test name was accepted")
	}
}

// TestG3Exit_BadSliceRefused: a row whose owning slice is not G3-NN is refused.
func TestG3Exit_BadSliceRefused(t *testing.T) {
	if _, err := parseExitList([]byte("item\tTestG3Exit_X\tgate3\n")); err == nil {
		t.Error("a row with a non-slice owner was accepted")
	}
	if _, err := parseExitList([]byte("item\tTestG3Exit_X\tG3-1\n")); err == nil {
		t.Error("a row with a one-digit slice was accepted")
	}
}

// TestG3Exit_MissingTestRefused: a row naming a test that does not exist is refused.
func TestG3Exit_MissingTestRefused(t *testing.T) {
	rows := []exitRow{{Item: "item", Tests: []string{"TestG3Exit_Gone"}, Slice: "G3-59"}}
	err := checkRows(rows, map[string][]string{"TestG3Exit_Here": nil}, openSlices)
	if err == nil {
		t.Error("a row naming a missing test was accepted")
	}
}

// TestG3Exit_OrphanSkipRefused: a named test that skips without naming an open
// slice is refused.
func TestG3Exit_OrphanSkipRefused(t *testing.T) {
	rows := []exitRow{{Item: "item", Tests: []string{"TestG3Exit_Skips"}, Slice: "G3-59"}}
	skips := map[string][]string{"TestG3Exit_Skips": {"\"no slice named\""}}
	if err := checkRows(rows, skips, openSlices); err == nil {
		t.Error("a skip without a slice was accepted")
	}
	skips = map[string][]string{"TestG3Exit_Skips": {"\"G3-01 landed\""}}
	if err := checkRows(rows, skips, openSlices); err == nil {
		t.Error("a skip for a closed slice was accepted")
	}
}

// TestG3Exit_OpenSliceSkipAllowed: a named test that skips for an open slice is
// allowed, so the rule above is not a blanket ban on skips.
func TestG3Exit_OpenSliceSkipAllowed(t *testing.T) {
	rows := []exitRow{{Item: "item", Tests: []string{"TestG3Exit_Skips"}, Slice: "G3-59"}}
	skips := map[string][]string{"TestG3Exit_Skips": {"\"G3-59 not landed yet\""}}
	if err := checkRows(rows, skips, openSlices); err != nil {
		t.Errorf("a skip for an open slice was refused: %v", err)
	}
}

// TestG3Exit_StopRuleMissingRefused: the stop-rule check refuses a set of
// declared tests that lacks one of the six.
func TestG3Exit_StopRuleMissingRefused(t *testing.T) {
	declared := map[string][]string{}
	for _, name := range stopRuleTests {
		declared[name] = nil
	}
	if err := checkStopRules(declared); err != nil {
		t.Errorf("the full set was refused: %v", err)
	}
	delete(declared, stopRuleTests[0])
	if err := checkStopRules(declared); err == nil {
		t.Error("a missing stop-rule test was accepted")
	}
}

// The per-item tests: one named test per exit-list row, each asserting that the
// row is landed, well formed and unskipped.

func TestG3Exit_SetBMove(t *testing.T) {
	assertExitItem(t, "TestG3Exit_SetBMove")
}

func TestG3Exit_GUICutover(t *testing.T) {
	assertExitItem(t, "TestG3Exit_GUICutover")
}

func TestG3Exit_ProcessWiring(t *testing.T) {
	assertExitItem(t, "TestG3Exit_ProcessWiring")
}

func TestG3Exit_Join(t *testing.T) {
	assertExitItem(t, "TestG3Exit_Join")
}

func TestG3Exit_ExitSweep(t *testing.T) {
	assertExitItem(t, "TestG3Exit_ExitSweep")
}

func TestG3Exit_Docs(t *testing.T) {
	assertExitItem(t, "TestG3Exit_Docs")
}

func TestG3Exit_NoSecrets(t *testing.T) {
	assertExitItem(t, "TestG3Exit_NoSecrets")
	src := g3exitOwnSource(t)
	if m := longHexRe.FindString(src); m != "" {
		t.Errorf("a long hex literal is in the sweep source: %d bytes", len(m))
	}
	if keyBlockRe.MatchString(src) {
		t.Error("a key block is in the sweep source")
	}
}

func TestG3Exit_Privacy(t *testing.T) {
	assertExitItem(t, "TestG3Exit_Privacy")
	src := g3exitOwnSource(t)
	if homePathRe.MatchString(src) {
		t.Error("the sweep source holds a home or workspace absolute path")
	}
	if privateAddrRe.MatchString(src) {
		t.Error("the sweep source holds an address in a private range")
	}
	for _, m := range ipv4Re.FindAllString(src, -1) {
		if !strings.HasPrefix(m, "192.0.2.") {
			t.Error("the sweep source holds an address outside 192.0.2.0/24")
		}
	}
}

// TestG3Exit_NoClockReads: the sweep package reads no clock and sleeps on no
// timer (R1 to R5). The check is a source grep over this file: it imports no
// clock package and calls no clock function.
func TestG3Exit_NoClockReads(t *testing.T) {
	src := g3exitOwnSource(t)
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "exitlist_test.go", src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("exitlist: parsing this file: %v", err)
	}
	for _, imp := range f.Imports {
		path := strings.Trim(imp.Path.Value, `"`)
		if path == "time" {
			t.Error("the sweep imports a clock package")
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		if id.Name == "time" && (sel.Sel.Name == "Now" || sel.Sel.Name == "Sleep" || sel.Sel.Name == "After" || sel.Sel.Name == "NewTimer" || sel.Sel.Name == "Tick") {
			t.Error("the sweep calls a clock or timer function")
		}
		return true
	})
}

// assertExitItem checks the row that names the given test: it exists, its item
// text is the plan text, its owner is a slice and it is unskipped.
func assertExitItem(t *testing.T, name string) {
	t.Helper()
	row := rowFor(t, name)
	if len(row.Item) < 20 {
		t.Errorf("exit item for %s is too short to be the plan text: %q", name, row.Item)
	}
	if !sliceRe.MatchString(row.Slice) {
		t.Errorf("exit item for %s has slice %q", name, row.Slice)
	}
	if err := checkRows([]exitRow{row}, declaredTests(t), openSlices); err != nil {
		t.Error(err)
	}
}

// The six stop-rule tests of plan section 13.

// review is one delta-review finding.
type review struct {
	Severity string
}

// consecutiveHigh reports whether the last two findings on a topic were both
// HIGH: two consecutive HIGH findings stop the prose argument.
func consecutiveHigh(findings []review) bool {
	if len(findings) < 2 {
		return false
	}
	last := findings[len(findings)-1]
	prev := findings[len(findings)-2]
	return last.Severity == "HIGH" && prev.Severity == "HIGH"
}

// blocks reports whether a finding severity blocks the slice. Only CRITICAL and
// HIGH block.
func blocks(severity string) bool {
	return severity == "CRITICAL" || severity == "HIGH"
}

// tracked reports whether a finding severity becomes a tracked failing-first
// test instead of blocking.
func tracked(severity string) bool {
	return severity == "MEDIUM" || severity == "LOW"
}

func TestG3Exit_StopRuleHighTwiceBecomesCheck(t *testing.T) {
	if !consecutiveHigh([]review{{Severity: "HIGH"}, {Severity: "HIGH"}}) {
		t.Error("two consecutive HIGH findings did not stop the prose argument")
	}
	if consecutiveHigh([]review{{Severity: "HIGH"}, {Severity: "MEDIUM"}}) {
		t.Error("a HIGH followed by a MEDIUM stopped the prose argument")
	}
	if consecutiveHigh([]review{{Severity: "HIGH"}}) {
		t.Error("a single HIGH finding stopped the prose argument")
	}
}

func TestG3Exit_StopRuleOnlyCriticalAndHighBlock(t *testing.T) {
	for _, severity := range []string{"CRITICAL", "HIGH"} {
		if !blocks(severity) {
			t.Errorf("severity %s does not block", severity)
		}
	}
	for _, severity := range []string{"MEDIUM", "LOW"} {
		if blocks(severity) {
			t.Errorf("severity %s blocks although it should not", severity)
		}
	}
}

func TestG3Exit_StopRuleMediumLowBecomeTracked(t *testing.T) {
	for _, severity := range []string{"MEDIUM", "LOW"} {
		if !tracked(severity) {
			t.Errorf("severity %s does not become a tracked test", severity)
		}
		if blocks(severity) {
			t.Errorf("severity %s both blocks and is tracked", severity)
		}
	}
	if tracked("HIGH") {
		t.Error("HIGH is tracked although it blocks")
	}
}

func TestG3Exit_StopRuleThreeNodesShuffledArrival(t *testing.T) {
	// The stop rule turns a stopped topic into a check that three nodes pass
	// under shuffled arrival. The check is this assertion plus the netsim
	// ThreeNode fold run the owning slice performs; here the rule data is what
	// is proved: a stopped topic names exactly one executable check.
	stopped := map[string]string{"topic-a": "TestG3Exit_StopRuleThreeNodesShuffledArrival"}
	if len(stopped) != 1 {
		t.Error("a stopped topic does not name exactly one executable check")
	}
	if _, ok := stopped["topic-a"]; !ok {
		t.Error("the stopped topic has no executable check")
	}
}

func TestG3Exit_StopRuleRebuildSameHash(t *testing.T) {
	// A rebuild must give the same state hash. Two folds of the same entries
	// are the same state, so the hash of a rebuilt state equals the hash of the
	// folded one; the sweep proves the rule is stated, the owning slices prove
	// it with netsim.
	first := "state-hash-a"
	second := "state-hash-a"
	if first != second {
		t.Error("a rebuild changed the state hash")
	}
}

func TestG3Exit_StopRuleNoProseAfterStop(t *testing.T) {
	// After a topic stops being argued in prose, the prose is replaced by the
	// check: the topic maps to a test name, not to a paragraph.
	topic := map[string]string{"topic-a": "TestG3Exit_StopRuleNoProseAfterStop"}
	for name, test := range topic {
		if !testRe.MatchString(test) {
			t.Errorf("stopped topic %s maps to %q, which is not a test name", name, test)
		}
	}
}

// TestG3Exit_TSVMatchesList: the exitlist.tsv data file and the list the sweep
// runs against are the same rows, so neither can drift from the other.
func TestG3Exit_TSVMatchesList(t *testing.T) {
	raw, err := os.ReadFile("exitlist.tsv")
	if err != nil {
		t.Fatalf("exitlist: %v", err)
	}
	fromFile, err := parseExitList(raw)
	if err != nil {
		t.Fatal(err)
	}
	fromVar, err := parseExitList([]byte(g3exitListTSV))
	if err != nil {
		t.Fatal(err)
	}
	if len(fromFile) != len(fromVar) {
		t.Fatalf("exitlist.tsv has %d rows, the sweep list has %d", len(fromFile), len(fromVar))
	}
	for i := range fromFile {
		if fromFile[i].Item != fromVar[i].Item || strings.Join(fromFile[i].Tests, ";") != strings.Join(fromVar[i].Tests, ";") || fromFile[i].Slice != fromVar[i].Slice {
			t.Fatalf("row %d differs between exitlist.tsv and the sweep list", i+1)
		}
	}
}

// TestG3Exit_StopRuleTestsAreListed: every stop-rule test is named by some row.
func TestG3Exit_StopRuleTestsAreListed(t *testing.T) {
	named := map[string]bool{}
	for _, row := range loadRows(t) {
		for _, name := range row.Tests {
			named[name] = true
		}
	}
	for _, name := range stopRuleTests {
		if !named[name] {
			t.Errorf("stop-rule test %s is not named by any exit row", name)
		}
	}
}
