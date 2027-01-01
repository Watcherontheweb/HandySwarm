// Package exittest4 docs checks: the Gate 4 turn spec document must stay
// honest. These tests read docs/specs/gate4-turns.md and the exit sweep in
// exit_test.go and fail when the document drifts from the code: a missing
// exit test name, a missing route or status code, a missing section, or a
// private detail (home-directory path, IP address, local or tailnet host name, email) in
// the document. No network, no clock, no files outside the repo.
package exittest4

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// findDoc walks up from the working directory until it finds
// docs/specs/gate4-turns.md, so the test works whether docs/ sits at the
// repository root or inside the Go module directory.
func findDoc(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("working directory: %v", err)
	}
	for i := 0; i < 8; i++ {
		cand := filepath.Join(dir, "docs", "specs", "gate4-turns.md")
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatalf("docs/specs/gate4-turns.md not found above %s", filepath.Base(dir))
	return ""
}

func readDoc(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(findDoc(t))
	if err != nil {
		t.Fatalf("read the spec document: %v", err)
	}
	return string(raw)
}

// TestG4Docs_ExitTestsListed proves every TestG4Exit_ function in
// exit_test.go appears by name in the document's exit list.
func TestG4Docs_ExitTestsListed(t *testing.T) {
	doc := readDoc(t)
	raw, err := os.ReadFile(filepath.Join(".", "exit_test.go"))
	if err != nil {
		t.Fatalf("read exit_test.go: %v", err)
	}
	re := regexp.MustCompile(`func (TestG4Exit_\w+)\(`)
	matches := re.FindAllStringSubmatch(string(raw), -1)
	if len(matches) == 0 {
		t.Fatalf("no TestG4Exit_ functions found in exit_test.go")
	}
	for _, m := range matches {
		name := m[1]
		if !strings.Contains(doc, name) {
			t.Errorf("exit test %s is not listed in docs/specs/gate4-turns.md", name)
		}
	}
}

// TestG4Docs_RoutesListed proves the three turn routes and the status code
// each success answer maps to appear in the document, on the same line as
// the route, and that the refusal codes appear too.
func TestG4Docs_RoutesListed(t *testing.T) {
	doc := readDoc(t)
	type want struct {
		route string
		code  string
	}
	wants := []want{
		{route: "POST /v1/turn/request", code: "202"},
		{route: "POST /v1/turn/{id}/stream", code: "200"},
		{route: "POST /v1/turn/{id}/cancel", code: "204"},
	}
	for _, w := range wants {
		found := false
		for _, line := range strings.Split(doc, "\n") {
			if strings.Contains(line, w.route) && strings.Contains(line, w.code) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("route %s with status %s is not documented", w.route, w.code)
		}
	}
	for _, code := range []string{"400", "401", "404", "405", "409", "500", "503"} {
		if !strings.Contains(doc, code) {
			t.Errorf("refusal status %s is not documented", code)
		}
	}
}

// TestG4Docs_NoPrivateDetails proves the document carries no home path, no
// IP address, no local or tailnet host name and no email address.
func TestG4Docs_NoPrivateDetails(t *testing.T) {
	doc := readDoc(t)
	if strings.Contains(doc, "/ho"+"me/") {
		t.Errorf("document carries a home-directory path")
	}
	ipRe := regexp.MustCompile(`\b[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\b`)
	if m := ipRe.FindString(doc); m != "" {
		t.Errorf("document carries an IP address: %s", m)
	}
	for _, needle := range []string{"." + "local", "." + "ts" + ".net"} {
		if strings.Contains(doc, needle) {
			t.Errorf("document carries a %s name", needle)
		}
	}
	emailRe := regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	if m := emailRe.FindString(doc); m != "" {
		t.Errorf("document carries an email address")
	}
}

// TestG4Docs_SectionsPresent proves every required section title appears as
// a heading in the document.
func TestG4Docs_SectionsPresent(t *testing.T) {
	doc := readDoc(t)
	sections := []string{
		"Turn lifecycle",
		"Routes",
		"Cancel",
		"Lease fencing",
		"Slots and class switch",
		"Admission",
		"Gateway doctor",
		"Turn entries",
		"What Gate 4 does not do",
		"Exit list",
	}
	for _, s := range sections {
		if !strings.Contains(doc, "## "+s) {
			t.Errorf("section %q is missing from the document", s)
		}
	}
}
