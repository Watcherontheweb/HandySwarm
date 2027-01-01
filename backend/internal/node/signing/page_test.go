package signing

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// runNodeJS runs the signing page tests with node, filtering to tests whose
// name matches pattern. It fails if node is missing.
func runNodeJS(t *testing.T, pattern string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("node is required to run the signing page tests: %v", err)
	}
	dir, err := filepath.Abs("pagetest")
	if err != nil {
		t.Fatalf("resolve pagetest dir: %v", err)
	}
	args := []string{"--test"}
	if pattern != "" {
		args = append(args, "--test-name-pattern="+pattern)
	}
	args = append(args, filepath.Join(dir, "page.test.mjs"))
	cmd := exec.Command(node, args...)
	cmd.Dir = ".."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node page tests failed: %v\n%s", err, out)
	}
}

func TestG2SigningPage_Boot(t *testing.T) {
	runNodeJS(t, "TestG2SigningPage_(FragmentNonce|Tab|Exchange|Reload|NoNonce|SameTab)")
}

func TestG2SigningPage_Decode(t *testing.T) {
	runNodeJS(t, "TestG2SigningPage_(StrictDecode|Summary|RecomputedHash|HashMismatch)")
}

func TestG2SigningPage_Ceremony(t *testing.T) {
	runNodeJS(t, "TestG2SigningPage_(Ceremony|TypedChallenge|SubmitBody|Cancel)")
}

func TestG2SigningPage_Redress(t *testing.T) {
	runNodeJS(t, "TestG2SigningPage_(NoOptionPreselected|EnterDoesNothing|ButtonsDisabled|ApproveAlways)")
}

func TestG2SigningPage_NoCookies(t *testing.T) {
	runNodeJS(t, "TestG2SigningPage_(ForeignCredential|FetchUsesNoStore)")
}

func TestG2SigningPage_SourceHasNoForbiddenConstructs(t *testing.T) {
	files := []string{"page.js", "page_decode.js", "page_ceremony.js"}
	banned := []*regexp.Regexp{
		regexp.MustCompile(`innerHTML`),
		regexp.MustCompile(`\beval\s*\(`),
		regexp.MustCompile(`document\.cookie`),
		regexp.MustCompile(`setTimeout`),
		regexp.MustCompile(`setInterval`),
	}
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		src := string(data)
		for _, re := range banned {
			if re.MatchString(src) {
				t.Errorf("%s contains forbidden construct %s", name, re)
			}
		}
		if strings.Contains(src, "localStorage") {
			t.Errorf("%s references localStorage", name)
		}
	}
}
