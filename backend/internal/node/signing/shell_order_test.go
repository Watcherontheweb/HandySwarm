package signing

import (
	"os"
	"regexp"
	"testing"
)

// G2-47b: the served shell must load the scripts in the fixed order and must
// carry no inline script, so the CSP stays unchanged.

func readShellHTML(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("shell.html")
	if err != nil {
		t.Fatalf("read shell.html: %v", err)
	}
	return string(raw)
}

func TestG2Shell_ScriptOrder(t *testing.T) {
	src := readShellHTML(t)
	re := regexp.MustCompile(`<script src="/static/([^"]+)"></script>`)
	matches := re.FindAllStringSubmatch(src, -1)
	if len(matches) == 0 {
		t.Fatal("shell.html lists no external scripts")
	}
	index := map[string]int{}
	for i, m := range matches {
		index[m[1]] = i
	}
	required := []string{"page_guard.js", "page_decode.js", "page_signin_return.js", "page_signin.js", "shell.js"}
	for _, name := range required {
		if _, ok := index[name]; !ok {
			t.Fatalf("shell.html does not load %s", name)
		}
	}
	pairs := []struct{ before, after string }{
		{"page_guard.js", "page_decode.js"},
		{"page_signin_return.js", "shell.js"},
		{"page_signin.js", "shell.js"},
	}
	for _, p := range pairs {
		if index[p.before] > index[p.after] {
			t.Fatalf("shell.html loads %s after %s", p.before, p.after)
		}
	}
}

func TestG2Shell_NoInlineScript(t *testing.T) {
	src := readShellHTML(t)
	total := len(regexp.MustCompile(`<script`).FindAllString(src, -1))
	withSrc := len(regexp.MustCompile(`<script[^>]+src=`).FindAllString(src, -1))
	if total != withSrc {
		t.Fatalf("shell.html contains an inline script (%d script tags, %d with src)", total, withSrc)
	}
}
