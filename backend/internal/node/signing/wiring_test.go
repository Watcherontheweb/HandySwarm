package signing_test

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// The shell loads the page modules in order, then the small launcher that boots the page.
func TestG2SigningWiring_ShellLoadsPageScriptsInOrder(t *testing.T) {
	env := newTestEnv(t)
	html := env.do(t, http.MethodGet, "/sign/anything", "", testHost)
	if html.Code != http.StatusOK {
		t.Fatalf("shell: code = %d", html.Code)
	}
	body := html.Body.String()
	want := []string{"/static/page_decode.js", "/static/page_ceremony.js", "/static/page.js", "/static/shell.js"}
	last := -1
	for _, src := range want {
		i := strings.Index(body, `<script src="`+src+`"></script>`)
		if i < 0 {
			t.Fatalf("shell has no script tag for %s", src)
		}
		if i < last {
			t.Fatalf("script tag for %s is out of order", src)
		}
		last = i
	}
	// the strict CSP allows no inline script and no inline style
	for _, m := range regexp.MustCompile(`(?is)<script[^>]*>`).FindAllString(body, -1) {
		if !strings.Contains(m, " src=") {
			t.Fatalf("inline script tag: %s", m)
		}
	}
	if strings.Contains(strings.ToLower(body), "style=") || strings.Contains(strings.ToLower(body), "<style") {
		t.Fatalf("inline style in the shell")
	}
}

func TestG2SigningWiring_PageScriptsAreServed(t *testing.T) {
	env := newTestEnv(t)
	for _, p := range []string{"/static/page_decode.js", "/static/page_ceremony.js", "/static/page.js", "/static/shell.js"} {
		rec := env.do(t, http.MethodGet, p, "", testHost)
		if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
			t.Fatalf("%s: code = %d", p, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/javascript") {
			t.Fatalf("%s: content type %q", p, ct)
		}
		checkSecurityHeaders(t, rec)
	}
	// only the named assets: nothing else under /static/ is served
	if rec := env.do(t, http.MethodGet, "/static/page_test.go", "", testHost); rec.Code != http.StatusNotFound {
		t.Fatalf("unnamed asset served: %d", rec.Code)
	}
}

// shell.js is now only the launcher: it boots the page and no longer carries the placeholder flow.
func TestG2SigningWiring_ShellScriptIsOnlyTheLauncher(t *testing.T) {
	env := newTestEnv(t)
	js := env.do(t, http.MethodGet, "/static/shell.js", "", testHost).Body.String()
	if !strings.Contains(js, "skeinSigningPage") || !strings.Contains(js, ".boot(") {
		t.Fatalf("shell.js does not boot the page")
	}
	if strings.Contains(js, "TODO(G2)") || strings.Contains(js, "fetch(") {
		t.Fatalf("shell.js still carries the placeholder flow")
	}
}
