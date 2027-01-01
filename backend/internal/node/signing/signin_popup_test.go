package signing

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// fakeSigning stands in for G2-16's handler: it sends the same-origin COOP on everything.
var fakeSigning = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
	rw.Header().Set("Content-Security-Policy", securityPolicy)
	rw.WriteHeader(http.StatusOK)
	_, _ = rw.Write([]byte("shell"))
})

func TestG2FX9Popup_SignInPathsKeepTheOpener(t *testing.T) {
	h := KeepSignInOpener(fakeSigning)
	for path, want := range map[string]string{
		"/signin/req-1":    signInOpenerPolicy,
		"/signin/exchange": signInOpenerPolicy,
		"/sign/req-1":      "same-origin",
		"/":                "same-origin",
		"/signinx":         "same-origin",
		"/static/shell.js": "same-origin",
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "https://signer.example.test"+path, nil))
		if got := rec.Header().Get("Cross-Origin-Opener-Policy"); got != want {
			t.Errorf("%s: COOP %q, want %q", path, got, want)
		}
		if rec.Header().Get("Content-Security-Policy") != securityPolicy || rec.Body.String() != "shell" {
			t.Errorf("%s: other headers or body changed", path)
		}
	}
}

func TestG2FX9Popup_ServesTheReturnScript(t *testing.T) {
	h := KeepSignInOpener(fakeSigning)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "https://signer.example.test/static/page_signin_return.js", nil))
	want, err := os.ReadFile("page_signin_return.js")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Code != 200 || rec.Body.String() != string(want) {
		t.Fatalf("status %d", rec.Code)
	}
	for k, v := range map[string]string{"Content-Type": "application/javascript; charset=utf-8", "Content-Security-Policy": securityPolicy,
		"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Cross-Origin-Opener-Policy": "same-origin"} {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("%s = %q", k, got)
		}
	}
	if rec.Header().Get("Set-Cookie") != "" {
		t.Fatal("a cookie was set")
	}
	post := httptest.NewRecorder()
	h.ServeHTTP(post, httptest.NewRequest("POST", "https://signer.example.test/static/page_signin_return.js", nil))
	if post.Body.String() != "shell" {
		t.Fatal("a POST to the script path did not reach the signing handler")
	}
}

func TestG2FX9Popup_ReturnScript(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("node is required to run the signing page tests: %v", err)
	}
	dir, err := filepath.Abs("pagetest")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, "--test", filepath.Join(dir, "signin_return.test.mjs"))
	cmd.Dir = ".."
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("node popup tests failed: %v\n%s", err, out)
	}
}
