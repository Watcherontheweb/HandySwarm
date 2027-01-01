package lifecycle

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestDesktopSigningRepeatDoesNotOpenAnotherTab records the system-browser
// command instead of starting a browser. A second, different sign-in URL while
// the first is still pending must not launch another tab. The same URL may be
// opened again, which is how a person reopens a tab they closed by mistake.
// After the stand-in popup reports that the app closed it, a new sign-in opens.
func TestDesktopSigningRepeatDoesNotOpenAnotherTab(t *testing.T) {
	var opened []string
	opener := &ExternalOpener{GOOS: "linux", Port: func() int { return 8787 }, Run: func(name string, args ...string) error {
		opened = append(opened, name+" "+args[len(args)-1])
		return nil
	}}
	h := SigningHandoff(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html><head></head><body>ui</body></html>"))
	}), opener, func() int { return 8787 })

	post := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "http://wails"+path, strings.NewReader(body))
		req.Header.Set(desktopHeader, "1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	first := `{"url":"http://127.0.0.1:8787/signin/one#nonce=a&key=b"}`
	second := `{"url":"http://127.0.0.1:8787/signin/two#nonce=c&key=d"}`
	if rec := post(SigningBridgePath, first); rec.Code != 200 {
		t.Fatalf("first open = %d", rec.Code)
	}
	if len(opened) != 1 {
		t.Fatalf("first open launched %v", opened)
	}
	if rec := post(SigningBridgePath, second); rec.Code != 200 {
		t.Fatalf("repeat open = %d", rec.Code)
	}
	if len(opened) != 1 {
		t.Fatalf("repeat while pending opened another tab: %v", opened)
	}
	if rec := post(SigningBridgePath, first); rec.Code != 200 {
		t.Fatalf("reopen = %d", rec.Code)
	}
	if len(opened) != 2 || !strings.Contains(opened[1], "/signin/one") {
		t.Fatalf("same pending URL should reopen: %v", opened)
	}
	if rec := post(SigningDonePath, `{}`); rec.Code != 200 {
		t.Fatalf("done = %d", rec.Code)
	}
	if rec := post(SigningBridgePath, second); rec.Code != 200 {
		t.Fatalf("after done = %d", rec.Code)
	}
	if len(opened) != 3 || !strings.Contains(opened[2], "/signin/two") {
		t.Fatalf("new sign-in after the previous one ended should open: %v", opened)
	}
	if !strings.HasPrefix(opened[0], "xdg-open ") {
		t.Fatalf("recorder saw %q, want xdg-open", opened[0])
	}
}

func TestDesktopSigningPendingEndsForExpiryAndOtherKinds(t *testing.T) {
	var opened []string
	now := time.Unix(1_700_000_000, 0)
	opener := &ExternalOpener{GOOS: "linux", Port: func() int { return 8787 }, PendingTTL: time.Minute, Now: func() time.Time { return now }, Run: func(name string, args ...string) error {
		opened = append(opened, args[len(args)-1])
		return nil
	}}
	h := SigningHandoff(http.NotFoundHandler(), opener, func() int { return 8787 })
	post := func(path, body string) {
		req := httptest.NewRequest("POST", "http://wails"+path, strings.NewReader(body))
		req.Header.Set(desktopHeader, "1")
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	post(SigningBridgePath, `{"url":"http://127.0.0.1:8787/signin/one#nonce=a&key=b"}`)
	post(SigningBridgePath, `{"url":"http://127.0.0.1:8787/signin/two#nonce=c&key=d"}`)
	if len(opened) != 1 {
		t.Fatalf("same-kind repeat while pending opened %v", opened)
	}
	post(SigningBridgePath, `{"url":"http://127.0.0.1:8787/signin/unlock/u1#nonce=e&key=f"}`)
	if len(opened) != 2 || !strings.Contains(opened[1], "/signin/unlock/") {
		t.Fatalf("different kind should open: %v", opened)
	}
	opener.ClearPendingSigning()
	post(SigningBridgePath, `{"url":"http://127.0.0.1:8787/signin/three#nonce=g&key=h"}`)
	if len(opened) != 3 {
		t.Fatalf("after cancel/close %v", opened)
	}
	now = now.Add(2 * time.Minute)
	post(SigningBridgePath, `{"url":"http://127.0.0.1:8787/signin/four#nonce=i&key=j"}`)
	if len(opened) != 4 || !strings.Contains(opened[3], "/signin/four") {
		t.Fatalf("after expiry %v", opened)
	}
}
