package api_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/api"
)

type g247Reload struct{ got string }

func (f *g247Reload) Reload(id string) (bool, error) { f.got = id; return true, nil }

// G2-47: the node socket's ServeHTTP hands the passkey (G2-45), recovery (G2-51) and idle lock (G2-50) paths to
// their registered handlers; with nothing registered each answers 503 (unwired), never 404 (unrouted).
func TestG2Routes_PasskeyRecoveryAndIdleLockPathsAreRouted(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := api.New(api.Config{StateDir: dir, Socket: filepath.Join(dir, "api.sock")})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, p := range []string{"/v1/signin/open", "/v1/session/nonce", "/v1/recover/active", "/v1/lock/state"} {
		r := httptest.NewRequest(http.MethodPost, p, strings.NewReader("{}"))
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code == http.StatusNotFound {
			t.Errorf("%s is not routed (404)", p)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/v1/nothing", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("an unknown path answered %d", w.Code)
	}
}

// G2-47a: /v1/session/reload goes to the reload handler, not to the passkey handler that owns /v1/session/.
func TestG2Routes_ReloadIsRoutedBeforeThePasskeyPrefix(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := api.New(api.Config{StateDir: dir, Socket: filepath.Join(dir, "api.sock")})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	f := &g247Reload{}
	api.RegisterReload(s, f)
	r := httptest.NewRequest(http.MethodPost, "/v1/session/reload", strings.NewReader(`{"session_id":"s1"}`))
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusOK || f.got != "s1" || !strings.Contains(w.Body.String(), `"ended":true`) {
		t.Fatalf("reload answered %d %q (service saw %q)", w.Code, w.Body.String(), f.got)
	}
}
