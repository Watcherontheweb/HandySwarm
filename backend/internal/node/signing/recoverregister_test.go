package signing_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/brand"
	"skeinworks/shim/internal/node/peer"
	"skeinworks/shim/internal/node/signing"
)

type fakeRegistrar struct {
	challenges []string // "token|node|tab"
	registers  []string // "token|node|tab|tag|cd|att"
	refuse     bool
}

func (f *fakeRegistrar) Challenge(token, node, tab string) ([]byte, error) {
	f.challenges = append(f.challenges, token+"|"+node+"|"+tab)
	if f.refuse {
		return nil, errors.New("refused for a reason the page must not see")
	}
	return []byte("challenge-bytes-32-long-xxxxxxxx"), nil
}

func (f *fakeRegistrar) Register(token, node, tab, tag string, cd, att []byte) (string, error) {
	f.registers = append(f.registers, strings.Join([]string{token, node, tab, tag, string(cd), string(att)}, "|"))
	if f.refuse {
		return "", errors.New("refused for a reason the page must not see")
	}
	return "ABCD-EFGH", nil
}

func newRegisterEnv(t *testing.T, reg signing.RecoverRegistrar) *testEnv {
	t.Helper()
	env := newTestEnv(t)
	env.handler = signing.NewHandler(signing.HandlerConfig{
		Whois:           env.whois,
		Bucket:          peer.NewBucket(1000, 100, func() int64 { return env.now }),
		Store:           env.store,
		Hostnames:       []string{testHost},
		Origins:         []string{"https://" + testHost},
		RPID:            testHost,
		Logger:          func(line string) { *env.logs = append(*env.logs, line) },
		RecoverRegister: reg,
	})
	return env
}

var regToken = strings.Repeat("ab", 32)

func TestG2RecoverRegisterHTTP_ChallengeAndRegister(t *testing.T) {
	f := &fakeRegistrar{}
	env := newRegisterEnv(t, f)
	rw := env.do(t, http.MethodPost, signing.RecoverRegisterPath, `{"phase":"challenge","token":"`+regToken+`","tab_session_id":"tab-1"}`, testHost)
	if rw.Code != http.StatusOK {
		t.Fatalf("challenge: %d %s", rw.Code, rw.Body.String())
	}
	var ch map[string]any
	_ = json.Unmarshal(rw.Body.Bytes(), &ch)
	if ch["challenge_type"] != "sheet-recover-register" || ch["challenge"] != base64.RawURLEncoding.EncodeToString([]byte("challenge-bytes-32-long-xxxxxxxx")) ||
		ch["rp_id"] != testHost || ch["user_id"] == "" {
		t.Fatalf("challenge answer: %v", ch)
	}
	if len(f.challenges) != 1 || f.challenges[0] != regToken+"|"+testPeerNode+"|tab-1" {
		t.Fatalf("registrar saw %v", f.challenges)
	}
	body := `{"phase":"register","token":"` + regToken + `","tab_session_id":"tab-1","device_tag":"personal","client_data_json":"` +
		base64.RawURLEncoding.EncodeToString([]byte("cd")) + `","attestation_object":"` + base64.RawURLEncoding.EncodeToString([]byte("att")) + `"}`
	rw = env.do(t, http.MethodPost, signing.RecoverRegisterPath, body, testHost)
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), `"code":"ABCD-EFGH"`) {
		t.Fatalf("register: %d %s", rw.Code, rw.Body.String())
	}
	if len(f.registers) != 1 || f.registers[0] != regToken+"|"+testPeerNode+"|tab-1|personal|cd|att" {
		t.Fatalf("registrar saw %v", f.registers)
	}
	checkSecurityHeaders(t, rw)
}

func TestG2RecoverRegisterHTTP_RefusalsSayNothing(t *testing.T) {
	f := &fakeRegistrar{refuse: true}
	env := newRegisterEnv(t, f)
	rw := env.do(t, http.MethodPost, signing.RecoverRegisterPath, `{"phase":"challenge","token":"`+regToken+`","tab_session_id":"tab-1"}`, testHost)
	if rw.Code != http.StatusForbidden || strings.Contains(rw.Body.String(), "reason") {
		t.Fatalf("refused challenge: %d %s", rw.Code, rw.Body.String())
	}
	for name, body := range map[string]string{
		"unknown field": `{"phase":"challenge","token":"` + regToken + `","tab_session_id":"tab-1","words":"x"}`,
		"no tab":        `{"phase":"challenge","token":"` + regToken + `"}`,
		"bad phase":     `{"phase":"sign","token":"` + regToken + `","tab_session_id":"tab-1"}`,
		"bad base64":    `{"phase":"register","token":"` + regToken + `","tab_session_id":"tab-1","client_data_json":"!!","attestation_object":"AA"}`,
		"trailing":      `{"phase":"challenge","token":"` + regToken + `","tab_session_id":"tab-1"}{}`,
	} {
		if rw := env.do(t, http.MethodPost, signing.RecoverRegisterPath, body, testHost); rw.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, rw.Code)
		}
	}
	for _, line := range *env.logs {
		if strings.Contains(line, regToken) {
			t.Fatal("a log line carries the ceremony token")
		}
	}
	// Without a registrar the route is not there.
	if rw := newTestEnv(t).do(t, http.MethodPost, signing.RecoverRegisterPath, `{"phase":"challenge","token":"`+regToken+`","tab_session_id":"tab-1"}`, testHost); rw.Code != http.StatusNotFound {
		t.Fatalf("unwired route: %d", rw.Code)
	}
}

func TestG2RecoverRegisterHTTP_PageIsServed(t *testing.T) {
	env := newRegisterEnv(t, &fakeRegistrar{})
	page := env.do(t, http.MethodGet, signing.RecoverRegisterPath, "", testHost)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `src="/static/page_recover.js"`) {
		t.Fatalf("page: %d", page.Code)
	}
	js := env.do(t, http.MethodGet, "/static/page_recover.js", "", testHost)
	src, _ := os.ReadFile("page_recover.js")
	if js.Code != http.StatusOK || !bytes.Equal(js.Body.Bytes(), brand.Script(src)) || !strings.HasPrefix(js.Header().Get("Content-Type"), "application/javascript") {
		t.Fatalf("asset: %d", js.Code)
	}
}

func TestG2RecoverRegisterPage_JS(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("node is required to run the signing page tests: %v", err)
	}
	dir, err := filepath.Abs("pagetest")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, "--test", filepath.Join(dir, "recover.test.mjs"))
	cmd.Dir = ".."
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("node recovery page tests failed: %v\n%s", err, out)
	}
}

func TestG2RecoverRegisterPage_SourceHasNoForbiddenConstructs(t *testing.T) {
	src, err := os.ReadFile("page_recover.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"innerHTML", "eval(", "document.cookie", "setTimeout", "setInterval", "localStorage", "console."} {
		if strings.Contains(string(src), bad) {
			t.Errorf("page_recover.js contains %s", bad)
		}
	}
}
