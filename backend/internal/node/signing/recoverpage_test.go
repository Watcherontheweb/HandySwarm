package signing_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/peer"
	"skeinworks/shim/internal/node/sheet"
	"skeinworks/shim/internal/node/signing"
)

type fixedHead struct{}

func (fixedHead) ActiveSheetGeneration() (uint32, error) { return 1, nil }
func (fixedHead) SheetGeneration(uint32) (ed25519.PublicKey, string, bool, error) {
	return nil, "", false, nil
}

type fakePageCeremony struct {
	calls  []string
	refuse bool
}

func (f *fakePageCeremony) Head() (string, uint32, error) {
	f.calls = append(f.calls, "head")
	return "hh-test", 1, nil
}

func (f *fakePageCeremony) Open(gen uint32, node, tab string) (string, []byte, error) {
	f.calls = append(f.calls, "open|"+node+"|"+tab)
	if f.refuse {
		return "", nil, errors.New("refused for a reason the page must not see")
	}
	return "cer-1", []byte("challenge-bytes-32-long-xxxxxxxx"), nil
}

func (f *fakePageCeremony) Register(_ context.Context, id, node, tab, tag string, cd, att, pub, rcpt []byte) ([]byte, error) {
	f.calls = append(f.calls, strings.Join([]string{"register", id, node, tab, tag, string(cd), string(att), hex.EncodeToString(pub), hex.EncodeToString(rcpt)}, "|"))
	if f.refuse {
		return nil, errors.New("refused for a reason the page must not see")
	}
	return []byte(`{"kind":"sheet.recover"}`), nil
}

func (f *fakePageCeremony) Sign(id, node, tab string, sig []byte) (uint64, error) {
	f.calls = append(f.calls, "sign|"+id+"|"+node+"|"+tab+"|"+string(sig))
	if f.refuse {
		return 0, errors.New("refused for a reason the page must not see")
	}
	return 2, nil
}

func newPageEnv(t *testing.T, f signing.RecoverPageCeremony, withRecover bool) (*testEnv, *signing.RecoverSheet) {
	t.Helper()
	env := newTestEnv(t)
	var rs *signing.RecoverSheet
	if withRecover {
		var err error
		rs, err = signing.NewRecoverSheet(signing.RecoverSheetConfig{Head: fixedHead{}, Clock: func() int64 { return env.now }, Rand: strings.NewReader(strings.Repeat("r", 4096))})
		if err != nil {
			t.Fatal(err)
		}
	}
	env.handler = signing.NewHandler(signing.HandlerConfig{
		Whois:       env.whois,
		Bucket:      peer.NewBucket(1000, 100, func() int64 { return env.now }),
		Store:       env.store,
		Hostnames:   []string{testHost},
		Origins:     []string{"https://" + testHost},
		RPID:        testHost,
		Logger:      func(line string) { *env.logs = append(*env.logs, line) },
		Recover:     rs,
		RecoverPage: f,
	})
	return env, rs
}

func TestG2RecoverPageHTTP_PhasesReachTheNodeCeremony(t *testing.T) {
	f := &fakePageCeremony{}
	env, _ := newPageEnv(t, f, true)
	post := func(body string) map[string]any {
		t.Helper()
		rw := env.do(t, http.MethodPost, signing.RecoverPagePath, body, testHost)
		if rw.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", body, rw.Code, rw.Body.String())
		}
		checkSecurityHeaders(t, rw)
		var out map[string]any
		_ = json.Unmarshal(rw.Body.Bytes(), &out)
		return out
	}
	if h := post(`{"phase":"head","tab_session_id":"tab-1"}`); h["household"] != "hh-test" || h["generation"] != float64(1) {
		t.Fatalf("head: %v", h)
	}
	// An open needs a recovery credential the sheet route issued; an unknown one is refused before the ceremony.
	if rw := env.do(t, http.MethodPost, signing.RecoverPagePath, `{"phase":"open","tab_session_id":"tab-1","credential":"nope"}`, testHost); rw.Code != http.StatusForbidden {
		t.Fatalf("open without a credential: %d", rw.Code)
	}
	pub := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("p", 32)))
	rcpt := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("q", 32)))
	reg := post(`{"phase":"register","tab_session_id":"tab-1","ceremony_id":"cer-1","device_tag":"shared","client_data_json":"Y2Q","attestation_object":"YXR0","new_sign_pub":"` + pub + `","new_age_recipient":"` + rcpt + `"}`)
	if reg["entry"] != `{"kind":"sheet.recover"}` {
		t.Fatalf("register: %v", reg)
	}
	if d := post(`{"phase":"sign","tab_session_id":"tab-1","ceremony_id":"cer-1","sig":"c2ln"}`); d["fold_pos"] != float64(2) {
		t.Fatalf("sign: %v", d)
	}
	want := []string{"head",
		"register|cer-1|" + testPeerNode + "|tab-1|shared|cd|att|" + hex.EncodeToString([]byte(strings.Repeat("p", 32))) + "|" + hex.EncodeToString([]byte(strings.Repeat("q", 32))),
		"sign|cer-1|" + testPeerNode + "|tab-1|sig"}
	if strings.Join(f.calls, "|\n") != strings.Join(want, "|\n") {
		t.Fatalf("ceremony saw %q", f.calls)
	}
}

func TestG2RecoverPageHTTP_NoFieldForWordsOrKeys(t *testing.T) {
	f := &fakePageCeremony{}
	env, _ := newPageEnv(t, f, true)
	for name, body := range map[string]string{
		"words":           `{"phase":"head","tab_session_id":"tab-1","words":"a b c"}`,
		"seed":            `{"phase":"head","tab_session_id":"tab-1","seed":"00"}`,
		"private key":     `{"phase":"register","tab_session_id":"tab-1","ceremony_id":"c","sign_priv":"00"}`,
		"no tab":          `{"phase":"head"}`,
		"head with extra": `{"phase":"head","tab_session_id":"tab-1","ceremony_id":"c"}`,
		"sign with keys":  `{"phase":"sign","tab_session_id":"tab-1","ceremony_id":"c","sig":"c2ln","new_sign_pub":"AA=="}`,
		"bad phase":       `{"phase":"prove","tab_session_id":"tab-1"}`,
		"trailing":        `{"phase":"head","tab_session_id":"tab-1"}{}`,
	} {
		if rw := env.do(t, http.MethodPost, signing.RecoverPagePath, body, testHost); rw.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, rw.Code)
		}
	}
	if len(f.calls) != 0 {
		t.Fatalf("refused bodies reached the ceremony: %v", f.calls)
	}
	// Without the sheet route the page route is not there: it has no credential to redeem.
	env2, _ := newPageEnv(t, f, false)
	if rw := env2.do(t, http.MethodPost, signing.RecoverPagePath, `{"phase":"head","tab_session_id":"tab-1"}`, testHost); rw.Code != http.StatusNotFound {
		t.Fatalf("unwired route: %d", rw.Code)
	}
}

func TestG2RecoverPageHTTP_PageAndAssetsAreServed(t *testing.T) {
	env, _ := newPageEnv(t, &fakePageCeremony{}, true)
	page := env.do(t, http.MethodGet, signing.RecoverPagePath, "", testHost)
	for _, src := range []string{"/static/page_sheet_words.js", "/static/page_sheet.js", "/static/page_recover_sheet.js"} {
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `src="`+src+`"`) {
			t.Fatalf("page does not load %s", src)
		}
		js := env.do(t, http.MethodGet, src, "", testHost)
		if js.Code != http.StatusOK || !strings.HasPrefix(js.Header().Get("Content-Type"), "application/javascript") {
			t.Fatalf("%s: %d", src, js.Code)
		}
	}
	words := env.do(t, http.MethodGet, "/static/page_sheet_words.js", "", testHost).Body.String()
	list := sheet.WordList()
	if !strings.HasPrefix(words, "globalThis.skeinSheetWords = Object.freeze([") || !strings.Contains(words, `"`+list[0]+`","`+list[1]+`"`) || len(list) != 2048 {
		t.Fatal("the word list script is not the sheet word list")
	}
}

func TestG2RecoverSheetPage_JS(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("node is required to run the signing page tests: %v", err)
	}
	dir, err := filepath.Abs("pagetest")
	if err != nil {
		t.Fatal(err)
	}
	seed, err := sheet.NewSeed(strings.NewReader(strings.Repeat("\x5c", 32)))
	if err != nil {
		t.Fatal(err)
	}
	const household, gen = "hh-vector", uint32(3)
	words := sheet.Encode(seed, gen, sheet.HouseholdFingerprint(household))
	k, err := sheet.Derive(seed, household, gen)
	if err != nil {
		t.Fatal(err)
	}
	var seedHex string
	seed.Use(func(b []byte) { seedHex = hex.EncodeToString(b) })
	vec, _ := json.Marshal(map[string]any{
		"words": words, "household": household, "generation": gen, "seed": seedHex,
		"sign_pub": hex.EncodeToString(k.SignPub), "recipient": hex.EncodeToString(k.Recipient),
		"sign_priv": hex.EncodeToString(k.SignPriv.Seed()), "age_priv": hex.EncodeToString(k.X25519.Bytes()),
	})
	cmd := exec.Command(node, "--test", filepath.Join(dir, "recover_sheet.test.mjs"))
	cmd.Env = append(os.Environ(), "SKEIN_SHEET_VECTOR="+string(vec))
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "skipped 0") || !strings.Contains(string(out), "fail 0") {
		t.Fatalf("page tests failed: %v\n%s", err, out)
	}
}

func TestG2RecoverSheetPage_SourceHasNoForbiddenConstructs(t *testing.T) {
	banned := []string{"innerHTML", "eval(", "document.cookie", "setTimeout", "setInterval", "localStorage", "console.", "history.", "location.hash", "location.search"}
	for _, name := range []string{"page_sheet.js", "page_recover_sheet.js"} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range banned {
			if strings.Contains(string(data), b) {
				t.Errorf("%s contains %s", name, b)
			}
		}
	}
}
