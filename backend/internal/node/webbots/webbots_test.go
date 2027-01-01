package webbots

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testSecret = "test-shared-secret"

func ptr(s string) *string { return &s }
func iptr(i int) *int      { return &i }

// mockHook is a local webhook that checks the Grok Bot style signature.
type mockHook struct {
	calls   atomic.Int32
	fail5xx atomic.Int32 // how many first calls answer 500
	status  int
	body    string
	ctype   string
	last    atomic.Value // []byte
	hdr     atomic.Value // http.Header
	badSig  atomic.Int32
}

func (m *mockHook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	m.calls.Add(1)
	m.last.Store(body)
	m.hdr.Store(r.Header.Clone())
	mac := hmac.New(sha256.New, []byte(testSecret))
	mac.Write(body)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(r.Header.Get("X-Hub-Signature-256")), []byte(want)) {
		m.badSig.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if m.fail5xx.Add(-1) >= 0 {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if m.ctype != "" {
		w.Header().Set("Content-Type", m.ctype)
	}
	if m.status != 0 {
		w.WriteHeader(m.status)
	}
	_, _ = w.Write([]byte(m.body))
}

func newStore(t *testing.T) (*Store, string) {
	p := filepath.Join(t.TempDir(), "webbots", "webbots.json")
	s := NewStore(p)
	s.retry = time.Millisecond
	return s, p
}

func addGrok(t *testing.T, s *Store, name, url string) Public {
	t.Helper()
	p, err := s.Put(Input{Name: name, Handle: strings.ToLower(name), Preset: PresetGrokBot, URL: url, Secret: ptr(testSecret)})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestGrokBotSignedSend(t *testing.T) {
	m := &mockHook{}
	srv := httptest.NewTLSServer(m)
	defer srv.Close()
	s, path := newStore(t)
	s.client = srv.Client()
	s.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	p := addGrok(t, s, "ExampleBot", srv.URL+"/hook")
	if p.SecretSet != true || p.SignatureHeader != "X-Hub-Signature-256" || p.SignatureFormat != DefaultSignatureFormat {
		t.Fatalf("unexpected saved contact: %+v", p)
	}
	out := s.Send(context.Background(), p.ID, Message{Machine: "tower", User: "owner", Text: "hello \"there\"", ConversationID: "c1", Source: "mention"})
	if !out.OK || out.Status != "sent" || m.badSig.Load() != 0 {
		t.Fatalf("send failed: %+v bad=%d", out, m.badSig.Load())
	}
	var body map[string]string
	if err := json.Unmarshal(m.last.Load().([]byte), &body); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"from": "HandySwarm", "machine": "tower", "user": "owner", "bot": "ExampleBot", "message": "hello \"there\"", "conversation_id": "c1", "reply_hint": GrokBotReplyHint}
	for k, v := range want {
		if body[k] != v {
			t.Errorf("body[%s]=%q want %q", k, body[k], v)
		}
	}
	if _, err := time.Parse(time.RFC3339, body["sent_at"]); err != nil {
		t.Errorf("sent_at not RFC3339: %q", body["sent_at"])
	}
	if len(body) != 8 {
		t.Errorf("body has %d fields: %v", len(body), body)
	}
	// Secret is stored privately and never listed.
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("settings file mode: %v %v", fi, err)
	}
	listed, _ := json.Marshal(s.List())
	if strings.Contains(string(listed), testSecret) {
		t.Errorf("secret leaked in list")
	}
	audit, _ := json.Marshal(s.Audit(10))
	if strings.Contains(string(audit), testSecret) || strings.Contains(string(audit), "hello") {
		t.Errorf("audit holds secret or message: %s", audit)
	}
	if a := s.Audit(10); len(a) != 1 || a[0].Status != "sent" || a[0].Bot != "ExampleBot" {
		t.Errorf("audit: %+v", a)
	}
}

func TestRetryOn5xxThenSuccess(t *testing.T) {
	m := &mockHook{}
	m.fail5xx.Store(1)
	srv := httptest.NewTLSServer(m)
	defer srv.Close()
	s, _ := newStore(t)
	s.client = srv.Client()
	p := addGrok(t, s, "ExampleBot", srv.URL)
	out := s.Send(context.Background(), p.ID, Message{Text: "hi"})
	if !out.OK || out.Attempts != 2 || m.calls.Load() != 2 {
		t.Fatalf("want success on retry: %+v calls=%d", out, m.calls.Load())
	}
}

func TestNoRetryOn4xx(t *testing.T) {
	m := &mockHook{status: 404}
	srv := httptest.NewTLSServer(m)
	defer srv.Close()
	s, _ := newStore(t)
	s.client = srv.Client()
	p := addGrok(t, s, "ExampleBot", srv.URL)
	out := s.Send(context.Background(), p.ID, Message{Text: "hi"})
	if out.OK || out.Attempts != 1 || out.HTTPStatus != 404 {
		t.Fatalf("want one failed attempt: %+v", out)
	}
}

func TestWrongSecretIsRefused(t *testing.T) {
	m := &mockHook{}
	srv := httptest.NewTLSServer(m)
	defer srv.Close()
	s, _ := newStore(t)
	s.client = srv.Client()
	p, err := s.Put(Input{Name: "ExampleBot", Preset: PresetGrokBot, URL: srv.URL, Secret: ptr("wrong")})
	if err != nil {
		t.Fatal(err)
	}
	out := s.Send(context.Background(), p.ID, Message{Text: "hi"})
	if out.OK || out.HTTPStatus != 401 || !strings.Contains(out.Detail, "secret") {
		t.Fatalf("want refused: %+v", out)
	}
}

func TestSynchronousReply(t *testing.T) {
	for _, tc := range []struct{ body, ctype, want string }{
		{`{"reply":"Hello from the hook"}`, "application/json", "Hello from the hook"},
		{`{"text":"Text field"}`, "application/json", "Text field"},
		{`{"ok":true}`, "application/json", ""},
		{"plain answer", "text/plain", "plain answer"},
		{"", "", ""},
	} {
		m := &mockHook{body: tc.body, ctype: tc.ctype}
		srv := httptest.NewTLSServer(m)
		s, _ := newStore(t)
		s.client = srv.Client()
		p := addGrok(t, s, "ExampleBot", srv.URL)
		out := s.Send(context.Background(), p.ID, Message{Text: "hi"})
		if !out.OK || out.Reply != tc.want {
			t.Errorf("body %q: reply %q want %q (%+v)", tc.body, out.Reply, tc.want, out)
		}
		srv.Close()
	}
}

func TestGenericBearerAndTemplate(t *testing.T) {
	var gotAuth, gotExtra atomic.Value
	var gotBody atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotAuth.Store(r.Header.Get("Authorization"))
		gotExtra.Store(r.Header.Get("X-Custom"))
		gotBody.Store(string(b))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"reply":"ok"}`))
	}))
	defer srv.Close()
	s, _ := newStore(t)
	s.client = srv.Client()
	p, err := s.Put(Input{Name: "Helper Bot", Preset: PresetGeneric, URL: srv.URL, Auth: AuthBearer, Secret: ptr("tok123"),
		Headers: []Header{{Name: "X-Custom", Value: "yes"}}, BodyTemplate: `{"q":"{{message}}","who":{{json user}},"c":"{{conversation_id}}"}`})
	if err != nil {
		t.Fatal(err)
	}
	out := s.Send(context.Background(), p.ID, Message{User: "owner", Text: "a \"quoted\" line\nnext", ConversationID: "room9"})
	if !out.OK || out.Reply != "ok" {
		t.Fatalf("send: %+v", out)
	}
	if gotAuth.Load() != "Bearer tok123" || gotExtra.Load() != "yes" {
		t.Errorf("headers: %v %v", gotAuth.Load(), gotExtra.Load())
	}
	var b map[string]string
	if err := json.Unmarshal([]byte(gotBody.Load().(string)), &b); err != nil {
		t.Fatalf("body not JSON: %v %s", err, gotBody.Load())
	}
	if b["q"] != "a \"quoted\" line\nnext" || b["who"] != "owner" || b["c"] != "room9" {
		t.Errorf("body: %v", b)
	}
}

func TestCustomSignatureHeaderAndFormat(t *testing.T) {
	var got atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte(testSecret))
		mac.Write(b)
		if r.Header.Get("X-Hub-Signature") != hex.EncodeToString(mac.Sum(nil)) {
			w.WriteHeader(401)
			return
		}
		got.Store(true)
	}))
	defer srv.Close()
	s, _ := newStore(t)
	s.client = srv.Client()
	p, err := s.Put(Input{Name: "Other", Preset: PresetGeneric, URL: srv.URL, Auth: AuthHMAC, Secret: ptr(testSecret), SignatureHeader: "X-Hub-Signature", SignatureFormat: "<hex>"})
	if err != nil {
		t.Fatal(err)
	}
	if out := s.Send(context.Background(), p.ID, Message{Text: "x"}); !out.OK || got.Load() != true {
		t.Fatalf("custom signature: %+v", out)
	}
}

func TestRateLimit(t *testing.T) {
	m := &mockHook{}
	srv := httptest.NewTLSServer(m)
	defer srv.Close()
	s, _ := newStore(t)
	s.client = srv.Client()
	p, err := s.Put(Input{Name: "ExampleBot", Preset: PresetGrokBot, URL: srv.URL, Secret: ptr(testSecret), RatePerHour: iptr(2)})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if out := s.Send(context.Background(), p.ID, Message{Text: "x"}); !out.OK {
			t.Fatal(out)
		}
	}
	out := s.Send(context.Background(), p.ID, Message{Text: "x"})
	if out.Status != "rate_limited" || m.calls.Load() != 2 {
		t.Fatalf("want rate limited: %+v calls=%d", out, m.calls.Load())
	}
	// An hour later it is allowed again.
	base := time.Now()
	s.now = func() time.Time { return base.Add(61 * time.Minute) }
	if out := s.Send(context.Background(), p.ID, Message{Text: "x"}); !out.OK {
		t.Fatalf("after an hour: %+v", out)
	}
}

func TestValidation(t *testing.T) {
	s, _ := newStore(t)
	for _, in := range []Input{
		{Name: "A", URL: "http://example.com/h", Secret: ptr("s"), Preset: PresetGrokBot},
		{Name: "", URL: "https://example.com/h", Secret: ptr("s"), Preset: PresetGrokBot},
		{Name: "A", URL: "https://example.com/h", Preset: PresetGrokBot},
		{Name: "A", URL: "https://example.com/h", Secret: ptr("s"), Preset: PresetGeneric, Auth: AuthHMAC, SignatureFormat: "md5"},
		{Name: "A", URL: "https://example.com/h", Preset: PresetGeneric, BodyTemplate: `{"x": {{unknown}}}`},
		{Name: "A", URL: "https://example.com/h", Preset: PresetGeneric, BodyTemplate: `not json`},
	} {
		if _, err := s.Put(in); err == nil {
			t.Errorf("accepted invalid input %+v", in)
		}
	}
	p := addGrok(t, s, "ExampleBot", "https://example.com/h")
	if _, err := s.Put(Input{Name: "examplebot", URL: "https://example.com/h", Preset: PresetGeneric}); err == nil {
		t.Error("duplicate name accepted")
	}
	// Editing without a secret keeps the saved one.
	if _, err := s.Put(Input{ID: p.ID, Name: "ExampleBot2", Preset: PresetGrokBot, URL: "https://example.com/h2"}); err != nil {
		t.Fatal(err)
	}
	c, _ := s.FindByName("ExampleBot2")
	if c.Secret != testSecret {
		t.Error("edit lost the secret")
	}
	if err := s.Delete(p.ID); err != nil {
		t.Fatal(err)
	}
	if len(s.List()) != 0 {
		t.Error("not deleted")
	}
}

func TestMatch(t *testing.T) {
	cs := []Contact{{ID: "1", Name: "ExampleBot", Handle: "examplebot"}, {ID: "2", Name: "Helper Bot", Handle: "helper"}}
	for _, tc := range []struct {
		in, id, msg string
		ok          bool
	}{
		{"@ExampleBot check the build", "1", "check the build", true},
		{"  @examplebot: check", "1", "check", true},
		{"@Helper Bot, do it", "2", "do it", true},
		{"@helper do it", "2", "do it", true},
		{"@ExampleBot", "1", "", true},
		{"@ExampleBoton hi", "", "", false},
		{"hello @ExampleBot", "", "", false},
		{"@Nobody hi", "", "", false},
	} {
		c, msg, ok := matchIn(cs, tc.in)
		if ok != tc.ok || c.ID != tc.id || msg != tc.msg {
			t.Errorf("%q: got %v %q %q", tc.in, ok, c.ID, msg)
		}
	}
}

func TestNetworkErrorRetries(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	url := srv.URL
	client := srv.Client()
	srv.Close()
	s, _ := newStore(t)
	s.client = client
	p := addGrok(t, s, "ExampleBot", url)
	out := s.Send(context.Background(), p.ID, Message{Text: "x"})
	if out.OK || out.Attempts != 2 {
		t.Fatalf("want two attempts on network error: %+v", out)
	}
}
