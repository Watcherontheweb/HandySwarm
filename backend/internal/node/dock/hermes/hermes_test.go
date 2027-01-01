package hermes

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type memFS struct {
	files map[string][]byte
	modes map[string]fs.FileMode
}

func newMemFS() *memFS {
	return &memFS{files: map[string][]byte{}, modes: map[string]fs.FileMode{}}
}

func (m *memFS) ReadFile(name string) ([]byte, error) {
	b, ok := m.files[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return append([]byte(nil), b...), nil
}

func (m *memFS) WriteFile(name string, data []byte, perm fs.FileMode) error {
	m.files[name] = append([]byte(nil), data...)
	m.modes[name] = perm
	return nil
}

func (m *memFS) Stat(name string) (fs.FileInfo, error) {
	if _, ok := m.files[name]; !ok {
		return nil, fs.ErrNotExist
	}
	return memInfo{name: filepath.Base(name)}, nil
}

type memInfo struct{ name string }

func (i memInfo) Name() string       { return i.name }
func (i memInfo) Size() int64        { return 0 }
func (i memInfo) Mode() fs.FileMode  { return 0o600 }
func (i memInfo) ModTime() time.Time { return time.Time{} }
func (i memInfo) IsDir() bool        { return false }
func (i memInfo) Sys() any           { return nil }

type fakeTransport struct {
	fn func(ctx context.Context, body []byte) ([]byte, error)
}

func (t *fakeTransport) RoundTrip(ctx context.Context, body []byte) ([]byte, error) {
	return t.fn(ctx, body)
}

func testAdapter(t *testing.T, fsys FS, tr Transport) *Adapter {
	t.Helper()
	a, err := New(Config{
		FS:            fsys,
		Transport:     tr,
		Root:          "profiles",
		SwarmEndpoint: "http://127.0.0.1:8787",
		Token:         func(agent string) (string, error) { return "token-" + agent, nil },
		NativeUIOn:    func(string) bool { return true },
		NativeUIKind:  "web",
		Offer:         InstallOffer{Version: "1.2.3", SHA256: strings.Repeat("ab", 32)},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return a
}

func TestG3Hermes_DetectExisting(t *testing.T) {
	ctx := context.Background()
	fsys := newMemFS()
	if err := fsys.WriteFile(filepath.Join("profiles", "agent-1", ConfigFileName), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	a := testAdapter(t, fsys, &fakeTransport{fn: func(context.Context, []byte) ([]byte, error) { return nil, errors.New("no transport") }})
	d, err := a.Detect(ctx, "agent-1")
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if !d.Installed {
		t.Fatal("Detect: an existing profile config was not found")
	}

	empty := newMemFS()
	a2 := testAdapter(t, empty, &fakeTransport{fn: func(context.Context, []byte) ([]byte, error) { return nil, errors.New("no transport") }})
	a2.cfg.LookPath = func(string) (string, error) { return "bin/hermes", nil }
	d2, err := a2.Detect(ctx, "agent-1")
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if !d2.Installed {
		t.Fatal("Detect: an install on PATH was not found")
	}

	a3 := testAdapter(t, newMemFS(), &fakeTransport{fn: func(context.Context, []byte) ([]byte, error) { return nil, errors.New("no transport") }})
	a3.cfg.LookPath = func(string) (string, error) { return "", errors.New("not found") }
	d3, err := a3.Detect(ctx, "agent-1")
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if d3.Installed {
		t.Fatal("Detect: reported an install where there is none")
	}
}

func TestG3Hermes_InstallOfferPinned(t *testing.T) {
	a := testAdapter(t, newMemFS(), &fakeTransport{fn: func(context.Context, []byte) ([]byte, error) { return nil, errors.New("no transport") }})
	off, err := a.Offer()
	if err != nil {
		t.Fatalf("Offer: %v", err)
	}
	if off.Version != "1.2.3" || off.SHA256 != strings.Repeat("ab", 32) {
		t.Fatalf("Offer: offer is not the pinned one: %+v", off)
	}

	a.cfg.Offer = InstallOffer{SHA256: strings.Repeat("ab", 32)}
	if _, err := a.Offer(); !errors.Is(err, ErrUnpinnedOffer) {
		t.Fatalf("Offer: unpinned offer was accepted: %v", err)
	}
	a.cfg.Offer = InstallOffer{Version: "1.2.3", SHA256: "nothex"}
	if _, err := a.Offer(); !errors.Is(err, ErrBadSHA256) {
		t.Fatalf("Offer: malformed sha-256 was accepted: %v", err)
	}
}

func TestG3Hermes_ConnectConfig0600NoOtherKeysChanged(t *testing.T) {
	ctx := context.Background()
	fsys := newMemFS()
	path := filepath.Join("profiles", "agent-1", ConfigFileName)
	if err := fsys.WriteFile(path, []byte(`{"model":"hermes-small","keep":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	a := testAdapter(t, fsys, &fakeTransport{fn: func(context.Context, []byte) ([]byte, error) { return nil, errors.New("no transport") }})
	if err := a.Connect(ctx, "agent-1"); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if mode := fsys.modes[path]; mode != ConfigPerm {
		t.Fatalf("Connect: config mode is %v, want %v", mode, ConfigPerm)
	}
	raw, err := fsys.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatal(err)
	}
	var model string
	if err := json.Unmarshal(keys["model"], &model); err != nil || model != "hermes-small" {
		t.Fatalf("Connect: the model key changed: %v", err)
	}
	var keep bool
	if err := json.Unmarshal(keys["keep"], &keep); err != nil || !keep {
		t.Fatalf("Connect: the keep key changed: %v", err)
	}
	var base string
	if err := json.Unmarshal(keys["base_url"], &base); err != nil || base != "http://127.0.0.1:8787" {
		t.Fatalf("Connect: base_url is not the swarm endpoint")
	}
	var tok string
	if err := json.Unmarshal(keys["token"], &tok); err != nil || tok != "token-agent-1" {
		t.Fatalf("Connect: the per-agent token was not written")
	}
}

func TestG3Hermes_GateHookFailClosed(t *testing.T) {
	ctx := context.Background()
	a := testAdapter(t, newMemFS(), &fakeTransport{fn: func(context.Context, []byte) ([]byte, error) {
		return nil, errors.New("hook did not answer")
	}})
	d, err := a.Gate(ctx, "agent-1", Action{Tool: "read", Argv: []string{"notes"}})
	if err != nil {
		t.Fatalf("Gate: %v", err)
	}
	if d.Allow || d.Lifts() {
		t.Fatal("Gate: a silent hook was not failed closed")
	}
	if d.Reason == "" {
		t.Fatal("Gate: a silent hook gave no reason")
	}

	a.cfg.Transport = &fakeTransport{fn: func(context.Context, []byte) ([]byte, error) {
		return []byte("not json"), nil
	}}
	d, err = a.Gate(ctx, "agent-1", Action{Tool: "read"})
	if err != nil {
		t.Fatalf("Gate: %v", err)
	}
	if d.Allow || d.Lifts() {
		t.Fatal("Gate: a malformed hook answer was not failed closed")
	}

	a.cfg.Transport = &fakeTransport{fn: func(context.Context, []byte) ([]byte, error) {
		return []byte(`{"jsonrpc":"2.0","id":1,"result":{"allow":true,"signed":true}}`), nil
	}}
	d, err = a.Gate(ctx, "agent-1", Action{Tool: "read"})
	if err != nil {
		t.Fatalf("Gate: %v", err)
	}
	if !d.Lifts() {
		t.Fatal("Gate: a signed allow was not lifted")
	}
}

func TestG3Hermes_NativeUIOffRefused(t *testing.T) {
	ctx := context.Background()
	a := testAdapter(t, newMemFS(), &fakeTransport{fn: func(context.Context, []byte) ([]byte, error) { return nil, errors.New("no transport") }})
	a.cfg.NativeUIOn = func(string) bool { return false }
	if _, err := a.NativeUI(ctx, "agent-1"); !errors.Is(err, ErrNativeUIOff) {
		t.Fatalf("NativeUI: the native UI off setting was not refused: %v", err)
	}
	a.cfg.NativeUIOn = func(string) bool { return true }
	a.cfg.NativeUIKind = "web"
	spec, err := a.NativeUI(ctx, "agent-1")
	if err != nil {
		t.Fatalf("NativeUI: %v", err)
	}
	if spec.Kind != "web" || !strings.HasPrefix(spec.Target, "http://127.0.0.1") {
		t.Fatalf("NativeUI: the web spec is not a loopback web app: %+v", spec)
	}
	a.cfg.NativeUIKind = "tui"
	spec, err = a.NativeUI(ctx, "agent-1")
	if err != nil {
		t.Fatalf("NativeUI: %v", err)
	}
	if spec.Kind != "tui" {
		t.Fatalf("NativeUI: the tui spec was not returned: %+v", spec)
	}
}

func TestG3Hermes_HealthProviderElsewhere(t *testing.T) {
	ctx := context.Background()
	tr := &fakeTransport{fn: func(_ context.Context, body []byte) ([]byte, error) {
		var req rpcRequest
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, err
		}
		switch req.Method {
		case "protocol_probe":
			return []byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`), nil
		case "pre_tool_call":
			return []byte(`{"jsonrpc":"2.0","id":1,"result":{"allow":true,"signed":false}}`), nil
		}
		return nil, errors.New("unexpected method")
	}}
	fsys := newMemFS()
	path := filepath.Join("profiles", "agent-1", ConfigFileName)
	if err := fsys.WriteFile(path, []byte(`{"base_url":"https://node-b.example","token":"token-agent-1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	a := testAdapter(t, fsys, tr)
	rep, err := a.Health(ctx, "agent-1")
	if err == nil {
		t.Fatal("Health: a provider pointing elsewhere was not refused")
	}
	if !errors.Is(err, ErrProviderMismatch) {
		t.Fatalf("Health: wrong refusal: %v", err)
	}
	if rep.ProviderOK {
		t.Fatal("Health: ProviderOK is true while the provider points elsewhere")
	}

	if err := fsys.WriteFile(path, []byte(`{"base_url":"http://127.0.0.1:8787","token":"token-agent-1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err = a.Health(ctx, "agent-1")
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if !rep.ProtocolOK || !rep.HookOK || !rep.ProviderOK {
		t.Fatalf("Health: a healthy agent was not reported healthy: %+v", rep)
	}
}

func TestG3Hermes_ChatRoundTrip(t *testing.T) {
	ctx := context.Background()
	a := testAdapter(t, newMemFS(), &fakeTransport{fn: func(_ context.Context, body []byte) ([]byte, error) {
		var req rpcRequest
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, err
		}
		if req.Method != "chat" {
			return nil, errors.New("unexpected method")
		}
		return []byte(`{"jsonrpc":"2.0","id":2,"result":{"text":"hello from agent-1"}}`), nil
	}})
	text, err := a.Chat(ctx, "agent-1", "hi")
	if err != nil {
		t.Fatalf("Chat: %v", err)
	}
	if text != "hello from agent-1" {
		t.Fatalf("Chat: wrong reply: %q", text)
	}
}

func TestHermes_NewRejectsNonLoopbackSwarmEndpoint(t *testing.T) {
	fsys := newMemFS()
	tr := &fakeTransport{fn: func(context.Context, []byte) ([]byte, error) { return []byte("{}"), nil }}

	rejected := []string{
		"http://198.51.100.5:8787",
		"https://example.com:8787",
		"http://0.0.0.0:8787",
		"192.0.2.50:8787",
		"://bad-url",
	}
	for _, ep := range rejected {
		if _, err := New(Config{FS: fsys, Transport: tr, SwarmEndpoint: ep}); !errors.Is(err, ErrNotLoopback) {
			t.Fatalf("endpoint %q: expected ErrNotLoopback, got %v", ep, err)
		}
	}

	accepted := []string{
		"http://127.0.0.1:8787",
		"http://localhost:8787",
		"http://[::1]:8787",
		"127.0.0.1:8787",
	}
	for _, ep := range accepted {
		if _, err := New(Config{FS: fsys, Transport: tr, SwarmEndpoint: ep}); err != nil {
			t.Fatalf("loopback endpoint %q rejected: %v", ep, err)
		}
	}
}
