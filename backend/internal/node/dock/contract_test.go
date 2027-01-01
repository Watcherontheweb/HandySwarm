package dock

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

const goodManifest = `{
  "name": "example-dock",
  "protocol": "hermes",
  "protocol_version": "1.0",
  "surfaces": ["chat"],
  "native_ui": {"kind": "web", "loopback_start": "127.0.0.1:8443"},
  "tool_hook": true,
  "mcp": false,
  "provider_config_keys": ["example.base_url"]
}`

func replaceOnce(t *testing.T, raw, from, to string) string {
	t.Helper()
	if !strings.Contains(raw, from) {
		t.Fatalf("the test fixture no longer carries %q", from)
	}
	return strings.Replace(raw, from, to, 1)
}

func accept(t *testing.T, raw string) Manifest {
	t.Helper()
	m, err := ParseManifest([]byte(raw))
	if err != nil {
		t.Fatalf("parse refused a manifest it should accept: %v", err)
	}
	return m
}

func refuse(t *testing.T, raw string, want error) {
	t.Helper()
	m, err := ParseManifest([]byte(raw))
	if err == nil {
		t.Fatalf("parse accepted a manifest it should refuse")
	}
	if !errors.Is(err, want) {
		t.Fatalf("parse refused with %v, want %v", err, want)
	}
	if !reflect.DeepEqual(m, Manifest{}) {
		t.Fatalf("parse returned a manifest alongside a refusal")
	}
}

func TestG11Dock_ParseAcceptsACompleteManifest(t *testing.T) {
	m := accept(t, goodManifest)
	if m.Name != "example-dock" {
		t.Fatalf("name is %q", m.Name)
	}
	if m.Protocol != ProtocolHermes {
		t.Fatalf("protocol is %q", m.Protocol)
	}
	if m.ProtocolVersion != "1.0" {
		t.Fatalf("protocol version is %q", m.ProtocolVersion)
	}
	if len(m.Surfaces) != 1 || m.Surfaces[0] != "chat" {
		t.Fatalf("surfaces are %v", m.Surfaces)
	}
	if m.NativeUI.Kind != UIWeb || m.NativeUI.LoopbackStart != "127.0.0.1:8443" {
		t.Fatalf("native ui is %+v", m.NativeUI)
	}
	if !m.ToolHook || m.MCP {
		t.Fatalf("tool hook is %v and mcp is %v", m.ToolHook, m.MCP)
	}
	if len(m.ProviderConfigKeys) != 1 || m.ProviderConfigKeys[0] != "example.base_url" {
		t.Fatalf("provider config keys are %v", m.ProviderConfigKeys)
	}
}

func TestG11Dock_ParseAcceptsIPv6LoopbackStart(t *testing.T) {
	raw := replaceOnce(t, goodManifest, "127.0.0.1:8443", "[::1]:8443")
	m := accept(t, raw)
	if m.NativeUI.LoopbackStart != "[::1]:8443" {
		t.Fatalf("loopback start is %q", m.NativeUI.LoopbackStart)
	}
}

func TestG11Dock_ParseAcceptsNoneNativeUI(t *testing.T) {
	raw := goodManifest
	raw = replaceOnce(t, raw, `"native_ui": {"kind": "web", "loopback_start": "127.0.0.1:8443"}`, `"native_ui": {"kind": "none"}`)
	m := accept(t, raw)
	if m.NativeUI.Kind != UINone || m.NativeUI.LoopbackStart != "" {
		t.Fatalf("native ui is %+v", m.NativeUI)
	}
}

func TestG11Dock_ParseRefusesUnknownTopLevelField(t *testing.T) {
	raw := replaceOnce(t, goodManifest, `"mcp": false,`, `"mcp": false, "access_token": "synthetic-token-1",`)
	refuse(t, raw, ErrUnknownField)
}

func TestG11Dock_ParseRefusesUnknownNativeUIField(t *testing.T) {
	raw := replaceOnce(t, goodManifest, `"kind": "web"`, `"kind": "web", "remote_bind": "0.0.0.0:9000"`)
	refuse(t, raw, ErrUnknownField)
}

func TestG11Dock_ParseRefusesMalformedJSON(t *testing.T) {
	refuse(t, `{`, ErrBadJSON)
	refuse(t, ``, ErrBadJSON)
	refuse(t, `   `, ErrBadJSON)
}

func TestG11Dock_ParseRefusesTrailingJSON(t *testing.T) {
	refuse(t, goodManifest+" {}", ErrTrailingJSON)
}

func TestG11Dock_ParseRefusesNonObjectManifest(t *testing.T) {
	refuse(t, `[1,2]`, ErrBadJSON)
	refuse(t, `"example-dock"`, ErrBadJSON)
}

func TestG11Dock_ParseRefusesMissingName(t *testing.T) {
	raw := replaceOnce(t, goodManifest, `"name": "example-dock",`, ``)
	refuse(t, raw, ErrMissingName)
}

func TestG11Dock_ParseRefusesMissingProtocol(t *testing.T) {
	raw := replaceOnce(t, goodManifest, `"protocol": "hermes",`, ``)
	refuse(t, raw, ErrMissingProtocol)
}

func TestG11Dock_ParseRefusesUnknownProtocol(t *testing.T) {
	raw := replaceOnce(t, goodManifest, `"protocol": "hermes"`, `"protocol": "carrier-pigeon"`)
	refuse(t, raw, ErrUnknownProtocol)
}

func TestG11Dock_ParseAcceptsEveryKnownProtocol(t *testing.T) {
	for _, p := range KnownProtocols() {
		raw := replaceOnce(t, goodManifest, `"protocol": "hermes"`, `"protocol": "`+p+`"`)
		m := accept(t, raw)
		if m.Protocol != p {
			t.Fatalf("protocol is %q, want %q", m.Protocol, p)
		}
	}
}

func TestG11Dock_ParseRefusesMissingProtocolVersion(t *testing.T) {
	raw := replaceOnce(t, goodManifest, `"protocol_version": "1.0",`, ``)
	refuse(t, raw, ErrMissingVersion)
}

func TestG11Dock_ParseRefusesMissingSurfaces(t *testing.T) {
	raw := replaceOnce(t, goodManifest, `"surfaces": ["chat"],`, ``)
	refuse(t, raw, ErrMissingSurface)
}

func TestG11Dock_ParseRefusesEmptySurface(t *testing.T) {
	raw := replaceOnce(t, goodManifest, `"surfaces": ["chat"]`, `"surfaces": ["  "]`)
	refuse(t, raw, ErrBadSurface)
}

func TestG11Dock_ParseRefusesDuplicateSurface(t *testing.T) {
	raw := replaceOnce(t, goodManifest, `"surfaces": ["chat"]`, `"surfaces": ["chat", "chat"]`)
	refuse(t, raw, ErrDuplicateSurface)
}

func TestG11Dock_ParseRefusesMissingNativeUI(t *testing.T) {
	raw := replaceOnce(t, goodManifest, `"native_ui": {"kind": "web", "loopback_start": "127.0.0.1:8443"},`, ``)
	refuse(t, raw, ErrMissingNativeUI)
}

func TestG11Dock_ParseRefusesUnknownNativeUIKind(t *testing.T) {
	raw := replaceOnce(t, goodManifest, `"kind": "web"`, `"kind": "vnc"`)
	refuse(t, raw, ErrBadUIKind)
}

func TestG11Dock_ParseRefusesMissingLoopbackStart(t *testing.T) {
	raw := replaceOnce(t, goodManifest, `"loopback_start": "127.0.0.1:8443"`, `"loopback_start": ""`)
	refuse(t, raw, ErrMissingLoopback)
}

func TestG11Dock_ParseRefusesNonLoopbackStart(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:8443", "localhost:8443", "192.0.2.7:8443", "[fe80::1]:8443", "127.1:8443"} {
		raw := replaceOnce(t, goodManifest, "127.0.0.1:8443", addr)
		refuse(t, raw, ErrNotLoopback)
	}
}

func TestG11Dock_ParseRefusesBadPort(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "127.0.0.1:0", "127.0.0.1:70000", "127.0.0.1:http"} {
		raw := replaceOnce(t, goodManifest, "127.0.0.1:8443", addr)
		refuse(t, raw, ErrBadPort)
	}
}

func TestG11Dock_ParseRefusesStartWithoutNativeUI(t *testing.T) {
	raw := goodManifest
	raw = replaceOnce(t, raw, `"native_ui": {"kind": "web", "loopback_start": "127.0.0.1:8443"}`, `"native_ui": {"kind": "none", "loopback_start": "127.0.0.1:8443"}`)
	refuse(t, raw, ErrStartWithoutUI)
}

func TestG11Dock_ParseRefusesEmptyConfigKey(t *testing.T) {
	raw := replaceOnce(t, goodManifest, `"provider_config_keys": ["example.base_url"]`, `"provider_config_keys": ["  "]`)
	refuse(t, raw, ErrBadConfigKey)
}

func TestG11Dock_ParseRefusesDuplicateConfigKey(t *testing.T) {
	raw := replaceOnce(t, goodManifest, `"provider_config_keys": ["example.base_url"]`, `"provider_config_keys": ["example.base_url", "example.base_url"]`)
	refuse(t, raw, ErrDuplicateConfigKey)
}

func TestG11Dock_LoopbackOnly(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:1", "127.0.0.1:8443", "127.0.0.1:65535", "[::1]:8443"} {
		if err := CheckLoopback(addr); err != nil {
			t.Fatalf("loopback check refused %q: %v", addr, err)
		}
	}
	cases := []struct {
		addr string
		want error
	}{
		{"", ErrMissingLoopback},
		{"   ", ErrMissingLoopback},
		{"0.0.0.0:8443", ErrNotLoopback},
		{"localhost:8443", ErrNotLoopback},
		{"192.0.2.7:8443", ErrNotLoopback},
		{"[fe80::1]:8443", ErrNotLoopback},
		{"127.1:8443", ErrNotLoopback},
		{"127.0.0.1", ErrBadPort},
		{":::8443", ErrBadPort},
		{"127.0.0.1:0", ErrBadPort},
		{"127.0.0.1:-1", ErrBadPort},
		{"127.0.0.1:65536", ErrBadPort},
		{"127.0.0.1:http", ErrBadPort},
	}
	for _, c := range cases {
		err := CheckLoopback(c.addr)
		if !errors.Is(err, c.want) {
			t.Fatalf("loopback check of %q returned %v, want %v", c.addr, err, c.want)
		}
	}
}

func TestG11Dock_ProbeCompatible(t *testing.T) {
	m := accept(t, goodManifest)
	res := Probe(m, ProtocolInfo{Protocol: ProtocolHermes, Version: "1.0"})
	if !res.Compatible || !res.Enabled() {
		t.Fatalf("probe refused a compatible dock: %+v", res)
	}
	if res.Reason != "" {
		t.Fatalf("probe gave a reason for a compatible dock: %q", res.Reason)
	}
}

func TestG11Dock_ProbeRefusesProtocolMismatch(t *testing.T) {
	m := accept(t, goodManifest)
	res := Probe(m, ProtocolInfo{Protocol: ProtocolOpenAI, Version: "1.0"})
	if res.Compatible {
		t.Fatalf("probe accepted a dock on another protocol")
	}
	if res.Reason == "" {
		t.Fatalf("probe gave no reason")
	}
}

func TestG11Dock_ProbeRefusesVersionMismatch(t *testing.T) {
	m := accept(t, goodManifest)
	res := Probe(m, ProtocolInfo{Protocol: ProtocolHermes, Version: "2.0"})
	if res.Compatible {
		t.Fatalf("probe accepted a dock on another protocol version")
	}
}

func TestG11Dock_ProbeRefusesUnreportedProtocol(t *testing.T) {
	m := accept(t, goodManifest)
	res := Probe(m, ProtocolInfo{Version: "1.0"})
	if res.Compatible {
		t.Fatalf("probe accepted a dock that reported no protocol")
	}
}

func TestG11Dock_ProbeRefusesUnreportedVersion(t *testing.T) {
	m := accept(t, goodManifest)
	res := Probe(m, ProtocolInfo{Protocol: ProtocolHermes})
	if res.Compatible {
		t.Fatalf("probe accepted a dock that reported no version")
	}
}

func TestG11Dock_ProbeRefusesInvalidManifest(t *testing.T) {
	bad := Manifest{Name: "example-dock", Protocol: "carrier-pigeon", ProtocolVersion: "1.0", Surfaces: []string{"chat"}, NativeUI: NativeUI{Kind: UIWeb, LoopbackStart: "127.0.0.1:8443"}}
	res := Probe(bad, ProtocolInfo{Protocol: "carrier-pigeon", Version: "1.0"})
	if res.Compatible {
		t.Fatalf("probe accepted a dock whose manifest is not valid")
	}
}

func TestG11Dock_CapabilitiesReturnsIntersectionOnly(t *testing.T) {
	approved := []string{"chat", "files", "tools"}
	reported := []string{"chat", "tools", "shell"}
	got := Capabilities(approved, reported)
	if len(got.Enabled) != 2 || got.Enabled[0] != "chat" || got.Enabled[1] != "tools" {
		t.Fatalf("enabled is %v", got.Enabled)
	}
	if len(got.Pending) != 1 || got.Pending[0] != "shell" {
		t.Fatalf("pending is %v", got.Pending)
	}
}

func TestG11Dock_CapabilitiesPendingIsNotEnabled(t *testing.T) {
	got := Capabilities([]string{"chat"}, []string{"chat", "shell", "keys"})
	if got.Allows("shell") || got.Allows("keys") {
		t.Fatalf("a pending capability is enabled")
	}
	if !got.Allows("chat") {
		t.Fatalf("an approved capability is not enabled")
	}
	if got.Allows("") {
		t.Fatalf("an empty capability is enabled")
	}
}

func TestG11Dock_CapabilitiesDefaultDeniesWithNoApprovedList(t *testing.T) {
	got := Capabilities(nil, []string{"chat", "shell"})
	if len(got.Enabled) != 0 {
		t.Fatalf("enabled is %v with an empty approved list", got.Enabled)
	}
	if len(got.Pending) != 2 {
		t.Fatalf("pending is %v", got.Pending)
	}
	if got.Allows("chat") {
		t.Fatalf("a reported capability is enabled without approval")
	}
}

func TestG11Dock_CapabilitiesWithNothingReported(t *testing.T) {
	got := Capabilities([]string{"chat", "files"}, nil)
	if len(got.Enabled) != 0 || len(got.Pending) != 0 {
		t.Fatalf("enabled is %v and pending is %v", got.Enabled, got.Pending)
	}
}

func TestG11Dock_CapabilitiesDeduplicates(t *testing.T) {
	got := Capabilities([]string{"chat", "chat", "files"}, []string{"chat", "chat", "shell", "shell"})
	if len(got.Enabled) != 1 || got.Enabled[0] != "chat" {
		t.Fatalf("enabled is %v", got.Enabled)
	}
	if len(got.Pending) != 1 || got.Pending[0] != "shell" {
		t.Fatalf("pending is %v", got.Pending)
	}
}

type fakeAdapter struct {
	calls []string
}

func (f *fakeAdapter) Detect(context.Context) (Install, error) {
	f.calls = append(f.calls, "Detect")
	return Install{Name: "example-dock", Version: "1.0", Present: true}, nil
}

func (f *fakeAdapter) Connect(_ context.Context, ep Endpoint) error {
	f.calls = append(f.calls, "Connect")
	if ep.Protocol != ProtocolHermes {
		return errors.New("dock: the endpoint names another protocol")
	}
	return nil
}

func (f *fakeAdapter) Chat(_ context.Context, h Handoff) (Reply, error) {
	f.calls = append(f.calls, "Chat")
	return Reply{Text: "synthetic reply", Done: true}, nil
}

func (f *fakeAdapter) Gate(context.Context, Action) (Decision, error) {
	f.calls = append(f.calls, "Gate")
	return Decision{Allow: false, Reason: "nothing signed this", Signed: false}, nil
}

func (f *fakeAdapter) NativeUI(_ context.Context, o Open) (Panel, error) {
	f.calls = append(f.calls, "NativeUI")
	return Panel{Kind: UIWeb, URL: "http://127.0.0.1:8443/" + o.Surface}, nil
}

func (f *fakeAdapter) Health(context.Context) (Health, error) {
	f.calls = append(f.calls, "Health")
	return Health{OK: true, Detail: "ready"}, nil
}

var _ Adapter = (*fakeAdapter)(nil)

func TestG11Dock_AdapterHasSixOperations(t *testing.T) {
	typ := reflect.TypeOf((*Adapter)(nil)).Elem()
	if typ.NumMethod() != 6 {
		t.Fatalf("the adapter has %d operations, want 6", typ.NumMethod())
	}
	have := map[string]bool{}
	for i := 0; i < typ.NumMethod(); i++ {
		have[typ.Method(i).Name] = true
	}
	for _, want := range []string{"Detect", "Connect", "Chat", "Gate", "NativeUI", "Health"} {
		if !have[want] {
			t.Fatalf("the adapter has no %s operation", want)
		}
	}
}

func TestG11Dock_AdapterFakeDrivesEveryOperation(t *testing.T) {
	fake := &fakeAdapter{}
	var a Adapter = fake
	ctx := context.Background()
	if _, err := a.Detect(ctx); err != nil {
		t.Fatalf("detect failed: %v", err)
	}
	if err := a.Connect(ctx, Endpoint{Address: "127.0.0.1:8443", Protocol: ProtocolHermes}); err != nil {
		t.Fatalf("connect failed: %v", err)
	}
	if _, err := a.Chat(ctx, Handoff{Conversation: "conv-1", Prompt: "synthetic prompt"}); err != nil {
		t.Fatalf("chat failed: %v", err)
	}
	dec, err := a.Gate(ctx, Action{ID: "act-1", Kind: "write_file"})
	if err != nil {
		t.Fatalf("gate failed: %v", err)
	}
	if dec.Lifts() {
		t.Fatalf("an unsigned decision lifted a restriction")
	}
	if _, err := a.NativeUI(ctx, Open{Surface: "chat"}); err != nil {
		t.Fatalf("native ui failed: %v", err)
	}
	if _, err := a.Health(ctx); err != nil {
		t.Fatalf("health failed: %v", err)
	}
	want := []string{"Detect", "Connect", "Chat", "Gate", "NativeUI", "Health"}
	if len(fake.calls) != len(want) {
		t.Fatalf("the adapter saw %v", fake.calls)
	}
	for i, name := range want {
		if fake.calls[i] != name {
			t.Fatalf("call %d is %q, want %q", i, fake.calls[i], name)
		}
	}
}

func TestG11Dock_DecisionNeedsASignatureToLift(t *testing.T) {
	if (Decision{Allow: true, Signed: false}).Lifts() {
		t.Fatalf("an unsigned decision lifts a restriction")
	}
	if (Decision{Allow: false, Signed: true}).Lifts() {
		t.Fatalf("a signed refusal lifts a restriction")
	}
	if !(Decision{Allow: true, Signed: true}).Lifts() {
		t.Fatalf("a signed approval does not lift a restriction")
	}
}

func TestG11Dock_RefusalsCarryNoManifestContent(t *testing.T) {
	secret := "synthetic-token-1"
	unknown := replaceOnce(t, goodManifest, `"mcp": false,`, `"mcp": false, "access_token": "`+secret+`",`)
	_, err := ParseManifest([]byte(unknown))
	if !errors.Is(err, ErrUnknownField) {
		t.Fatalf("parse refused with %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("the refusal repeats manifest content")
	}
	badProtocol := replaceOnce(t, goodManifest, `"protocol": "hermes"`, `"protocol": "`+secret+`"`)
	_, err = ParseManifest([]byte(badProtocol))
	if !errors.Is(err, ErrUnknownProtocol) {
		t.Fatalf("parse refused with %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("the refusal repeats manifest content")
	}
	badAddr := replaceOnce(t, goodManifest, "127.0.0.1:8443", "0.0.0.0:"+secret)
	_, err = ParseManifest([]byte(badAddr))
	if err == nil {
		t.Fatalf("parse accepted a manifest with a malformed start address")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("the refusal repeats manifest content")
	}
}
