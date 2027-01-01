// Package dock holds the contract types a node uses to dock an external agent.
//
// Nothing here starts a process, opens a socket or reads a home directory: the
// Adapter interface is the seam the node injects a fake into for tests and the
// real dock into for production. The node mounts this package from the dock
// wiring slice (G11-02), which is the first caller of ParseManifest, Probe and
// Capabilities; until then this package is reachable only from its own tests.
//
// Rules this package enforces:
//
//   - a manifest is parsed strictly: an unknown field is refused, not ignored;
//   - a native UI start address must bind 127.0.0.1 or ::1 and nothing else;
//   - a dock is probed before it is used and an incompatible dock is disabled;
//   - capabilities are default-deny: only the intersection of the approved
//     manifest and what the dock reports is enabled, the rest is pending.
//
// Refusal errors never repeat manifest content, so a manifest that carries a
// token cannot leak it through an error string.
package dock

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
)

// Protocols a dock may speak.
const (
	ProtocolHermes   = "hermes"
	ProtocolOpenClaw = "openclaw"
	ProtocolA2A      = "a2a"
	ProtocolACP      = "acp"
	ProtocolOpenAI   = "openai"
)

// Native UI kinds.
const (
	UIWeb  = "web"
	UITUI  = "tui"
	UINone = "none"
)

var protocolList = []string{ProtocolHermes, ProtocolOpenClaw, ProtocolA2A, ProtocolACP, ProtocolOpenAI}

var uiKindList = []string{UIWeb, UITUI, UINone}

// Refusals. Each rule has its own sentinel so a caller can tell them apart and
// a test can name the rule it exercises.
var (
	ErrBadJSON            = errors.New("dock: the manifest is not a json object")
	ErrTrailingJSON       = errors.New("dock: the manifest carries more than one json value")
	ErrUnknownField       = errors.New("dock: the manifest carries a field this node does not know")
	ErrMissingName        = errors.New("dock: the manifest has no name")
	ErrMissingProtocol    = errors.New("dock: the manifest has no protocol")
	ErrUnknownProtocol    = errors.New("dock: the protocol is not one this node docks")
	ErrMissingVersion     = errors.New("dock: the manifest has no protocol version")
	ErrMissingSurface     = errors.New("dock: the manifest lists no surface")
	ErrBadSurface         = errors.New("dock: the manifest lists a malformed surface")
	ErrDuplicateSurface   = errors.New("dock: the manifest lists the same surface twice")
	ErrMissingNativeUI    = errors.New("dock: the manifest has no native ui block")
	ErrBadUIKind          = errors.New("dock: the native ui kind is not web, tui or none")
	ErrMissingLoopback    = errors.New("dock: a web or tui dock must name a loopback start address")
	ErrNotLoopback        = errors.New("dock: the native ui start address is not loopback")
	ErrBadPort            = errors.New("dock: the native ui start address has no usable port")
	ErrStartWithoutUI     = errors.New("dock: a dock with no native ui must not name a start address")
	ErrBadConfigKey       = errors.New("dock: the manifest lists a malformed provider config key")
	ErrDuplicateConfigKey = errors.New("dock: the manifest lists the same provider config key twice")
)

// KnownProtocols returns the protocols this node can dock, in a fixed order.
func KnownProtocols() []string { return append([]string(nil), protocolList...) }

// KnownProtocol reports whether id is a protocol this node docks.
func KnownProtocol(id string) bool {
	for _, p := range protocolList {
		if p == id {
			return true
		}
	}
	return false
}

// KnownUIKinds returns the native ui kinds a manifest may name.
func KnownUIKinds() []string { return append([]string(nil), uiKindList...) }

// KnownUIKind reports whether kind is a native ui kind this node knows.
func KnownUIKind(kind string) bool {
	for _, k := range uiKindList {
		if k == kind {
			return true
		}
	}
	return false
}

// NativeUI describes how a dock shows itself to the user.
type NativeUI struct {
	// Kind is one of UIWeb, UITUI or UINone.
	Kind string
	// LoopbackStart is the address the dock's own ui binds, for example
	// "127.0.0.1:8443" or "[::1]:8443". It is empty when Kind is UINone.
	LoopbackStart string
}

// Manifest is the approved description of a dock.
type Manifest struct {
	Name               string
	Protocol           string
	ProtocolVersion    string
	Surfaces           []string
	NativeUI           NativeUI
	ToolHook           bool
	MCP                bool
	ProviderConfigKeys []string
}

var manifestFields = map[string]bool{
	"name":                 true,
	"protocol":             true,
	"protocol_version":     true,
	"surfaces":             true,
	"native_ui":            true,
	"tool_hook":            true,
	"mcp":                  true,
	"provider_config_keys": true,
}

var nativeUIFields = map[string]bool{
	"kind":           true,
	"loopback_start": true,
}

type manifestWire struct {
	Name               string   `json:"name"`
	Protocol           string   `json:"protocol"`
	ProtocolVersion    string   `json:"protocol_version"`
	Surfaces           []string `json:"surfaces"`
	NativeUI           *uiWire  `json:"native_ui"`
	ToolHook           bool     `json:"tool_hook"`
	MCP                bool     `json:"mcp"`
	ProviderConfigKeys []string `json:"provider_config_keys"`
}

type uiWire struct {
	Kind          string `json:"kind"`
	LoopbackStart string `json:"loopback_start"`
}

// ParseManifest reads a dock manifest strictly. Unknown fields are refused,
// trailing json is refused, and the result is validated. The error never
// repeats anything from the input.
func ParseManifest(raw []byte) (Manifest, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil {
		return Manifest{}, ErrBadJSON
	}
	if dec.More() {
		return Manifest{}, ErrTrailingJSON
	}
	for k := range top {
		if !manifestFields[k] {
			return Manifest{}, ErrUnknownField
		}
	}
	if v, ok := top["native_ui"]; ok {
		var ui map[string]json.RawMessage
		if err := json.Unmarshal(v, &ui); err != nil {
			return Manifest{}, ErrBadJSON
		}
		for k := range ui {
			if !nativeUIFields[k] {
				return Manifest{}, ErrUnknownField
			}
		}
	}
	var w manifestWire
	if err := json.Unmarshal(raw, &w); err != nil {
		return Manifest{}, ErrBadJSON
	}
	m := Manifest{
		Name:               w.Name,
		Protocol:           w.Protocol,
		ProtocolVersion:    w.ProtocolVersion,
		Surfaces:           append([]string(nil), w.Surfaces...),
		ToolHook:           w.ToolHook,
		MCP:                w.MCP,
		ProviderConfigKeys: append([]string(nil), w.ProviderConfigKeys...),
	}
	if w.NativeUI != nil {
		m.NativeUI = NativeUI{Kind: w.NativeUI.Kind, LoopbackStart: w.NativeUI.LoopbackStart}
	}
	if err := Validate(m); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// Validate applies every manifest rule to an already-built manifest.
func Validate(m Manifest) error {
	if strings.TrimSpace(m.Name) == "" {
		return ErrMissingName
	}
	if strings.TrimSpace(m.Protocol) == "" {
		return ErrMissingProtocol
	}
	if !KnownProtocol(m.Protocol) {
		return ErrUnknownProtocol
	}
	if strings.TrimSpace(m.ProtocolVersion) == "" {
		return ErrMissingVersion
	}
	if len(m.Surfaces) == 0 {
		return ErrMissingSurface
	}
	seenSurface := map[string]bool{}
	for _, s := range m.Surfaces {
		if strings.TrimSpace(s) == "" {
			return ErrBadSurface
		}
		if seenSurface[s] {
			return ErrDuplicateSurface
		}
		seenSurface[s] = true
	}
	if m.NativeUI.Kind == "" {
		return ErrMissingNativeUI
	}
	if !KnownUIKind(m.NativeUI.Kind) {
		return ErrBadUIKind
	}
	if m.NativeUI.Kind == UINone {
		if strings.TrimSpace(m.NativeUI.LoopbackStart) != "" {
			return ErrStartWithoutUI
		}
		return checkConfigKeys(m.ProviderConfigKeys)
	}
	if err := CheckLoopback(m.NativeUI.LoopbackStart); err != nil {
		return err
	}
	return checkConfigKeys(m.ProviderConfigKeys)
}

func checkConfigKeys(keys []string) error {
	seen := map[string]bool{}
	for _, k := range keys {
		if strings.TrimSpace(k) == "" {
			return ErrBadConfigKey
		}
		if seen[k] {
			return ErrDuplicateConfigKey
		}
		seen[k] = true
	}
	return nil
}

// CheckLoopback refuses any start address that is not bound to 127.0.0.1 or
// ::1 with a usable port. A dock ui is never reachable from off the machine.
func CheckLoopback(addr string) error {
	if strings.TrimSpace(addr) == "" {
		return ErrMissingLoopback
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return ErrBadPort
	}
	if host != "127.0.0.1" && host != "::1" {
		return ErrNotLoopback
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return ErrBadPort
	}
	return nil
}

// ProtocolInfo is what a dock reports about itself when it is probed.
type ProtocolInfo struct {
	Protocol string
	Version  string
}

// ProbeResult says whether a dock may be used and, when it may not, why.
type ProbeResult struct {
	Compatible bool
	Reason     string
}

// Enabled reports whether the dock may be used at all.
func (p ProbeResult) Enabled() bool { return p.Compatible }

// Probe compares an approved manifest with what a dock reports. An
// incompatible dock is disabled: the caller must not connect to it.
func Probe(m Manifest, reported ProtocolInfo) ProbeResult {
	if err := Validate(m); err != nil {
		return ProbeResult{Reason: "the approved manifest is not valid"}
	}
	if strings.TrimSpace(reported.Protocol) == "" {
		return ProbeResult{Reason: "the dock reported no protocol"}
	}
	if reported.Protocol != m.Protocol {
		return ProbeResult{Reason: "the dock speaks a different protocol"}
	}
	if strings.TrimSpace(reported.Version) == "" {
		return ProbeResult{Reason: "the dock reported no protocol version"}
	}
	if reported.Version != m.ProtocolVersion {
		return ProbeResult{Reason: "the dock speaks a different protocol version"}
	}
	return ProbeResult{Compatible: true}
}

// CapabilitySet is the outcome of a capability check. Enabled holds only what
// the approved manifest allows; Pending holds what the dock asked for and this
// node has not approved, which stays denied until an approved manifest names it.
type CapabilitySet struct {
	Enabled []string
	Pending []string
}

// Allows reports whether a capability is enabled. Anything not in Enabled is
// denied, including anything in Pending.
func (c CapabilitySet) Allows(name string) bool {
	for _, e := range c.Enabled {
		if e == name {
			return true
		}
	}
	return false
}

// Capabilities returns the intersection of the approved list and what the dock
// reports, plus the reported capabilities that are not approved. Both lists are
// deduplicated and keep their input order.
func Capabilities(approved, reported []string) CapabilitySet {
	out := CapabilitySet{}
	seenApproved := map[string]bool{}
	seenReported := map[string]bool{}
	var reportedOrder []string
	for _, r := range reported {
		name := strings.TrimSpace(r)
		if name == "" || seenReported[name] {
			continue
		}
		seenReported[name] = true
		reportedOrder = append(reportedOrder, name)
	}
	for _, a := range approved {
		name := strings.TrimSpace(a)
		if name == "" || seenApproved[name] {
			continue
		}
		seenApproved[name] = true
		if seenReported[name] {
			out.Enabled = append(out.Enabled, name)
		}
	}
	for _, r := range reportedOrder {
		if !seenApproved[r] {
			out.Pending = append(out.Pending, r)
		}
	}
	return out
}

// Install is what a dock reports when it is detected on the machine.
type Install struct {
	Name    string
	Version string
	Present bool
}

// Endpoint is where a dock is reached. It carries no secret.
type Endpoint struct {
	Address  string
	Protocol string
}

// Handoff is a conversation handed to a dock.
type Handoff struct {
	Conversation string
	Prompt       string
	Capabilities []string
}

// Reply is what a dock answers.
type Reply struct {
	Text string
	Done bool
}

// Action is something a dock wants to do that the node must gate.
type Action struct {
	ID          string
	Kind        string
	Description string
}

// Decision is the node's answer to an action. A lift needs a signature: a
// timer, an agent or the server never approves anything.
type Decision struct {
	Allow  bool
	Reason string
	Signed bool
}

// Lifts reports whether the decision actually lifts a restriction.
func (d Decision) Lifts() bool { return d.Allow && d.Signed }

// Open asks a dock to show a surface.
type Open struct {
	Surface string
}

// Panel is the surface a dock opened.
type Panel struct {
	Kind string
	URL  string
}

// Health is what a dock reports about itself.
type Health struct {
	OK     bool
	Detail string
}

// Adapter is the seam between the node and a dock. The node injects it; the
// dock never reaches into the node.
type Adapter interface {
	Detect(ctx context.Context) (Install, error)
	Connect(ctx context.Context, ep Endpoint) error
	Chat(ctx context.Context, h Handoff) (Reply, error)
	Gate(ctx context.Context, a Action) (Decision, error)
	NativeUI(ctx context.Context, o Open) (Panel, error)
	Health(ctx context.Context) (Health, error)
}
