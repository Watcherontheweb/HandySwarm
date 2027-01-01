// Package openclaw is the reference adapter for the OpenClaw agent in the
// agent dock (docs/specs/gate11-agent-dock.md, sections 5-8).
//
// The adapter is a library only. It never starts a real agent process, never
// opens a socket beyond loopback and never reads a real home directory: the
// process, launcher, transport and messaging seams are injected through
// Options, and the wiring that mounts this adapter into the node is the next
// slice.
//
// Rules kept here:
//
//   - a clock may only take power away (R1): nothing in this package schedules
//     work, and no timer or sleep is used (R5);
//   - single-user is the default (R3): one adapter carries one agent id;
//   - no secret, token or plaintext message body reaches a log line, an error
//     string or a test fixture (CONTRACTS 6);
//   - default deny: every hook refuses unless a signed decision lifts it, and
//     a missing seam refuses instead of guessing.
package openclaw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
)

// Provider identifiers and hook names.
const (
	ProviderID = "openclaw"

	HookBeforeToolCall = "before_tool_call"
	HookMessageSending = "message_sending"

	FrameChat   = "chat"
	FrameA2A    = "a2a"
	FrameHealth = "health"
)

// UI kinds the adapter may launch, both loopback only.
const (
	UIControl = "control"
	UITUI     = "tui"
)

// Chat transports over loopback.
const (
	ChatGateway = "gateway"
	ChatA2A     = "a2a"
)

// SupportedProtocols lists the protocols this adapter speaks.
func SupportedProtocols() []string { return append([]string(nil), protocolList...) }

// SupportedVersions lists the protocol versions this adapter accepts.
func SupportedVersions() []string { return append([]string(nil), versionList...) }

// UIKinds lists the launchable UI kinds.
func UIKinds() []string { return append([]string(nil), uiKindList...) }

// ChatModes lists the chat transports.
func ChatModes() []string { return append([]string(nil), chatModeList...) }

var (
	protocolList = []string{ProviderID}
	versionList  = []string{"1", "2"}
	uiKindList   = []string{UIControl, UITUI}
	chatModeList = []string{ChatGateway, ChatA2A}
)

// Refusals. Every one of them has its own negative test.
var (
	ErrBadConfig         = errors.New("openclaw: the provider config is incomplete")
	ErrNotLoopback       = errors.New("openclaw: the address is not loopback")
	ErrUnknownUI         = errors.New("openclaw: the UI kind is not known")
	ErrUnknownChatMode   = errors.New("openclaw: the chat mode is not known")
	ErrDisabled          = errors.New("openclaw: the adapter is disabled")
	ErrIncompatible      = errors.New("openclaw: the fork is not compatible")
	ErrMessagingDisabled = errors.New("openclaw: message sending is off")
	ErrNoPolicy          = errors.New("openclaw: no tool policy is installed")
	ErrToolRefused       = errors.New("openclaw: the tool policy refused the call")
	ErrNoTransport       = errors.New("openclaw: no transport is installed")
	ErrNoProcess         = errors.New("openclaw: no process seam is installed")
	ErrNoLauncher        = errors.New("openclaw: no launcher seam is installed")
	ErrNoMessaging       = errors.New("openclaw: no messaging gate is installed")
	ErrBadFrame          = errors.New("openclaw: the frame is not a valid openclaw frame")
	ErrAlreadyStarted    = errors.New("openclaw: the adapter is already started")
	ErrNotStarted        = errors.New("openclaw: the adapter is not started")
)

// ProtocolInfo is what a fork reports when the dock probes it.
type ProtocolInfo struct {
	Protocol string
	Version  string
}

// ProbeResult says whether the fork may run at all.
type ProbeResult struct {
	Compatible bool
	Reason     string
	Protocol   string
	Version    string
}

// Enabled reports whether the probed fork may be started.
func (p ProbeResult) Enabled() bool { return p.Compatible }

// Probe decides fork compatibility. A fork that reports an unknown protocol or
// an unknown protocol version is disabled safely, with a reason, and never
// started.
func Probe(info ProtocolInfo) ProbeResult {
	proto := strings.TrimSpace(info.Protocol)
	version := strings.TrimSpace(info.Version)
	if proto == "" {
		return ProbeResult{Reason: "the fork reports no protocol"}
	}
	if !knownProtocol(proto) {
		return ProbeResult{
			Protocol: proto,
			Version:  version,
			Reason:   "the fork reports an unknown protocol and is disabled",
		}
	}
	if !knownVersion(version) {
		return ProbeResult{
			Protocol: proto,
			Version:  version,
			Reason:   "the fork reports an unknown protocol version and is disabled",
		}
	}
	return ProbeResult{Compatible: true, Protocol: proto, Version: version}
}

func knownProtocol(id string) bool {
	for _, p := range protocolList {
		if p == id {
			return true
		}
	}
	return false
}

func knownVersion(v string) bool {
	for _, ver := range versionList {
		if ver == v {
			return true
		}
	}
	return false
}

func knownUIKind(kind string) bool {
	for _, k := range uiKindList {
		if k == kind {
			return true
		}
	}
	return false
}

func knownChatMode(mode string) bool {
	for _, m := range chatModeList {
		if m == mode {
			return true
		}
	}
	return false
}

// Config is the provider configuration for one OpenClaw agent.
type Config struct {
	AgentID string
	Binary  string
	Args    []string
	Env     map[string]string

	// GatewayAddr is the loopback address of the gateway websocket or the
	// A2A endpoint. It is never allowed to leave the loopback interface.
	GatewayAddr string
	ChatMode    string

	// UIKit and UIAddr describe the loopback Control UI or TUI launch.
	UIKit  string
	UIAddr string

	// MessagingEnabled turns the message_sending bridge on. It is off by
	// default and only an explicit signed setting turns it on.
	MessagingEnabled bool

	EgressProxy string
	ProfileDir  string
	WorkRoot    string
}

// Validate refuses a config that would leave loopback, name an unknown UI or
// chat mode, or carry no agent.
func (c Config) Validate() error {
	if !validID(c.AgentID) {
		return fmt.Errorf("%w: the agent id is missing or malformed", ErrBadConfig)
	}
	if strings.TrimSpace(c.Binary) == "" {
		return fmt.Errorf("%w: no program is configured", ErrBadConfig)
	}
	if err := checkLoopback(c.GatewayAddr); err != nil {
		return err
	}
	if !knownChatMode(c.ChatMode) {
		return ErrUnknownChatMode
	}
	if !knownUIKind(c.UIKit) {
		return ErrUnknownUI
	}
	if err := checkLoopback(c.UIAddr); err != nil {
		return err
	}
	if strings.TrimSpace(c.WorkRoot) == "" {
		return fmt.Errorf("%w: no work root is configured", ErrBadConfig)
	}
	return nil
}

// Clone returns a copy that shares no map or slice with the original.
func (c Config) Clone() Config {
	out := c
	out.Args = append([]string(nil), c.Args...)
	if c.Env != nil {
		out.Env = make(map[string]string, len(c.Env))
		for k, v := range c.Env {
			out.Env[k] = v
		}
	}
	return out
}

// Proc is the process seam. The real implementation lives in the dock core;
// this package only ever sees the interface.
type Proc interface {
	Start(spec ProcSpec) error
	Stop() error
	Running() bool
}

// ProcSpec is the launch description handed to the process seam. Its string
// forms are redacted so a spec can never leak a provider token into a log.
type ProcSpec struct {
	Program string
	Args    []string
	Env     []string
	Dir     string
}

// String never prints the environment, which may carry a token.
func (s ProcSpec) String() string {
	return fmt.Sprintf("[openclaw spec %s]", s.Program)
}

// GoString is redacted for the same reason as String.
func (s ProcSpec) GoString() string { return s.String() }

// Launcher opens the loopback Control UI or the TUI.
type Launcher interface {
	Launch(ctx context.Context, kind, addr string) error
}

// Conn is one loopback connection to the gateway or the A2A endpoint.
type Conn interface {
	Send(frame Frame) error
	Recv(ctx context.Context) (Frame, error)
	Close() error
}

// Transport dials loopback addresses. Only loopback addresses are ever passed
// to it.
type Transport interface {
	Dial(ctx context.Context, addr string) (Conn, error)
}

// Frame is one message on the wire.
type Frame struct {
	Kind string
	Body json.RawMessage
}

// MessagingGate is the messaging gate the message_sending bridge talks to.
type MessagingGate interface {
	Send(ctx context.Context, msg MessageRequest) error
}

// ToolPolicy is the policy seam the before_tool_call bridge talks to. The
// dock policy proxy is adapted to this interface by the wiring slice.
type ToolPolicy interface {
	Decide(ctx context.Context, agentID string, req ToolCallRequest) ToolDecision
}

// ToolCallRequest is one tool call the agent wants to make.
type ToolCallRequest struct {
	Tool string
	Args map[string]string
}

// ToolDecision is the policy answer. Only a signed allow lifts a restriction;
// nothing is approved by a timer, an agent or the server.
type ToolDecision struct {
	Allow  bool
	Signed bool
	Reason string
}

// Lifts reports whether the decision lifts the restriction.
func (d ToolDecision) Lifts() bool { return d.Allow && d.Signed }

// MessageRequest is one outbound message. The body never reaches a log line
// or an error string.
type MessageRequest struct {
	To   string
	Body string
}

// Health is the answer of the health probe.
type Health struct {
	Up        bool
	Reason    string
	CheckedAt int64
}

// Options wires the seams. Everything except Config and Reported is optional;
// a missing seam makes the matching call refuse rather than guess.
type Options struct {
	Config    Config
	Reported  ProtocolInfo
	Proc      Proc
	Launcher  Launcher
	Transport Transport
	Messaging MessagingGate
	Policy    ToolPolicy
	Clock     func() int64
}

// Adapter is the OpenClaw reference adapter.
type Adapter struct {
	cfg       Config
	probe     ProbeResult
	proc      Proc
	launcher  Launcher
	transport Transport
	messaging MessagingGate
	policy    ToolPolicy
	clock     func() int64

	started bool
	stopped bool
}

// New validates the config, probes the fork and builds the adapter. A fork
// that fails the probe is built disabled: it keeps a reason and refuses every
// call, it is never started.
func New(opts Options) (*Adapter, error) {
	if err := opts.Config.Validate(); err != nil {
		return nil, err
	}
	a := &Adapter{
		cfg:       opts.Config.Clone(),
		probe:     Probe(opts.Reported),
		proc:      opts.Proc,
		launcher:  opts.Launcher,
		transport: opts.Transport,
		messaging: opts.Messaging,
		policy:    opts.Policy,
		clock:     opts.Clock,
	}
	if a.clock == nil {
		a.clock = func() int64 { return 0 }
	}
	return a, nil
}

// ID is the agent id this adapter carries.
func (a *Adapter) ID() string { return a.cfg.AgentID }

// Provider is the provider id.
func (a *Adapter) Provider() string { return ProviderID }

// Config returns a copy of the provider config.
func (a *Adapter) Config() Config { return a.cfg.Clone() }

// Probe returns the fork compatibility result.
func (a *Adapter) Probe() ProbeResult { return a.probe }

// Enabled reports whether the adapter may run: the fork must be compatible and
// not stopped.
func (a *Adapter) Enabled() bool { return a.probe.Enabled() && !a.stopped }

// Start hands the process seam a redacted spec. It refuses when the fork is
// incompatible, when there is no process seam, or when it is already started.
func (a *Adapter) Start(ctx context.Context) error {
	if err := a.running(ctx); err != nil {
		return err
	}
	if a.proc == nil {
		return ErrNoProcess
	}
	if a.started {
		return ErrAlreadyStarted
	}
	spec, err := a.Spec()
	if err != nil {
		return err
	}
	if err := a.proc.Start(spec); err != nil {
		return fmt.Errorf("openclaw: the process seam refused the start: %w", err)
	}
	a.started = true
	return nil
}

// Stop asks the process seam to stop the agent.
func (a *Adapter) Stop() error {
	if !a.started {
		return ErrNotStarted
	}
	a.started = false
	a.stopped = true
	if a.proc == nil {
		return nil
	}
	if err := a.proc.Stop(); err != nil {
		return fmt.Errorf("openclaw: the process seam refused the stop: %w", err)
	}
	return nil
}

// Spec builds the launch description. The environment is built from the
// configured provider env only; nothing is read from a real home directory.
func (a *Adapter) Spec() (ProcSpec, error) {
	if err := a.cfg.Validate(); err != nil {
		return ProcSpec{}, err
	}
	env := []string{"SKEIN_AGENT=" + a.cfg.AgentID}
	if a.cfg.EgressProxy != "" {
		env = append(env, "SKEIN_EGRESS_PROXY="+a.cfg.EgressProxy)
	}
	if a.cfg.ProfileDir != "" {
		env = append(env, "SKEIN_PROFILE_DIR="+a.cfg.ProfileDir)
	}
	keys := make([]string, 0, len(a.cfg.Env))
	for k := range a.cfg.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		env = append(env, k+"="+a.cfg.Env[k])
	}
	return ProcSpec{
		Program: a.cfg.Binary,
		Args:    append([]string(nil), a.cfg.Args...),
		Env:     env,
		Dir:     a.cfg.WorkRoot,
	}, nil
}

// Launch opens the loopback Control UI or the TUI. It refuses when the fork is
// incompatible, when the UI kind is unknown, when the UI address is not
// loopback and when no launcher seam is installed.
func (a *Adapter) Launch(ctx context.Context) error {
	if err := a.running(ctx); err != nil {
		return err
	}
	if !knownUIKind(a.cfg.UIKit) {
		return ErrUnknownUI
	}
	if err := checkLoopback(a.cfg.UIAddr); err != nil {
		return err
	}
	if a.launcher == nil {
		return ErrNoLauncher
	}
	return a.launcher.Launch(ctx, a.cfg.UIKit, a.cfg.UIAddr)
}

// Chat sends one turn over loopback through the injected transport, as a
// gateway websocket frame or as an A2A frame depending on the chat mode.
func (a *Adapter) Chat(ctx context.Context, req ChatRequest) (ChatReply, error) {
	if err := a.running(ctx); err != nil {
		return ChatReply{}, err
	}
	if a.transport == nil {
		return ChatReply{}, ErrNoTransport
	}
	if err := checkLoopback(a.cfg.GatewayAddr); err != nil {
		return ChatReply{}, err
	}
	kind := FrameChat
	if a.cfg.ChatMode == ChatA2A {
		kind = FrameA2A
	}
	body, err := json.Marshal(req)
	if err != nil {
		return ChatReply{}, fmt.Errorf("%w: the request does not encode", ErrBadFrame)
	}
	conn, err := a.transport.Dial(ctx, a.cfg.GatewayAddr)
	if err != nil {
		return ChatReply{}, fmt.Errorf("openclaw: the gateway dial failed: %w", err)
	}
	defer conn.Close()
	if err := conn.Send(Frame{Kind: kind, Body: body}); err != nil {
		return ChatReply{}, fmt.Errorf("openclaw: the gateway refused the turn: %w", err)
	}
	frame, err := conn.Recv(ctx)
	if err != nil {
		return ChatReply{}, fmt.Errorf("openclaw: the gateway did not answer: %w", err)
	}
	if frame.Kind != kind {
		return ChatReply{}, fmt.Errorf("%w: the answer is a %q frame", ErrBadFrame, frame.Kind)
	}
	var reply ChatReply
	if err := json.Unmarshal(frame.Body, &reply); err != nil {
		return ChatReply{}, fmt.Errorf("%w: the answer does not decode", ErrBadFrame)
	}
	return reply, nil
}

// BeforeToolCall bridges the before_tool_call hook to the policy seam. It
// fails closed: no policy, a disabled adapter, an unsigned allow or a plain
// refusal all stop the call.
func (a *Adapter) BeforeToolCall(ctx context.Context, req ToolCallRequest) (ToolDecision, error) {
	if err := a.running(ctx); err != nil {
		return ToolDecision{}, err
	}
	if a.policy == nil {
		return ToolDecision{}, ErrNoPolicy
	}
	decision := a.policy.Decide(ctx, a.cfg.AgentID, req)
	if !decision.Lifts() {
		reason := decision.Reason
		if reason == "" {
			reason = "the policy did not sign an allow"
		}
		return ToolDecision{}, fmt.Errorf("%w: %s", ErrToolRefused, reason)
	}
	return decision, nil
}

// MessageSending bridges the message_sending hook to the messaging gate. The
// bridge is off by default and refuses until it is turned on; the body is
// never written to a log or an error.
func (a *Adapter) MessageSending(ctx context.Context, msg MessageRequest) error {
	if !a.cfg.MessagingEnabled {
		return ErrMessagingDisabled
	}
	if err := a.running(ctx); err != nil {
		return err
	}
	if a.messaging == nil {
		return ErrNoMessaging
	}
	if err := a.messaging.Send(ctx, msg); err != nil {
		return fmt.Errorf("openclaw: the messaging gate refused the message: %w", err)
	}
	return nil
}

// MessagingEnabled reports whether the message_sending bridge is on.
func (a *Adapter) MessagingEnabled() bool { return a.cfg.MessagingEnabled }

// Health probes the adapter. A disabled fork, a stopped process or a gateway
// that does not answer are all reported as down with a reason; the probe never
// sleeps and never reads the wall clock directly.
func (a *Adapter) Health(ctx context.Context) Health {
	now := a.clock()
	if !a.probe.Enabled() {
		return Health{Reason: a.probe.Reason, CheckedAt: now}
	}
	if a.stopped {
		return Health{Reason: "the adapter is stopped", CheckedAt: now}
	}
	if a.proc != nil && !a.proc.Running() {
		return Health{Reason: "the agent process is not running", CheckedAt: now}
	}
	if a.transport != nil {
		if err := checkLoopback(a.cfg.GatewayAddr); err != nil {
			return Health{Reason: "the gateway address is not loopback", CheckedAt: now}
		}
		conn, err := a.transport.Dial(ctx, a.cfg.GatewayAddr)
		if err != nil {
			return Health{Reason: "the gateway did not answer", CheckedAt: now}
		}
		defer conn.Close()
		body, err := json.Marshal(HealthRequest{})
		if err != nil {
			return Health{Reason: "the health request does not encode", CheckedAt: now}
		}
		if err := conn.Send(Frame{Kind: FrameHealth, Body: body}); err != nil {
			return Health{Reason: "the gateway refused the health probe", CheckedAt: now}
		}
		frame, err := conn.Recv(ctx)
		if err != nil {
			return Health{Reason: "the gateway did not answer the health probe", CheckedAt: now}
		}
		if frame.Kind != FrameHealth {
			return Health{Reason: "the gateway answered with the wrong frame", CheckedAt: now}
		}
		var answer HealthAnswer
		if err := json.Unmarshal(frame.Body, &answer); err != nil {
			return Health{Reason: "the health answer does not decode", CheckedAt: now}
		}
		if !answer.Up {
			return Health{Reason: "the agent reports itself unhealthy", CheckedAt: now}
		}
	}
	return Health{Up: true, CheckedAt: now}
}

// HealthRequest is the probe frame body.
type HealthRequest struct{}

// HealthAnswer is the probe answer frame body.
type HealthAnswer struct {
	Up bool
}

// ChatRequest is one inbound turn.
type ChatRequest struct {
	Conversation string
	Text         string
}

// ChatReply is one outbound turn.
type ChatReply struct {
	Conversation string
	Text         string
}

func (a *Adapter) running(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !a.probe.Enabled() {
		return fmt.Errorf("%w: %s", ErrIncompatible, a.probe.Reason)
	}
	if a.stopped {
		return ErrDisabled
	}
	return nil
}

func validID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == ':':
		default:
			return false
		}
	}
	return true
}

// checkLoopback refuses anything that is not a loopback address.
func checkLoopback(addr string) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return fmt.Errorf("%w: no address is configured", ErrNotLoopback)
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%w: the address is malformed", ErrNotLoopback)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%w: %s is not a loopback address", ErrNotLoopback, "the address")
	}
	return nil
}
