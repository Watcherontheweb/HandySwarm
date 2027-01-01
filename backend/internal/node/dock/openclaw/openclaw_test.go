package openclaw

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// ---- fakes -----------------------------------------------------------------

type fakeProc struct {
	started     bool
	stopped     bool
	running     bool
	startErr    error
	stopErr     error
	startedSpec ProcSpec
}

func (p *fakeProc) Start(spec ProcSpec) error {
	if p.startErr != nil {
		return p.startErr
	}
	p.started = true
	p.startedSpec = spec
	p.running = true
	return nil
}

func (p *fakeProc) Stop() error {
	if p.stopErr != nil {
		return p.stopErr
	}
	p.stopped = true
	p.running = false
	return nil
}

func (p *fakeProc) Running() bool { return p.running }

type fakeLauncher struct {
	calls []string
	err   error
}

func (l *fakeLauncher) Launch(_ context.Context, kind, addr string) error {
	if l.err != nil {
		return l.err
	}
	l.calls = append(l.calls, kind+" "+addr)
	return nil
}

type fakeConn struct {
	sent    []Frame
	answers []Frame
	err     error
	closed  bool
}

func (c *fakeConn) Send(f Frame) error {
	if c.err != nil {
		return c.err
	}
	c.sent = append(c.sent, f)
	return nil
}

func (c *fakeConn) Recv(_ context.Context) (Frame, error) {
	if len(c.answers) == 0 {
		return Frame{}, errors.New("openclaw: fake has no answer")
	}
	f := c.answers[0]
	c.answers = c.answers[1:]
	return f, nil
}

func (c *fakeConn) Close() error {
	c.closed = true
	return nil
}

type fakeTransport struct {
	addrs []string
	conn  *fakeConn
	err   error
}

func (t *fakeTransport) Dial(_ context.Context, addr string) (Conn, error) {
	if t.err != nil {
		return nil, t.err
	}
	t.addrs = append(t.addrs, addr)
	return t.conn, nil
}

type fakeMessaging struct {
	sent []MessageRequest
	err  error
}

func (m *fakeMessaging) Send(_ context.Context, msg MessageRequest) error {
	if m.err != nil {
		return m.err
	}
	m.sent = append(m.sent, msg)
	return nil
}

type fakePolicy struct {
	decision ToolDecision
	calls    []ToolCallRequest
	agents   []string
}

func (p *fakePolicy) Decide(_ context.Context, agentID string, req ToolCallRequest) ToolDecision {
	p.agents = append(p.agents, agentID)
	p.calls = append(p.calls, req)
	return p.decision
}

// ---- helpers ---------------------------------------------------------------

func baseConfig() Config {
	return Config{
		AgentID:     "agent-1",
		Binary:      "openclaw-example",
		Args:        []string{"--example"},
		GatewayAddr: "127.0.0.1:8787",
		ChatMode:    ChatGateway,
		UIKit:       UIControl,
		UIAddr:      "127.0.0.1:8888",
		WorkRoot:    "work/agent-1",
		ProfileDir:  "profiles/agent-1",
	}
}

func compatibleReport() ProtocolInfo {
	return ProtocolInfo{Protocol: ProviderID, Version: "1"}
}

func newAdapter(t *testing.T, opts Options) *Adapter {
	t.Helper()
	a, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return a
}

func frameBody(t *testing.T, v any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return raw
}

// ---- probe -----------------------------------------------------------------

func TestG11OpenClaw_ProbeCompatible(t *testing.T) {
	res := Probe(compatibleReport())
	if !res.Enabled() {
		t.Fatalf("a compatible fork must be enabled, reason %q", res.Reason)
	}
	if res.Protocol != ProviderID || res.Version != "1" {
		t.Fatalf("probe lost the protocol: %+v", res)
	}
	a := newAdapter(t, Options{Config: baseConfig(), Reported: compatibleReport()})
	if !a.Enabled() {
		t.Fatal("the adapter must be enabled after a compatible probe")
	}
}

func TestG11OpenClaw_ProbeUnknownVersionDisabled(t *testing.T) {
	res := Probe(ProtocolInfo{Protocol: ProviderID, Version: "99"})
	if res.Enabled() {
		t.Fatal("a fork with an unknown protocol version must be disabled")
	}
	if res.Reason == "" {
		t.Fatal("a disabled fork must carry a reason")
	}
	if !strings.Contains(res.Reason, "unknown protocol version") {
		t.Fatalf("the reason must name the unknown version: %q", res.Reason)
	}
}

func TestG11OpenClaw_ProbeUnknownProtocolDisabled(t *testing.T) {
	res := Probe(ProtocolInfo{Protocol: "some-other-agent", Version: "1"})
	if res.Enabled() {
		t.Fatal("a fork with an unknown protocol must be disabled")
	}
	if res.Reason == "" {
		t.Fatal("a disabled fork must carry a reason")
	}
}

func TestG11OpenClaw_ProbeMissingProtocolDisabled(t *testing.T) {
	res := Probe(ProtocolInfo{})
	if res.Enabled() {
		t.Fatal("a fork that reports nothing must be disabled")
	}
}

func TestG11OpenClaw_IncompatibleForkRefusesEveryCall(t *testing.T) {
	proc := &fakeProc{running: true}
	launcher := &fakeLauncher{}
	transport := &fakeTransport{conn: &fakeConn{}}
	messaging := &fakeMessaging{}
	policy := &fakePolicy{decision: ToolDecision{Allow: true, Signed: true}}
	cfg := baseConfig()
	cfg.MessagingEnabled = true
	a := newAdapter(t, Options{
		Config:    cfg,
		Reported:  ProtocolInfo{Protocol: ProviderID, Version: "99"},
		Proc:      proc,
		Launcher:  launcher,
		Transport: transport,
		Messaging: messaging,
		Policy:    policy,
	})
	ctx := context.Background()
	if err := a.Start(ctx); !errors.Is(err, ErrIncompatible) {
		t.Fatalf("start of an incompatible fork: got %v", err)
	}
	if proc.started {
		t.Fatal("an incompatible fork must never be started")
	}
	if err := a.Launch(ctx); !errors.Is(err, ErrIncompatible) {
		t.Fatalf("launch of an incompatible fork: got %v", err)
	}
	if len(launcher.calls) != 0 {
		t.Fatal("an incompatible fork must not open a UI")
	}
	if _, err := a.Chat(ctx, ChatRequest{Text: "hello"}); !errors.Is(err, ErrIncompatible) {
		t.Fatalf("chat with an incompatible fork: got %v", err)
	}
	if _, err := a.BeforeToolCall(ctx, ToolCallRequest{Tool: "read"}); !errors.Is(err, ErrIncompatible) {
		t.Fatalf("hook with an incompatible fork: got %v", err)
	}
	if h := a.Health(ctx); h.Up {
		t.Fatal("an incompatible fork must report unhealthy")
	}
}

// ---- config ----------------------------------------------------------------

func TestG11OpenClaw_ConfigRefusesNonLoopbackGateway(t *testing.T) {
	cfg := baseConfig()
	cfg.GatewayAddr = "192.0.2.10:8787"
	if _, err := New(Options{Config: cfg, Reported: compatibleReport()}); !errors.Is(err, ErrNotLoopback) {
		t.Fatalf("a non-loopback gateway must be refused, got %v", err)
	}
}

func TestG11OpenClaw_ConfigRefusesNonLoopbackUI(t *testing.T) {
	cfg := baseConfig()
	cfg.UIAddr = "192.0.2.11:8888"
	if _, err := New(Options{Config: cfg, Reported: compatibleReport()}); !errors.Is(err, ErrNotLoopback) {
		t.Fatalf("a non-loopback UI address must be refused, got %v", err)
	}
}

func TestG11OpenClaw_ConfigRefusesUnknownUIKind(t *testing.T) {
	cfg := baseConfig()
	cfg.UIKit = "remote-desktop"
	if _, err := New(Options{Config: cfg, Reported: compatibleReport()}); !errors.Is(err, ErrUnknownUI) {
		t.Fatalf("an unknown UI kind must be refused, got %v", err)
	}
}

func TestG11OpenClaw_ConfigRefusesUnknownChatMode(t *testing.T) {
	cfg := baseConfig()
	cfg.ChatMode = "broadcast"
	if _, err := New(Options{Config: cfg, Reported: compatibleReport()}); !errors.Is(err, ErrUnknownChatMode) {
		t.Fatalf("an unknown chat mode must be refused, got %v", err)
	}
}

func TestG11OpenClaw_ConfigRefusesMissingAgentAndProgram(t *testing.T) {
	cfg := baseConfig()
	cfg.AgentID = ""
	if _, err := New(Options{Config: cfg, Reported: compatibleReport()}); !errors.Is(err, ErrBadConfig) {
		t.Fatalf("a missing agent id must be refused, got %v", err)
	}
	cfg = baseConfig()
	cfg.Binary = "  "
	if _, err := New(Options{Config: cfg, Reported: compatibleReport()}); !errors.Is(err, ErrBadConfig) {
		t.Fatalf("a missing program must be refused, got %v", err)
	}
	cfg = baseConfig()
	cfg.WorkRoot = ""
	if _, err := New(Options{Config: cfg, Reported: compatibleReport()}); !errors.Is(err, ErrBadConfig) {
		t.Fatalf("a missing work root must be refused, got %v", err)
	}
}

// ---- process and launch ----------------------------------------------------

func TestG11OpenClaw_StartUsesTheProcessSeam(t *testing.T) {
	proc := &fakeProc{}
	a := newAdapter(t, Options{Config: baseConfig(), Reported: compatibleReport(), Proc: proc})
	if err := a.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !proc.started || !proc.running {
		t.Fatal("the process seam must have been started")
	}
	if proc.startedSpec.Dir != "work/agent-1" {
		t.Fatalf("the spec must carry the work root, got %q", proc.startedSpec.Dir)
	}
	if err := a.Start(context.Background()); !errors.Is(err, ErrAlreadyStarted) {
		t.Fatalf("a second start must be refused, got %v", err)
	}
}

func TestG11OpenClaw_StartRefusesWithoutAProcessSeam(t *testing.T) {
	a := newAdapter(t, Options{Config: baseConfig(), Reported: compatibleReport()})
	if err := a.Start(context.Background()); !errors.Is(err, ErrNoProcess) {
		t.Fatalf("start without a process seam must be refused, got %v", err)
	}
}

func TestG11OpenClaw_SpecNeverLeaksTheProviderEnv(t *testing.T) {
	cfg := baseConfig()
	cfg.Env = map[string]string{"OPENCLAW_TOKEN": "example-token-value"}
	a := newAdapter(t, Options{Config: cfg, Reported: compatibleReport()})
	spec, err := a.Spec()
	if err != nil {
		t.Fatalf("Spec: %v", err)
	}
	if strings.Contains(spec.String(), "example-token-value") {
		t.Fatal("the spec string form must be redacted")
	}
	found := false
	for _, line := range spec.Env {
		if strings.Contains(line, "example-token-value") {
			found = true
		}
	}
	if !found {
		t.Fatal("the configured provider env must reach the spec")
	}
}

func TestG11OpenClaw_LaunchOpensTheLoopbackUI(t *testing.T) {
	launcher := &fakeLauncher{}
	a := newAdapter(t, Options{Config: baseConfig(), Reported: compatibleReport(), Launcher: launcher})
	if err := a.Launch(context.Background()); err != nil {
		t.Fatalf("Launch: %v", err)
	}
	if len(launcher.calls) != 1 || launcher.calls[0] != UIControl+" 127.0.0.1:8888" {
		t.Fatalf("the launcher must open the loopback UI, got %v", launcher.calls)
	}
}

func TestG11OpenClaw_LaunchRefusesWithoutALauncher(t *testing.T) {
	a := newAdapter(t, Options{Config: baseConfig(), Reported: compatibleReport()})
	if err := a.Launch(context.Background()); !errors.Is(err, ErrNoLauncher) {
		t.Fatalf("launch without a launcher must be refused, got %v", err)
	}
}

func TestG11OpenClaw_StopStopsTheAgent(t *testing.T) {
	proc := &fakeProc{}
	a := newAdapter(t, Options{Config: baseConfig(), Reported: compatibleReport(), Proc: proc})
	if err := a.Stop(); !errors.Is(err, ErrNotStarted) {
		t.Fatalf("stopping an unstarted adapter must be refused, got %v", err)
	}
	if err := a.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := a.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if !proc.stopped || a.Enabled() {
		t.Fatal("a stopped adapter must not be enabled")
	}
	if err := a.Start(context.Background()); !errors.Is(err, ErrIncompatible) && !errors.Is(err, ErrDisabled) {
		t.Fatalf("a stopped adapter must refuse to start, got %v", err)
	}
}

// ---- chat ------------------------------------------------------------------

func TestG11OpenClaw_ChatOverTheGatewayTransport(t *testing.T) {
	conn := &fakeConn{answers: []Frame{{
		Kind: FrameChat,
		Body: frameBody(t, ChatReply{Conversation: "room-1", Text: "example reply"}),
	}}}
	transport := &fakeTransport{conn: conn}
	a := newAdapter(t, Options{Config: baseConfig(), Reported: compatibleReport(), Transport: transport})
	reply, err := a.Chat(context.Background(), ChatRequest{Conversation: "room-1", Text: "example turn"})
	if err != nil {
		t.Fatalf("Chat: %v", err)
	}
	if reply.Text != "example reply" {
		t.Fatalf("unexpected reply: %+v", reply)
	}
	if len(transport.addrs) != 1 || transport.addrs[0] != "127.0.0.1:8787" {
		t.Fatalf("the transport must dial loopback only, got %v", transport.addrs)
	}
	if len(conn.sent) != 1 || conn.sent[0].Kind != FrameChat {
		t.Fatalf("the gateway frame is wrong: %+v", conn.sent)
	}
	if !conn.closed {
		t.Fatal("the connection must be closed after the turn")
	}
}

func TestG11OpenClaw_ChatA2AUsesTheA2AFrame(t *testing.T) {
	cfg := baseConfig()
	cfg.ChatMode = ChatA2A
	conn := &fakeConn{answers: []Frame{{
		Kind: FrameA2A,
		Body: frameBody(t, ChatReply{Text: "example a2a reply"}),
	}}}
	a := newAdapter(t, Options{Config: cfg, Reported: compatibleReport(), Transport: &fakeTransport{conn: conn}})
	if _, err := a.Chat(context.Background(), ChatRequest{Text: "example turn"}); err != nil {
		t.Fatalf("Chat: %v", err)
	}
	if len(conn.sent) != 1 || conn.sent[0].Kind != FrameA2A {
		t.Fatalf("the a2a frame is wrong: %+v", conn.sent)
	}
}

func TestG11OpenClaw_ChatRefusesWithoutATransport(t *testing.T) {
	a := newAdapter(t, Options{Config: baseConfig(), Reported: compatibleReport()})
	if _, err := a.Chat(context.Background(), ChatRequest{Text: "example turn"}); !errors.Is(err, ErrNoTransport) {
		t.Fatalf("chat without a transport must be refused, got %v", err)
	}
}

func TestG11OpenClaw_ChatRefusesAWrongFrame(t *testing.T) {
	conn := &fakeConn{answers: []Frame{{Kind: FrameHealth, Body: frameBody(t, HealthAnswer{Up: true})}}}
	a := newAdapter(t, Options{Config: baseConfig(), Reported: compatibleReport(), Transport: &fakeTransport{conn: conn}})
	if _, err := a.Chat(context.Background(), ChatRequest{Text: "example turn"}); !errors.Is(err, ErrBadFrame) {
		t.Fatalf("a wrong frame must be refused, got %v", err)
	}
}

// ---- hooks -----------------------------------------------------------------

func TestG11OpenClaw_BeforeToolCallLiftsOnASignedAllow(t *testing.T) {
	policy := &fakePolicy{decision: ToolDecision{Allow: true, Signed: true, Reason: "signed by owner-1"}}
	a := newAdapter(t, Options{Config: baseConfig(), Reported: compatibleReport(), Policy: policy})
	decision, err := a.BeforeToolCall(context.Background(), ToolCallRequest{Tool: "read"})
	if err != nil {
		t.Fatalf("BeforeToolCall: %v", err)
	}
	if !decision.Lifts() {
		t.Fatal("a signed allow must lift the restriction")
	}
	if len(policy.agents) != 1 || policy.agents[0] != "agent-1" {
		t.Fatalf("the policy must see the agent id, got %v", policy.agents)
	}
}

func TestG11OpenClaw_BeforeToolCallFailsClosedWithoutAPolicy(t *testing.T) {
	a := newAdapter(t, Options{Config: baseConfig(), Reported: compatibleReport()})
	if _, err := a.BeforeToolCall(context.Background(), ToolCallRequest{Tool: "read"}); !errors.Is(err, ErrNoPolicy) {
		t.Fatalf("a missing policy must fail closed, got %v", err)
	}
}

func TestG11OpenClaw_BeforeToolCallRefusesAnUnsignedAllow(t *testing.T) {
	policy := &fakePolicy{decision: ToolDecision{Allow: true, Signed: false, Reason: "unsigned"}}
	a := newAdapter(t, Options{Config: baseConfig(), Reported: compatibleReport(), Policy: policy})
	if _, err := a.BeforeToolCall(context.Background(), ToolCallRequest{Tool: "write"}); !errors.Is(err, ErrToolRefused) {
		t.Fatalf("an unsigned allow must be refused, got %v", err)
	}
}

func TestG11OpenClaw_BeforeToolCallRefusesADenial(t *testing.T) {
	policy := &fakePolicy{decision: ToolDecision{Allow: false, Signed: false, Reason: "denied by policy"}}
	a := newAdapter(t, Options{Config: baseConfig(), Reported: compatibleReport(), Policy: policy})
	_, err := a.BeforeToolCall(context.Background(), ToolCallRequest{Tool: "exec"})
	if !errors.Is(err, ErrToolRefused) {
		t.Fatalf("a denial must be refused, got %v", err)
	}
	if strings.Contains(err.Error(), "example-token") {
		t.Fatal("the refusal must not carry a secret")
	}
}

func TestG11OpenClaw_MessageSendingIsOffByDefault(t *testing.T) {
	messaging := &fakeMessaging{}
	a := newAdapter(t, Options{Config: baseConfig(), Reported: compatibleReport(), Messaging: messaging})
	if a.MessagingEnabled() {
		t.Fatal("message sending must be off by default")
	}
	err := a.MessageSending(context.Background(), MessageRequest{To: "owner-1", Body: "example body"})
	if !errors.Is(err, ErrMessagingDisabled) {
		t.Fatalf("message sending must be blocked while off, got %v", err)
	}
	if len(messaging.sent) != 0 {
		t.Fatal("nothing may reach the messaging gate while it is off")
	}
}

func TestG11OpenClaw_MessageSendingReachesTheGateWhenOn(t *testing.T) {
	cfg := baseConfig()
	cfg.MessagingEnabled = true
	messaging := &fakeMessaging{}
	a := newAdapter(t, Options{Config: cfg, Reported: compatibleReport(), Messaging: messaging})
	if err := a.MessageSending(context.Background(), MessageRequest{To: "owner-1", Body: "example body"}); err != nil {
		t.Fatalf("MessageSending: %v", err)
	}
	if len(messaging.sent) != 1 || messaging.sent[0].Body != "example body" {
		t.Fatalf("the messaging gate did not see the message: %+v", messaging.sent)
	}
}

func TestG11OpenClaw_MessageSendingRefusesWithoutAGate(t *testing.T) {
	cfg := baseConfig()
	cfg.MessagingEnabled = true
	a := newAdapter(t, Options{Config: cfg, Reported: compatibleReport()})
	if err := a.MessageSending(context.Background(), MessageRequest{To: "owner-1"}); !errors.Is(err, ErrNoMessaging) {
		t.Fatalf("a missing messaging gate must be refused, got %v", err)
	}
}

// ---- health ----------------------------------------------------------------

func TestG11OpenClaw_HealthUp(t *testing.T) {
	conn := &fakeConn{answers: []Frame{{Kind: FrameHealth, Body: frameBody(t, HealthAnswer{Up: true})}}}
	transport := &fakeTransport{conn: conn}
	a := newAdapter(t, Options{
		Config:    baseConfig(),
		Reported:  compatibleReport(),
		Proc:      &fakeProc{running: true},
		Transport: transport,
		Clock:     func() int64 { return 1700000000000 },
	})
	h := a.Health(context.Background())
	if !h.Up {
		t.Fatalf("the adapter must be healthy, reason %q", h.Reason)
	}
	if h.CheckedAt != 1700000000000 {
		t.Fatalf("the health probe must use the injected clock, got %d", h.CheckedAt)
	}
	if len(conn.sent) != 1 || conn.sent[0].Kind != FrameHealth {
		t.Fatalf("the health frame is wrong: %+v", conn.sent)
	}
}

func TestG11OpenClaw_HealthDownWhenTheProcessIsNotRunning(t *testing.T) {
	a := newAdapter(t, Options{Config: baseConfig(), Reported: compatibleReport(), Proc: &fakeProc{}})
	h := a.Health(context.Background())
	if h.Up {
		t.Fatal("a stopped process must report unhealthy")
	}
	if h.Reason == "" {
		t.Fatal("an unhealthy report must carry a reason")
	}
}

func TestG11OpenClaw_HealthDownWhenTheGatewayDoesNotAnswer(t *testing.T) {
	transport := &fakeTransport{err: errors.New("openclaw: fake dial failure")}
	a := newAdapter(t, Options{
		Config:    baseConfig(),
		Reported:  compatibleReport(),
		Proc:      &fakeProc{running: true},
		Transport: transport,
	})
	h := a.Health(context.Background())
	if h.Up {
		t.Fatal("a silent gateway must report unhealthy")
	}
	if h.Reason == "" {
		t.Fatal("an unhealthy report must carry a reason")
	}
}

func TestG11OpenClaw_HealthDownWhenTheAgentReportsUnhealthy(t *testing.T) {
	conn := &fakeConn{answers: []Frame{{Kind: FrameHealth, Body: frameBody(t, HealthAnswer{Up: false})}}}
	a := newAdapter(t, Options{
		Config:    baseConfig(),
		Reported:  compatibleReport(),
		Proc:      &fakeProc{running: true},
		Transport: &fakeTransport{conn: conn},
	})
	if h := a.Health(context.Background()); h.Up {
		t.Fatal("an unhealthy agent must report unhealthy")
	}
}
