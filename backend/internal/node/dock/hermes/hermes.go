// Package hermes is the reference adapter for the agent dock (G11-06).
//
// It implements the dock adapter shape for the "hermes" agent: Detect looks
// for an existing install first (proposed default docking, open question O9)
// through an injected filesystem and PATH lookup; InstallOffer only offers an
// install pinned by version and SHA-256 and never downloads in this slice;
// Connect writes the provider config (base URL = swarm endpoint, per-agent
// token) into the agent profile dir at mode 0600; Gate bridges the
// pre_tool_call hook and fails closed when the hook does not answer; Chat
// speaks gateway JSON-RPC over an injected loopback transport; NativeUI
// returns the loopback web app or TUI launch spec and is refused when the
// native UI setting is off; Health probes the protocol, the hook and the
// provider.
//
// Wiring: the next slice mounts this adapter into internal/node/dock; nothing
// in this package starts a process, opens a socket or reads a real home
// directory. All seams (FS, LookPath, Transport, Token, NativeUIOn) are
// injected.
package hermes

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
)

// AdapterID is the dock id of this adapter.
const AdapterID = "hermes"

// ConfigFileName is the provider config file inside the agent profile dir.
const ConfigFileName = "provider.json"

// ConfigPerm is the mode of the provider config file.
const ConfigPerm fs.FileMode = 0o600

// Refusal strings never carry secrets.
const (
	hookSilentReason  = "the policy hook did not answer"
	hookRefusedReason = "the policy hook refused"
)

var (
	ErrNotInstalled     = errors.New("hermes: no existing install was found")
	ErrUnpinnedOffer    = errors.New("hermes: an install offer must be pinned by version and sha-256")
	ErrBadSHA256        = errors.New("hermes: the install offer sha-256 is malformed")
	ErrHookSilent       = errors.New("hermes: the policy hook did not answer")
	ErrNativeUIOff      = errors.New("hermes: the native UI setting is off")
	ErrProviderMismatch = errors.New("hermes: the provider does not point at the swarm")
	ErrBadConfig        = errors.New("hermes: the provider config is malformed")
	ErrBadRPC           = errors.New("hermes: the gateway reply is malformed")
	ErrNotLoopback      = errors.New("hermes: the swarm endpoint is not loopback")
)

// FS is the filesystem seam.
type FS interface {
	ReadFile(name string) ([]byte, error)
	WriteFile(name string, data []byte, perm fs.FileMode) error
	Stat(name string) (fs.FileInfo, error)
}

// LookPath is the PATH lookup seam.
type LookPath func(name string) (string, error)

// Transport is the loopback JSON-RPC seam.
type Transport interface {
	RoundTrip(ctx context.Context, body []byte) ([]byte, error)
}

// InstallOffer is a pinned install offer. This slice never downloads.
type InstallOffer struct {
	Version string
	SHA256  string
}

// Valid reports whether the offer is pinned by a version and a sha-256.
func (o InstallOffer) Valid() error {
	if o.Version == "" {
		return ErrUnpinnedOffer
	}
	b, err := hex.DecodeString(o.SHA256)
	if err != nil || len(b) != 32 {
		return ErrBadSHA256
	}
	return nil
}

// Detection says whether an existing install was found.
type Detection struct {
	Installed bool
}

// Action is a tool call the agent wants to make.
type Action struct {
	Tool string
	Argv []string
}

// Decision is the hook answer.
type Decision struct {
	Allow  bool
	Signed bool
	Reason string
}

// Lifts reports whether the decision lifts a restriction.
func (d Decision) Lifts() bool { return d.Allow && d.Signed }

// NativeUISpec is the launch spec for the native UI.
type NativeUISpec struct {
	Kind   string // "web" or "tui"
	Target string // loopback URL or terminal command
}

// HealthReport is the result of the health probe.
type HealthReport struct {
	ProtocolOK bool
	HookOK     bool
	ProviderOK bool
}

// Config wires the adapter. Every seam is injected; nothing here touches a
// real process, socket or home directory.
type Config struct {
	FS            FS
	LookPath      LookPath
	Transport     Transport
	Root          string // profile root; repo-relative in tests
	SwarmEndpoint string
	Token         func(agent string) (string, error)
	NativeUIOn    func(agent string) bool
	NativeUIKind  string // "web" or "tui"
	Offer         InstallOffer
}

// Adapter is the hermes dock adapter.
type Adapter struct {
	cfg Config
}

// New builds the adapter.
func isLoopbackEndpoint(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	host := ""
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return false
		}
		host = u.Hostname()
	} else {
		h, _, err := net.SplitHostPort(s)
		if err != nil {
			return false
		}
		host = h
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func New(cfg Config) (*Adapter, error) {
	if cfg.FS == nil {
		return nil, errors.New("hermes: a filesystem seam is required")
	}
	if cfg.Transport == nil {
		return nil, errors.New("hermes: a transport seam is required")
	}
	if cfg.SwarmEndpoint != "" && !isLoopbackEndpoint(cfg.SwarmEndpoint) {
		return nil, ErrNotLoopback
	}
	return &Adapter{cfg: cfg}, nil
}

func (a *Adapter) configPath(agent string) string {
	return filepath.Join(a.cfg.Root, agent, ConfigFileName)
}

// Detect looks for an existing install: a provider config in the profile dir
// or the agent binary on PATH.
func (a *Adapter) Detect(ctx context.Context, agent string) (Detection, error) {
	if agent == "" {
		return Detection{}, errors.New("hermes: an agent id is required")
	}
	var d Detection
	if _, err := a.cfg.FS.Stat(a.configPath(agent)); err == nil {
		d.Installed = true
	} else if !errors.Is(err, fs.ErrNotExist) {
		return Detection{}, err
	}
	if a.cfg.LookPath != nil {
		if _, err := a.cfg.LookPath(AdapterID); err == nil {
			d.Installed = true
		}
	}
	return d, nil
}

// Offer returns the pinned install offer. It refuses an unpinned offer and
// never downloads.
func (a *Adapter) Offer() (InstallOffer, error) {
	if err := a.cfg.Offer.Valid(); err != nil {
		return InstallOffer{}, err
	}
	return a.cfg.Offer, nil
}

// Connect writes the provider config into the agent profile dir at 0600,
// changing only the base_url and token keys.
func (a *Adapter) Connect(ctx context.Context, agent string) error {
	if agent == "" {
		return errors.New("hermes: an agent id is required")
	}
	if a.cfg.SwarmEndpoint == "" {
		return errors.New("hermes: no swarm endpoint is configured")
	}
	if a.cfg.Token == nil {
		return errors.New("hermes: no token source is configured")
	}
	token, err := a.cfg.Token(agent)
	if err != nil {
		return err
	}
	path := a.configPath(agent)
	keys := map[string]json.RawMessage{}
	raw, err := a.cfg.FS.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, &keys); err != nil {
			return fmt.Errorf("%w: %v", ErrBadConfig, err)
		}
	case errors.Is(err, fs.ErrNotExist):
	default:
		return err
	}
	base, err := json.Marshal(a.cfg.SwarmEndpoint)
	if err != nil {
		return err
	}
	keys["base_url"] = base
	tok, err := json.Marshal(token)
	if err != nil {
		return err
	}
	keys["token"] = tok
	out, err := json.Marshal(keys)
	if err != nil {
		return err
	}
	return a.cfg.FS.WriteFile(path, out, ConfigPerm)
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Gate bridges the pre_tool_call hook. It fails closed: a hook that does not
// answer, answers malformed, or refuses yields a non-lifting decision.
func (a *Adapter) Gate(ctx context.Context, agent string, act Action) (Decision, error) {
	if agent == "" {
		return Decision{}, errors.New("hermes: an agent id is required")
	}
	body, err := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "pre_tool_call",
		Params:  map[string]any{"agent": agent, "tool": act.Tool, "argv": act.Argv},
	})
	if err != nil {
		return Decision{}, err
	}
	raw, err := a.cfg.Transport.RoundTrip(ctx, body)
	if err != nil {
		return Decision{Allow: false, Reason: hookSilentReason}, nil
	}
	var resp rpcResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return Decision{Allow: false, Reason: hookSilentReason}, nil
	}
	if resp.Error != nil {
		return Decision{Allow: false, Reason: hookRefusedReason}, nil
	}
	var out struct {
		Allow  bool `json:"allow"`
		Signed bool `json:"signed"`
	}
	if err := json.Unmarshal(resp.Result, &out); err != nil {
		return Decision{Allow: false, Reason: hookSilentReason}, nil
	}
	return Decision{Allow: out.Allow, Signed: out.Signed}, nil
}

// Chat sends one gateway JSON-RPC chat request over the injected loopback
// transport.
func (a *Adapter) Chat(ctx context.Context, agent, prompt string) (string, error) {
	if agent == "" {
		return "", errors.New("hermes: an agent id is required")
	}
	body, err := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		ID:      2,
		Method:  "chat",
		Params:  map[string]any{"agent": agent, "prompt": prompt},
	})
	if err != nil {
		return "", err
	}
	raw, err := a.cfg.Transport.RoundTrip(ctx, body)
	if err != nil {
		return "", err
	}
	var resp rpcResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", fmt.Errorf("%w: %v", ErrBadRPC, err)
	}
	if resp.Error != nil {
		return "", fmt.Errorf("hermes: the gateway refused the request")
	}
	var out struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(resp.Result, &out); err != nil {
		return "", fmt.Errorf("%w: %v", ErrBadRPC, err)
	}
	return out.Text, nil
}

// NativeUI returns the loopback web app or TUI launch spec. It is refused
// when the native UI setting is off.
func (a *Adapter) NativeUI(ctx context.Context, agent string) (NativeUISpec, error) {
	if agent == "" {
		return NativeUISpec{}, errors.New("hermes: an agent id is required")
	}
	if a.cfg.NativeUIOn == nil || !a.cfg.NativeUIOn(agent) {
		return NativeUISpec{}, ErrNativeUIOff
	}
	if a.cfg.NativeUIKind == "tui" {
		return NativeUISpec{Kind: "tui", Target: AdapterID + " tui --agent " + agent}, nil
	}
	return NativeUISpec{Kind: "web", Target: "http://127.0.0.1:8765/agent/" + agent}, nil
}

func (a *Adapter) readConfig(agent string) (map[string]json.RawMessage, error) {
	raw, err := a.cfg.FS.ReadFile(a.configPath(agent))
	if err != nil {
		return nil, err
	}
	keys := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &keys); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadConfig, err)
	}
	return keys, nil
}

// Health probes the protocol, the hook and the provider. It fails when the
// provider does not point at the swarm.
func (a *Adapter) Health(ctx context.Context, agent string) (HealthReport, error) {
	if agent == "" {
		return HealthReport{}, errors.New("hermes: an agent id is required")
	}
	var rep HealthReport
	var errs []error

	protoBody, err := json.Marshal(rpcRequest{JSONRPC: "2.0", ID: 3, Method: "protocol_probe"})
	if err != nil {
		return HealthReport{}, err
	}
	if raw, err := a.cfg.Transport.RoundTrip(ctx, protoBody); err == nil {
		var resp rpcResponse
		if err := json.Unmarshal(raw, &resp); err == nil && resp.Error == nil && len(resp.Result) > 0 {
			rep.ProtocolOK = true
		}
	}
	if !rep.ProtocolOK {
		errs = append(errs, errors.New("hermes: the protocol probe failed"))
	}

	hookBody, err := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		ID:      4,
		Method:  "pre_tool_call",
		Params:  map[string]any{"agent": agent, "tool": "health", "argv": []string{}},
	})
	if err != nil {
		return HealthReport{}, err
	}
	if raw, err := a.cfg.Transport.RoundTrip(ctx, hookBody); err == nil {
		var resp rpcResponse
		if err := json.Unmarshal(raw, &resp); err == nil && resp.Error == nil && len(resp.Result) > 0 {
			rep.HookOK = true
		}
	}
	if !rep.HookOK {
		errs = append(errs, errors.New("hermes: the policy hook is not answering"))
	}

	keys, err := a.readConfig(agent)
	if err == nil {
		want, merr := json.Marshal(a.cfg.SwarmEndpoint)
		if merr == nil && string(keys["base_url"]) == string(want) {
			rep.ProviderOK = true
		}
	}
	if !rep.ProviderOK {
		errs = append(errs, ErrProviderMismatch)
	}

	if len(errs) > 0 {
		return rep, errors.Join(errs...)
	}
	return rep, nil
}
