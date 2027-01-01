package dock

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Refusals of the dock core. Every rule here has its own negative test.
var (
	ErrNoLauncher     = errors.New("dock: no launcher was injected")
	ErrNoSandboxRoot  = errors.New("dock: no sandbox root was configured")
	ErrNoProc         = errors.New("dock: the launcher returned no process")
	ErrEmptyArgv      = errors.New("dock: an agent needs an argv")
	ErrBadArg         = errors.New("dock: an agent argv carries an empty argument")
	ErrBadAgent       = errors.New("dock: an agent id is not a plain name")
	ErrNoEgressProxy  = errors.New("dock: a docked agent needs the egress proxy")
	ErrNonLoopback    = errors.New("dock: an agent may only listen on loopback")
	ErrBadEnvKey      = errors.New("dock: an agent env key is not a SKEIN_ provider variable")
	ErrBadEnvValue    = errors.New("dock: an agent env value carries a control character")
	ErrNoProfileDir   = errors.New("dock: an agent needs its own profile dir")
	ErrSandboxSymlink = errors.New("dock: the sandbox path is a symlink")
	ErrSandboxMode    = errors.New("dock: the sandbox directory is not private")
	ErrNotSandboxDir  = errors.New("dock: the sandbox path is not a directory")
	ErrAlreadyRunning = errors.New("dock: an agent is already running under that id")
	ErrNotRunning     = errors.New("dock: no agent is running under that id")
)

const (
	// EnvPrefix is the only provider variable prefix an agent may be handed.
	EnvPrefix = "SKEIN_"
	// SandboxDirMode is the mode of the sandbox root and of every agent dir.
	SandboxDirMode os.FileMode = 0o700
)

// egressProxyVars are the proxy variables the agent gets, all pointing at the
// node egress proxy. NO_PROXY is set to the empty string on purpose: nothing
// bypasses the proxy (open question O10, proposed default).
var egressProxyVars = []string{
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
	"http_proxy", "https_proxy", "all_proxy",
}

const (
	noProxyVar = "NO_PROXY"
	noProxyLow = "no_proxy"
	homeVar    = "HOME"
)

// Proc is a started agent process. Wait reaps it.
type Proc interface {
	PID() int
	Stop() error
	Wait() error
}

// Launcher starts an agent process. The node injects a real one; tests inject a
// fake. Nothing in this file starts a process by itself.
type Launcher interface {
	Start(spec ProcSpec) (Proc, error)
}

// ProcSpec describes one headless agent. WorkDir and Env are filled in by the
// core before the launcher sees the spec; a caller that sets them is ignored.
type ProcSpec struct {
	Agent       string
	Argv        []string
	Listen      string            // optional; must be a loopback IP:port
	ProfileDir  string            // becomes HOME for the agent
	EgressProxy string            // required; the agent has egress only
	ProviderEnv map[string]string // SKEIN_* provider endpoint and token vars
	WorkDir     string            // set by the core
	Env         []string          // set by the core
}

// String redacts the spec so an accidental log line carries no token.
func (s ProcSpec) String() string { return "[dock spec]" }

// GoString redacts the spec the same way String does.
func (s ProcSpec) GoString() string { return "[dock spec]" }

// BuildEnv builds the agent environment from scratch. Nothing is inherited from
// the node process: no PATH, no HOME of the node, no secrets. Only the SKEIN_*
// provider variables, the egress proxy variables, an empty NO_PROXY and HOME
// pointing at the agent profile dir are present.
func BuildEnv(egressProxy, profileDir string, provider map[string]string) ([]string, error) {
	if strings.TrimSpace(egressProxy) == "" {
		return nil, ErrNoEgressProxy
	}
	if strings.TrimSpace(profileDir) == "" {
		return nil, ErrNoProfileDir
	}
	keys := make([]string, 0, len(provider))
	for k := range provider {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	env := make([]string, 0, len(keys)+len(egressProxyVars)+3)
	seen := map[string]bool{}
	add := func(k, v string) {
		if seen[k] {
			return
		}
		seen[k] = true
		env = append(env, k+"="+v)
	}
	for _, k := range keys {
		if !strings.HasPrefix(k, EnvPrefix) || len(k) == len(EnvPrefix) {
			return nil, ErrBadEnvKey
		}
		if !plainValue(provider[k]) {
			return nil, ErrBadEnvValue
		}
		add(k, provider[k])
	}
	for _, k := range egressProxyVars {
		add(k, egressProxy)
	}
	add(noProxyVar, "")
	add(noProxyLow, "")
	add(homeVar, profileDir)
	return env, nil
}

func plainValue(v string) bool {
	if v == "" {
		return false
	}
	return !strings.ContainsAny(v, "\x00\n\r")
}

// PrepareWorkDir returns the dedicated working dir for an agent under root,
// creating the root and the agent dir with mode 0700. Symlinks anywhere on the
// path are refused, and a directory that already exists with a mode other than
// 0700 is refused: the core never loosens or tightens a directory it did not
// create, so a loose sandbox is a refusal, not a repair.
func PrepareWorkDir(root, agent string) (string, error) {
	if strings.TrimSpace(root) == "" {
		return "", ErrNoSandboxRoot
	}
	if !validAgentID(agent) {
		return "", ErrBadAgent
	}
	if parent := filepath.Dir(root); parent != "" && parent != "." && parent != "/" {
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return "", err
		}
	}
	if err := ensureDir(root); err != nil {
		return "", err
	}
	dir := filepath.Join(root, agent)
	if err := ensureDir(dir); err != nil {
		return "", err
	}
	return dir, nil
}

// ensureDir creates dir with mode 0700 when it does not exist. When it exists
// it must be a real directory with mode exactly 0700; anything else is refused.
func ensureDir(dir string) error {
	fi, err := os.Lstat(dir)
	switch {
	case err == nil:
		if fi.Mode()&os.ModeSymlink != 0 {
			return ErrSandboxSymlink
		}
		if !fi.IsDir() {
			return ErrNotSandboxDir
		}
		if fi.Mode().Perm() != SandboxDirMode.Perm() {
			return ErrSandboxMode
		}
		return nil
	case os.IsNotExist(err):
		// fall through and create it
	default:
		return err
	}
	if err := os.Mkdir(dir, SandboxDirMode); err != nil {
		return err
	}
	if err := os.Chmod(dir, SandboxDirMode); err != nil {
		return err
	}
	return nil
}

func validAgentID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	if id == "." || id == ".." {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9':
		case r == '-' || r == '_':
		default:
			return false
		}
	}
	return true
}

// CheckBind refuses any bind address that is not a loopback IP:port. A host
// name is refused too: default deny.
func CheckBind(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return ErrNonLoopback
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return ErrNonLoopback
	}
	if !ip.IsLoopback() {
		return ErrNonLoopback
	}
	return nil
}

// Config is the dock core configuration. The launcher is injected; the node
// supplies the real one and the sandbox root.
type Config struct {
	Launcher    Launcher
	SandboxRoot string
}

type running struct {
	spec ProcSpec
	proc Proc
}

// Core supervises headless agent processes. Restarts are caller-driven: this
// file holds no timer, no ticker and no sleep, so nothing is ever restarted by
// the clock, by an agent or by the server.
type Core struct {
	cfg Config
	mu  sync.Mutex
	liv map[string]*running
}

// New builds a dock core. The next Gate 11 slice wires it into the node serve
// command; nothing in this slice mounts it yet.
func New(cfg Config) (*Core, error) {
	if cfg.Launcher == nil {
		return nil, ErrNoLauncher
	}
	if strings.TrimSpace(cfg.SandboxRoot) == "" {
		return nil, ErrNoSandboxRoot
	}
	return &Core{cfg: cfg, liv: map[string]*running{}}, nil
}

func (s ProcSpec) normalize() (ProcSpec, error) {
	if !validAgentID(s.Agent) {
		return ProcSpec{}, ErrBadAgent
	}
	if len(s.Argv) == 0 {
		return ProcSpec{}, ErrEmptyArgv
	}
	for _, a := range s.Argv {
		if strings.TrimSpace(a) == "" {
			return ProcSpec{}, ErrBadArg
		}
	}
	if strings.TrimSpace(s.EgressProxy) == "" {
		return ProcSpec{}, ErrNoEgressProxy
	}
	if strings.TrimSpace(s.ProfileDir) == "" {
		return ProcSpec{}, ErrNoProfileDir
	}
	if s.Listen != "" {
		if err := CheckBind(s.Listen); err != nil {
			return ProcSpec{}, err
		}
	}
	out := ProcSpec{
		Agent:       s.Agent,
		Argv:        append([]string(nil), s.Argv...),
		Listen:      s.Listen,
		ProfileDir:  s.ProfileDir,
		EgressProxy: s.EgressProxy,
	}
	if len(s.ProviderEnv) > 0 {
		out.ProviderEnv = make(map[string]string, len(s.ProviderEnv))
		for k, v := range s.ProviderEnv {
			out.ProviderEnv[k] = v
		}
	}
	return out, nil
}

// Start validates the spec, prepares the sandbox working dir, builds the agent
// environment from scratch and hands the prepared spec to the launcher.
func (c *Core) Start(spec ProcSpec) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.startLocked(spec)
}

func (c *Core) startLocked(spec ProcSpec) error {
	prepared, err := spec.normalize()
	if err != nil {
		return err
	}
	if _, ok := c.liv[prepared.Agent]; ok {
		return ErrAlreadyRunning
	}
	dir, err := PrepareWorkDir(c.cfg.SandboxRoot, prepared.Agent)
	if err != nil {
		return err
	}
	env, err := BuildEnv(prepared.EgressProxy, prepared.ProfileDir, prepared.ProviderEnv)
	if err != nil {
		return err
	}
	prepared.WorkDir = dir
	prepared.Env = env
	proc, err := c.cfg.Launcher.Start(prepared)
	if err != nil {
		return err
	}
	if proc == nil {
		return ErrNoProc
	}
	c.liv[prepared.Agent] = &running{spec: prepared, proc: proc}
	return nil
}

// Stop kills the agent and reaps it.
func (c *Core) Stop(agent string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stopLocked(agent)
}

func (c *Core) stopLocked(agent string) error {
	r, ok := c.liv[agent]
	if !ok {
		return ErrNotRunning
	}
	delete(c.liv, agent)
	stopErr := r.proc.Stop()
	_ = r.proc.Wait()
	return stopErr
}

// Restart stops the running agent, if any, and starts the spec again. The
// caller decides when; there is no timer here.
func (c *Core) Restart(spec ProcSpec) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	prepared, err := spec.normalize()
	if err != nil {
		return err
	}
	if _, ok := c.liv[prepared.Agent]; ok {
		if err := c.stopLocked(prepared.Agent); err != nil {
			return err
		}
	}
	return c.startLocked(spec)
}

// Running reports whether an agent is supervised under that id.
func (c *Core) Running(agent string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.liv[agent]
	return ok
}

// Agents lists the supervised agent ids.
func (c *Core) Agents() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.agentsLocked()
}

func (c *Core) agentsLocked() []string {
	out := make([]string, 0, len(c.liv))
	for id := range c.liv {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Spec returns the prepared spec the launcher was given.
func (c *Core) Spec(agent string) (ProcSpec, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, ok := c.liv[agent]
	if !ok {
		return ProcSpec{}, false
	}
	out := r.spec
	out.Argv = append([]string(nil), r.spec.Argv...)
	out.Env = append([]string(nil), r.spec.Env...)
	if r.spec.ProviderEnv != nil {
		out.ProviderEnv = make(map[string]string, len(r.spec.ProviderEnv))
		for k, v := range r.spec.ProviderEnv {
			out.ProviderEnv[k] = v
		}
	}
	return out, true
}

// Close stops every supervised agent and reaps it.
func (c *Core) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var first error
	for _, id := range c.agentsLocked() {
		if err := c.stopLocked(id); err != nil && first == nil {
			first = err
		}
	}
	return first
}
