package dock

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const (
	dockTestEgress  = "http://skein-egress.example:3128"
	dockTestProfile = "/synthetic/profile/agent-1"
	dockTestToken   = "synthetic-token-value"
)

type dockFakeProc struct {
	pid     int
	mu      sync.Mutex
	stopped bool
	reaped  bool
}

func (p *dockFakeProc) PID() int { return p.pid }

func (p *dockFakeProc) Stop() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopped = true
	return nil
}

func (p *dockFakeProc) Wait() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reaped = true
	return nil
}

func (p *dockFakeProc) Stopped() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stopped
}

func (p *dockFakeProc) Reaped() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.reaped
}

type dockFakeLauncher struct {
	mu    sync.Mutex
	specs []ProcSpec
	procs []*dockFakeProc
	fail  error
}

func (f *dockFakeLauncher) Start(spec ProcSpec) (Proc, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return nil, f.fail
	}
	rec := ProcSpec{
		Agent:       spec.Agent,
		Argv:        append([]string(nil), spec.Argv...),
		Listen:      spec.Listen,
		ProfileDir:  spec.ProfileDir,
		EgressProxy: spec.EgressProxy,
		WorkDir:     spec.WorkDir,
		Env:         append([]string(nil), spec.Env...),
	}
	if spec.ProviderEnv != nil {
		rec.ProviderEnv = make(map[string]string, len(spec.ProviderEnv))
		for k, v := range spec.ProviderEnv {
			rec.ProviderEnv[k] = v
		}
	}
	f.specs = append(f.specs, rec)
	p := &dockFakeProc{pid: 1000 + len(f.procs)}
	f.procs = append(f.procs, p)
	return p, nil
}

func (f *dockFakeLauncher) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.specs)
}

func (f *dockFakeLauncher) Last() (ProcSpec, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.specs) == 0 {
		return ProcSpec{}, false
	}
	return f.specs[len(f.specs)-1], true
}

func (f *dockFakeLauncher) Proc(i int) *dockFakeProc {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.procs[i]
}

func dockTestSpec(agent string) ProcSpec {
	return ProcSpec{
		Agent:       agent,
		Argv:        []string{"/synthetic/bin/agent-one", "--headless"},
		Listen:      "127.0.0.1:8383",
		ProfileDir:  dockTestProfile,
		EgressProxy: dockTestEgress,
		ProviderEnv: map[string]string{
			"SKEIN_PROVIDER_ENDPOINT": "https://provider.example",
			"SKEIN_PROVIDER_TOKEN":    dockTestToken,
		},
	}
}

func newDockTestCore(t *testing.T) (*Core, *dockFakeLauncher, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "sandbox")
	l := &dockFakeLauncher{}
	c, err := New(Config{Launcher: l, SandboxRoot: root})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c, l, root
}

func dockEnvMap(env []string) map[string]string {
	out := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		out[k] = v
	}
	return out
}

func TestG3Dock_EnvHasNoInheritedVars(t *testing.T) {
	t.Setenv("PATH", "/synthetic/bin")
	t.Setenv("HOME", "/synthetic/node-home")
	t.Setenv("DOCK_LEAK", "leak-value")
	t.Setenv("SKEIN_LEAK_TOKEN", "leak-token")
	env, err := BuildEnv(dockTestEgress, dockTestProfile, map[string]string{
		"SKEIN_PROVIDER_ENDPOINT": "https://provider.example",
		"SKEIN_PROVIDER_TOKEN":    dockTestToken,
	})
	if err != nil {
		t.Fatalf("BuildEnv: %v", err)
	}
	got := dockEnvMap(env)
	for _, k := range []string{"PATH", "DOCK_LEAK", "SKEIN_LEAK_TOKEN"} {
		if _, ok := got[k]; ok {
			t.Fatalf("the agent env inherited %s", k)
		}
	}
	if got["HOME"] != dockTestProfile {
		t.Fatalf("HOME is not the agent profile dir")
	}
	if got["SKEIN_PROVIDER_TOKEN"] != dockTestToken {
		t.Fatalf("the provider token was not passed through")
	}
	if len(got) != len(env) {
		t.Fatalf("the agent env carries a duplicate key")
	}
}

func TestG3Dock_EnvSetsEgressProxyAndEmptyNoProxy(t *testing.T) {
	env, err := BuildEnv(dockTestEgress, dockTestProfile, map[string]string{"SKEIN_PROVIDER_ENDPOINT": "https://provider.example"})
	if err != nil {
		t.Fatalf("BuildEnv: %v", err)
	}
	got := dockEnvMap(env)
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		if got[k] != dockTestEgress {
			t.Fatalf("proxy var %s does not point at the egress proxy", k)
		}
	}
	for _, k := range []string{noProxyVar, noProxyLow} {
		v, ok := got[k]
		if !ok {
			t.Fatalf("proxy var %s is missing", k)
		}
		if v != "" {
			t.Fatalf("NO_PROXY is not empty")
		}
	}
}

func TestG3Dock_EnvRefusesWithoutEgressProxy(t *testing.T) {
	if _, err := BuildEnv("", dockTestProfile, nil); !errors.Is(err, ErrNoEgressProxy) {
		t.Fatalf("BuildEnv without an egress proxy: got %v", err)
	}
	if _, err := BuildEnv(dockTestEgress, "", nil); !errors.Is(err, ErrNoProfileDir) {
		t.Fatalf("BuildEnv without a profile dir: got %v", err)
	}
}

func TestG3Dock_EnvRefusesNonSkeinKey(t *testing.T) {
	for _, key := range []string{"PATH", "HOME", "HTTP_PROXY", "SKEIN_", "PROVIDER_TOKEN"} {
		_, err := BuildEnv(dockTestEgress, dockTestProfile, map[string]string{key: "x"})
		if !errors.Is(err, ErrBadEnvKey) {
			t.Fatalf("key %q was accepted", key)
		}
		if strings.Contains(err.Error(), "x") {
			t.Fatalf("the refusal names a value")
		}
	}
}

func TestG3Dock_EnvRefusesControlChars(t *testing.T) {
	for _, v := range []string{"", "a\nb", "a\x00b"} {
		_, err := BuildEnv(dockTestEgress, dockTestProfile, map[string]string{"SKEIN_PROVIDER_TOKEN": v})
		if !errors.Is(err, ErrBadEnvValue) {
			t.Fatalf("value was accepted")
		}
	}
}

func TestG3Dock_StartRefusesWithoutEgressProxy(t *testing.T) {
	c, l, _ := newDockTestCore(t)
	spec := dockTestSpec("agent-1")
	spec.EgressProxy = ""
	if err := c.Start(spec); !errors.Is(err, ErrNoEgressProxy) {
		t.Fatalf("Start without an egress proxy: got %v", err)
	}
	if l.Calls() != 0 {
		t.Fatalf("the launcher ran for a refused spec")
	}
}

func TestG3Dock_NonLoopbackBindRefused(t *testing.T) {
	c, l, _ := newDockTestCore(t)
	for _, addr := range []string{"0.0.0.0:8383", "192.0.2.1:8383", "[::]:8383", "localhost:8383", "192.0.2.1"} {
		spec := dockTestSpec("agent-1")
		spec.Listen = addr
		if err := c.Start(spec); !errors.Is(err, ErrNonLoopback) {
			t.Fatalf("bind %q was accepted", addr)
		}
	}
	if l.Calls() != 0 {
		t.Fatalf("the launcher ran for a refused bind")
	}
}

func TestG3Dock_LoopbackBindAllowed(t *testing.T) {
	c, l, _ := newDockTestCore(t)
	for _, addr := range []string{"127.0.0.1:8383", "[::1]:8383"} {
		spec := dockTestSpec("agent-1")
		spec.Listen = addr
		if err := c.Start(spec); err != nil {
			t.Fatalf("Start with bind %q: %v", addr, err)
		}
		got, ok := l.Last()
		if !ok || got.Listen != addr {
			t.Fatalf("the launcher did not get the bind")
		}
		if err := c.Stop("agent-1"); err != nil {
			t.Fatalf("Stop: %v", err)
		}
	}
}

func TestG3Dock_StartRefusesEmptyArgv(t *testing.T) {
	c, l, _ := newDockTestCore(t)
	spec := dockTestSpec("agent-1")
	spec.Argv = nil
	if err := c.Start(spec); !errors.Is(err, ErrEmptyArgv) {
		t.Fatalf("Start with no argv: got %v", err)
	}
	spec.Argv = []string{"/synthetic/bin/agent-one", "  "}
	if err := c.Start(spec); !errors.Is(err, ErrBadArg) {
		t.Fatalf("Start with a blank argument: got %v", err)
	}
	if l.Calls() != 0 {
		t.Fatalf("the launcher ran for a refused argv")
	}
}

func TestG3Dock_StartRefusesBadAgentID(t *testing.T) {
	c, l, _ := newDockTestCore(t)
	for _, id := range []string{"", ".", "..", "agent/one", "../agent", "AGENT ONE", strings.Repeat("a", 65)} {
		spec := dockTestSpec(id)
		if err := c.Start(spec); !errors.Is(err, ErrBadAgent) {
			t.Fatalf("agent id %q was accepted", id)
		}
	}
	if l.Calls() != 0 {
		t.Fatalf("the launcher ran for a refused agent id")
	}
}

func TestG3Dock_StartRefusesSecondRun(t *testing.T) {
	c, _, _ := newDockTestCore(t)
	if err := c.Start(dockTestSpec("agent-1")); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := c.Start(dockTestSpec("agent-1")); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("second Start: got %v", err)
	}
}

func TestG3Dock_StopRefusesUnknownAgent(t *testing.T) {
	c, _, _ := newDockTestCore(t)
	if err := c.Stop("agent-1"); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("Stop of an unknown agent: got %v", err)
	}
}

func TestG3Dock_SandboxDirIsPrivate(t *testing.T) {
	c, l, root := newDockTestCore(t)
	if err := c.Start(dockTestSpec("agent-1")); err != nil {
		t.Fatalf("Start: %v", err)
	}
	got, _ := l.Last()
	if filepath.Dir(got.WorkDir) != root {
		t.Fatalf("the working dir is not under the sandbox root")
	}
	for _, dir := range []string{root, got.WorkDir} {
		fi, err := os.Lstat(dir)
		if err != nil {
			t.Fatalf("Lstat: %v", err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("the sandbox dir is not 0700")
		}
	}
}

func TestG3Dock_SandboxRootSymlinkRefused(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	l := &dockFakeLauncher{}
	c, err := New(Config{Launcher: l, SandboxRoot: link})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := c.Start(dockTestSpec("agent-1")); !errors.Is(err, ErrSandboxSymlink) {
		t.Fatalf("Start through a symlinked root: got %v", err)
	}
	if l.Calls() != 0 {
		t.Fatalf("the launcher ran for a symlinked root")
	}
}

func TestG3Dock_AgentDirSymlinkRefused(t *testing.T) {
	c, l, root := newDockTestCore(t)
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "agent-1")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := c.Start(dockTestSpec("agent-1")); !errors.Is(err, ErrSandboxSymlink) {
		t.Fatalf("Start with a symlinked agent dir: got %v", err)
	}
	if l.Calls() != 0 {
		t.Fatalf("the launcher ran for a symlinked agent dir")
	}
}

func TestG3Dock_SandboxRootModeRefused(t *testing.T) {
	root := filepath.Join(t.TempDir(), "sandbox")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	l := &dockFakeLauncher{}
	c, err := New(Config{Launcher: l, SandboxRoot: root})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := c.Start(dockTestSpec("agent-1")); !errors.Is(err, ErrSandboxMode) {
		t.Fatalf("Start with a loose sandbox root: got %v", err)
	}
	if l.Calls() != 0 {
		t.Fatalf("the launcher ran for a loose sandbox root")
	}
}

func TestG3Dock_SandboxAgentDirModeRefused(t *testing.T) {
	c, l, root := newDockTestCore(t)
	if err := os.MkdirAll(filepath.Join(root, "agent-1"), 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.Chmod(filepath.Join(root, "agent-1"), 0o777); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	if err := c.Start(dockTestSpec("agent-1")); !errors.Is(err, ErrSandboxMode) {
		t.Fatalf("Start with a loose agent dir: got %v", err)
	}
	if l.Calls() != 0 {
		t.Fatalf("the launcher ran for a loose agent dir")
	}
}

func TestG3Dock_StopKillsAndReaps(t *testing.T) {
	c, l, _ := newDockTestCore(t)
	if err := c.Start(dockTestSpec("agent-1")); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !c.Running("agent-1") {
		t.Fatalf("the agent is not running")
	}
	if err := c.Stop("agent-1"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if p := l.Proc(0); !p.Stopped() || !p.Reaped() {
		t.Fatalf("Stop did not kill and reap the agent")
	}
	if c.Running("agent-1") {
		t.Fatalf("the agent is still supervised after Stop")
	}
}

func TestG3Dock_RestartIsCallerDriven(t *testing.T) {
	c, l, _ := newDockTestCore(t)
	if err := c.Start(dockTestSpec("agent-1")); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := c.Restart(dockTestSpec("agent-1")); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	if l.Calls() != 2 {
		t.Fatalf("Restart did not start the agent exactly once more")
	}
	if p := l.Proc(0); !p.Stopped() || !p.Reaped() {
		t.Fatalf("Restart did not stop and reap the old agent")
	}
	if !c.Running("agent-1") {
		t.Fatalf("the agent is not running after Restart")
	}
	if err := c.Restart(dockTestSpec("agent-2")); err != nil {
		t.Fatalf("Restart of a new agent: %v", err)
	}
	if l.Calls() != 3 {
		t.Fatalf("Restart of a new agent started the wrong number of times")
	}
}

func TestG3Dock_CloseStopsEverything(t *testing.T) {
	c, l, _ := newDockTestCore(t)
	if err := c.Start(dockTestSpec("agent-1")); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := c.Start(dockTestSpec("agent-2")); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	for i := range []int{0, 1} {
		if p := l.Proc(i); !p.Stopped() || !p.Reaped() {
			t.Fatalf("Close did not stop and reap every agent")
		}
	}
	if len(c.Agents()) != 0 {
		t.Fatalf("agents are still supervised after Close")
	}
}

func TestG3Dock_SpecNeverPrintsSecrets(t *testing.T) {
	c, _, _ := newDockTestCore(t)
	spec := dockTestSpec("agent-1")
	if err := c.Start(spec); err != nil {
		t.Fatalf("Start: %v", err)
	}
	got, ok := c.Spec("agent-1")
	if !ok {
		t.Fatalf("Spec returned nothing")
	}
	if strings.Contains(got.String(), dockTestToken) || strings.Contains(got.GoString(), dockTestToken) {
		t.Fatalf("the spec prints a token")
	}
	if len(got.Env) == 0 || got.WorkDir == "" {
		t.Fatalf("the prepared spec is incomplete")
	}
	if err := c.Stop("agent-1"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}

func TestG3Dock_NewRefusesMissingConfig(t *testing.T) {
	if _, err := New(Config{SandboxRoot: "/synthetic/sandbox"}); !errors.Is(err, ErrNoLauncher) {
		t.Fatalf("New without a launcher: got %v", err)
	}
	if _, err := New(Config{Launcher: &dockFakeLauncher{}}); !errors.Is(err, ErrNoSandboxRoot) {
		t.Fatalf("New without a sandbox root: got %v", err)
	}
}
