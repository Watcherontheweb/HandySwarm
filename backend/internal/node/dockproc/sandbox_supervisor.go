//go:build linux

package dockproc

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"skeinworks/shim/internal/node/dock"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"skeinworks/shim/internal/node/runner"
)

// Resource caps per agent (spec 5.5 proposed defaults).
const (
	agentMemoryHigh = "4G"
	agentMemoryMax  = "6G"
	agentCPUQuota   = "400%"
	agentTasksMax   = "512"
	launchSettle    = 700 * time.Millisecond
)

type supervised struct {
	cmd     *exec.Cmd
	scope   string
	bridge  *bridgeHost
	done    chan struct{}
	exited  bool
	stopped bool
}

// OSSupervisor launches real agent processes, sandboxed with bubblewrap on Linux.
type OSSupervisor struct {
	SandboxRoot string
	HelperPath  string
	ModelAddr   func() string
	ToolsAddr   func() string
	HomeDir     string
	// BwrapOverride, when set, replaces the bwrap lookup (tests use it to
	// simulate a missing sandbox).
	BwrapOverride string
	// LookupAllowed reports whether this instance's task holds a lookup grant
	// from an adult admin (Phase 2). Nil means no lookups.
	LookupAllowed func(instanceID string) bool
	// LookupAddr returns the loopback address of the node's egress proxy.
	LookupAddr  func() string
	lookupBound map[string]bool

	mu    sync.Mutex
	procs map[string]*supervised
	seq   int

	capCache *dock.SandboxCapability
	capAt    time.Time
}

// NewOSSupervisor builds the process supervisor.
func NewOSSupervisor(sandboxRoot string) *OSSupervisor {
	exe, _ := os.Executable()
	home, _ := os.UserHomeDir()
	return &OSSupervisor{SandboxRoot: sandboxRoot, HelperPath: exe, HomeDir: home, procs: map[string]*supervised{}}
}

func (s *OSSupervisor) bwrapPath() (string, error) {
	if s.BwrapOverride != "" {
		if s.BwrapOverride == "-" {
			return "", errors.New("bwrap disabled")
		}
		return s.BwrapOverride, nil
	}
	return exec.LookPath("bwrap")
}

func systemdUserOK() bool {
	if _, err := exec.LookPath("systemd-run"); err != nil {
		return false
	}
	cmd := exec.Command("systemd-run", "--user", "--scope", "--quiet", "--", "/bin/true")
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	return cmd.Run() == nil
}

// Capability probes whether Sandboxed mode can be offered on this computer.
func (s *OSSupervisor) Capability() dock.SandboxCapability {
	s.mu.Lock()
	if s.capCache != nil && time.Since(s.capAt) < 30*time.Second {
		c := *s.capCache
		s.mu.Unlock()
		return c
	}
	s.mu.Unlock()
	c := s.capabilityUncached()
	s.mu.Lock()
	s.capCache = &c
	s.capAt = time.Now()
	s.mu.Unlock()
	return c
}

func (s *OSSupervisor) capabilityUncached() dock.SandboxCapability {
	c := dock.SandboxCapability{Platform: runtime.GOOS, Backend: "none"}
	if runtime.GOOS == "windows" {
		c.Reason = "Sandboxed mode is not available on Windows yet"
		return c
	}
	if runtime.GOOS == "darwin" {
		if _, err := os.Stat("/usr/bin/sandbox-exec"); err != nil {
			c.Reason = "the macOS sandbox runner (sandbox-exec) is not available"
			return c
		}
		c.SandboxAvailable = true
		c.Backend = "sandbox-exec"
		return c
	}
	if runtime.GOOS != "linux" {
		c.Reason = "Sandboxed mode is not available on " + runtime.GOOS + " yet"
		return c
	}
	rep, err := runner.Probe(os.DirFS("/"))
	if err != nil {
		for _, b := range rep.Blockers {
			c.Blockers = append(c.Blockers, string(b))
		}
		c.Reason = plainBlockers(c.Blockers)
		return c
	}
	if _, err := s.bwrapPath(); err != nil {
		c.Blockers = append(c.Blockers, "no_bwrap")
		c.Reason = plainBlockers(c.Blockers)
		return c
	}
	if err := s.trial(); err != nil {
		c.Blockers = append(c.Blockers, "trial_failed")
		c.Reason = "a trial sandbox could not start"
		return c
	}
	c.SandboxAvailable = true
	c.Backend = "bwrap"
	if systemdUserOK() {
		c.Limits = "systemd_user_scope"
	} else {
		c.Limits = "prlimit"
	}
	return c
}

func plainBlockers(b []string) string {
	var parts []string
	for _, x := range b {
		switch x {
		case "no_bwrap":
			parts = append(parts, "the bubblewrap sandbox program is not installed")
		case "userns_off":
			parts = append(parts, "this system does not allow unprivileged user namespaces")
		case "apparmor_restricts_userns":
			parts = append(parts, "AppArmor restricts unprivileged user namespaces")
		case "no_landlock":
			parts = append(parts, "the kernel does not list Landlock")
		default:
			parts = append(parts, x)
		}
	}
	if len(parts) == 0 {
		return "the sandbox check failed"
	}
	return strings.Join(parts, "; ")
}

// trial starts bwrap with the planned isolation options and a trivial command.
func (s *OSSupervisor) trial() error {
	bw, err := s.bwrapPath()
	if err != nil {
		return err
	}
	argv, err := BuildAgentBwrapArgv(BwrapProfile{BwrapPath: bw, Env: []string{"HOME=" + dock.SandboxHome}, Argv: []string{"/bin/true"}})
	if err != nil {
		return err
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = []string{}
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		return errors.New("trial sandbox timed out")
	}
}

func (s *OSSupervisor) Running(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.procs[id]
	return ok && !p.exited
}

// Launch starts the agent in the requested mode and verifies it.
func (s *OSSupervisor) Launch(req dock.LaunchRequest) (dock.LaunchReport, error) {
	if len(req.Argv) == 0 {
		return dock.LaunchReport{}, dock.ErrNoAgentCommand
	}
	s.mu.Lock()
	if p, ok := s.procs[req.InstanceID]; ok && !p.exited {
		s.mu.Unlock()
		return dock.LaunchReport{}, dock.ErrAlreadyRunning
	}
	s.seq++
	seq := s.seq
	s.mu.Unlock()

	argv0 := req.Argv[0]
	if !filepath.IsAbs(argv0) {
		p, err := exec.LookPath(argv0)
		if err != nil {
			return dock.LaunchReport{}, fmt.Errorf("%w: %s", dock.ErrNoAgentCommand, argv0)
		}
		argv0 = p
	}
	agentArgv := append([]string{argv0}, req.Argv[1:]...)

	work := req.WorkDir
	if work == "" {
		work = req.ProfileDir
	}
	profile := req.ProfileDir
	if profile == "" {
		profile = work
	}

	provider := map[string]string{
		"SKEIN_AGENT_ID": req.InstanceID,
		"SKEIN_ADAPTER":  req.AdapterType,
	}
	if req.RoutingMode != "" {
		provider["SKEIN_ROUTING_MODE"] = req.RoutingMode
	}
	if req.Token != "" {
		provider["SKEIN_AGENT_TOKEN"] = req.Token
	}
	if req.PinnedModel != "" {
		provider["SKEIN_PINNED_MODEL"] = req.PinnedModel
	}

	sandboxed := req.Mode != dock.ModeUnsandboxed
	rep := dock.LaunchReport{Platform: runtime.GOOS}

	var cmdArgv []string
	var bh *bridgeHost

	home := profile

	if sandboxed {
		if runtime.GOOS == "windows" {
			return rep, &dock.SandboxUnavailableError{Reason: "Sandboxed mode is not available on Windows yet"}
		}
		if runtime.GOOS != "linux" {
			return rep, &dock.SandboxUnavailableError{Reason: "Sandboxed mode is not available on " + runtime.GOOS + " yet"}
		}
		probe, err := runner.Probe(os.DirFS("/"))
		if err != nil {
			var b []string
			for _, x := range probe.Blockers {
				b = append(b, string(x))
			}
			return rep, &dock.SandboxUnavailableError{Reason: plainBlockers(b), Blockers: b}
		}
		bw, err := s.bwrapPath()
		if err != nil {
			return rep, &dock.SandboxUnavailableError{Reason: plainBlockers([]string{"no_bwrap"}), Blockers: []string{"no_bwrap"}}
		}
		if err := s.trial(); err != nil {
			return rep, &dock.SandboxUnavailableError{Reason: "a trial sandbox could not start", Blockers: []string{"trial_failed"}}
		}
		if work == "" {
			return rep, &dock.SandboxUnavailableError{Reason: "the agent's private folder could not be created", Blockers: []string{"no_private_folder"}}
		}
		bridgeDir, err := shortBridgeDir(req.InstanceID, seq)
		if err != nil {
			return rep, &dock.SandboxUnavailableError{Reason: "the HandySwarm bridge could not be created", Blockers: []string{"bridge_failed"}}
		}
		bh, err = startBridgeHost(bridgeDir, s.ModelAddr, s.ToolsAddr)
		if err != nil {
			return rep, &dock.SandboxUnavailableError{Reason: "the HandySwarm bridge could not be created", Blockers: []string{"bridge_failed"}}
		}
		// Socket 3 (lookups) exists only when this task holds a lookup grant
		// and the egress proxy is listening. Otherwise Phase 1: no socket.
		lookups := false
		if s.LookupAllowed != nil && s.LookupAddr != nil && s.LookupAddr() != "" && s.LookupAllowed(req.InstanceID) {
			if err := bh.addLookup(req.InstanceID, s.LookupAddr); err != nil {
				bh.close()
				return rep, &dock.SandboxUnavailableError{Reason: "the HandySwarm lookup bridge could not be created", Blockers: []string{"bridge_failed"}}
			}
			lookups = true
		}
		meta := filepath.Join(work, ".sandbox")
		if err := os.MkdirAll(meta, 0o700); err != nil {
			bh.close()
			return rep, &dock.SandboxUnavailableError{Reason: "the agent's private folder could not be prepared"}
		}
		passwd := filepath.Join(meta, "passwd")
		group := filepath.Join(meta, "group")
		uid := os.Getuid()
		if err := os.WriteFile(passwd, []byte(fmt.Sprintf("agent:x:%d:%d:HandySwarm agent:%s:/bin/sh\nnobody:x:65534:65534:nobody:/:/usr/sbin/nologin\n", uid, os.Getgid(), dock.SandboxHome)), 0o600); err != nil {
			bh.close()
			return rep, &dock.SandboxUnavailableError{Reason: "the agent's private folder could not be prepared"}
		}
		if err := os.WriteFile(group, []byte(fmt.Sprintf("agent:x:%d:\nnogroup:x:65534:\n", os.Getgid())), 0o600); err != nil {
			bh.close()
			return rep, &dock.SandboxUnavailableError{Reason: "the agent's private folder could not be prepared"}
		}
		helper := s.HelperPath
		helperPy := ""
		if strings.HasSuffix(helper, ".test") {
			helperPy = filepath.Join(meta0(work), "bridge_helper.py")
			if err := os.WriteFile(helperPy, []byte(bridgeHelperPy), 0o600); err != nil {
				bh.close()
				return rep, &dock.SandboxUnavailableError{Reason: "the HandySwarm bridge helper could not be prepared"}
			}
		}
		if helper == "" {
			bh.close()
			return rep, &dock.SandboxUnavailableError{Reason: "the HandySwarm bridge helper is missing", Blockers: []string{"bridge_failed"}}
		}
		modelURL := fmt.Sprintf("http://127.0.0.1:%d", dock.SandboxModelPort)
		toolsURL := fmt.Sprintf("http://127.0.0.1:%d", dock.SandboxToolsPort)
		if lookups {
			provider["SKEIN_LOOKUP_ENDPOINT"] = fmt.Sprintf("http://127.0.0.1:%d", dock.SandboxLookupPort)
		}
		provider["SKEIN_MODEL_ENDPOINT"] = modelURL + "/v1"
		provider["SKEIN_MCP_ENDPOINT"] = toolsURL
		env, err := dock.BuildEnv(modelURL, dock.SandboxHome, provider)
		if err != nil {
			bh.close()
			return rep, err
		}
		env = append(env, "PATH=/usr/local/bin:/usr/bin:/bin", "TMPDIR=/tmp", "USER=agent", "LOGNAME=agent")
		hermesCopy, hermesAt := prepareHermesInstalls(work, s.HomeDir, req.AdapterType, agentArgv)
		prof, _ := BuildAgentBwrapArgv(BwrapProfile{
			BwrapPath:        bw,
			WorkDir:          work,
			HermesInstalls:   hermesCopy,
			HermesInstallsAt: hermesAt,
			BridgeDir:        bridgeDir,
			HelperPath:       helper,
			HelperPy:         helperPy,
			PasswdFile:       passwd,
			GroupFile:        group,
			ProgramDirs:      ProgramBinds(argv0, s.HomeDir),
			Env:              env,
			Argv:             agentArgv,
			Lookups:          lookups,
		})
		cmdArgv = prof
		home = dock.SandboxHome
		rep.Backend = "bwrap"
		rep.Bridge = true
		rep.Lookups = lookups
		s.mu.Lock()
		if s.lookupBound == nil {
			s.lookupBound = map[string]bool{}
		}
		s.lookupBound[req.InstanceID] = lookups
		s.mu.Unlock()
	} else {
		proxy := "http://127.0.0.1:9"
		if s.ModelAddr != nil {
			if a := s.ModelAddr(); a != "" {
				provider["SKEIN_MODEL_ENDPOINT"] = "http://" + a + "/v1"
			}
		}
		if s.ToolsAddr != nil {
			if a := s.ToolsAddr(); a != "" {
				provider["SKEIN_MCP_ENDPOINT"] = "http://" + a
			}
		}
		env, err := dock.BuildEnv(proxy, profile, provider)
		if err != nil {
			return rep, err
		}
		env = append(env, "PATH="+os.Getenv("PATH"))
		rep.Backend = "none"
		// The wrapper (systemd-run) needs the host session bus, but the agent must
		// only see the clean environment, so clear it right before the agent starts.
		cmdArgv = append([]string{"/usr/bin/env", "-i"}, append(env, agentArgv...)...)
		home = profile
		if so, from, to := isolateUnsandboxedHermes(profile, s.HomeDir, req.AdapterType, agentArgv); so != "" {
			env = append(env, "LD_PRELOAD="+so, "HANDYSWARM_HERMES_FROM="+from, "HANDYSWARM_HERMES_TO="+to)
			cmdArgv = append([]string{"/usr/bin/env", "-i"}, append(env, agentArgv...)...)
		} else {
			linkHermesInstallsForProfile(profile, s.HomeDir, req.AdapterType, agentArgv)
		}
		req.Argv = agentArgv
		return s.startAndVerify(req, cmdArgv, env, nil, seq, rep, home, false)
	}
	env := extractEnv(cmdArgv)
	return s.startAndVerify(req, cmdArgv, env, bh, seq, rep, home, true)
}

// extractEnv is unused for sandboxed launches (environment travels in --setenv);
// kept so the start path has a host environment for the wrapper itself.
func extractEnv(argv []string) []string { return []string{"PATH=/usr/bin:/bin"} }

func (s *OSSupervisor) startAndVerify(req dock.LaunchRequest, cmdArgv, env []string, bh *bridgeHost, seq int, rep dock.LaunchReport, home string, sandboxed bool) (dock.LaunchReport, error) {
	fail := func(err error) (dock.LaunchReport, error) {
		if bh != nil {
			bh.close()
		}
		return dock.LaunchReport{Platform: rep.Platform}, err
	}
	scope := ""
	full := cmdArgv
	limits := "none"
	if systemdUserOK() {
		scope = fmt.Sprintf("handyswarm-dock-%s-%d", req.InstanceID, seq)
		full = append([]string{"systemd-run", "--user", "--scope", "--quiet", "--unit", scope,
			"-p", "MemoryHigh=" + agentMemoryHigh, "-p", "MemoryMax=" + agentMemoryMax,
			"-p", "CPUQuota=" + agentCPUQuota, "-p", "TasksMax=" + agentTasksMax, "--"}, cmdArgv...)
		limits = "systemd_user_scope"
	} else if pr, err := exec.LookPath("prlimit"); err == nil {
		full = append([]string{pr, "--nproc=" + agentTasksMax, "--as=6442450944", "--"}, cmdArgv...)
		limits = "prlimit"
	}
	cmd := exec.Command(full[0], full[1:]...)
	cmd.Env = os.Environ()
	if !sandboxed {
		cmd.Env = os.Environ()
		if req.ProfileDir != "" {
			cmd.Dir = req.ProfileDir
		}
	}
	// Keep the agent's stdin open. ACP agents (OpenCode, Hermes) treat end-of-file
	// on stdin as "the client went away" and exit, so a nil stdin made them quit
	// right after starting. The write end stays open until the process exits.
	inR, inW, inErr := os.Pipe()
	if inErr == nil {
		cmd.Stdin = inR
	}
	// Give the agent pipes, not the log file itself. Hermes ACP uses asyncio pipe
	// transports for stdout and refuses a regular file, so pointing stdout at
	// agent.log crashed it at startup. Output is copied into agent.log instead.
	outR, outW, outErr := os.Pipe()
	var logFile *os.File
	if outErr == nil {
		cmd.Stdout = outW
		cmd.Stderr = outW
		if req.WorkDir != "" {
			if lf, err := os.OpenFile(filepath.Join(req.WorkDir, "agent.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
				logFile = lf
			}
		}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		for _, f := range []*os.File{inR, inW, outR, outW, logFile} {
			if f != nil {
				_ = f.Close()
			}
		}
		if scope != "" {
			return fail(&dock.SandboxUnavailableError{Reason: "the agent process could not be started"})
		}
		return fail(err)
	}
	// The child holds its own copies of the pipe ends now.
	if inR != nil {
		_ = inR.Close()
	}
	if outW != nil {
		_ = outW.Close()
	}
	if outR != nil {
		go func() {
			if logFile != nil {
				_, _ = io.Copy(logFile, outR)
				_ = logFile.Close()
			} else {
				_, _ = io.Copy(io.Discard, outR)
			}
			_ = outR.Close()
		}()
	}
	sp := &supervised{cmd: cmd, scope: scope, bridge: bh, done: make(chan struct{})}
	if inW != nil {
		go func() {
			<-sp.done
			_ = inW.Close()
		}()
	}
	go func() {
		_ = cmd.Wait()
		s.mu.Lock()
		sp.exited = true
		cur := s.procs[req.InstanceID]
		if cur == sp {
			delete(s.procs, req.InstanceID)
		}
		stopped := sp.stopped
		s.mu.Unlock()
		if bh != nil {
			bh.close()
		}
		close(sp.done)
		if !stopped && req.OnExit != nil && cur == sp {
			req.OnExit(req.InstanceID)
		}
	}()

	select {
	case <-sp.done:
		if scope != "" {
			stopScope(scope)
		}
		if sandboxed {
			return fail(&dock.SandboxUnavailableError{Reason: "the agent program exited right after starting inside the sandbox"})
		}
		return fail(dock.ErrAgentExited)
	case <-time.After(launchSettle):
	}

	rep.Limits = limits
	rep.LimitsDegraded = limits != "systemd_user_scope"
	rep.Scope = scope
	rep.PID = cmd.Process.Pid

	if sandboxed {
		// Under load the sandbox can still be setting up its namespaces and
		// mounts when the settle time ends, so check again for a short while
		// before calling the sandbox unavailable. A sandbox that never
		// verifies is still stopped.
		pid, mode := verifySandboxed(scope, cmd.Process.Pid, s.HomeDir)
		for deadline := time.Now().Add(5 * time.Second); mode != dock.VerifiedSandboxed && time.Now().Before(deadline); {
			select {
			case <-sp.done:
				deadline = time.Time{}
				continue
			case <-time.After(100 * time.Millisecond):
			}
			pid, mode = verifySandboxed(scope, cmd.Process.Pid, s.HomeDir)
		}
		if mode != dock.VerifiedSandboxed {
			sp.stopped = true
			killTree(sp)
			<-sp.done
			return fail(&dock.SandboxUnavailableError{Reason: "the sandbox started but could not be verified, so it was stopped", Blockers: []string{"verification_failed"}})
		}
		rep.PID = pid
		rep.VerifiedMode = dock.VerifiedSandboxed
	} else {
		if runtime.GOOS == "windows" {
			rep.VerifiedMode = dock.VerifiedNotPlatform
		} else if sameNamespaces(cmd.Process.Pid) {
			rep.VerifiedMode = dock.VerifiedUnsandboxed
		} else {
			rep.VerifiedMode = dock.VerifiedUnknown
		}
	}
	s.mu.Lock()
	s.procs[req.InstanceID] = sp
	s.mu.Unlock()
	return rep, nil
}

func stopScope(scope string) {
	if scope == "" {
		return
	}
	c := exec.Command("systemctl", "--user", "stop", scope+".scope")
	c.Stdout = io.Discard
	c.Stderr = io.Discard
	_ = c.Run()
}

func killTree(sp *supervised) {
	stopScope(sp.scope)
	if sp.cmd.Process != nil {
		_ = syscall.Kill(-sp.cmd.Process.Pid, syscall.SIGKILL)
		_ = sp.cmd.Process.Kill()
	}
}

// Stop ends the instance and waits until its processes are gone.
func (s *OSSupervisor) Stop(id string) error {
	s.mu.Lock()
	sp, ok := s.procs[id]
	if ok {
		sp.stopped = true
	}
	s.mu.Unlock()
	if !ok {
		return nil
	}
	killTree(sp)
	select {
	case <-sp.done:
	case <-time.After(10 * time.Second):
		return errors.New("dock: the agent did not stop")
	}
	if sp.scope != "" {
		// Make sure nothing in the scope survived.
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) && scopeAlive(sp.scope) {
			stopScope(sp.scope)
			time.Sleep(100 * time.Millisecond)
		}
	}
	return nil
}

func scopeAlive(scope string) bool {
	out, err := exec.Command("systemctl", "--user", "is-active", scope+".scope").Output()
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(out)) == "active"
}

// Close stops every supervised agent.
func (s *OSSupervisor) Close() {
	s.mu.Lock()
	ids := make([]string, 0, len(s.procs))
	for id := range s.procs {
		ids = append(ids, id)
	}
	s.mu.Unlock()
	for _, id := range ids {
		_ = s.Stop(id)
	}
}

func readNS(pid int, ns string) string {
	v, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/ns/" + ns)
	if err != nil {
		return ""
	}
	return v
}

func selfNS(ns string) string {
	v, _ := os.Readlink("/proc/self/ns/" + ns)
	return v
}

func sameNamespaces(pid int) bool {
	for _, ns := range []string{"user", "mnt", "pid", "net"} {
		a, b := readNS(pid, ns), selfNS(ns)
		if a == "" || a != b {
			return false
		}
	}
	return true
}

func procCgroup(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup")
	if err != nil {
		return ""
	}
	return string(b)
}

func children(pid int) []int {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/task/" + strconv.Itoa(pid) + "/children")
	if err != nil {
		return nil
	}
	var out []int
	for _, f := range strings.Fields(string(b)) {
		if n, err := strconv.Atoi(f); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// descendants lists pid and all its descendants.
func descendants(pid int) []int {
	out := []int{pid}
	for i := 0; i < len(out) && i < 4096; i++ {
		out = append(out, children(out[i])...)
	}
	return out
}

// verifySandboxed finds the agent process inside the sandbox and checks its
// namespaces, root filesystem and scope. Returns the inside pid.
func verifySandboxed(scope string, rootPID int, homeDir string) (int, string) {
	home := homeDir
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil {
			home = h
		}
	}
	for _, pid := range descendants(rootPID) {
		diff := true
		for _, ns := range []string{"user", "mnt", "pid", "net"} {
			a, b := readNS(pid, ns), selfNS(ns)
			if a == "" || b == "" || a == b {
				diff = false
			}
		}
		if !diff {
			continue
		}
		if homeVisible(pid, home) {
			continue
		}
		if _, err := os.Stat("/proc/" + strconv.Itoa(pid) + "/root" + dock.SandboxHome); err != nil {
			continue
		}
		if scope != "" && !strings.Contains(procCgroup(pid), scope) {
			continue
		}
		// Network inside must be loopback only.
		if !onlyLoopback(pid) {
			continue
		}
		return pid, dock.VerifiedSandboxed
	}
	return 0, dock.VerifiedUnknown
}

func onlyLoopback(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/net/dev")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		name, _, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if strings.TrimSpace(name) != "lo" {
			return false
		}
	}
	return true
}

// shortBridgeDir makes a short private folder for the bridge sockets, because
// Unix socket paths are limited to about 100 characters.
func shortBridgeDir(id string, seq int) (string, error) {
	base := os.Getenv("XDG_RUNTIME_DIR")
	if base == "" {
		base = os.TempDir()
	}
	root := filepath.Join(base, "hsb")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s/%d/%d/%d", id, seq, os.Getpid(), time.Now().UnixNano())))
	dir := filepath.Join(root, hex.EncodeToString(sum[:5]))
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", err
	}
	if len(filepath.Join(dir, "model.sock")) > 100 {
		return "", errors.New("bridge path too long")
	}
	return dir, nil
}

// bridgeHost serves per-instance Unix sockets that forward to the node's
// loopback model endpoint and MCP gateway.
type bridgeHost struct {
	dir string
	lns []net.Listener
}

func startBridgeHost(dir string, model, tools func() string) (*bridgeHost, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	bh := &bridgeHost{dir: dir}
	for _, item := range []struct {
		name string
		addr func() string
	}{{"model.sock", model}, {"tools.sock", tools}} {
		p := filepath.Join(dir, item.name)
		_ = os.Remove(p)
		ln, err := net.Listen("unix", p)
		if err != nil {
			bh.close()
			return nil, err
		}
		_ = os.Chmod(p, 0o600)
		bh.lns = append(bh.lns, ln)
		go forwardUnix(ln, item.addr)
	}
	return bh, nil
}

func forwardUnix(ln net.Listener, addr func() string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			if addr == nil {
				return
			}
			a := addr()
			if a == "" {
				return
			}
			up, err := net.DialTimeout("tcp", a, 5*time.Second)
			if err != nil {
				return
			}
			defer up.Close()
			done := make(chan struct{}, 2)
			go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
			go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
			<-done
		}()
	}
}

func (bh *bridgeHost) close() {
	for _, ln := range bh.lns {
		_ = ln.Close()
	}
	bh.lns = nil
	if bh.dir != "" {
		_ = os.RemoveAll(bh.dir)
	}
}

// homeVisible reports whether the person's home folder contents are visible
// inside pid's root. Binding an agent program that lives under the home
// folder (read-only) creates the parent folders, so the check looks for the
// private things in it: dotfiles other than the program folders, and any
// entry that is not a folder on the way to a bound program.
func homeVisible(pid int, home string) bool {
	root := "/proc/" + strconv.Itoa(pid) + "/root"
	for _, p := range []string{".ssh", ".gnupg", ".bashrc", ".profile", ".mozilla", ".config", "Documents", ".cache"} {
		if _, err := os.Stat(filepath.Join(root+home, p)); err == nil {
			return true
		}
	}
	ents, err := os.ReadDir(root + home)
	if err != nil {
		return false
	}
	for _, e := range ents {
		if !e.IsDir() {
			return true
		}
		switch e.Name() {
		case ".hermes", ".local", ".npm-global", ".bun", ".nvm", ".cargo", "go", ".opencode":
		default:
			return true
		}
	}
	return false
}

func meta0(work string) string {
	d := filepath.Join(work, ".sandbox")
	_ = os.MkdirAll(d, 0o700)
	return d
}

// LookupsBound reports whether the instance's current sandboxed launch has the
// lookup socket bound in.
func (s *OSSupervisor) LookupsBound(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.procs[id]
	return ok && !p.exited && s.lookupBound[id]
}
