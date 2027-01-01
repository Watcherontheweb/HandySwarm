//go:build !linux

package dockproc

import (
	"os"
	"os/exec"
	"runtime"
	"skeinworks/shim/internal/node/dock"
	"sync"
	"syscall"
	"time"
)

// OSSupervisor on Windows runs agents unsandboxed only: the Windows sandbox
// (AppContainer + Job Objects) is planned for Phase 2. Sandboxed launches are
// refused, and unsandboxed agents are verified as not_sandboxed_platform.
type OSSupervisor struct {
	LookupAllowed func(instanceID string) bool
	LookupAddr    func() string
	SandboxRoot   string
	HelperPath    string
	ModelAddr     func() string
	ToolsAddr     func() string
	HomeDir       string
	BwrapOverride string

	mu    sync.Mutex
	procs map[string]*winProc
}

type winProc struct {
	cmd     *exec.Cmd
	done    chan struct{}
	stopped bool
}

func NewOSSupervisor(sandboxRoot string) *OSSupervisor {
	return &OSSupervisor{SandboxRoot: sandboxRoot, procs: map[string]*winProc{}}
}

func (s *OSSupervisor) Capability() dock.SandboxCapability {
	return dock.SandboxCapability{Platform: runtime.GOOS, Backend: "none", Reason: sandboxNotYetReason()}
}

func (s *OSSupervisor) Running(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.procs[id]
	return ok
}

func (s *OSSupervisor) Launch(req dock.LaunchRequest) (dock.LaunchReport, error) {
	if req.Mode != dock.ModeUnsandboxed {
		return dock.LaunchReport{Platform: runtime.GOOS}, &dock.SandboxUnavailableError{Reason: sandboxNotYetReason()}
	}
	if len(req.Argv) == 0 {
		return dock.LaunchReport{}, dock.ErrNoAgentCommand
	}
	cmd := exec.Command(req.Argv[0], req.Argv[1:]...)
	env, err := dock.BuildEnv("http://127.0.0.1:9", req.ProfileDir, map[string]string{"SKEIN_AGENT_ID": req.InstanceID})
	if err == nil {
		cmd.Env = append(env, "PATH="+os.Getenv("PATH"), "SystemRoot="+os.Getenv("SystemRoot"))
	}
	if req.ProfileDir != "" {
		cmd.Dir = req.ProfileDir
	}
	if err := cmd.Start(); err != nil {
		return dock.LaunchReport{}, err
	}
	wp := &winProc{cmd: cmd, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		s.mu.Lock()
		cur := s.procs[req.InstanceID]
		if cur == wp {
			delete(s.procs, req.InstanceID)
		}
		stopped := wp.stopped
		s.mu.Unlock()
		close(wp.done)
		if !stopped && req.OnExit != nil && cur == wp {
			req.OnExit(req.InstanceID)
		}
	}()
	select {
	case <-wp.done:
		return dock.LaunchReport{}, dock.ErrAgentExited
	case <-time.After(700 * time.Millisecond):
	}
	s.mu.Lock()
	s.procs[req.InstanceID] = wp
	s.mu.Unlock()
	return dock.LaunchReport{PID: cmd.Process.Pid, VerifiedMode: dock.VerifiedNotPlatform, Backend: "none", Limits: "none", Platform: runtime.GOOS}, nil
}

func (s *OSSupervisor) Stop(id string) error {
	s.mu.Lock()
	wp, ok := s.procs[id]
	if ok {
		wp.stopped = true
	}
	s.mu.Unlock()
	if !ok {
		return nil
	}
	_ = wp.cmd.Process.Kill()
	select {
	case <-wp.done:
	case <-time.After(10 * time.Second):
	}
	return nil
}

func (s *OSSupervisor) Close() {
	s.mu.Lock()
	var ids []string
	for id := range s.procs {
		ids = append(ids, id)
	}
	s.mu.Unlock()
	for _, id := range ids {
		_ = s.Stop(id)
	}
}

var _ = syscall.SIGINT

func sandboxNotYetReason() string {
	switch runtime.GOOS {
	case "windows":
		return "Sandboxed mode is not available on Windows yet. Agents run unsandboxed."
	case "darwin":
		return "Sandboxed mode is not available on macOS yet. Agents run unsandboxed."
	}
	return "Sandboxed mode is not available on " + runtime.GOOS + " yet. Agents run unsandboxed."
}

// LookupsBound is always false off Linux: there is no sandbox lookup socket.
func (s *OSSupervisor) LookupsBound(id string) bool { return false }
