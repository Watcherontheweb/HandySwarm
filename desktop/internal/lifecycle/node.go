package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"time"
)

// NodeOptions configures the node supervisor.
type NodeOptions struct {
	Node NodeConfig
	// ExeDir is where the shell looks for a bundled skein-node. Empty uses
	// the directory of the running executable.
	ExeDir string
	// ReadyTimeout bounds the wait for the node's GUI to answer. Default 30s.
	ReadyTimeout time.Duration
	// StopTimeout bounds graceful shutdown before the child is killed. Default 10s.
	StopTimeout time.Duration
	// Log receives the child's output. Default io.Discard.
	Log io.Writer
}

// Supervisor starts, watches and stops a local skein-node child, or attaches
// to a node GUI that is already running.
type Supervisor struct {
	opts NodeOptions

	mu    sync.Mutex
	cmd   *exec.Cmd
	done  chan struct{}
	url   string
	owned bool
}

// NewSupervisor returns a supervisor. Nothing starts until Start.
func NewSupervisor(o NodeOptions) *Supervisor {
	if o.ReadyTimeout <= 0 {
		o.ReadyTimeout = 30 * time.Second
	}
	if o.StopTimeout <= 0 {
		o.StopTimeout = 10 * time.Second
	}
	if o.Log == nil {
		o.Log = io.Discard
	}
	return &Supervisor{opts: o}
}

// URL is the loopback GUI base URL, or "" before Start.
func (s *Supervisor) URL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.url
}

// Owned reports whether this shell started the node (and so stops it).
func (s *Supervisor) Owned() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.owned
}

// ShouldStart reports whether the config asks the shell to start a node.
func (n NodeConfig) ShouldStart() bool {
	return n.URL == "" && n.State != "" && n.Socket != "" && n.SigningHost != ""
}

// FindBinary resolves the skein-node executable.
func FindBinary(configured, exeDir string) (string, error) {
	if configured != "" {
		return configured, nil
	}
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	name := "skein-node" + ext
	if exeDir == "" {
		if exe, err := os.Executable(); err == nil {
			exeDir = filepath.Dir(exe)
		}
	}
	if exeDir != "" {
		for _, candName := range []string{"handyswarm-engine" + ext, name} {
			cand := filepath.Join(exeDir, candName)
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				return cand, nil
			}
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	return "", errors.New("skein-node not found beside the desktop app or on PATH")
}

// FreeLoopbackPort asks the OS for an unused loopback TCP port.
func FreeLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	return port, ln.Close()
}

// ServeArgs builds the "skein-node serve" arguments for gui address addr.
func ServeArgs(n NodeConfig, addr string) []string {
	args := []string{"serve", "-state", n.State, "-socket", n.Socket, "-signing-host", n.SigningHost, "-gui-listen", addr}
	if n.Dist != "" {
		args = append(args, "-dist", n.Dist)
	}
	return append(args, n.ExtraArgs...)
}

// Start attaches to Node.URL, or starts skein-node and waits until its GUI
// answers. When the config neither attaches nor describes a node, Start
// returns ("", nil) and the shell shows its bundled fallback page.
func (s *Supervisor) Start(ctx context.Context) (string, error) {
	n := s.opts.Node
	if n.URL != "" {
		u, err := LoopbackURL(n.URL)
		if err != nil {
			return "", err
		}
		s.mu.Lock()
		s.url = u.String()
		s.mu.Unlock()
		if err := waitReady(ctx, u.String(), s.opts.ReadyTimeout, nil); err != nil {
			return "", fmt.Errorf("node GUI at %s: %w", u.Host, err)
		}
		return u.String(), nil
	}
	if !n.ShouldStart() {
		return "", nil
	}
	bin, err := FindBinary(n.Binary, s.opts.ExeDir)
	if err != nil {
		return "", err
	}
	port := n.Port
	if port == 0 {
		if port, err = FreeLoopbackPort(); err != nil {
			return "", err
		}
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	cmd := exec.Command(bin, ServeArgs(n, addr)...)
	cmd.Stdout = s.opts.Log
	cmd.Stderr = s.opts.Log
	setChildAttrs(cmd)
	setDesktopParentEnv(cmd)
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start skein-node: %w", err)
	}
	afterStart(cmd)
	done := make(chan struct{})
	s.mu.Lock()
	s.cmd, s.done, s.owned = cmd, done, true
	s.url = "http://" + addr + "/"
	s.mu.Unlock()
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	if err := waitReady(ctx, s.URL(), s.opts.ReadyTimeout, done); err != nil {
		_ = s.Stop()
		return "", fmt.Errorf("skein-node GUI on %s: %w", addr, err)
	}
	return s.URL(), nil
}

// Running reports whether the owned child is still alive.
func (s *Supervisor) Running() bool {
	s.mu.Lock()
	done, owned := s.done, s.owned
	s.mu.Unlock()
	if !owned || done == nil {
		return false
	}
	select {
	case <-done:
		return false
	default:
		return true
	}
}

// Stop gracefully stops the child this shell started (SIGTERM on Unix, then
// kill after StopTimeout). It never stops a node it only attached to, and it
// is safe to call more than once.
func (s *Supervisor) Stop() error {
	s.mu.Lock()
	cmd, done, owned := s.cmd, s.done, s.owned
	s.mu.Unlock()
	if !owned || cmd == nil || cmd.Process == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	default:
	}
	terminateChild(cmd)
	select {
	case <-done:
		return nil
	case <-time.After(s.opts.StopTimeout):
	}
	killChild(cmd)
	select {
	case <-done:
		return nil
	case <-time.After(5 * time.Second):
		return errors.New("skein-node did not exit after kill")
	}
}

func waitReady(ctx context.Context, base string, timeout time.Duration, exited <-chan struct{}) error {
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: 2 * time.Second}
	for {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
		resp, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode < 500 {
				return nil
			}
		}
		if exited != nil {
			select {
			case <-exited:
				return errors.New("skein-node exited before its GUI was ready")
			default:
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("not ready after %s", timeout)
		}
		time.Sleep(150 * time.Millisecond)
	}
}

// ChildPID is the pid of the owned child, or 0.
func (s *Supervisor) ChildPID() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.owned || s.cmd == nil || s.cmd.Process == nil {
		return 0
	}
	return s.cmd.Process.Pid
}

// VerifyStopped is the anti-orphan check: it returns nil when this shell owns
// no node child, or the owned child has exited and its process no longer
// exists. A node the shell only attached to is never checked or stopped.
func (s *Supervisor) VerifyStopped() error {
	s.mu.Lock()
	cmd, done, owned := s.cmd, s.done, s.owned
	s.mu.Unlock()
	if !owned || cmd == nil || cmd.Process == nil {
		return nil
	}
	select {
	case <-done:
	default:
		return errors.New("skein-node child is still running")
	}
	if processAlive(cmd.Process.Pid) {
		return fmt.Errorf("skein-node child pid %d still exists after stop", cmd.Process.Pid)
	}
	return nil
}
