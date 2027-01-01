//go:build linux

package chattools

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"skeinworks/shim/internal/node/runner"
)

const (
	sandboxWorkDir    = "/work"
	sandboxHomeDir    = "/sandbox-home"
	sandboxTmpSize    = "67108864" // 64 MiB bounded /tmp
	sandboxPathEnv    = "/usr/bin:/bin"
	prlimitBinaryPath = "/usr/bin/prlimit"
)

// Executor runs sandboxed commands on Linux via runner.Probe and runner.BuildArgv.
type Executor struct {
	probeFn   func() (runner.Report, error)
	prlimitAt string
}

// NewExecutor returns the default Linux command executor.
func NewExecutor() *Executor {
	return &Executor{
		probeFn: func() (runner.Report, error) {
			return runner.Probe(os.DirFS("/"))
		},
		prlimitAt: prlimitBinaryPath,
	}
}

// newExecutorWithProbe constructs an Executor with an injectable probe for tests.
func newExecutorWithProbe(fsys fs.FS, lookPath func(string) (string, error)) *Executor {
	return &Executor{
		probeFn: func() (runner.Report, error) {
			return runner.ProbeWith(fsys, lookPath)
		},
		prlimitAt: prlimitBinaryPath,
	}
}

// CommandCapabilities reports whether sandboxed run_command is ready on Linux.
func CommandCapabilities() Capabilities {
	return commandCapabilitiesWith(
		func() (runner.Report, error) { return runner.Probe(os.DirFS("/")) },
		prlimitBinaryPath,
	)
}

func commandCapabilitiesWith(probeFn func() (runner.Report, error), prlimitPath string) Capabilities {
	rep, err := probeFn()
	blockers := append([]runner.Blocker(nil), rep.Blockers...)
	prlimitOK := checkPrlimitAvailable(prlimitPath)
	if !prlimitOK {
		blockers = append(blockers, BlockerNoPrlimit)
	}
	if err != nil || rep.Blocked() {
		detail := "linux sandbox prerequisites are not met"
		if !prlimitOK {
			detail = "linux sandbox prerequisites and resource limit helper (prlimit) are not met"
		}
		return Capabilities{
			Available: false,
			Platform:  runtime.GOOS,
			Reason:    CodeSandboxUnavailable,
			Blockers:  blockers,
			Detail:    detail,
		}
	}
	if !prlimitOK {
		return Capabilities{
			Available: false,
			Platform:  runtime.GOOS,
			Reason:    CodeResourceLimitsUnavailable,
			Blockers:  blockers,
			Detail:    "process and memory limit helper (/usr/bin/prlimit) is missing",
		}
	}
	return Capabilities{
		Available: true,
		Platform:  runtime.GOOS,
	}
}

func checkPrlimitAvailable(p string) bool {
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	if err != nil || st.IsDir() {
		return false
	}
	return st.Mode().Perm()&0o111 != 0
}

// RunCommand executes req.Argv inside a Linux bwrap sandbox bound to ws.
// Callers MUST supply an Authorization obtained from AuthorizeRunCommand for
// this exact workspace and request.
func (e *Executor) RunCommand(ctx context.Context, ws *Workspace, req RunCommandRequest, auth Authorization) (RunCommandResult, error) {
	if err := ws.checkOpen(); err != nil {
		return RunCommandResult{}, err
	}
	wantDigest, err := canonicalRunCommandDigest(ws.BotID(), req)
	if err != nil {
		if !auth.Valid() {
			return RunCommandResult{}, refuse(CodeUnauthorized, "missing tool authorization")
		}
		return RunCommandResult{}, err
	}
	if err := auth.verify(toolRunCommand, ws.BotID(), wantDigest); err != nil {
		return RunCommandResult{}, err
	}

	canonCwd := "."
	if req.Cwd != "" {
		canonCwd, err = ValidateRelPath(req.Cwd, true)
		if err != nil {
			return RunCommandResult{}, err
		}
	}
	// Verify cwd exists as a real directory inside the confined workspace.
	df, _, err := openDirNoFollow(ws.root, canonCwd)
	if err != nil {
		return RunCommandResult{}, err
	}
	_ = df.Close()

	// Fail closed if the sandbox probe finds any blocker.
	probeFn := e.probeFn
	if probeFn == nil {
		probeFn = func() (runner.Report, error) {
			return runner.Probe(os.DirFS("/"))
		}
	}
	rep, perr := probeFn()
	if perr != nil || rep.Blocked() || rep.BwrapPath == "" {
		return RunCommandResult{}, refuse(CodeSandboxUnavailable, "linux sandbox prerequisites are not met")
	}

	limits := normalizeLimits(req.Limits)
	timeout := normalizeTimeout(req.Timeout)

	// Fail closed if prlimit is unavailable: never run without process and memory limits.
	if !checkPrlimitAvailable(e.prlimitAt) {
		return RunCommandResult{}, refuse(CodeResourceLimitsUnavailable, "process and memory limit helper (prlimit) is not available")
	}
	innerArgv := append([]string{
		e.prlimitAt,
		"--nproc=" + strconv.Itoa(limits.MaxProcs),
		"--as=" + strconv.FormatInt(limits.MaxMemBytes, 10),
		"--fsize=" + strconv.FormatInt(limits.MaxFileSizeBytes, 10),
		"--nofile=" + strconv.Itoa(limits.MaxOpenFiles),
		"--cpu=" + strconv.Itoa(limits.MaxCPUSeconds),
		"--",
	}, req.Argv...)
	limitsEnforced := true

	// Build base sandbox argv through the existing runner package (Egress: false
	// enforces --unshare-all, --die-with-parent, --new-session, --clearenv,
	// read-only /usr /bin /lib /etc, /proc, /dev, and tmpfs HomeDir).
	baseArgv, err := runner.BuildArgv(runner.SandboxConfig{
		Argv:         innerArgv,
		HomeDir:      sandboxHomeDir,
		Egress:       false,
		WritableRoot: false,
	})
	if err != nil {
		return RunCommandResult{}, refuse(CodeInvalidArgument, "failed to construct sandbox invocation")
	}

	sandboxCwd := sandboxWorkDir
	if canonCwd != "." {
		sandboxCwd = sandboxWorkDir + "/" + canonCwd
	}
	bwrapArgv := augmentBwrapArgv(rep.BwrapPath, baseArgv, ws.Dir(), sandboxCwd, req.BotDisplayName)

	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.Command(bwrapArgv[0], bwrapArgv[1:]...)
	cmd.Env = []string{} // cleared on the host side too; bwrap also passes --clearenv
	cmd.Stdin = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return RunCommandResult{}, refuse(CodeExecFailed, "cannot attach command stdout pipe")
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return RunCommandResult{}, refuse(CodeExecFailed, "cannot attach command stderr pipe")
	}

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return RunCommandResult{}, refuse(CodeExecFailed, "failed to start sandboxed command")
	}
	pgid := cmd.Process.Pid

	budget := &outputBudget{limit: limits.MaxOutputBytes}
	var stdoutBuf, stderrBuf bytes.Buffer
	var copyWG sync.WaitGroup
	copyWG.Add(2)
	go func() {
		defer copyWG.Done()
		drainBounded(stdoutPipe, &stdoutBuf, budget)
	}()
	go func() {
		defer copyWG.Done()
		drainBounded(stderrPipe, &stderrBuf, budget)
	}()

	waitCh := make(chan error, 1)
	go func() {
		// Wait for pipes to drain before cmd.Wait() closes them.
		copyWG.Wait()
		waitCh <- cmd.Wait()
	}()

	var waitErr error
	timedOut := false
	canceled := false

	select {
	case waitErr = <-waitCh:
		// Process finished normally before timeout/cancel.
	case <-runCtx.Done():
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			timedOut = true
		} else {
			canceled = true
		}
		// Terminate the entire process group: SIGTERM, then SIGKILL after grace period.
		_ = syscall.Kill(-pgid, syscall.SIGTERM)
		graceTimer := time.NewTimer(killGracePeriod)
		select {
		case waitErr = <-waitCh:
			graceTimer.Stop()
		case <-graceTimer.C:
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			waitErr = <-waitCh
		}
	}

	// Belt-and-suspenders: ensure no surviving child remains in the process group.
	_ = syscall.Kill(-pgid, syscall.SIGKILL)

	dur := time.Since(start)
	exitCode := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
	}

	res := RunCommandResult{
		ExitCode:       exitCode,
		Stdout:         stdoutBuf.String(),
		Stderr:         stderrBuf.String(),
		Truncated:      budget.truncated(),
		DroppedBytes:   budget.dropped(),
		TimedOut:       timedOut,
		Duration:       dur,
		LimitsEnforced: limitsEnforced,
		ArgHash:        auth.Digest(),
	}

	if timedOut {
		return res, refuse(CodeTimeout, "sandboxed command exceeded wall time limit")
	}
	if canceled {
		return res, refuse(CodeTimeout, "sandboxed command was canceled")
	}
	return res, nil
}

// augmentBwrapArgv splices Linux runtime bindings and hardening flags right
// before the "--" separator produced by runner.BuildArgv:
//   - /lib64 read-only bind when present (required for amd64 dynamic binaries)
//   - --disable-userns and fixed --hostname
//   - bounded 64 MiB --tmpfs /tmp
//   - fixed PATH, HOME, TMPDIR, LANG
//   - writable bind of the bot workspace at /work (hiding the host path)
//   - --chdir to /work (or requested relative cwd)
//   - the app's default git identity for this bot (its display name and a
//     reserved .invalid address), so git commit works in the sandbox without
//     ever falling back to the host account's name
func augmentBwrapArgv(bwrapPath string, baseArgv []string, hostWorkDir, sandboxCwd, botDisplayName string) []string {
	sepIdx := -1
	for i, a := range baseArgv {
		if a == "--" {
			sepIdx = i
			break
		}
	}
	if sepIdx < 0 {
		sepIdx = len(baseArgv)
	}

	out := make([]string, 0, len(baseArgv)+24)
	out = append(out, bwrapPath)
	out = append(out, baseArgv[1:sepIdx]...)

	if _, err := os.Lstat("/lib64"); err == nil {
		out = append(out, "--ro-bind", "/lib64", "/lib64")
	}
	out = append(out,
		"--unshare-user",
		"--disable-userns",
		"--hostname", "handyswarm-tool",
		"--size", sandboxTmpSize, "--tmpfs", "/tmp",
		"--setenv", "PATH", sandboxPathEnv,
		"--setenv", "HOME", sandboxHomeDir,
		"--setenv", "TMPDIR", "/tmp",
		"--setenv", "LANG", "C.UTF-8",
		"--setenv", "GIT_AUTHOR_NAME", sandboxGitName(botDisplayName),
		"--setenv", "GIT_COMMITTER_NAME", sandboxGitName(botDisplayName),
		"--setenv", "GIT_AUTHOR_EMAIL", SandboxGitEmail,
		"--setenv", "GIT_COMMITTER_EMAIL", SandboxGitEmail,
		"--bind", hostWorkDir, sandboxWorkDir,
		"--chdir", sandboxCwd,
	)
	out = append(out, baseArgv[sepIdx:]...)
	return out
}

type outputBudget struct {
	mu           sync.Mutex
	limit        int
	used         int
	droppedBytes int64
	wasTruncated bool
}

func (b *outputBudget) writeTo(dst *bytes.Buffer, p []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := b.limit - b.used
	if rem <= 0 {
		b.wasTruncated = true
		b.droppedBytes += int64(len(p))
		return
	}
	if len(p) <= rem {
		dst.Write(p)
		b.used += len(p)
		return
	}
	dst.Write(p[:rem])
	b.used += rem
	b.wasTruncated = true
	b.droppedBytes += int64(len(p) - rem)
}

func (b *outputBudget) truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.wasTruncated
}

func (b *outputBudget) dropped() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.droppedBytes
}

func drainBounded(r io.Reader, dst *bytes.Buffer, budget *outputBudget) {
	buf := make([]byte, 4096)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			budget.writeTo(dst, buf[:n])
		}
		if err != nil {
			return
		}
	}
}

// SandboxGitEmail is the synthetic commit address for a bot's commits. The
// .invalid top-level name is reserved and never resolves.
const SandboxGitEmail = "bot@bots.invalid"

// sandboxGitName cleans a bot display name for use as a git commit name.
func sandboxGitName(display string) string {
	var b strings.Builder
	for _, r := range display {
		if r < 0x20 || r == 0x7f || r == '<' || r == '>' {
			continue
		}
		b.WriteRune(r)
	}
	name := strings.TrimSpace(b.String())
	if name == "" {
		return "Bot"
	}
	if len(name) > 100 {
		name = strings.TrimSpace(name[:100])
	}
	return name
}
