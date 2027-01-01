//go:build windows

package winsandbox

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Probe verifies that AppContainer profile creation/derivation, Job Object
// limits + UI restrictions, restricted handle inheritance, and launching a
// real process inside the AppContainer + Job Object all work on this PC.
// If any part fails, Probe returns a blocked report and an error wrapping
// ErrSandboxUnavailable. It never falls back to unsandboxed execution.
func Probe(ctx context.Context) (ProbeReport, error) {
	rep := ProbeReport{Backend: "none", Limits: CommandLimits()}

	if err := checkAppContainerAPIs(); err != nil {
		rep.Blockers = append(rep.Blockers, BlockerMissingAPI)
		return rep, rep.Err()
	}

	sid, err := ensureAppContainerProfile(
		probeContainerName,
		"HandySwarm Sandbox Probe",
		"Startup verification container for HandySwarm",
	)
	if err != nil {
		rep.Blockers = append(rep.Blockers, BlockerAppContainer)
		return rep, rep.Err()
	}
	defer windows.FreeSid(sid)

	probeLimits := Limits{
		Timeout:        10 * time.Second,
		MaxOutputBytes: 4096,
		MaxProcesses:   4,
		MaxMemoryBytes: 128 * 1024 * 1024,
		MaxCPUTime:     5 * time.Second,
	}
	testJob, err := createSandboxJob(probeLimits)
	if err != nil {
		rep.Blockers = append(rep.Blockers, BlockerJobObject)
		return rep, rep.Err()
	}
	_ = windows.CloseHandle(testJob)

	sysRoot := hostSystemRoot()
	cmdExe := filepath.Join(sysRoot, "System32", "cmd.exe")
	if !isRegularFile(cmdExe) {
		rep.Blockers = append(rep.Blockers, BlockerProcessLaunch)
		return rep, rep.Err()
	}

	env, err := BuildCleanEnv(sysRoot, hostSystemDrive(sysRoot), filepath.Join(sysRoot, "System32"), nil, nil, nil)
	if err != nil {
		rep.Blockers = append(rep.Blockers, BlockerProcessLaunch)
		return rep, rep.Err()
	}
	cmdLine, err := QuoteArgs([]string{cmdExe, "/c", "exit", "0"})
	if err != nil {
		rep.Blockers = append(rep.Blockers, BlockerProcessLaunch)
		return rep, rep.Err()
	}

	res, err := launchSandboxed(ctx, launchParams{
		appContainerSid: sid,
		exePath:         cmdExe,
		cmdLine:         cmdLine,
		cwd:             filepath.Join(sysRoot, "System32"),
		env:             env,
		limits:          probeLimits,
	})
	if err != nil || res.ExitCode != 0 {
		rep.Blockers = append(rep.Blockers, BlockerProcessLaunch)
		return rep, rep.Err()
	}

	rep.Available = true
	rep.Backend = "windows-appcontainer-job"
	return rep, nil
}

// CleanupProfile deletes the per-bot AppContainer profile.
func CleanupProfile(botID string) error {
	if strings.TrimSpace(botID) == "" {
		return refuse(ReasonUnauthorized, ErrUnauthorized, "missing_bot_id")
	}
	return deleteAppContainerProfile(ContainerName(botID))
}

// Run executes req inside the bot's AppContainer (zero network capabilities,
// workspace-only write ACL) and a fresh Job Object (KILL_ON_JOB_CLOSE, process/
// memory/CPU limits, UI restrictions, no breakaway).
func (s *Sandbox) Run(ctx context.Context, req Request) (Result, error) {
	if s == nil || s.report.Blocked() {
		return Result{}, refuse(ReasonSandboxUnavailable, ErrSandboxUnavailable, "not_probed")
	}
	if err := req.Auth.Validate(); err != nil {
		return Result{}, err
	}
	if err := ValidateWorkspacePath(req.Auth.WorkspaceDir); err != nil {
		return Result{}, err
	}
	if err := ValidateArgv(req.Argv); err != nil {
		return Result{}, err
	}
	if err := CheckCommand(req.Argv); err != nil {
		return Result{}, err
	}
	runArgv := req.Argv
	startupAdded := false
	if builtinGitEnabled && isDirectGit(req.Argv) {
		bg, hold, err := installBuiltinGit(req.Auth.WorkspaceDir)
		if err != nil {
			return Result{}, err
		}
		defer windows.CloseHandle(hold)
		runArgv = append([]string{bg}, req.Argv[1:]...)
	}
	if isPowerShellName(req.Argv[0]) {
		plan, err := planPowerShell(req.Argv, req.Auth.WorkspaceDir)
		if err != nil {
			return Result{}, err
		}
		runArgv = plan.argv
		startupAdded = plan.added
	}

	cwdPath, err := resolveSafeCwd(req.Auth.WorkspaceDir, req.Cwd)
	if err != nil {
		return Result{}, err
	}

	sysRoot := hostSystemRoot()
	safePathDirs := []string{
		filepath.Join(sysRoot, "System32"),
		sysRoot,
	}
	for _, d := range req.ExtraPathDirs {
		if d != "" && !IsUnsafeWinPath(d) && isWinAbsDrivePath(d) {
			safePathDirs = append(safePathDirs, d)
		}
	}

	exePath, err := resolveExecutableWindows(runArgv[0], safePathDirs)
	if err != nil {
		return Result{}, err
	}

	execArgv := make([]string, len(runArgv))
	execArgv[0] = exePath
	copy(execArgv[1:], runArgv[1:])
	cmdLine, err := QuoteArgs(execArgv)
	if err != nil {
		return Result{}, err
	}

	env, err := BuildCleanEnv(
		sysRoot,
		hostSystemDrive(sysRoot),
		req.Auth.WorkspaceDir,
		req.ExtraPathDirs,
		req.Env,
		req.AllowEnv,
	)
	if err != nil {
		return Result{}, err
	}

	if builtinGitEnabled && isDirectGit(req.Argv) {
		env = withGitIdentity(env, req.Auth.BotDisplayName)
	}

	containerName := ContainerName(req.Auth.BotID)
	sid, err := ensureAppContainerProfile(
		containerName,
		"HandySwarm Bot Sandbox",
		"Isolated AppContainer for HandySwarm chat bot",
	)
	if err != nil {
		return Result{}, refuse(ReasonSandboxUnavailable, ErrSandboxUnavailable, string(BlockerAppContainer))
	}
	defer windows.FreeSid(sid)

	if err := ensureWorkspaceACL(req.Auth.WorkspaceDir, sid); err != nil {
		return Result{}, err
	}

	limits := req.Limits.normalize()
	res, err := launchSandboxed(ctx, launchParams{
		appContainerSid: sid,
		exePath:         exePath,
		cmdLine:         cmdLine,
		cwd:             cwdPath,
		env:             env,
		limits:          limits,
	})
	res.StartupStepAdded = startupAdded
	return res, err
}

func resolveExecutableWindows(prog string, safePathDirs []string) (string, error) {
	resolved, err := ResolveExecutableWith(prog, safePathDirs, isRegularFile)
	if err != nil {
		return "", err
	}
	realPath, err := filepath.EvalSymlinks(resolved)
	if err != nil {
		return "", refuse(ReasonCommandNotFound, ErrCommandNotFound, "eval_symlink_failed")
	}
	if IsUnsafeWinPath(realPath) {
		return "", refuse(ReasonUnsafePath, ErrUnsafePath, "resolved_unsafe_path")
	}
	if hasRefusedExtension(realPath) {
		return "", refuse(ReasonUnsafeExecutable, ErrUnsafeExecutable, "resolved_refused_extension")
	}
	if !isRegularFile(realPath) {
		return "", refuse(ReasonCommandNotFound, ErrCommandNotFound, "not_regular_file")
	}
	return realPath, nil
}

func resolveSafeCwd(workspaceDir, relCwd string) (string, error) {
	if err := verifyRealDirectory(workspaceDir); err != nil {
		return "", err
	}
	if relCwd == "" || relCwd == "." {
		return workspaceDir, nil
	}
	if err := ValidateRelativeCwd(relCwd); err != nil {
		return "", err
	}

	norm := strings.ReplaceAll(relCwd, "/", "\\")
	cur := workspaceDir
	for _, seg := range strings.Split(norm, "\\") {
		if seg == "" || seg == "." {
			continue
		}
		cur = cur + "\\" + seg
		if err := verifyRealDirectory(cur); err != nil {
			return "", err
		}
	}

	root, err := os.OpenRoot(workspaceDir)
	if err != nil {
		return "", refuse(ReasonInvalidWorkspace, ErrInvalidWorkspace, "open_root_failed")
	}
	defer root.Close()
	f, err := root.Open(filepath.ToSlash(relCwd))
	if err != nil {
		return "", refuse(ReasonPathEscape, ErrPathEscape, "cwd_open_failed")
	}
	_ = f.Close()

	realWS, err := filepath.EvalSymlinks(workspaceDir)
	if err != nil {
		return "", refuse(ReasonInvalidWorkspace, ErrInvalidWorkspace, "workspace_eval_failed")
	}
	realCur, err := filepath.EvalSymlinks(cur)
	if err != nil {
		return "", refuse(ReasonPathEscape, ErrPathEscape, "cwd_eval_failed")
	}
	wsClean := strings.ToLower(strings.TrimRight(realWS, "\\"))
	curClean := strings.ToLower(strings.TrimRight(realCur, "\\"))
	if curClean != wsClean && !strings.HasPrefix(curClean, wsClean+"\\") {
		return "", refuse(ReasonPathEscape, ErrPathEscape, "cwd_escaped_workspace")
	}
	return realCur, nil
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return info.Mode().IsRegular()
}

func hostSystemRoot() string {
	if v := os.Getenv("SystemRoot"); v != "" && isWinAbsDrivePath(v) && !IsUnsafeWinPath(v) {
		return v
	}
	return "C:\\Windows"
}

func hostSystemDrive(sysRoot string) string {
	if len(sysRoot) >= 2 && isASCIIAlpha(sysRoot[0]) && sysRoot[1] == ':' {
		return sysRoot[:2]
	}
	return "C:"
}

type launchParams struct {
	appContainerSid *windows.SID
	exePath         string
	cmdLine         string
	cwd             string
	env             []string
	limits          Limits
}

func launchSandboxed(ctx context.Context, p launchParams) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{Canceled: true}, refuse(ReasonCanceled, ErrCanceled, "context_already_canceled")
	}
	start := time.Now()

	job, err := createSandboxJob(p.limits)
	if err != nil {
		return Result{}, refuse(ReasonSandboxUnavailable, ErrSandboxUnavailable, string(BlockerJobObject))
	}
	jobClosed := false
	closeJob := func(terminate bool) {
		if jobClosed {
			return
		}
		jobClosed = true
		if terminate {
			_ = windows.TerminateJobObject(job, 1)
		}
		_ = windows.CloseHandle(job)
	}
	defer closeJob(true)

	saInherit := windows.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		InheritHandle: 1,
	}
	nulPtr, err := windows.UTF16PtrFromString("NUL")
	if err != nil {
		return Result{}, refuse(ReasonProcessError, ErrSandboxUnavailable, "nul_utf16")
	}
	stdinHandle, err := windows.CreateFile(
		nulPtr,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		&saInherit,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return Result{}, refuse(ReasonProcessError, ErrSandboxUnavailable, "open_nul_failed")
	}
	stdinClosed := false
	closeStdin := func() {
		if !stdinClosed {
			stdinClosed = true
			_ = windows.CloseHandle(stdinHandle)
		}
	}
	defer closeStdin()

	var stdoutRead, stdoutWrite, stderrRead, stderrWrite windows.Handle
	if err := windows.CreatePipe(&stdoutRead, &stdoutWrite, nil, 0); err != nil {
		return Result{}, refuse(ReasonProcessError, ErrSandboxUnavailable, "stdout_pipe_failed")
	}
	defer windows.CloseHandle(stdoutRead)
	stdoutWriteClosed := false
	closeStdoutWrite := func() {
		if !stdoutWriteClosed {
			stdoutWriteClosed = true
			_ = windows.CloseHandle(stdoutWrite)
		}
	}
	defer closeStdoutWrite()

	if err := windows.CreatePipe(&stderrRead, &stderrWrite, nil, 0); err != nil {
		return Result{}, refuse(ReasonProcessError, ErrSandboxUnavailable, "stderr_pipe_failed")
	}
	defer windows.CloseHandle(stderrRead)
	stderrWriteClosed := false
	closeStderrWrite := func() {
		if !stderrWriteClosed {
			stderrWriteClosed = true
			_ = windows.CloseHandle(stderrWrite)
		}
	}
	defer closeStderrWrite()

	if err := windows.SetHandleInformation(stdoutWrite, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		return Result{}, refuse(ReasonProcessError, ErrSandboxUnavailable, "stdout_inherit_failed")
	}
	if err := windows.SetHandleInformation(stderrWrite, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		return Result{}, refuse(ReasonProcessError, ErrSandboxUnavailable, "stderr_inherit_failed")
	}

	attrList, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		return Result{}, refuse(ReasonSandboxUnavailable, ErrSandboxUnavailable, "attr_list_failed")
	}
	defer attrList.Delete()

	secCaps := securityCapabilities{
		AppContainerSid: p.appContainerSid,
		Capabilities:    nil,
		CapabilityCount: 0,
		Reserved:        0,
	}
	inheritHandles := [3]windows.Handle{stdinHandle, stdoutWrite, stderrWrite}

	var pinner runtime.Pinner
	pinner.Pin(&secCaps)
	pinner.Pin(&inheritHandles[0])
	defer pinner.Unpin()

	if err := attrList.Update(
		procThreadAttributeSecurityCapabilities,
		unsafe.Pointer(&secCaps),
		unsafe.Sizeof(secCaps),
	); err != nil {
		return Result{}, refuse(ReasonSandboxUnavailable, ErrSandboxUnavailable, "attr_seccaps_failed")
	}
	if err := attrList.Update(
		windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
		unsafe.Pointer(&inheritHandles[0]),
		unsafe.Sizeof(inheritHandles),
	); err != nil {
		return Result{}, refuse(ReasonSandboxUnavailable, ErrSandboxUnavailable, "attr_handlelist_failed")
	}

	appNamePtr, err := windows.UTF16PtrFromString(p.exePath)
	if err != nil {
		return Result{}, refuse(ReasonUnsafePath, ErrUnsafePath, "exe_utf16")
	}
	cmdLineUTF16, err := windows.UTF16FromString(p.cmdLine)
	if err != nil {
		return Result{}, refuse(ReasonUnsafeArgument, ErrUnsafeArgument, "cmdline_utf16")
	}
	cwdPtr, err := windows.UTF16PtrFromString(p.cwd)
	if err != nil {
		return Result{}, refuse(ReasonInvalidWorkspace, ErrInvalidWorkspace, "cwd_utf16")
	}
	envBlock := EncodeEnvBlockUTF16(p.env)
	pinner.Pin(&envBlock[0])

	var si windows.StartupInfoEx
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = windows.STARTF_USESTDHANDLES | windows.STARTF_USESHOWWINDOW
	si.ShowWindow = windows.SW_HIDE
	si.StdInput = stdinHandle
	si.StdOutput = stdoutWrite
	si.StdErr = stderrWrite
	si.ProcThreadAttributeList = attrList.List()

	flags := uint32(windows.EXTENDED_STARTUPINFO_PRESENT |
		windows.CREATE_SUSPENDED |
		windows.CREATE_UNICODE_ENVIRONMENT |
		windows.CREATE_NO_WINDOW |
		windows.CREATE_NEW_PROCESS_GROUP)

	var pi windows.ProcessInformation
	err = windows.CreateProcess(
		appNamePtr,
		&cmdLineUTF16[0],
		nil,
		nil,
		true,
		flags,
		&envBlock[0],
		cwdPtr,
		&si.StartupInfo,
		&pi,
	)

	closeStdin()
	closeStdoutWrite()
	closeStderrWrite()

	if err != nil {
		return Result{}, refuse(ReasonProcessError, ErrSandboxUnavailable, "create_process_failed")
	}
	defer windows.CloseHandle(pi.Process)
	defer windows.CloseHandle(pi.Thread)

	if err := windows.AssignProcessToJobObject(job, pi.Process); err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		return Result{}, refuse(ReasonSandboxUnavailable, ErrSandboxUnavailable, string(BlockerJobObject))
	}

	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		return Result{}, refuse(ReasonProcessError, ErrSandboxUnavailable, "resume_thread_failed")
	}

	budget := &outputBudget{limit: p.limits.MaxOutputBytes}
	var stdoutBuf, stderrBuf []byte
	var ioWG sync.WaitGroup
	ioWG.Add(2)
	go func() {
		defer ioWG.Done()
		stdoutBuf = readHandleBounded(stdoutRead, budget)
	}()
	go func() {
		defer ioWG.Done()
		stderrBuf = readHandleBounded(stderrRead, budget)
	}()

	waitDone := make(chan struct{})
	go func() {
		_, _ = windows.WaitForSingleObject(pi.Process, windows.INFINITE)
		close(waitDone)
	}()

	timer := time.NewTimer(p.limits.Timeout)
	defer timer.Stop()

	var timedOut, canceled bool
	var exitCode uint32

	select {
	case <-waitDone:
		_ = windows.GetExitCodeProcess(pi.Process, &exitCode)
		closeJob(true)
	case <-timer.C:
		timedOut = true
		closeJob(true)
		select {
		case <-waitDone:
		case <-time.After(3 * time.Second):
		}
	case <-ctx.Done():
		canceled = true
		closeJob(true)
		select {
		case <-waitDone:
		case <-time.After(3 * time.Second):
		}
	}

	ioWG.Wait()

	res := Result{
		ExitCode:  int(exitCode),
		Stdout:    stdoutBuf,
		Stderr:    stderrBuf,
		Truncated: budget.isTruncated(),
		TimedOut:  timedOut,
		Canceled:  canceled,
		Duration:  time.Since(start),
	}
	if timedOut {
		res.ExitCode = -1
		return res, refuse(ReasonTimeout, ErrTimeout, "wall_timeout")
	}
	if canceled {
		res.ExitCode = -1
		return res, refuse(ReasonCanceled, ErrCanceled, "context_canceled")
	}
	return res, nil
}

type outputBudget struct {
	mu        sync.Mutex
	limit     int
	used      int
	truncated bool
}

func (b *outputBudget) take(n int) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := b.limit - b.used
	if rem <= 0 {
		b.truncated = true
		return 0
	}
	if n > rem {
		b.used = b.limit
		b.truncated = true
		return rem
	}
	b.used += n
	return n
}

func (b *outputBudget) isTruncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

func readHandleBounded(h windows.Handle, budget *outputBudget) []byte {
	var out []byte
	buf := make([]byte, 8192)
	for {
		var n uint32
		err := windows.ReadFile(h, buf, &n, nil)
		if n > 0 {
			keep := budget.take(int(n))
			if keep > 0 {
				out = append(out, buf[:keep]...)
			}
		}
		if err != nil {
			if err == io.EOF || err == windows.ERROR_BROKEN_PIPE || err == windows.ERROR_HANDLE_EOF {
				break
			}
			break
		}
	}
	return out
}
