package swarmdecomp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"skeinworks/shim/internal/node/runner"
)

// CommandRequest describes one sandboxed verification command execution.
type CommandRequest struct {
	WorkDir string
	SubDir  string
	Argv    []string
	Timeout time.Duration
}

// CommandOutput is the bounded result of a sandboxed verification command.
type CommandOutput struct {
	ExitCode int
	Stdout   string
	Stderr   string
	Duration time.Duration
}

// CommandRunner runs verification commands strictly inside a sandbox.
type CommandRunner interface {
	Run(ctx context.Context, req CommandRequest) (CommandOutput, error)
}

// SandboxRunnerConfig configures SandboxedCommandRunner.
type SandboxRunnerConfig struct {
	ExtraPathDirs  []string // optional read-only binary dirs (e.g. Go toolchain bin)
	GoModCacheDir  string   // optional read-only Go module cache dir
	MaxOutputBytes int
	DefaultTimeout time.Duration
}

// SandboxedCommandRunner executes commands exclusively via internal/node/runner
// (bubblewrap --unshare-all, cleared env, no network, read-only system dirs).
type SandboxedCommandRunner struct {
	cfg SandboxRunnerConfig
}

// NewSandboxedCommandRunner constructs a SandboxedCommandRunner.
func NewSandboxedCommandRunner(cfg SandboxRunnerConfig) *SandboxedCommandRunner {
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = 256 * 1024
	}
	if cfg.DefaultTimeout <= 0 {
		cfg.DefaultTimeout = 120 * time.Second
	}
	return &SandboxedCommandRunner{cfg: cfg}
}

// Run executes req.Argv inside bubblewrap constructed by runner.BuildArgv.
func (s *SandboxedCommandRunner) Run(ctx context.Context, req CommandRequest) (CommandOutput, error) {
	if len(req.Argv) == 0 {
		return CommandOutput{ExitCode: -1}, errors.New("empty command argv")
	}
	for _, a := range req.Argv {
		if strings.ContainsRune(a, 0) {
			return CommandOutput{ExitCode: -1}, errors.New("command arg contains NUL byte")
		}
	}
	absRoot, err := filepath.Abs(filepath.Clean(req.WorkDir))
	if err != nil || absRoot == "" || absRoot == string(filepath.Separator) {
		return CommandOutput{ExitCode: -1}, errors.New("invalid command workdir")
	}
	rep, err := runner.Probe(os.DirFS("/"))
	if err != nil || rep.Blocked() || rep.BwrapPath == "" {
		return CommandOutput{ExitCode: -1}, fmt.Errorf("sandbox unavailable: %v (blockers=%v)", err, rep.Blockers)
	}

	resolvedTC, tcErr := ResolveVerifyProgram(req.Argv)
	if tcErr != nil {
		return CommandOutput{ExitCode: -1, Stderr: tcErr.Error()}, nil
	}
	pathParts := append([]string(nil), s.cfg.ExtraPathDirs...)
	if resolvedTC.BinDir != "" {
		pathParts = append([]string{resolvedTC.BinDir}, pathParts...)
	}
	pathParts = append(pathParts, "/usr/bin", "/bin")
	envMap := map[string]string{
		"PATH":    strings.Join(pathParts, ":"),
		"HOME":    "/sandbox-home",
		"TMPDIR":  "/tmp",
		"GOCACHE": "/tmp/go-build",
		"GOPATH":  "/tmp/gopath",
	}
	allowEnv := []string{"PATH", "HOME", "TMPDIR", "GOCACHE", "GOPATH"}
	if stringsTrimNonEmpty(s.cfg.GoModCacheDir) {
		envMap["GOMODCACHE"] = s.cfg.GoModCacheDir
		allowEnv = append(allowEnv, "GOMODCACHE")
	}

	// Build base sandbox argv via runner.BuildArgv (no Root yet so --tmpfs /tmp
	// cannot shadow a worktree located under /tmp; we bind absRoot to /work).
	execArgv := append([]string(nil), req.Argv...)
	if resolvedTC.ProgramPath != "" && len(execArgv) > 0 {
		execArgv[0] = resolvedTC.ProgramPath
	}
	baseArgv, err := runner.BuildArgv(runner.SandboxConfig{
		Argv:         execArgv,
		HomeDir:      "/sandbox-home",
		Env:          envMap,
		AllowEnv:     allowEnv,
		Egress:       false,
	})
	if err != nil {
		return CommandOutput{ExitCode: -1}, fmt.Errorf("build sandbox argv: %w", err)
	}

	sep := -1
	for i, a := range baseArgv {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 0 {
		return CommandOutput{ExitCode: -1}, errors.New("malformed sandbox argv")
	}
	chdir := "/work"
	if stringsTrimNonEmpty(req.SubDir) {
		cleanSub := filepath.ToSlash(filepath.Clean(req.SubDir))
		if filepath.IsAbs(cleanSub) || strings.HasPrefix(cleanSub, "..") {
			return CommandOutput{ExitCode: -1}, fmt.Errorf("invalid verify_workdir: %q", req.SubDir)
		}
		if err := ensureSubpath(absRoot, filepath.Join(absRoot, filepath.FromSlash(cleanSub))); err != nil {
			return CommandOutput{ExitCode: -1}, err
		}
		chdir = "/work/" + cleanSub
	}

	extra := []string{"--tmpfs", "/tmp", "--bind", absRoot, "/work"}
	if st, statErr := os.Stat("/lib64"); statErr == nil && st.IsDir() {
		extra = append(extra, "--ro-bind", "/lib64", "/lib64")
	}
	for _, dir := range s.cfg.ExtraPathDirs {
		if stringsTrimNonEmpty(dir) && !strings.HasPrefix(dir, "/usr/") && !strings.HasPrefix(dir, "/bin") {
			if st, statErr := os.Stat(dir); statErr == nil && st.IsDir() {
				extra = append(extra, "--ro-bind", dir, dir)
			}
		}
	}
	if stringsTrimNonEmpty(s.cfg.GoModCacheDir) && !strings.HasPrefix(s.cfg.GoModCacheDir, "/usr/") {
		if st, statErr := os.Stat(s.cfg.GoModCacheDir); statErr == nil && st.IsDir() {
			extra = append(extra, "--ro-bind", s.cfg.GoModCacheDir, s.cfg.GoModCacheDir)
		}
	}
	if resolvedTC.BindRoot != "" {
		if st, statErr := os.Stat(resolvedTC.BindRoot); statErr == nil && st.IsDir() {
			extra = append(extra, "--ro-bind", resolvedTC.BindRoot, resolvedTC.BindRoot)
		}
	}
	extra = append(extra, "--chdir", chdir)

	finalArgv := make([]string, 0, len(baseArgv)+len(extra))
	finalArgv = append(finalArgv, rep.BwrapPath)
	finalArgv = append(finalArgv, baseArgv[1:sep]...)
	finalArgv = append(finalArgv, extra...)
	finalArgv = append(finalArgv, baseArgv[sep:]...)

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = s.cfg.DefaultTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, finalArgv[0], finalArgv[1:]...)
	cmd.Env = []string{}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	runErr := cmd.Run()
	dur := time.Since(start)

	exitCode := 0
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
	}
	outStr := truncateString(stdout.String(), s.cfg.MaxOutputBytes)
	errStr := truncateString(stderr.String(), s.cfg.MaxOutputBytes)
	return CommandOutput{
		ExitCode: exitCode,
		Stdout:   outStr,
		Stderr:   errStr,
		Duration: dur,
	}, nil
}

// FileEdit represents one proposed file write from an untrusted model.
type FileEdit struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// ParseModelFileEdits extracts proposed file edits from untrusted model output.
// Supports <<<FILE: path>>> ... <<<END_FILE>>> blocks and JSON {"files": [...]}.
func ParseModelFileEdits(raw string) ([]FileEdit, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return nil, errors.New("empty model output")
	}

	// Format 1: <<<FILE: path>>> ... <<<END_FILE>>>
	if strings.Contains(text, "<<<FILE:") {
		var edits []FileEdit
		rest := text
		for {
			start := strings.Index(rest, "<<<FILE:")
			if start < 0 {
				break
			}
			rest = rest[start+len("<<<FILE:"):]
			closeHdr := strings.Index(rest, ">>>")
			if closeHdr < 0 {
				return nil, errors.New("malformed <<<FILE: header")
			}
			path := strings.TrimSpace(rest[:closeHdr])
			body := rest[closeHdr+len(">>>"):]
			body = strings.TrimPrefix(body, "\r\n")
			body = strings.TrimPrefix(body, "\n")
			endIdx := strings.Index(body, "<<<END_FILE>>>")
			if endIdx < 0 {
				return nil, fmt.Errorf("unterminated <<<FILE: %s>>> block", path)
			}
			content := body[:endIdx]
			edits = append(edits, FileEdit{Path: path, Content: content})
			rest = body[endIdx+len("<<<END_FILE>>>"):]
		}
		if len(edits) == 0 {
			return nil, errors.New("no file edits parsed from <<<FILE>>> markers")
		}
		return edits, nil
	}

	// Format 2: JSON object {"files": [{"path": "...", "content": "..."}]}
	if jsonText, err := extractJSONObject(text); err == nil {
		var wrapper struct {
			Files []FileEdit `json:"files"`
		}
		if err := json.Unmarshal([]byte(jsonText), &wrapper); err == nil && len(wrapper.Files) > 0 {
			return wrapper.Files, nil
		}
	}

	return nil, errors.New("no structured file edits found in model output")
}

// ValidateUnitEdits fail-closed validates untrusted file edits against allowedPaths.
func ValidateUnitEdits(edits []FileEdit, allowedPaths []string) ([]FileEdit, error) {
	if len(edits) == 0 {
		return nil, errors.New("model returned zero file edits")
	}
	allowed := make(map[string]bool, len(allowedPaths))
	for _, p := range allowedPaths {
		clean := normalizeRelPath(p)
		if clean != "" {
			allowed[clean] = true
		}
	}
	seen := make(map[string]bool, len(edits))
	out := make([]FileEdit, 0, len(edits))
	for _, ed := range edits {
		if strings.ContainsRune(ed.Path, 0) || strings.ContainsRune(ed.Content, 0) {
			return nil, fmt.Errorf("edit path or content contains NUL byte: %q", ed.Path)
		}
		clean := normalizeRelPath(ed.Path)
		if clean == "" {
			return nil, fmt.Errorf("unsafe or empty edit path: %q", ed.Path)
		}
		if clean == ".git" || strings.HasPrefix(clean, ".git/") {
			return nil, fmt.Errorf("forbidden .git edit path: %q", ed.Path)
		}
		if !allowed[clean] {
			return nil, fmt.Errorf("disallowed_edit_path: %q is not in unit allowed paths %v", clean, allowedPaths)
		}
		if seen[clean] {
			// Model emitted draft code followed by final file block: keep the final block.
			for i := range out {
				if out[i].Path == clean {
					out[i].Content = ed.Content
					break
				}
			}
			continue
		}
		seen[clean] = true
		out = append(out, FileEdit{Path: clean, Content: ed.Content})
	}
	return out, nil
}

func normalizeRelPath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "\\") {
		return ""
	}
	s = strings.ReplaceAll(s, "\\", "/")
	clean := filepath.ToSlash(filepath.Clean(s))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return ""
	}
	return clean
}

func dedupePaths(paths []string) []string {
	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		c := normalizeRelPath(p)
		if c != "" && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

func newFileMatchesUnit(newFile string, unitPaths []string) bool {
	nf := normalizeRelPath(newFile)
	if nf == "" {
		return false
	}
	nfDir := filepath.ToSlash(filepath.Dir(nf))
	nfBase := strings.TrimSuffix(filepath.Base(nf), "_test.go")
	for _, up := range unitPaths {
		c := normalizeRelPath(up)
		if c == nf {
			return true
		}
		if filepath.ToSlash(filepath.Dir(c)) == nfDir {
			stem := strings.TrimSuffix(filepath.Base(c), ".go")
			if stem == nfBase || strings.HasPrefix(nfBase, stem+"_") {
				return true
			}
		}
	}
	return false
}

func loadJobInputItems(req ChunkedJobRequest) ([]InputItem, error) {
	if len(req.Items) > 0 {
		return req.Items, nil
	}
	items := make([]InputItem, 0, len(req.Files))
	for _, f := range req.Files {
		clean := normalizeRelPath(f)
		if clean == "" {
			return nil, fmt.Errorf("invalid input file path: %q", f)
		}
		full := filepath.Join(req.RepoDir, filepath.FromSlash(clean))
		if err := ensureSubpath(req.RepoDir, full); err != nil {
			return nil, err
		}
		info, err := os.Lstat(full)
		if err != nil {
			return nil, fmt.Errorf("stat %s: %w", clean, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("symlink forbidden: %s", clean)
		}
		raw, err := os.ReadFile(full)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", clean, err)
		}
		items = append(items, InputItem{
			Path:      clean,
			Content:   string(raw),
			TaskClass: req.TaskClass,
		})
	}
	return items, nil
}

func (r *JobRunner) executeOneUnit(
	ctx context.Context,
	entry *jobEntry,
	req ChunkedJobRequest,
	plan *DecompositionPlan,
	uIdx int,
	wtMgr *WorktreeManager,
	initialFeedback string,
) (UnitResult, Worker, error) {
	unit := plan.Units[uIdx]
	var allowedPaths []string
	r.mu.Lock()
	if uIdx < len(entry.state.Units) {
		allowedPaths = append([]string(nil), entry.state.Units[uIdx].AllowedPaths...)
	}
	r.mu.Unlock()

	isCoding := wtMgr != nil && unit.Worktree != nil
	excludedWorkers := make(map[string]bool)
	feedback := initialFeedback
	lastFailure := ""
	sameFailureCount := 0
	maxAttempts := 1 + req.MaxRetries

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return UnitResult{}, Worker{}, ctx.Err()
		}

		// Re-read live worker list before every placement and retry.
		worker, err := r.pickLiveWorkerForUnit(ctx, req, unit, unit.TargetWorkerID, excludedWorkers)
		if err != nil {
			return UnitResult{}, Worker{}, fmt.Errorf("unit %s placement failed: %w", unit.ID, err)
		}

		if !r.workerProbeFree(ctx, worker) {
			excludedWorkers[worker.ID] = true
			reason := fmt.Sprintf("worker_busy_or_unknown: %s", worker.ID)
			r.recordUnitFailure(entry, uIdx, reason)
			feedback = reason
			continue
		}
		releaseSlot, err := r.acquireWorkerSlotPriority(ctx, worker, req.Priority, attempt > 1)
		if err != nil {
			return UnitResult{}, Worker{}, err
		}

		now := r.cfg.Clock()
		dispID := fmt.Sprintf("%s-%s-a%d-%d", req.JobID, unit.ID, attempt, now.UnixNano())
		r.mu.Lock()
		entry.activeDisp[unit.ID] = dispID
		if uIdx < len(entry.state.Units) {
			up := &entry.state.Units[uIdx]
			if attempt == 1 {
				up.StartedAt = &now
				up.Status = UnitStatusRunning
			} else {
				up.Status = UnitStatusRetrying
			}
			up.Attempts = attempt
			up.MachineID = worker.HostID
			up.ModelID = worker.ID
			up.ModelFamily = worker.ModelFamily
			entry.state.UpdatedAt = now
			_ = r.persistStateLocked(entry.state)
		}
		r.mu.Unlock()

		// Prepare isolated worktree for coding units.
		if isCoding {
			if err := prepareUnitWorktree(ctx, wtMgr, *unit.Worktree); err != nil {
				releaseSlot()
				return UnitResult{}, Worker{}, fmt.Errorf("unit %s worktree: %w", unit.ID, err)
			}
		}

		sysPrompt, userPrompt := buildUnitPrompts(req, *plan, unit, allowedPaths, isCoding, feedback)
		if !isCoding && initialFeedback != "" {
			// initialFeedback carries the actual results of earlier parts.
			userPrompt += initialFeedback
		}
		if !isCoding {
			// If this worker's real context cannot hold the prompt, try a
			// worker that can before sending a cut prompt.
			if !promptFitsWorker(worker, sysPrompt, userPrompt, plan.TaskClass) {
				releaseSlot()
				if alt, ok := r.workerThatFits(ctx, req, worker, sysPrompt, userPrompt, plan.TaskClass, excludedWorkers); ok {
					excludedWorkers[worker.ID] = true
					_ = alt
					feedback = fmt.Sprintf("part did not fit model %s context; retrying on a model with more room", worker.ID)
					continue
				}
				shown, notice := limitTextForModel(userPrompt, worker.NCtx-worker.OutputReservation-EstimateTokens(sysPrompt, plan.TaskClass), plan.TaskClass, "this part's input")
				if notice != "" {
					r.addNotice(entry, "part "+unit.ID+": "+notice)
					userPrompt = shown
				}
				releaseSlot, err = r.acquireWorkerSlotPriority(ctx, worker, req.Priority, attempt > 1)
				if err != nil {
					return UnitResult{}, Worker{}, err
				}
			}
		}
		// Compact handoffs apply only to non-coding replies that another model
		// reads later. Coding replies are file contents and stay exact.
		hStyle, hFallbackReason := r.handoffStyleFor(entry, req, worker)
		compactApplied := hStyle == HandoffCompact && !isCoding
		if compactApplied {
			sysPrompt += compactHandoffInstruction
		}
		dispRes, dispErr := r.cfg.Dispatcher.Submit(ctx, UnitDispatchRequest{
			DispatchID:    dispID,
			JobID:         req.JobID,
			UnitID:        unit.ID,
			Attempt:       attempt,
			Role:          unitRole(isCoding),
			Worker:        worker,
			SystemPrompt:  sysPrompt,
			Prompt:        userPrompt,
			PassCondition: req.PassCondition,
			Limits: DispatchLimits{
				MaxTokens:      attemptMaxTokens(req.MaxOutputTokens, worker.OutputReservation, attempt),
				MaxWallSeconds: req.UnitTimeoutSec,
			},
		})
		releaseSlot()

		r.mu.Lock()
		delete(entry.activeDisp, unit.ID)
		entry.state.TotalPromptTokens += dispRes.PromptTokens
		entry.state.TotalCompletionTokens += dispRes.CompletionTokens
		if uIdx < len(entry.state.Units) {
			up := &entry.state.Units[uIdx]
			up.PromptTokens += dispRes.PromptTokens
			up.CompletionTokens += dispRes.CompletionTokens
			up.DurationMS += dispRes.DurationMS
			up.FinishReason = dispRes.FinishReason
		}
		r.mu.Unlock()

		if dispErr != nil {
			excludedWorkers[worker.ID] = true
			reason := fmt.Sprintf("dispatch_error (worker=%s): %v", worker.ID, dispErr)
			r.recordUnitFailure(entry, uIdx, reason)
			feedback = reason
			continue
		}

		// Check for empty, junk, or truncated output using existing detectors.
		unitRes := UnitResult{
			UnitID:       unit.ID,
			Content:      dispRes.Content,
			FinishReason: dispRes.FinishReason,
			Retries:      attempt - 1,
		}
		if !stringsTrimNonEmpty(dispRes.Content) {
			reason := "empty_model_output"
			feedback = "Your previous response was empty. Return the complete required output."
			if strings.EqualFold(strings.TrimSpace(dispRes.FinishReason), "length") {
				reason = "reasoning_token_exhausted (finish_reason=length, content empty)"
				feedback = "Your previous response hit the token limit during reasoning before emitting any file output. Keep reasoning very brief and emit the <<<FILE: ...>>> block immediately."
				if !isCoding {
					feedback = "Your previous response hit the token limit before emitting any output. Keep reasoning very brief and write the complete result of your part immediately."
				}
			}
			r.recordUnitFailure(entry, uIdx, reason)
			continue
		}
		if truncReason := detectTruncation(unitRes, plan.TaskClass); truncReason != "" {
			reason := fmt.Sprintf("truncated_output: %s", truncReason)
			r.recordUnitFailure(entry, uIdx, reason)
			feedback = fmt.Sprintf("Your previous output was truncated (%s). Keep it concise and complete.", truncReason)
			continue
		}

		if r.requestedHandoffStyle(req) == HandoffCompact && !isCoding {
			rec := HandoffRecord{
				Stage: "worker", UnitID: unit.ID, Attempt: attempt, Model: worker.Model,
				Style: string(hStyle), Fallback: !compactApplied, FallbackReason: hFallbackReason,
				Raw: dispRes.Content, Plain: dispRes.Content,
			}
			if rec.Model == "" {
				rec.Model = worker.ID
			}
			if compactApplied {
				h := ParseCompactHandoff(dispRes.Content)
				rec.Plain = PlainEnglishHandoff(dispRes.Content)
				rec.MissingFields = h.Missing
				rec.ReportedFailure = h.Complete() && handoffReportsFailure(h)
				r.recordHandoff(entry, rec)
				if !h.Complete() {
					// Incomplete compact reply: never accept it. This model falls
					// back to normal English for the rest of this job.
					r.markHandoffFallback(entry, worker)
					reason := "compact_handoff_incomplete: missing " + strings.Join(h.Missing, ", ")
					r.recordUnitFailure(entry, uIdx, reason)
					feedback = "Your previous reply was missing these required parts: " + strings.Join(h.Missing, ", ") + ". Reply in normal English with the complete result, including any failures."
					continue
				}
				if rec.ReportedFailure {
					// The worker said the work failed. Keep that visible as a failure.
					reason := "worker_reported_failure: " + truncateString(h.Result, 600)
					r.recordUnitFailure(entry, uIdx, reason)
					feedback = "Your previous reply reported a failure: " + truncateString(h.Result, 600) + "\\nIf you can complete the unit, do so; otherwise report the failure again plainly."
					continue
				}
			} else {
				r.recordHandoff(entry, rec)
			}
		}

		// For coding units: parse edits, validate allowed paths, write in worktree, verify via sandboxed runner.
		if isCoding {
			edits, parseErr := ParseModelFileEdits(dispRes.Content)
			if parseErr != nil {
				reason := fmt.Sprintf("invalid_edit_format: %v", parseErr)
				r.recordUnitFailure(entry, uIdx, reason)
				feedback = fmt.Sprintf("Output could not be parsed (%v). Use <<<FILE: relative/path>>> ... <<<END_FILE>>> blocks.", parseErr)
				continue
			}
			validEdits, valErr := ValidateUnitEdits(edits, allowedPaths)
			if valErr != nil {
				reason := fmt.Sprintf("edit_validation_failed: %v", valErr)
				r.recordUnitFailure(entry, uIdx, reason)
				feedback = fmt.Sprintf("Rejected: %v. Only edit allowed files: %v", valErr, allowedPaths)
				continue
			}

			modified, applyErr := applyEditsInWorktree(ctx, unit.Worktree.WorktreePath, validEdits, allowedPaths)
			if applyErr != nil {
				reason := fmt.Sprintf("apply_edits_failed: %v", applyErr)
				r.recordUnitFailure(entry, uIdx, reason)
				feedback = reason
				continue
			}

			if len(req.VerifyCommand) > 0 {
				r.updateState(entry, func(st *JobState) {
					if uIdx < len(st.Units) {
						st.Units[uIdx].Status = UnitStatusVerifying
						st.Units[uIdx].ModifiedPaths = modified
					}
				})
				ev, verifyErr := r.runSandboxedVerify(ctx, unit.Worktree.WorktreePath, req)
				unitRes.Verification = []VerificationEvidence{ev}
				if verifyErr != nil || ev.ExitCode != 0 {
					reason := fmt.Sprintf("verification_failed (exit=%d): %s", ev.ExitCode, truncateString(ev.OutputSummary, 600))
					if verifyErr != nil {
						reason = fmt.Sprintf("verification_error: %v", verifyErr)
					}
					r.recordUnitFailure(entry, uIdx, reason)
					if reason == lastFailure {
						sameFailureCount++
					} else {
						lastFailure = reason
						sameFailureCount = 1
					}
					if sameFailureCount >= 2 {
						excludedWorkers[worker.ID] = true
						feedback = fmt.Sprintf("The exact same verification error repeated twice. Change your approach rather than repeating the previous attempt:\n%s", truncateString(ev.OutputSummary, 1500))
					} else {
						feedback = fmt.Sprintf("Verification command failed:\n%s\nFix the code and return the full updated file(s).", truncateString(ev.OutputSummary, 1500))
					}
					continue
				}
				if _, gateErr := VerifyUnitCompletion(unit, unitRes, true); gateErr != nil {
					r.recordUnitFailure(entry, uIdx, gateErr.Error())
					feedback = gateErr.Error()
					continue
				}
			}

			if err := commitWorktreeChanges(ctx, unit.Worktree.WorktreePath, fmt.Sprintf("swarm unit %s attempt %d", unit.ID, attempt)); err != nil {
				reason := fmt.Sprintf("commit_worktree_failed: %v", err)
				r.recordUnitFailure(entry, uIdx, reason)
				feedback = reason
				continue
			}
		}

		if !isCoding {
			unitRes.Content = unwrapFileBlocks(unitRes.Content)
		}

		// Single-acceptance guard: never accept a unit twice.
		if !r.acceptUnitOnce(entry, unit.ID) {
			return UnitResult{}, Worker{}, fmt.Errorf("duplicate_unit_acceptance: unit %s already accepted", unit.ID)
		}

		fin := r.cfg.Clock()
		r.updateState(entry, func(st *JobState) {
			if uIdx < len(st.Units) {
				up := &st.Units[uIdx]
				up.Status = UnitStatusCompleted
				up.FailureReason = ""
				up.Verification = unitRes.Verification
				up.FinishedAt = &fin
			}
		})
		r.evaluateWatchdog(entry)
		return unitRes, worker, nil
	}

	fin := r.cfg.Clock()
	r.updateState(entry, func(st *JobState) {
		if uIdx < len(st.Units) {
			st.Units[uIdx].Status = UnitStatusFailed
			st.Units[uIdx].FinishedAt = &fin
		}
	})
	r.evaluateWatchdog(entry)
	return UnitResult{}, Worker{}, fmt.Errorf("unit %s failed after %d attempts: %s", unit.ID, maxAttempts, feedback)
}

func (r *JobRunner) recordUnitFailure(entry *jobEntry, uIdx int, reason string) {
	r.updateState(entry, func(st *JobState) {
		if uIdx < len(st.Units) {
			st.Units[uIdx].FailureReason = reason
			st.Units[uIdx].FailureHistory = append(st.Units[uIdx].FailureHistory, reason)
		}
	})
	r.evaluateWatchdog(entry)
}

func (r *JobRunner) evaluateWatchdog(entry *jobEntry) {
	if r.cfg.Watchdog == nil {
		return
	}
	r.mu.Lock()
	st := cloneJobState(entry.state)
	r.mu.Unlock()
	var pending, failed int
	active := make([]ActiveUnitSnapshot, 0)
	for _, u := range st.Units {
		switch u.Status {
		case UnitStatusPending:
			pending++
		case UnitStatusFailed:
			failed++
		case UnitStatusRunning, UnitStatusVerifying, UnitStatusRetrying:
			active = append(active, ActiveUnitSnapshot{
				UnitID:           u.UnitID,
				WorkerID:         u.ModelID,
				LastProgressAt:   st.UpdatedAt,
				RetriesNoAdvance: u.Attempts - 1,
			})
		}
	}
	_ = r.cfg.Watchdog.Evaluate(ProjectSnapshot{
		ProjectID:      st.JobID,
		Status:         ProjectRunning,
		InProgress:     len(active),
		RunnableQueue:  pending,
		BlockedUnits:   failed,
		ActiveUnits:    active,
		LastProgressAt: st.UpdatedAt,
	}, r.cfg.Clock())
}

func (r *JobRunner) runSandboxedVerify(ctx context.Context, workDir string, req ChunkedJobRequest) (VerificationEvidence, error) {
	out, err := r.cfg.CommandRunner.Run(ctx, CommandRequest{
		WorkDir: workDir,
		SubDir:  resolveVerifySubDir(workDir, req.VerifyWorkDir, req.VerifyCommand, req.Files),
		Argv:    req.VerifyCommand,
		Timeout: time.Duration(req.UnitTimeoutSec) * time.Second,
	})
	combined := strings.TrimSpace(out.Stdout + "\n" + out.Stderr)
	if combined == "" {
		combined = fmt.Sprintf("exit_code=%d", out.ExitCode)
	}
	sum := sha256.Sum256([]byte(combined))
	ev := VerificationEvidence{
		CheckName:     req.VerifyCheckName,
		Command:       strings.Join(req.VerifyCommand, " "),
		ExitCode:      out.ExitCode,
		OutputDigest:  hex.EncodeToString(sum[:]),
		OutputSummary: truncateString(combined, 2000),
		RecordedAt:    r.cfg.Clock(),
	}
	return ev, err
}

func prepareUnitWorktree(ctx context.Context, wtMgr *WorktreeManager, spec WorktreeSpec) error {
	if _, err := os.Stat(spec.WorktreePath); err == nil {
		// Reset existing unit worktree cleanly to BaseRef for a fresh retry.
		if _, err := runGitInDir(ctx, spec.WorktreePath, "reset", "--hard", spec.BaseRef); err != nil {
			return err
		}
		if _, err := runGitInDir(ctx, spec.WorktreePath, "clean", "-fd"); err != nil {
			return err
		}
		return nil
	}
	_, err := wtMgr.Create(ctx, spec)
	return err
}

func applyEditsInWorktree(ctx context.Context, worktreePath string, edits []FileEdit, allowedPaths []string) ([]string, error) {
	allowed := make(map[string]bool, len(allowedPaths))
	for _, p := range allowedPaths {
		allowed[normalizeRelPath(p)] = true
	}
	for _, ed := range edits {
		full := filepath.Join(worktreePath, filepath.FromSlash(ed.Path))
		if err := ensureSubpath(worktreePath, full); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return nil, err
		}
		if info, err := os.Lstat(full); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing to write through symlink: %s", ed.Path)
		}
		if err := os.WriteFile(full, []byte(ed.Content), 0o644); err != nil {
			return nil, err
		}
	}

	// Double-check via git status --porcelain that only allowed paths changed.
	statusOut, err := runGitInDir(ctx, worktreePath, "status", "--porcelain")
	if err != nil {
		return nil, err
	}
	var modified []string
	for _, line := range strings.Split(statusOut, "\n") {
		if len(line) < 4 {
			continue
		}
		p := normalizeRelPath(strings.TrimSpace(line[3:]))
		if p == "" || !allowed[p] {
			return nil, fmt.Errorf("unexpected modified path in worktree: %q", line)
		}
		modified = append(modified, p)
	}
	sort.Strings(modified)
	return modified, nil
}

func commitWorktreeChanges(ctx context.Context, worktreePath, msg string) error {
	if _, err := runGitInDir(ctx, worktreePath, "add", "-A"); err != nil {
		return err
	}
	statusOut, err := runGitInDir(ctx, worktreePath, "status", "--porcelain")
	if err != nil {
		return err
	}
	if strings.TrimSpace(statusOut) == "" {
		return nil
	}
	_, err = runGitInDir(ctx, worktreePath,
		"-c", "user.name=Swarm Runner",
		"-c", "user.email=swarm-runner",
		"commit", "-m", msg)
	return err
}

func runGitInDir(ctx context.Context, dir string, args ...string) (string, error) {
	fullArgs := append([]string{"-C", dir}, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func buildUnitPrompts(req ChunkedJobRequest, plan DecompositionPlan, unit WorkUnit, allowedPaths []string, isCoding bool, feedback string) (string, string) {
	var sys strings.Builder
	if isCoding {
		sys.WriteString("You are a focused software engineering worker executing one unit of a decomposed job.\n")
		sys.WriteString("Return ONLY complete file contents using this exact format for each file you edit or create:\n")
		sys.WriteString("<<<FILE: relative/path/to/file>>>\n<complete file content>\n<<<END_FILE>>>\n")
		sys.WriteString("Only output files listed in AllowedPaths. Keep reasoning brief and emit <<<FILE>>> blocks immediately. Do not include prose outside <<<FILE>>> blocks.")
	} else {
		sys.WriteString(kindUnitInstruction(NormalizeTaskClass(plan.TaskClass)))
		sys.WriteString(" Follow the objective, shared contract, and pass condition strictly.")
	}

	var usr strings.Builder
	fmt.Fprintf(&usr, "Objective: %s\n", req.Objective)
	fmt.Fprintf(&usr, "PassCondition: %s\n", req.PassCondition)
	fmt.Fprintf(&usr, "UnitID: %s\nUnitTitle: %s\n", unit.ID, unit.Title)
	if stringsTrimNonEmpty(plan.SharedContract) {
		fmt.Fprintf(&usr, "SharedContract: %s\n", plan.SharedContract)
	}
	if len(allowedPaths) > 0 {
		fmt.Fprintf(&usr, "AllowedPaths: %s\n", strings.Join(allowedPaths, ", "))
	}
	if stringsTrimNonEmpty(feedback) {
		fmt.Fprintf(&usr, "\nPreviousAttemptFeedback:\n%s\n", feedback)
	}
	fmt.Fprintf(&usr, "\nInputPayload:\n%s\n", unit.Payload)
	return sys.String(), usr.String()
}

func truncateString(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max] + "\n...[truncated]"
}

func attemptMaxTokens(base, workerReservation, attempt int) int {
	if base <= 0 {
		base = 8192
	}
	if attempt <= 1 {
		return base
	}
	bumped := base * attempt
	capTokens := 16384
	if workerReservation > capTokens {
		capTokens = workerReservation
	}
	if bumped > capTokens {
		bumped = capTokens
	}
	return bumped
}

// resolveVerifySubDir returns explicitSubDir when set; otherwise it walks up
// from the common directory of jobFiles inside workDir looking for the module
// root marker matching verifyCmd (go.mod, package.json, Cargo.toml, pyproject.toml).
func resolveVerifySubDir(workDir, explicitSubDir string, verifyCmd, jobFiles []string) string {
	if strings.TrimSpace(explicitSubDir) != "" {
		return strings.TrimSpace(explicitSubDir)
	}
	if strings.TrimSpace(workDir) == "" || len(jobFiles) == 0 {
		return ""
	}
	markers := verifyMarkersForCommand(verifyCmd)
	if len(markers) == 0 {
		return ""
	}
	// Compute common relative directory of jobFiles.
	var commonParts []string
	first := true
	for _, raw := range jobFiles {
		rel := normalizeRelPath(raw)
		if rel == "" {
			continue
		}
		dir := filepath.ToSlash(filepath.Dir(rel))
		if dir == "." || dir == "" {
			commonParts = nil
			first = false
			break
		}
		parts := strings.Split(dir, "/")
		if first {
			commonParts = parts
			first = false
			continue
		}
		n := len(commonParts)
		if len(parts) < n {
			n = len(parts)
		}
		k := 0
		for k < n && commonParts[k] == parts[k] {
			k++
		}
		commonParts = commonParts[:k]
	}
	// Walk up from commonParts toward workDir root (stopping before root, where SubDir is "").
	for depth := len(commonParts); depth >= 1; depth-- {
		candRel := strings.Join(commonParts[:depth], "/")
		candAbs := filepath.Join(workDir, filepath.FromSlash(candRel))
		for _, m := range markers {
			if st, err := os.Stat(filepath.Join(candAbs, m)); err == nil && !st.IsDir() {
				return candRel
			}
		}
	}
	return ""
}

func verifyMarkersForCommand(verifyCmd []string) []string {
	if len(verifyCmd) == 0 {
		return nil
	}
	bin := strings.ToLower(strings.TrimSuffix(filepath.Base(verifyCmd[0]), ".exe"))
	switch bin {
	case "go":
		return []string{"go.mod"}
	case "npm", "npx", "pnpm", "yarn", "vitest", "jest", "tsc", "node":
		return []string{"package.json"}
	case "cargo":
		return []string{"Cargo.toml"}
	case "pytest", "python", "python3", "uv":
		return []string{"pyproject.toml", "setup.py", "pytest.ini"}
	default:
		return []string{"go.mod", "package.json", "Cargo.toml", "pyproject.toml"}
	}
}

func unitRole(isCoding bool) WorkerRole {
	if isCoding {
		return RoleCoder
	}
	return RoleGeneral
}

// workerThatFits finds another live worker whose real context holds the prompt.
func (r *JobRunner) workerThatFits(ctx context.Context, req ChunkedJobRequest, current Worker, sys, usr string, tc TaskClass, excluded map[string]bool) (Worker, bool) {
	live := r.liveWorkers(ctx, req)
	if !isCodingKindClass(tc) {
		live = nonCheckerWorkers(live)
	}
	for _, w := range live {
		if w.ID == current.ID || excluded[w.ID] {
			continue
		}
		if promptFitsWorker(w, sys, usr, tc) && w.NCtx > current.NCtx {
			return w, true
		}
	}
	return Worker{}, false
}

// isCodingKindClass reports whether a task class is a coding kind.
func isCodingKindClass(tc TaskClass) bool {
	return NormalizeTaskClass(tc) == TaskCode
}
