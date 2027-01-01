package swarmdecomp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

func (r *JobRunner) recombineAndCheck(
	ctx context.Context,
	entry *jobEntry,
	req ChunkedJobRequest,
	pipe *Pipeline,
	plan *DecompositionPlan,
	wtMgr *WorktreeManager,
	resultsByUnit map[string]UnitResult,
	unitWorkers map[string]Worker,
) error {
	r.updateState(entry, func(st *JobState) {
		st.Status = JobStatusRecombining
		st.Phase = "recombining"
		st.Recombine.Status = "merging"
	})

	// Step 1: Run existing pre-recombine review gate.
	unitResults := orderedUnitResults(*plan, resultsByUnit)
	reviewPlan := *plan
	var missingParts []string
	r.mu.Lock()
	missingParts = append([]string(nil), entry.state.MissingParts...)
	r.mu.Unlock()
	if len(missingParts) > 0 && wtMgr == nil {
		// Partial non-coding result: review only the parts that finished.
		// The missing parts are named in a visible note on the result.
		var kept []WorkUnit
		for _, u := range plan.Units {
			if _, ok := resultsByUnit[u.ID]; ok {
				kept = append(kept, u)
			}
		}
		reviewPlan.Units = kept
	}
	reviewRep, revErr := RunPlanPreRecombineReview(reviewPlan, unitResults, ReviewGateOptions{
		RequireVerificationEvidence: len(req.VerifyCommand) > 0,
	})
	r.updateState(entry, func(st *JobState) {
		repCopy := reviewRep
		st.Recombine.PreRecombineReview = &repCopy
	})
	if revErr != nil {
		r.updateState(entry, func(st *JobState) {
			st.Recombine.Status = "failed"
			st.Recombine.Error = revErr.Error()
		})
		return fmt.Errorf("pre_recombine_review_blocked: %w", revErr)
	}

	// Step 2: For coding jobs, merge unit branches into a fresh worktree,
	// detect overlaps/conflicts, bounce conflicting unit back with reason,
	// and run combined tests through the sandboxed runner.
	var combinedDiff string
	if wtMgr != nil {
		diffText, err := r.mergeWorktreesAndVerify(ctx, entry, req, plan, wtMgr, resultsByUnit, unitWorkers)
		if err != nil {
			return err
		}
		combinedDiff = diffText
		unitResults = orderedUnitResults(*plan, resultsByUnit)
	}

	// Step 3: Run existing RecombineAndRecord (InspectOutputs + Refiner feedback).
	var totalRetries int
	for _, res := range unitResults {
		totalRetries += res.Retries
	}
	revRate := 0.0
	if len(unitResults) > 0 {
		revRate = float64(totalRetries) / float64(len(unitResults))
	}
	joinPlan := *plan
	if len(missingParts) > 0 && wtMgr == nil {
		// Join only the parts that finished; the missing ones are named in a note.
		var kept []WorkUnit
		for _, u := range plan.Units {
			if _, ok := resultsByUnit[u.ID]; ok {
				kept = append(kept, u)
			}
		}
		joinPlan.Units = kept
		unitResults = orderedUnitResults(joinPlan, resultsByUnit)
	}
	mergedText, detRep, _, recErr := pipe.RecombineAndRecord(joinPlan, unitResults, 0, revRate)
	if recErr != nil {
		r.updateState(entry, func(st *JobState) {
			st.Recombine.Status = "failed"
			st.Recombine.Error = recErr.Error()
		})
		return fmt.Errorf("recombine_and_record: %w", recErr)
	}
	kind := kindOf(req, plan)
	var reviewDropped []string
	var verifiedPartQuotes map[string]bool
	var allItems []InputItem
	if wtMgr == nil && kind == TaskReview {
		if items, lerr := loadJobInputItems(req); lerr == nil {
			allItems = items
		}
		verifiedPartQuotes, reviewDropped = verifyReviewPartsBeforeJoin(&joinPlan, resultsByUnit, allItems)
		unitResults = orderedUnitResults(joinPlan, resultsByUnit)
		if len(unitResults) == 1 {
			mergedText = unitResults[0].Content
		} else if stitched, serr := Recombine(joinPlan, func() map[string]string {
			m := make(map[string]string, len(unitResults))
			for _, ur := range unitResults {
				m[ur.UnitID] = ur.Content
			}
			return m
		}()); serr == nil {
			mergedText = stitched
		}
		for _, d := range reviewDropped {
			r.addNotice(entry, "review verification: "+d)
		}
	}
	var joinWorker *Worker
	deterministicSlice2 := wtMgr == nil && (kind == TaskTable && plan.TaskClass == "data_processing" || kind == TaskTranslation)
	if deterministicSlice2 && len(unitResults) > 0 {
		// Data and translation parts are stitched in Go, in plan order.
		if kind == TaskTranslation {
			mergedText = joinTranslationParts(joinPlan, resultsByUnit)
		} else {
			mergedText = joinDataParts(joinPlan, resultsByUnit)
		}
	} else if wtMgr == nil && isTextKind(kind) && len(unitResults) > 1 && r.requestedHandoffStyle(req) != HandoffCompact {
		joined, jw, why := r.semanticJoin(ctx, entry, req, plan, kind, unitResults, unitWorkers, missingParts)
		if joined != "" {
			mergedText = joined
			joinWorker = jw
		} else {
			r.addNotice(entry, "parts were joined by simple stitching because the joining model did not finish: "+why)
		}
	}
	if wtMgr == nil && kind == TaskReview && joinWorker != nil {
		fullSource := joinAllItems(allItems)
		if fullSource == "" {
			for _, u := range plan.Units {
				fullSource += "\n" + u.Payload
			}
		}
		cleaned, _, postDropped := verifyReviewFindings(mergedText, fullSource, verifiedPartQuotes)
		if len(postDropped) > 0 {
			mergedText = cleaned
			for _, d := range postDropped {
				msg := "join: " + d
				reviewDropped = append(reviewDropped, msg)
				r.addNotice(entry, "review verification: "+msg)
			}
		}
	}
	if deterministicSlice2 {
		var items []InputItem
		if loaded, lerr := loadJobInputItems(req); lerr == nil {
			items = loaded
		}
		var note string
		var ok bool
		if kind == TaskTranslation {
			note, ok = translationParityCheck(items, mergedText)
		} else {
			note, ok = dataRowAccounting(items, resultsByUnit, mergedText)
		}
		if !ok {
			r.addNotice(entry, note)
		}
		mergedText = strings.TrimSpace(mergedText) + "\n\n" + note
	}
	plain := plainEnglishCombined(plan, resultsByUnit, mergedText)
	if len(reviewDropped) > 0 {
		note := reviewVerificationNote(reviewDropped)
		plain = strings.TrimSpace(plain) + "\n\n" + note
		mergedText = strings.TrimSpace(mergedText) + "\n\n" + note
	}
	if len(missingParts) > 0 {
		plain = missingBanner(missingParts) + plain
		mergedText = missingBanner(missingParts) + mergedText
	}
	if wtMgr == nil {
		path, n, sum, serr := r.saveJobArtifact(req.JobID, plain, resultsByUnit)
		if serr != nil {
			r.addNotice(entry, "full result could not be saved on disk: "+serr.Error())
		}
		r.updateState(entry, func(st *JobState) {
			st.ArtifactPath = path
			st.ArtifactBytes = n
			st.ArtifactSHA256 = sum
		})
	}
	r.updateState(entry, func(st *JobState) {
		detCopy := detRep
		st.Recombine.Detection = &detCopy
		if wtMgr == nil {
			// Non-code results are kept in full; the full copy is also on disk.
			st.Recombine.MergedText = mergedText
			st.UserView = plain
		} else {
			st.Recombine.MergedText = truncateString(mergedText, 16384)
			st.UserView = truncateString(plain, 16384)
		}
		st.Recombine.Status = "completed"
	})

	// Step 4: Cross-family independent checker review with full evidence
	// (combined diff/result, original input source files, and sandboxed verification output).
	artifactForChecker := combinedDiff
	if strings.TrimSpace(artifactForChecker) == "" {
		artifactForChecker = mergedText
	}
	fullEvidence := r.buildCheckerEvidence(req, entry, artifactForChecker)
	return r.runCrossFamilyChecker(ctx, entry, req, unitWorkers, joinWorker, fullEvidence, combinedDiff, artifactForChecker, kind)
}

func (r *JobRunner) buildCheckerEvidence(req ChunkedJobRequest, entry *jobEntry, artifact string) string {
	var b strings.Builder
	r.mu.Lock()
	cv := entry.state.Recombine.CombinedVerification
	r.mu.Unlock()
	if cv != nil {
		fmt.Fprintf(&b, "=== Combined Sandboxed Verification Evidence ===\nCommand: %s\nExitCode: %d\nOutput:\n%s\n\n",
			cv.Command, cv.ExitCode, truncateString(cv.OutputSummary, 8192))
	}
	if items, err := loadJobInputItems(req); err == nil && len(items) > 0 {
		b.WriteString("=== Original Input Source Files ===\n")
		for _, it := range items {
			fmt.Fprintf(&b, "--- %s ---\n%s\n\n", it.Path, it.Content)
		}
	}
	b.WriteString("=== Combined Diff / Result ===\n")
	b.WriteString(artifact)
	return b.String()
}

func (r *JobRunner) mergeWorktreesAndVerify(
	ctx context.Context,
	entry *jobEntry,
	req ChunkedJobRequest,
	plan *DecompositionPlan,
	wtMgr *WorktreeManager,
	resultsByUnit map[string]UnitResult,
	unitWorkers map[string]Worker,
) (string, error) {
	baseSHA, _ := runGitInDir(ctx, req.RepoDir, "rev-parse", req.BaseRef)
	baseSHA = strings.TrimSpace(baseSHA)
	if baseSHA == "" {
		baseSHA = req.BaseRef
	}
	mergeSpec, err := BuildWorktreeSpec(wtMgr.worktreeRoot, req.JobID, "recombine", baseSHA)
	if err != nil {
		return "", fmt.Errorf("build merge worktree spec: %w", err)
	}
	if stringsTrimNonEmpty(req.BranchPrefix) {
		prefix := SanitizeBranchSegment(req.BranchPrefix)
		mergeSpec.BranchName = fmt.Sprintf("%s/%s/recombine", prefix, SanitizeBranchSegment(req.JobID))
	}
	if err := prepareUnitWorktree(ctx, wtMgr, mergeSpec); err != nil {
		return "", fmt.Errorf("create merge worktree: %w", err)
	}

	r.updateState(entry, func(st *JobState) {
		st.Recombine.MergedBranch = mergeSpec.BranchName
		st.Recombine.MergedWorktree = mergeSpec.WorktreePath
	})

	// Detect overlapping file edits across unit branches before merging.
	fileOwners := make(map[string][]string)
	for _, u := range plan.Units {
		if u.Worktree == nil {
			continue
		}
		out, err := runGitInDir(ctx, req.RepoDir, "diff", "--name-only", req.BaseRef+".."+u.Worktree.BranchName)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			p := normalizeRelPath(line)
			if p != "" {
				fileOwners[p] = append(fileOwners[p], u.ID)
			}
		}
	}
	var overlaps []string
	for p, owners := range fileOwners {
		if len(owners) > 1 {
			overlaps = append(overlaps, p)
		}
	}
	sort.Strings(overlaps)
	if len(overlaps) > 0 {
		r.updateState(entry, func(st *JobState) {
			st.Recombine.OverlappingFiles = overlaps
		})
	}

	// Merge each unit branch in plan order; bounce back on conflict.
	for uIdx, u := range plan.Units {
		if u.Worktree == nil {
			continue
		}
		merged := false
		for cTry := 0; cTry <= req.MaxConflictRetry; cTry++ {
			_, mErr := runGitInDir(ctx, mergeSpec.WorktreePath,
				"-c", "user.name=Swarm Runner",
				"-c", "user.email=swarm-runner",
				"merge", "--no-ff", "--no-edit", u.Worktree.BranchName)
			if mErr == nil {
				merged = true
				break
			}

			// Capture conflicting files before aborting the merge.
			conflictOut, _ := runGitInDir(ctx, mergeSpec.WorktreePath, "diff", "--name-only", "--diff-filter=U")
			conflictFiles := strings.TrimSpace(conflictOut)
			_, _ = runGitInDir(ctx, mergeSpec.WorktreePath, "merge", "--abort")

			event := fmt.Sprintf("unit %s conflicted on [%s] (retry %d/%d): %v", u.ID, conflictFiles, cTry, req.MaxConflictRetry, mErr)
			r.updateState(entry, func(st *JobState) {
				st.Recombine.ConflictEvents = append(st.Recombine.ConflictEvents, event)
				st.Recombine.Status = "conflict"
			})

			if cTry == req.MaxConflictRetry {
				return "", fmt.Errorf("merge_conflict_unresolved: %s", event)
			}

			// Send the conflicting unit back to its worker with the current merged
			// content and conflict reason, basing its worktree on the current merge HEAD.
			mergeHead, headErr := runGitInDir(ctx, mergeSpec.WorktreePath, "rev-parse", "HEAD")
			if headErr == nil && stringsTrimNonEmpty(mergeHead) {
				plan.Units[uIdx].Worktree.BaseRef = strings.TrimSpace(mergeHead)
			}
			currentMergedSnippet := readConflictFilesSnippet(mergeSpec.WorktreePath, strings.Fields(conflictFiles))
			conflictFeedback := fmt.Sprintf(
				"Your previous changes conflicted during recombination on files: %s.\n"+
					"Other unit changes are already merged. Re-apply your unit changes cleanly on top of the current merged file(s):\n%s",
				conflictFiles, currentMergedSnippet)

			r.resetUnitAccepted(entry, u.ID)
			newRes, newWorker, retryErr := r.executeOneUnit(ctx, entry, req, plan, uIdx, wtMgr, conflictFeedback)
			if retryErr != nil {
				return "", fmt.Errorf("conflict_bounceback_failed for unit %s: %w", u.ID, retryErr)
			}
			resultsByUnit[u.ID] = newRes
			unitWorkers[u.ID] = newWorker
		}
		if !merged {
			return "", fmt.Errorf("unit %s could not be merged", u.ID)
		}
	}

	// Run combined verification tests on the merged worktree via sandboxed runner.
	if len(req.VerifyCommand) > 0 {
		r.updateState(entry, func(st *JobState) {
			st.Recombine.Status = "verifying"
		})
		ev, err := r.runSandboxedVerify(ctx, mergeSpec.WorktreePath, req)
		r.updateState(entry, func(st *JobState) {
			evCopy := ev
			st.Recombine.CombinedVerification = &evCopy
		})
		if err != nil || ev.ExitCode != 0 {
			msg := fmt.Sprintf("combined_verification_failed (exit=%d): %s", ev.ExitCode, truncateString(ev.OutputSummary, 800))
			if err != nil {
				msg = fmt.Sprintf("combined_verification_error: %v", err)
			}
			r.updateState(entry, func(st *JobState) {
				st.Recombine.Status = "failed"
				st.Recombine.Error = msg
			})
			return "", errors.New(msg)
		}
	}

	diffText, _ := runGitInDir(ctx, mergeSpec.WorktreePath, "diff", baseSHA+"..HEAD")
	return diffText, nil
}

func readConflictFilesSnippet(worktreePath string, paths []string) string {
	var b strings.Builder
	for _, p := range paths {
		clean := normalizeRelPath(p)
		if clean == "" {
			continue
		}
		full := filepath.Join(worktreePath, filepath.FromSlash(clean))
		if err := ensureSubpath(worktreePath, full); err != nil {
			continue
		}
		raw, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		fmt.Fprintf(&b, "--- %s ---\n%s\n", clean, truncateString(string(raw), 4000))
	}
	return b.String()
}

func (r *JobRunner) runCrossFamilyChecker(
	ctx context.Context,
	entry *jobEntry,
	req ChunkedJobRequest,
	unitWorkers map[string]Worker,
	joinWorker *Worker,
	combinedArtifact string,
	combinedDiff string,
	resultOnly string,
	kind TaskClass,
) error {
	r.updateState(entry, func(st *JobState) {
		st.Status = JobStatusChecking
		st.Phase = "checking"
	})

	// Collect reported model families from workers that produced units.
	// Never hardcode model names or guess families: if unknown, report honestly.
	workerFamilySet := make(map[string]bool)
	var workerFamilies []string
	unknownFamily := false
	for _, w := range unitWorkers {
		fam := strings.ToLower(strings.TrimSpace(w.ModelFamily))
		if fam == "" {
			unknownFamily = true
			continue
		}
		if !workerFamilySet[fam] {
			workerFamilySet[fam] = true
			workerFamilies = append(workerFamilies, fam)
		}
	}
	sort.Strings(workerFamilies)

	if unknownFamily {
		reason := "worker_model_family_unknown: cannot verify independent cross-family check"
		r.updateState(entry, func(st *JobState) {
			st.Checker = CheckerReview{
				Status:         "skipped",
				WorkerFamilies: workerFamilies,
				Reason:         reason,
				ReviewedAt:     r.cfg.Clock(),
			}
		})
		if req.RequireChecker {
			return errors.New(reason)
		}
		return nil
	}

	// Re-read live workers and rank ALL eligible workers from strictly different reported model families.
	// The model or machine that performed the join must never check its own join.
	live := r.liveWorkers(ctx, req)
	var candidates []Worker
	for i := range live {
		w := live[i]
		fam := strings.ToLower(strings.TrimSpace(w.ModelFamily))
		if fam == "" || workerFamilySet[fam] {
			continue
		}
		if joinWorker != nil && sameWorkerOrMachineOrModel(w, *joinWorker) {
			continue
		}
		candidates = append(candidates, w)
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if (candidates[i].Role == RoleChecker) != (candidates[j].Role == RoleChecker) {
			return candidates[i].Role == RoleChecker
		}
		return candidates[i].CapabilityScore > candidates[j].CapabilityScore
	})

	if len(candidates) == 0 {
		reason := "no_second_model_family_available: cannot run independent cross-family check"
		if joinWorker != nil {
			reason = fmt.Sprintf("no_independent_checker_available: the joining model (%s on %s) cannot check its own join, and no separate model/machine from another family is available", joinWorker.ID, joinWorker.HostID)
		}
		note := "NOTE: No independent cross-family check was run (" + reason + ")."
		r.addNotice(entry, note)
		r.updateState(entry, func(st *JobState) {
			st.Checker = CheckerReview{
				Status:         "skipped",
				WorkerFamilies: workerFamilies,
				Reason:         reason,
				ReviewedAt:     r.cfg.Clock(),
			}
			if strings.TrimSpace(st.UserView) != "" && !strings.Contains(st.UserView, note) {
				st.UserView = note + "\n\n" + st.UserView
			}
			if strings.TrimSpace(st.Recombine.MergedText) != "" && !strings.Contains(st.Recombine.MergedText, note) {
				st.Recombine.MergedText = note + "\n\n" + st.Recombine.MergedText
			}
			if st.ArtifactPath != "" && strings.TrimSpace(st.UserView) != "" {
				_ = os.WriteFile(st.ArtifactPath, []byte(st.UserView), 0o600)
				st.ArtifactBytes = len(st.UserView)
			}
		})
		if req.RequireChecker {
			return errors.New(reason)
		}
		return nil
	}

	verdictSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"verdict": map[string]any{"type": "string", "enum": []string{"approved", "rejected"}},
			"reason":  map[string]any{"type": "string"},
		},
		"required":             []string{"verdict", "reason"},
		"additionalProperties": false,
	}
	verdictOnlySchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"verdict": map[string]any{"type": "string", "enum": []string{"approved", "rejected"}},
		},
		"required":             []string{"verdict"},
		"additionalProperties": false,
	}

	var missingParts []string
	r.mu.Lock()
	missingParts = append([]string(nil), entry.state.MissingParts...)
	r.mu.Unlock()
	partial := len(missingParts) > 0 && kind != TaskCode && strings.TrimSpace(combinedDiff) == ""
	partialRule := ""
	if partial {
		partialRule = "This is a PARTIAL RESULT: some parts failed and are named in the PARTIAL RESULT note at the top. " +
			"Judge only the finished parts and whether the note clearly names the missing parts. " +
			"Do not reject the result because a part named as missing is absent or not covered. " +
			"Reject only if the finished parts themselves are wrong or incomplete, or the missing-part note is missing or misleading. "
	}
	sysPrompt := "You are an independent adversarial reviewer from a different model family. " +
		kindCheckerRubric(kind) + " " + partialRule +
		"Keep reasoning minimal. Respond ONLY with a JSON object with \"verdict\" first (\"approved\" or \"rejected\") followed by a concise \"reason\": " +
		"{\"verdict\": \"approved\", \"reason\": \"...\"}."
	verdictOnlySysPrompt := "You are an independent reviewer. Output ONLY a JSON object with your verdict and nothing else: {\"verdict\": \"approved\"} or {\"verdict\": \"rejected\"}."
	usrPrompt := fmt.Sprintf("Objective: %s\nPassCondition: %s\n\nCombinedResultOrDiff:\n%s\n",
		req.Objective, req.PassCondition, combinedArtifact)
	compactJob := r.requestedHandoffStyle(req) == HandoffCompact
	// A checker on the fallback list reads the plain-English rendering.
	// Otherwise the checker reads the replies as the workers wrote them.
	// Only the workers' combined result is rendered in plain English. The
	// original sources and verification evidence around it stay exact.
	plainArtifact := combinedArtifact
	if strings.TrimSpace(combinedDiff) == "" && compactJob && resultOnly != "" {
		if plainResult := plainEnglishText(resultOnly); plainResult != resultOnly {
			if i := strings.LastIndex(combinedArtifact, resultOnly); i >= 0 {
				plainArtifact = combinedArtifact[:i] + plainResult + combinedArtifact[i+len(resultOnly):]
			}
		}
	}

	var lastIncompleteReason string
	var lastChecker Worker
	var totalPrompt, totalCompletion int
	var lastDurationMS int64

	for candIdx, checker := range candidates {
		lastChecker = checker
		releaseSlot, err := r.acquireWorkerSlot(ctx, checker)
		if err != nil {
			lastIncompleteReason = fmt.Sprintf("check didn't finish on %s (%v)", checker.ID, err)
			continue
		}

		runAttempt := func(attempt int, sysP string, maxTok int, schema map[string]any) (UnitDispatchResult, error) {
			dispID := fmt.Sprintf("%s-checker-%d-%d-%d", req.JobID, candIdx, attempt, r.cfg.Clock().UnixNano())
			prompt := usrPrompt
			if wtText := combinedArtifact; wtText != "" && checker.NCtx > 0 {
				budget := checker.NCtx - checker.OutputReservation - EstimateTokens(sysP, kind) - EstimateTokens(req.Objective+req.PassCondition, kind) - 128
				if shown, notice := limitTextForModel(wtText, budget, kind, "the result given to the checker"); notice != "" {
					r.addNotice(entry, "checker: "+notice)
					prompt = fmt.Sprintf("Objective: %s\nPassCondition: %s\n\nCombinedResultOrDiff:\n%s\n", req.Objective, req.PassCondition, shown)
				}
			}
			if compactJob && plainArtifact != combinedArtifact {
				if st, _ := r.handoffStyleFor(entry, req, checker); st == HandoffNormal {
					prompt = fmt.Sprintf("Objective: %s\nPassCondition: %s\n\nCombinedResultOrDiff:\n%s\n",
						req.Objective, req.PassCondition, plainArtifact)
				}
			}
			return r.cfg.Dispatcher.Submit(ctx, UnitDispatchRequest{
				DispatchID:         dispID,
				JobID:              req.JobID,
				UnitID:             "checker",
				Attempt:            attempt,
				Role:               RoleChecker,
				Worker:             checker,
				SystemPrompt:       sysP,
				Prompt:             prompt,
				ExcludeModelFamily: strings.Join(workerFamilies, ","),
				PassCondition:      req.PassCondition,
				DisableThinking:    true,
				ResponseSchema:     schema,
				Limits: DispatchLimits{
					MaxTokens:      maxTok,
					MaxWallSeconds: checkerMaxWallSeconds(req.UnitTimeoutSec),
				},
			})
		}

		res, dispErr := runAttempt(1, sysPrompt, 2048, verdictSchema)
		if dispErr == nil {
			totalPrompt += res.PromptTokens
			totalCompletion += res.CompletionTokens
			lastDurationMS = res.DurationMS
		}
		verdict := ""
		summary := ""
		if dispErr == nil {
			verdict, summary = parseCheckerVerdict(stripReasoningText(res.Content))
			if verdict == "approved" && strings.EqualFold(strings.TrimSpace(res.FinishReason), "length") {
				verdict = ""
				summary = "check didn't finish: the checker was cut off before it finished"
			}
		}

		// If the checker ran out of room or omitted a verdict (including empty-output transport errors), retry once with a short verdict-only follow-up.
		emptyOutErr := dispErr != nil && (strings.Contains(strings.ToLower(dispErr.Error()), "empty") || strings.Contains(strings.ToLower(dispErr.Error()), "length"))
		if (dispErr == nil && verdict == "") || emptyOutErr {
			dispErr = nil
			retryRes, retryErr := runAttempt(2, verdictOnlySysPrompt, 512, verdictOnlySchema)
			if retryErr == nil {
				res = retryRes
				totalPrompt += retryRes.PromptTokens
				totalCompletion += retryRes.CompletionTokens
				lastDurationMS += retryRes.DurationMS
				verdict, summary = parseCheckerVerdict(stripReasoningText(retryRes.Content))
				if verdict == "approved" && strings.EqualFold(strings.TrimSpace(retryRes.FinishReason), "length") {
					verdict = ""
					summary = "check didn't finish: the checker was cut off before it finished"
				}
			} else {
				dispErr = retryErr
			}
		}
		releaseSlot()

		if dispErr != nil {
			lastIncompleteReason = fmt.Sprintf("check didn't finish on %s (%s): %v", checker.ID, checker.ModelFamily, dispErr)
			continue
		}
		summary = stripReasoningText(summary)
		if verdict == "" {
			lastIncompleteReason = fmt.Sprintf("check didn't finish on %s (%s): %s", checker.ID, checker.ModelFamily, summary)
			if compactJob {
				r.recordHandoff(entry, HandoffRecord{Stage: "checker", UnitID: "checker", Model: checker.ID, Style: "verdict-json", Raw: res.Content, Plain: res.Content})
			}
			continue
		}
		if compactJob {
			// The checker's verdict format is unchanged. Keep its raw reply.
			r.recordHandoff(entry, HandoffRecord{Stage: "checker", UnitID: "checker", Model: checker.ID, Style: "verdict-json", Raw: res.Content, Plain: summary, ReportedFailure: verdict == "rejected"})
		}

		machineID := checker.HostID
		if res.MachineLabel != "" {
			machineID = res.MachineLabel
		} else if res.MachineID != "" {
			machineID = res.MachineID
		}
		modelID := checker.Model
		if res.Model != "" {
			modelID = res.Model
		} else if modelID == "" {
			modelID = checker.ID
		}
		r.updateState(entry, func(st *JobState) {
			st.TotalPromptTokens += totalPrompt
			st.TotalCompletionTokens += totalCompletion
			st.Checker = CheckerReview{
				Status:           verdict,
				MachineID:        machineID,
				ModelID:          modelID,
				ModelFamily:      checker.ModelFamily,
				WorkerFamilies:   workerFamilies,
				Summary:          summary,
				PromptTokens:     totalPrompt,
				CompletionTokens: totalCompletion,
				DurationMS:       lastDurationMS,
				ReviewedAt:       r.cfg.Clock(),
			}
		})
		if verdict == "rejected" {
			if partial && rejectionOnlyAboutKnownMissing(summary, missingParts) {
				r.addNotice(entry, "checker rejected the partial result only because of the parts already named as missing; the finished parts were kept as a partial result")
				return nil
			}
			return fmt.Errorf("checker_rejected: %s", summary)
		}
		return nil
	}

	// Missing verdict = "incomplete" ("check didn't finish"), never "rejected" and never "approved".
	if lastIncompleteReason == "" {
		lastIncompleteReason = "check didn't finish: no verdict returned"
	}
	r.updateState(entry, func(st *JobState) {
		st.TotalPromptTokens += totalPrompt
		st.TotalCompletionTokens += totalCompletion
		st.Checker = CheckerReview{
			Status:           "incomplete",
			MachineID:        lastChecker.HostID,
			ModelID:          lastChecker.ID,
			ModelFamily:      lastChecker.ModelFamily,
			WorkerFamilies:   workerFamilies,
			Reason:           lastIncompleteReason,
			PromptTokens:     totalPrompt,
			CompletionTokens: totalCompletion,
			DurationMS:       lastDurationMS,
			ReviewedAt:       r.cfg.Clock(),
		}
	})
	return fmt.Errorf("checker_incomplete: %s", lastIncompleteReason)
}

// parseCheckerVerdict returns ("approved", summary), ("rejected", summary), or ("", detail)
// when no explicit verdict was returned (missing verdict = incomplete, never rejected).
func parseCheckerVerdict(raw string) (string, string) {
	text := stripReasoningText(raw)
	if text == "" {
		return "", "check didn't finish: empty response"
	}
	cleaned := text
	if strings.HasPrefix(cleaned, "```") {
		if nl := strings.IndexByte(cleaned, '\n'); nl >= 0 {
			cleaned = cleaned[nl+1:]
		}
		cleaned = strings.TrimSuffix(strings.TrimSpace(cleaned), "```")
		cleaned = strings.TrimSpace(cleaned)
	}
	tryJSON := func(s string) (string, string, bool) {
		var obj struct {
			Verdict string `json:"verdict"`
			Reason  string `json:"reason"`
		}
		if err := json.Unmarshal([]byte(s), &obj); err != nil {
			return "", "", false
		}
		v := strings.ToLower(strings.TrimSpace(obj.Verdict))
		if v == "approved" || v == "rejected" {
			sum := strings.TrimSpace(obj.Reason)
			if sum == "" {
				sum = v
			}
			return v, truncateString(sum, 2000), true
		}
		return "", "", false
	}
	if v, sum, ok := tryJSON(cleaned); ok {
		return v, sum
	}
	if start := strings.IndexByte(cleaned, '{'); start >= 0 {
		if end := strings.LastIndexByte(cleaned, '}'); end > start {
			if v, sum, ok := tryJSON(cleaned[start : end+1]); ok {
				return v, sum
			}
		}
	}
	upper := strings.ToUpper(text)
	if strings.Contains(upper, "VERDICT: APPROVED") {
		return "approved", truncateString(text, 2000)
	}
	if strings.Contains(upper, "VERDICT: REJECTED") {
		return "rejected", truncateString(text, 2000)
	}
	return "", "check didn't finish: missing verdict in response: " + truncateString(text, 500)
}

func orderedUnitResults(plan DecompositionPlan, byID map[string]UnitResult) []UnitResult {
	out := make([]UnitResult, 0, len(plan.Units))
	for _, u := range plan.Units {
		if res, ok := byID[u.ID]; ok {
			out = append(out, res)
		}
	}
	return out
}

// checkerMaxWallSeconds returns the wall limit for one independent-check request.
// SKEIN_CHECKER_MAX_WALL_SEC (whole seconds, > 0) overrides it; this exists so a
// test copy can honestly make a check run out of time. Unset keeps the job's own limit.
func checkerMaxWallSeconds(unitTimeoutSec int) int {
	if raw := strings.TrimSpace(os.Getenv("SKEIN_CHECKER_MAX_WALL_SEC")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return n
		}
	}
	return unitTimeoutSec
}
