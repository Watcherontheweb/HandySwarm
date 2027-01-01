package swarmdecomp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Slice 1 of "the chunker works for all kinds of jobs": writing, review,
// planning and general jobs, alongside the existing coding path.
//
// Nothing here names a model or a machine. Every decision uses the job kind,
// the plan, and each worker's own reported context size.

const (
	// TaskWriting covers reports, articles, guides and documentation.
	// "prose" stays valid and is treated as writing.
	TaskWriting TaskClass = "writing"
	// TaskReview covers reviews of code, documents, policies or plans.
	TaskReview TaskClass = "review"
	// TaskPlanning covers plans, option comparisons and brainstorming.
	TaskPlanning TaskClass = "planning"
	// TaskGeneral is the fallback for jobs that match no named kind.
	TaskGeneral TaskClass = "general"
)

// JobStatusCompletedPartial means a non-coding job finished with some
// independent parts missing. The missing parts are listed in MissingParts
// and named in a visible note at the top of the result.
const JobStatusCompletedPartial JobStatus = "completed_partial"

// NormalizeTaskClass maps aliases to the kind used for prompts, joins and
// checks. Unknown, non-empty kinds become "general" so they still get a
// sensible split instead of being treated as prose by accident.
func NormalizeTaskClass(tc TaskClass) TaskClass {
	switch strings.ToLower(strings.TrimSpace(string(tc))) {
	case "":
		return ""
	case "code", "coding", "dependent_code":
		return TaskCode
	case "prose", "writing", "write":
		return TaskWriting
	case "review", "review_analysis", "analysis":
		return TaskReview
	case "planning", "plan", "planning_brainstorming", "brainstorming":
		return TaskPlanning
	case "general":
		return TaskGeneral
	case "research":
		return TaskResearch
	case "table", "data_processing":
		return TaskTable
	case "mixed":
		return TaskMixed
	default:
		if k := normalizeSlice2Kind(tc); k != "" {
			return k
		}
		return TaskGeneral
	}
}

// DetectTaskClassFromObjective reads conservative cues in the user's own
// objective. It returns "" when no cue is clear.
func DetectTaskClassFromObjective(objective string) TaskClass {
	o := " " + strings.ToLower(strings.TrimSpace(objective)) + " "
	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(o, w) {
				return true
			}
		}
		return false
	}
	switch {
	case has(" review ", "review the", "review this", "review these", "critique", "find problems", "find issues", "spot mistakes", "check for errors", "proofread", "feedback on", " audit "):
		return TaskReview
	case has(" plan ", "plan a ", "plan an ", "plan for", "plan to", "roadmap", "brainstorm", "compare options", "options for", "schedule for", "weigh tradeoffs", "action plan", "strategy for", "itinerary"):
		return TaskPlanning
	case has(" write ", "draft ", "compose ", "article", "blog post", "essay", "guide ", "story ", "handbook", "letter ", "memo "):
		return TaskWriting
	}
	if k := detectSlice2KindFromObjective(objective); k != "" {
		return k
	}
	switch {
	case has(" research ", "investigate ", "gather sources", "find sources", "literature review", "fact-check", "fact check"):
		return TaskResearch
	}
	return ""
}

// kindOf returns the normalized kind for a job, preferring the plan's class.
func kindOf(req ChunkedJobRequest, plan *DecompositionPlan) TaskClass {
	if plan != nil && plan.TaskClass != "" {
		return NormalizeTaskClass(plan.TaskClass)
	}
	return NormalizeTaskClass(req.TaskClass)
}

// isTextKind reports whether a kind uses the text (non-git) path rules of
// slice 1. Coding keeps its strict behavior.
func isTextKind(k TaskClass) bool {
	return k != TaskCode
}

// allowsPartial reports whether independent failed parts may be left out of
// the joined result with a visible note. Code stays strict.
func allowsPartial(k TaskClass, coding bool) bool {
	if coding || k == TaskCode {
		return false
	}
	switch k {
	case TaskReview, TaskPlanning, TaskGeneral, TaskWriting:
		return true
	}
	return false
}

func kindUnitInstruction(k TaskClass) string {
	if s := slice2UnitInstruction(k); s != "" {
		return s
	}
	switch k {
	case TaskWriting:
		return "You are a focused writer producing one part of a larger piece of writing. " +
			"Write only the part described by your unit title, in the style the shared contract asks for. " +
			"Return the finished text of your part only, with no notes to the reader about the process."
	case TaskReview:
		return "You are a careful reviewer examining one part of the material. " +
			"Every finding MUST include an exact, verbatim quote copied character-for-character from the source text in double quotes (\"...\"), without changing spacing, spelling, or punctuation. " +
			"Format each finding as a numbered item with severity (Critical, Major, or Minor), a Quote: \"...\" line copied verbatim from the source, why it matters, and a suggested Fix. " +
			"Do not invent typos or problems that are not literally present in the source text. Findings without an exact quote from the source will be dropped. If you find none, say so plainly."
	case TaskPlanning:
		return "You are a planner working on one part of a larger plan. " +
			"Give concrete options or steps, with pros, cons, risks and effort where they apply, and respect every constraint in the objective. " +
			"Return only your part."
	case TaskGeneral:
		return "You are a focused worker doing one part of a larger job. " +
			"Complete exactly the part described by your unit title and return only that part's result, in clear English."
	default:
		return "You are a focused worker executing one unit of a decomposed job. Follow the objective, shared contract, and pass condition strictly."
	}
}

func kindJoinInstruction(k TaskClass) string {
	if s := slice2JoinInstruction(k); s != "" {
		return s
	}
	switch k {
	case TaskWriting:
		return "You are the editor joining separately written parts into one finished piece. " +
			"Keep the planned order, keep every part's content, smooth the transitions, remove repeated introductions and conclusions, " +
			"and use one consistent voice. Do not add facts that are not in the parts or the sources."
	case TaskReview:
		return "You are combining separate reviews into one review. " +
			"Use ONLY the verified findings present in the parts below. Do NOT add any new finding that no part made, and do NOT alter or invent any quote. " +
			"Merge duplicate findings, keep each finding's exact verbatim quote in double quotes unchanged, order findings by severity (Critical, Major, Minor), " +
			"and state plainly where reviewers disagree instead of hiding it."
	case TaskPlanning:
		return "You are combining separate planning notes into one plan. " +
			"Group duplicate ideas, compare the options with their tradeoffs, give one clear recommendation and concrete next steps, " +
			"and respect every constraint in the objective. Do not drop options without saying why."
	default:
		return "You are combining the parts of one job into a single coherent answer. " +
			"Keep every part's content, put them in a sensible order, remove exact repetition, and do not add facts that are not in the parts or the sources."
	}
}

func kindCheckerRubric(k TaskClass) string {
	if s := slice2CheckerRubric(k); s != "" {
		return s
	}
	switch k {
	case TaskWriting:
		return "This is a writing job. Check that the result covers everything the objective and pass condition ask for, " +
			"reads as one consistent piece, has no contradictions, and does not drop a required section."
	case TaskReview:
		return "This is a review job. Judge each finding only on whether it is grounded in the source text and factually correct. " +
			"Do not reject the review because of tone, wording, or the severity label a finding uses (Critical, Major, Minor), " +
			"and do not reject a finding just because it points out a detail the source leaves out, when that detail really is missing. " +
			"Reject only when a finding is invented, misquotes the source, or is factually wrong, or when a serious problem in the sources was missed. " +
			"Do not include any reasoning or thinking text in your answer."
	case TaskPlanning:
		return "This is a planning job. Check that the plan respects every constraint in the objective, covers the requested scope, " +
			"weighs tradeoffs realistically, and gives consistent next steps."
	case TaskGeneral:
		return "Check that the result satisfies the objective and pass condition, is one coherent answer, and is not missing any part."
	default:
		return "Check whether the combined result satisfies the objective and pass condition with no bugs or regressions."
	}
}

// dependencyBlock renders the actual results of the units this unit depends
// on. Results are always passed in full English; compact replies are rendered
// back to plain English first. Missing dependencies are named, never hidden.
func dependencyBlock(unit WorkUnit, results map[string]UnitResult, missing map[string]string) string {
	if len(unit.DependsOn) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\nResultsFromEarlierParts (use these; they are the actual results of the parts this part depends on):\n")
	for _, dep := range unit.DependsOn {
		if res, ok := results[dep]; ok {
			fmt.Fprintf(&b, "--- Result of %s ---\n%s\n", dep, PlainEnglishHandoff(res.Content))
			continue
		}
		reason := missing[dep]
		if reason == "" {
			reason = "no result"
		}
		fmt.Fprintf(&b, "--- Result of %s: MISSING (%s) ---\n", dep, reason)
	}
	return b.String()
}

// cloudAllowed says whether cloud models may take part in this job.
// Cloud models are off unless the job opts in, and never allowed when the job
// is marked private local-only.
func cloudAllowed(req ChunkedJobRequest) bool {
	return req.AllowCloud && !req.LocalOnly
}

func filterCloudWorkers(ws []Worker, req ChunkedJobRequest) []Worker {
	if cloudAllowed(req) {
		return ws
	}
	out := make([]Worker, 0, len(ws))
	for _, w := range ws {
		if w.IsCloud {
			continue
		}
		out = append(out, w)
	}
	return out
}

// smallestWorkerBudget returns the smallest positive payload budget among the
// awake workers, so pieces fit even the smallest model that may receive one.
func smallestWorkerBudget(ws []Worker, tc TaskClass, overhead BudgetOverhead) int {
	best := 0
	for _, w := range ws {
		if !w.Awake || w.HardwareOffline || w.NCtx <= 0 {
			continue
		}
		b := TargetPayloadBudget(w, overhead, DefaultWholeJobUtilization)
		if b > 0 && (best == 0 || b < best) {
			best = b
		}
	}
	_ = tc
	return best
}

// fitTextUnitsToSmallestWorker splits non-coding units that are too big for
// the smallest awake worker into smaller pieces at paragraph or heading
// boundaries. Pieces of one unit run in parallel and keep the unit's own
// dependencies; units that depended on it wait for every piece.
func fitTextUnitsToSmallestWorker(plan *DecompositionPlan, ws []Worker) []string {
	if plan == nil || len(plan.Units) == 0 || NormalizeTaskClass(plan.TaskClass) == TaskCode {
		return nil
	}
	contractTokens := 0
	for _, u := range plan.Units {
		if u.ContractTokens > contractTokens {
			contractTokens = u.ContractTokens
		}
	}
	budget := smallestWorkerBudget(ws, plan.TaskClass, BudgetOverhead{ContractTokens: contractTokens})
	if budget <= 0 {
		return nil
	}
	splitInto := map[string][]string{}
	var out []WorkUnit
	var notes []string
	for _, u := range plan.Units {
		if u.Worktree != nil || EstimateTokens(u.Payload, plan.TaskClass) <= budget {
			out = append(out, u)
			continue
		}
		pieces := splitItemByType("", u.Payload, TaskProse, budget, 0, "")
		if len(pieces) <= 1 {
			out = append(out, u)
			continue
		}
		var ids []string
		for i, p := range pieces {
			nu := u
			nu.ID = fmt.Sprintf("%s-p%d", u.ID, i+1)
			nu.Title = fmt.Sprintf("%s (piece %d/%d)", u.Title, i+1, len(pieces))
			nu.Payload = p
			nu.PayloadTokens = EstimateTokens(p, plan.TaskClass)
			nu.DependsOn = append([]string(nil), u.DependsOn...)
			nu.Worktree = nil
			// The original target may be a larger model; let placement pick a
			// worker that fits at run time.
			nu.TargetWorkerID = ""
			out = append(out, nu)
			ids = append(ids, nu.ID)
		}
		splitInto[u.ID] = ids
		notes = append(notes, fmt.Sprintf("part %s was split into %d smaller pieces so it fits the smallest model's context", u.ID, len(pieces)))
	}
	if len(splitInto) == 0 {
		return nil
	}
	for i := range out {
		var deps []string
		for _, d := range out[i].DependsOn {
			if ids, ok := splitInto[d]; ok {
				deps = append(deps, ids...)
			} else {
				deps = append(deps, d)
			}
		}
		out[i].DependsOn = deps
	}
	plan.Units = out
	return notes
}

// fitForWorker checks that a prompt plus the reserved output fits the
// worker's real context window.
func promptFitsWorker(w Worker, sys, usr string, tc TaskClass) bool {
	if w.NCtx <= 0 {
		return true
	}
	need := EstimateTokens(sys, tc) + EstimateTokens(usr, tc) + w.OutputReservation
	return need <= w.NCtx
}

// limitTextForModel shortens text only when it cannot fit the model's
// context, and returns a clear notice when it does. The full text always
// stays on disk.
func limitTextForModel(text string, maxTokens int, tc TaskClass, what string) (string, string) {
	if maxTokens <= 0 || EstimateTokens(text, tc) <= maxTokens {
		return text, ""
	}
	// Keep the beginning and the end, which usually carry the framing.
	ratio := float64(maxTokens) / float64(EstimateTokens(text, tc))
	keep := int(float64(len(text)) * ratio * 0.9)
	if keep < 200 {
		keep = minInt(len(text), 200)
	}
	head := keep * 2 / 3
	tail := keep - head
	notice := fmt.Sprintf("NOTICE: %s was too long for this model's context. Only the first %d and last %d characters of %d are shown here. The full text is saved on disk.",
		what, head, tail, len(text))
	return text[:head] + "\n\n[" + notice + "]\n\n" + text[len(text)-tail:], notice
}

// saveJobArtifact writes the full result and each part's full result under
// <StateDir>/<jobID>/ so nothing is lost to a preview limit.
func (r *JobRunner) saveJobArtifact(jobID, full string, parts map[string]UnitResult) (string, int, string, error) {
	if !stringsTrimNonEmpty(r.cfg.StateDir) {
		return "", len(full), "", nil
	}
	dir := filepath.Join(r.cfg.StateDir, "artifacts", SanitizeBranchSegment(jobID))
	if err := os.MkdirAll(filepath.Join(dir, "parts"), 0o700); err != nil {
		return "", 0, "", err
	}
	for id, res := range parts {
		_ = os.WriteFile(filepath.Join(dir, "parts", SanitizeBranchSegment(id)+".txt"), []byte(res.Content), 0o600)
	}
	path := filepath.Join(dir, "artifact.txt")
	if err := os.WriteFile(path, []byte(full), 0o600); err != nil {
		return "", 0, "", err
	}
	sum := sha256.Sum256([]byte(full))
	return path, len(full), hex.EncodeToString(sum[:]), nil
}

func missingBanner(missing []string) string {
	if len(missing) == 0 {
		return ""
	}
	sorted := append([]string(nil), missing...)
	sort.Strings(sorted)
	return "PARTIAL RESULT: these parts are missing and are not covered below: " + strings.Join(sorted, "; ") + "\n\n"
}

// semanticJoin asks one model to join the parts of a non-coding job in the
// way that suits its kind. It prefers a joiner from a different machine/model
// than the independent checker so the joiner never checks its own join.
// It returns the joined text, the worker that performed the join, or "" and a reason.
func (r *JobRunner) semanticJoin(
	ctx context.Context,
	entry *jobEntry,
	req ChunkedJobRequest,
	plan *DecompositionPlan,
	kind TaskClass,
	parts []UnitResult,
	unitWorkers map[string]Worker,
	missing []string,
) (string, *Worker, string) {
	live := r.liveWorkers(ctx, req)
	if len(live) == 0 || r.cfg.Dispatcher == nil {
		return "", nil, "no model available to join the parts"
	}
	live = rankJoinWorkers(live, unitWorkers)
	var body strings.Builder
	for _, p := range parts {
		title := p.UnitID
		for _, u := range plan.Units {
			if u.ID == p.UnitID {
				title = u.ID + ": " + u.Title
			}
		}
		fmt.Fprintf(&body, "--- Part %s ---\n%s\n\n", title, PlainEnglishHandoff(p.Content))
	}
	if len(missing) > 0 {
		body.WriteString(missingBanner(missing))
	}
	sys := kindJoinInstruction(kind) + " Return only the joined result in normal English."
	var usr strings.Builder
	// The original job always goes in full English.
	fmt.Fprintf(&usr, "Objective: %s\nPassCondition: %s\n", req.Objective, req.PassCondition)
	if stringsTrimNonEmpty(plan.SharedContract) {
		fmt.Fprintf(&usr, "SharedContract: %s\n", plan.SharedContract)
	}
	usr.WriteString("\nParts:\n")

	var lastErr string
	for _, w := range live {
		budget := w.NCtx - w.OutputReservation - EstimateTokens(sys, kind) - EstimateTokens(usr.String(), kind) - 64
		shown, notice := limitTextForModel(body.String(), budget, kind, "the combined parts")
		if notice != "" {
			r.addNotice(entry, "join: "+notice)
		}
		if !r.workerProbeFree(ctx, w) {
			lastErr = "join model busy: " + w.ID
			continue
		}
		release, err := r.acquireWorkerSlot(ctx, w)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		res, derr := r.cfg.Dispatcher.Submit(ctx, UnitDispatchRequest{
			DispatchID:   fmt.Sprintf("%s-join-%d", req.JobID, r.cfg.Clock().UnixNano()),
			JobID:        req.JobID,
			UnitID:       "join",
			Attempt:      1,
			Role:         RoleGeneral,
			Worker:       w,
			SystemPrompt: sys,
			Prompt:       usr.String() + shown,
			Limits:       DispatchLimits{MaxTokens: req.MaxOutputTokens, MaxWallSeconds: req.UnitTimeoutSec},
		})
		release()
		if derr != nil {
			lastErr = fmt.Sprintf("join failed on %s: %v", w.ID, derr)
			continue
		}
		text := strings.TrimSpace(PlainEnglishHandoff(res.Content))
		if text == "" || strings.EqualFold(strings.TrimSpace(res.FinishReason), "length") {
			lastErr = fmt.Sprintf("join on %s returned an empty or cut-off result", w.ID)
			continue
		}
		r.mu.Lock()
		entry.state.TotalPromptTokens += res.PromptTokens
		entry.state.TotalCompletionTokens += res.CompletionTokens
		r.mu.Unlock()
		chosen := w
		return text, &chosen, ""
	}
	if lastErr == "" {
		lastErr = "join did not produce a result"
	}
	return "", nil, lastErr
}

func (r *JobRunner) addNotice(entry *jobEntry, notice string) {
	r.updateState(entry, func(st *JobState) {
		for _, n := range st.Notices {
			if n == notice {
				return
			}
		}
		st.Notices = append(st.Notices, notice)
	})
}

// unwrapFileBlocks removes <<<FILE: ...>>> / <<<END_FILE>>> wrapper lines that
// a model sometimes puts around a non-code answer. The text inside is kept
// exactly. Coding replies are never changed here.
func unwrapFileBlocks(s string) string {
	if !strings.Contains(s, "<<<FILE:") && !strings.Contains(s, "<<<END_FILE>>>") && !strings.Contains(s, "<<</FILE:") {
		return s
	}
	var out []string
	for _, line := range strings.Split(s, "\n") {
		t := strings.TrimSpace(line)
		if (strings.HasPrefix(t, "<<<FILE:") || strings.HasPrefix(t, "<<</FILE:") || t == "<<<END_FILE>>>") && strings.HasSuffix(t, ">>>") {
			continue
		}
		out = append(out, line)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

// sameWorkerOrMachineOrModel reports whether two workers share an ID, host
// machine, model identifier, or model family, meaning one cannot independently
// check the other's work.
func sameWorkerOrMachineOrModel(a, b Worker) bool {
	if a.ID != "" && a.ID == b.ID {
		return true
	}
	if a.HostID != "" && b.HostID != "" && strings.EqualFold(strings.TrimSpace(a.HostID), strings.TrimSpace(b.HostID)) {
		return true
	}
	if a.Model != "" && b.Model != "" && strings.EqualFold(strings.TrimSpace(a.Model), strings.TrimSpace(b.Model)) {
		return true
	}
	if a.ModelFamily != "" && b.ModelFamily != "" && strings.EqualFold(strings.TrimSpace(a.ModelFamily), strings.TrimSpace(b.ModelFamily)) {
		return true
	}
	return false
}

// rankJoinWorkers orders candidate joiners so that joining leaves an
// independent cross-family checker available whenever possible.
func rankJoinWorkers(live []Worker, unitWorkers map[string]Worker) []Worker {
	workerFams := make(map[string]bool)
	for _, w := range unitWorkers {
		if fam := strings.ToLower(strings.TrimSpace(w.ModelFamily)); fam != "" {
			workerFams[fam] = true
		}
	}
	leavesIndependentChecker := func(cand Worker) bool {
		for _, other := range live {
			if sameWorkerOrMachineOrModel(cand, other) {
				continue
			}
			fam := strings.ToLower(strings.TrimSpace(other.ModelFamily))
			if fam == "" || workerFams[fam] {
				continue
			}
			return true
		}
		return false
	}
	tierOf := func(w Worker) int {
		fam := strings.ToLower(strings.TrimSpace(w.ModelFamily))
		if w.Role != RoleChecker && fam != "" && workerFams[fam] {
			return 0
		}
		if w.Role != RoleChecker && leavesIndependentChecker(w) {
			return 1
		}
		if leavesIndependentChecker(w) {
			return 2
		}
		return 3
	}
	out := append([]Worker(nil), live...)
	sort.SliceStable(out, func(i, j int) bool {
		ti, tj := tierOf(out[i]), tierOf(out[j])
		if ti != tj {
			return ti < tj
		}
		if out[i].NCtx != out[j].NCtx {
			return out[i].NCtx > out[j].NCtx
		}
		return out[i].CapabilityScore > out[j].CapabilityScore
	})
	return out
}

type reviewBlock struct {
	isFinding bool
	heading   bool
	text      string
}

var (
	reviewNumberedStartRe = regexp.MustCompile(`^\s*(?:\*\*|#{1,4}\s*)?\d+[\.\)]\s+`)
	reviewBulletFindingRe = regexp.MustCompile(`^(?:[-*•])\s+(?:\*\*)?(?:critical|major|minor|high|medium|low|finding\b)`)
	reviewHeadingRe       = regexp.MustCompile(`^\s*#{1,4}\s+`)
	reviewSubBulletRe     = regexp.MustCompile(`^\s{2,}[-*•]\s+`)
	reviewQuoteLineRe     = regexp.MustCompile(`(?i)^\s*(?:[-*•]\s+)?(?:\*\*)?(?:exact\s+)?(?:quote|quoted\s+text|source\s+quote|text)\s*:\s*(?:\*\*)?`)
	reviewFixCutRe        = regexp.MustCompile(`(?i)(?:\*\*)?(?:suggested\s+fix|fix|suggestion|replace\s+with|change\s+(?:it\s+)?to|e\.g\.|for\s+example)\s*:?`)
)

func normalizeForQuoteCheck(s string) string {
	r := strings.NewReplacer(
		"\u201c", "\"",
		"\u201d", "\"",
		"\u2018", "'",
		"\u2019", "'",
		"\r\n", "\n",
		"\r", "\n",
	)
	return r.Replace(s)
}

func extractQuotedStrings(s string) []string {
	norm := normalizeForQuoteCheck(s)
	var out []string
	i := 0
	for i < len(norm) {
		start := strings.IndexByte(norm[i:], '"')
		if start < 0 {
			break
		}
		start += i
		end := strings.IndexByte(norm[start+1:], '"')
		if end < 0 {
			break
		}
		end += start + 1
		q := strings.TrimSpace(norm[start+1 : end])
		if len(q) >= 2 {
			out = append(out, q)
		}
		i = end + 1
	}
	return out
}

// extractClaimQuotes returns the source quotes cited by one review finding,
// excluding replacement examples inside Fix / Suggestion / e.g. text.
func extractClaimQuotes(block string) []string {
	lines := strings.Split(normalizeForQuoteCheck(block), "\n")
	var explicit []string
	for _, line := range lines {
		if reviewQuoteLineRe.MatchString(line) {
			rest := reviewQuoteLineRe.ReplaceAllString(line, "")
			qs := extractQuotedStrings(rest)
			if len(qs) > 0 {
				explicit = append(explicit, qs...)
			} else if trimmed := strings.Trim(strings.TrimSpace(rest), "`'\""); len(trimmed) >= 2 {
				explicit = append(explicit, trimmed)
			}
		}
	}
	if len(explicit) > 0 {
		return explicit
	}
	var out []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		low := strings.ToLower(trimmed)
		if strings.HasPrefix(low, "- fix") || strings.HasPrefix(low, "* fix") ||
			strings.HasPrefix(low, "fix:") || strings.HasPrefix(low, "**fix") ||
			strings.HasPrefix(low, "- suggested fix") || strings.HasPrefix(low, "suggested fix:") {
			break
		}
		segment := line
		if loc := reviewFixCutRe.FindStringIndex(line); loc != nil {
			segment = line[:loc[0]]
		}
		out = append(out, extractQuotedStrings(segment)...)
	}
	return out
}

// quoteExistsInSource checks whether quote appears verbatim in source
// (case-insensitive, smart quotes normalized, optional single trailing sentence
// punctuation trimmed, but NEVER collapsing or altering internal spaces).
func quoteExistsInSource(quote, source string) bool {
	q := strings.TrimSpace(normalizeForQuoteCheck(quote))
	q = strings.TrimPrefix(q, "...")
	q = strings.TrimPrefix(q, "\u2026")
	q = strings.TrimSuffix(q, "...")
	q = strings.TrimSuffix(q, "\u2026")
	q = strings.TrimSpace(q)
	if len(q) < 2 {
		return false
	}
	srcLow := strings.ToLower(normalizeForQuoteCheck(source))
	qLow := strings.ToLower(q)
	if strings.Contains(srcLow, qLow) {
		return true
	}
	qTrim := strings.TrimRight(qLow, ".,;:")
	if len(qTrim) >= 2 && strings.Contains(srcLow, qTrim) {
		return true
	}
	return false
}

func isFindingStartLine(line string) bool {
	if reviewNumberedStartRe.MatchString(line) {
		return true
	}
	low := strings.ToLower(strings.TrimLeft(line, " \t"))
	if !reviewSubBulletRe.MatchString(line) && (reviewBulletFindingRe.MatchString(low) ||
		strings.HasPrefix(line, "- **") || strings.HasPrefix(line, "* **")) {
		return true
	}
	return false
}

func splitReviewBlocks(text string) []reviewBlock {
	lines := strings.Split(normalizeForQuoteCheck(text), "\n")
	var blocks []reviewBlock
	var curLines []string
	curFinding := false
	flush := func() {
		if len(curLines) == 0 {
			return
		}
		joined := strings.TrimSpace(strings.Join(curLines, "\n"))
		if joined != "" {
			blocks = append(blocks, reviewBlock{isFinding: curFinding, text: joined})
		}
		curLines = nil
		curFinding = false
	}
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if reviewHeadingRe.MatchString(line) && !reviewNumberedStartRe.MatchString(line) {
			flush()
			blocks = append(blocks, reviewBlock{heading: true, text: trimmed})
			continue
		}
		if isFindingStartLine(line) {
			flush()
			curFinding = true
			curLines = []string{line}
			continue
		}
		if curFinding {
			if trimmed == "" {
				nextNonEmpty := ""
				for j := i + 1; j < len(lines); j++ {
					if strings.TrimSpace(lines[j]) != "" {
						nextNonEmpty = lines[j]
						break
					}
				}
				if nextNonEmpty != "" && (reviewSubBulletRe.MatchString(nextNonEmpty) || reviewQuoteLineRe.MatchString(nextNonEmpty)) {
					curLines = append(curLines, line)
				} else {
					flush()
				}
				continue
			}
			curLines = append(curLines, line)
			continue
		}
		if trimmed == "" {
			flush()
			continue
		}
		curLines = append(curLines, line)
	}
	flush()
	return blocks
}

func quoteMatchesAllowed(q string, allowed map[string]bool) bool {
	if allowed == nil {
		return true
	}
	qn := strings.TrimRight(strings.ToLower(strings.TrimSpace(normalizeForQuoteCheck(q))), ".,;:")
	if qn == "" {
		return false
	}
	if allowed[qn] {
		return true
	}
	for a := range allowed {
		if len(a) >= 4 && (strings.Contains(a, qn) || strings.Contains(qn, a)) {
			return true
		}
	}
	return false
}

// verifyReviewFindings checks every finding in text against source. Findings
// with no quote, or with a quote that does not literally exist in source, are
// dropped. When allowedQuotes is non-nil (post-join), findings whose quotes did
// not appear in any verified part are also dropped so the joiner cannot add new
// findings no part made.
func verifyReviewFindings(text string, source string, allowedQuotes map[string]bool) (string, []string, []string) {
	blocks := splitReviewBlocks(text)
	var kept []reviewBlock
	var verified []string
	var dropped []string

	for _, b := range blocks {
		if !b.isFinding {
			kept = append(kept, b)
			continue
		}
		firstLine := strings.SplitN(b.text, "\n", 2)[0]
		quotes := extractClaimQuotes(b.text)
		if len(quotes) == 0 {
			dropped = append(dropped, fmt.Sprintf("dropped finding without an exact source quote (%s)", truncateString(firstLine, 120)))
			continue
		}
		badQuote := ""
		for _, q := range quotes {
			if !quoteExistsInSource(q, source) {
				badQuote = q
				break
			}
		}
		if badQuote != "" {
			dropped = append(dropped, fmt.Sprintf("dropped finding whose quote %q was not found in the source", truncateString(badQuote, 100)))
			continue
		}
		if allowedQuotes != nil {
			matchedPart := false
			for _, q := range quotes {
				if quoteMatchesAllowed(q, allowedQuotes) {
					matchedPart = true
					break
				}
			}
			if !matchedPart {
				dropped = append(dropped, fmt.Sprintf("dropped finding added during join that no part reported (quote %q)", truncateString(quotes[0], 100)))
				continue
			}
		}
		kept = append(kept, b)
		for _, q := range quotes {
			qn := strings.TrimRight(strings.ToLower(strings.TrimSpace(normalizeForQuoteCheck(q))), ".,;:")
			if qn != "" {
				verified = append(verified, qn)
			}
		}
	}

	var final []string
	for i, b := range kept {
		if b.heading {
			hasChild := false
			for j := i + 1; j < len(kept); j++ {
				if kept[j].heading {
					break
				}
				if kept[j].isFinding {
					hasChild = true
					break
				}
			}
			if !hasChild {
				continue
			}
		}
		final = append(final, b.text)
	}
	return strings.TrimSpace(strings.Join(final, "\n\n")), verified, dropped
}

// verifyReviewPartsBeforeJoin verifies every review unit's findings against
// the job's source text before the join runs, mutating resultsByUnit in place
// so unverified findings never reach the joiner.
func verifyReviewPartsBeforeJoin(plan *DecompositionPlan, resultsByUnit map[string]UnitResult, items []InputItem) (map[string]bool, []string) {
	fullSource := joinAllItems(items)
	verified := make(map[string]bool)
	var dropped []string
	for _, u := range plan.Units {
		res, ok := resultsByUnit[u.ID]
		if !ok {
			continue
		}
		src := u.Payload
		if fullSource != "" {
			src = src + "\n" + fullSource
		}
		cleaned, vq, dr := verifyReviewFindings(res.Content, src, nil)
		for _, q := range vq {
			verified[q] = true
		}
		if len(dr) > 0 {
			for _, d := range dr {
				dropped = append(dropped, u.ID+": "+d)
			}
			if strings.TrimSpace(cleaned) == "" {
				cleaned = fmt.Sprintf("No verified findings from %s (%d unverified finding(s) dropped).", u.ID, len(dr))
			}
			res.Content = cleaned
			resultsByUnit[u.ID] = res
		}
	}
	return verified, dropped
}

func reviewVerificationNote(dropped []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Verification note: %d unverified finding(s) were dropped before or after joining because their quotes could not be verified in the source:\n", len(dropped))
	for _, d := range dropped {
		fmt.Fprintf(&b, "- %s\n", d)
	}
	return strings.TrimSpace(b.String())
}

// nonCheckerWorkers returns the workers that may do ordinary parts. Checker
// workers are kept out whenever at least one other worker is available; if
// every available worker is a checker, they are returned unchanged.
func nonCheckerWorkers(ws []Worker) []Worker {
	var out []Worker
	for _, w := range ws {
		if w.Role != RoleChecker {
			out = append(out, w)
		}
	}
	if len(out) == 0 {
		return ws
	}
	return out
}

// reserveCheckerForChecking rewrites plan targets that point at a checker
// worker, moving them to a non-checker worker, whenever other workers are
// available. It returns a notice for each change.
func reserveCheckerForChecking(plan *DecompositionPlan, ws []Worker) []string {
	if plan == nil {
		return nil
	}
	byID := map[string]Worker{}
	for _, w := range ws {
		byID[w.ID] = w
	}
	pool := nonCheckerWorkers(ws)
	if len(pool) == len(ws) {
		return nil
	}
	var notes []string
	n := 0
	for i := range plan.Units {
		u := &plan.Units[i]
		w, ok := byID[u.TargetWorkerID]
		if !ok || w.Role != RoleChecker {
			continue
		}
		pick := pool[n%len(pool)]
		n++
		notes = append(notes, fmt.Sprintf("part %s was moved from checker worker %s to %s so the checker stays free for the independent check", u.ID, u.TargetWorkerID, pick.ID))
		u.TargetWorkerID = pick.ID
	}
	return notes
}

// stripReasoningText removes model reasoning from a reply before it is
// parsed or stored: <think>...</think>, [THINK]...[/THINK] and similar
// blocks, and an unclosed reasoning block that runs up to the JSON verdict.
func stripReasoningText(s string) string {
	pairs := [][2]string{
		{"<think>", "</think>"}, {"<thinking>", "</thinking>"}, {"<reasoning>", "</reasoning>"},
		{"[think]", "[/think]"}, {"[thinking]", "[/thinking]"},
	}
	for {
		low := strings.ToLower(s)
		changed := false
		for _, pr := range pairs {
			i := strings.Index(low, pr[0])
			if i < 0 {
				continue
			}
			j := strings.Index(low[i+len(pr[0]):], pr[1])
			if j >= 0 {
				s = s[:i] + s[i+len(pr[0])+j+len(pr[1]):]
			} else {
				// Unclosed block: keep only a JSON object that follows it.
				rest := s[i+len(pr[0]):]
				if k := strings.IndexByte(rest, '{'); k >= 0 {
					s = s[:i] + rest[k:]
				} else {
					s = s[:i]
				}
			}
			changed = true
			break
		}
		if !changed {
			break
		}
	}
	// Stray closing tags left on their own.
	for _, tag := range []string{"</think>", "</thinking>", "[/THINK]", "[/think]"} {
		s = strings.ReplaceAll(s, tag, "")
	}
	return strings.TrimSpace(s)
}

// rejectionOnlyAboutKnownMissing reports whether a checker rejection of a
// partial result complains only about the parts already named as missing.
func rejectionOnlyAboutKnownMissing(reason string, missing []string) bool {
	low := strings.ToLower(reason)
	if strings.TrimSpace(low) == "" || len(missing) == 0 {
		return false
	}
	for _, bad := range []string{"invent", "incorrect", "wrong", "contradict", "fabricat", "inaccurate", "made up", "made-up", "hallucin"} {
		if strings.Contains(low, bad) {
			return false
		}
	}
	if !(strings.Contains(low, "missing") || strings.Contains(low, "absent") || strings.Contains(low, "not covered") || strings.Contains(low, "omit")) {
		return false
	}
	return true
}
