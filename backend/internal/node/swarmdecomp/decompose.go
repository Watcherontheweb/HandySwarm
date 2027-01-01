package swarmdecomp

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// TaskClass categorizes the dominant content type of a job.
type TaskClass string

const (
	TaskCode     TaskClass = "code"
	TaskProse    TaskClass = "prose"
	TaskResearch TaskClass = "research"
	TaskTable    TaskClass = "table"
	TaskMixed    TaskClass = "mixed"
)

// CoordinationMode controls how decomposed units execute relative to one another.
type CoordinationMode string

const (
	CoordWhole        CoordinationMode = "whole"
	CoordParallel     CoordinationMode = "parallel"
	CoordStaged       CoordinationMode = "staged"
	CoordCheckpointed CoordinationMode = "checkpointed"
)

// StitchRule specifies how unit outputs are recombined.
type StitchRule string

const (
	StitchStrictBoundary StitchRule = "strict_boundary"
	StitchOverlapDedup   StitchRule = "overlap_dedup"
	StitchContractVerify StitchRule = "contract_verify"
	StitchTableUnion     StitchRule = "table_union_dedup_header"
)

// InputItem is one file, document, table, or note supplied to a job.
type InputItem struct {
	Path      string    `json:"path"`
	Content   string    `json:"content"`
	TaskClass TaskClass `json:"task_class,omitempty"`
}

// PhaseSpec declares one explicit ordered execution phase in a multi-phase job.
type PhaseSpec struct {
	Name                 string   `json:"name"`
	RequiredCapabilities []string `json:"required_capabilities"`
	Description          string   `json:"description,omitempty"`
}

// JobInput describes a job entering decomposition and sizing.
type JobInput struct {
	JobID                string      `json:"job_id"`
	Objective            string      `json:"objective"`
	TaskClass            TaskClass   `json:"task_class,omitempty"`
	RoleFilter           WorkerRole  `json:"role_filter,omitempty"`
	RequiredCapabilities []string    `json:"required_capabilities,omitempty"`
	Phases               []PhaseSpec `json:"phases,omitempty"`
	WorktreeRoot         string      `json:"worktree_root,omitempty"`
	BaseRef              string      `json:"base_ref,omitempty"`
	SystemTokens         int         `json:"system_tokens"`
	ForceDecompose       bool        `json:"force_decompose,omitempty"`
	ExpansionRatio       float64     `json:"expansion_ratio,omitempty"`
	Items                []InputItem `json:"items"`
	// IntakeBrief is the prompt-intake brief, included in the shared contract.
	IntakeBrief string `json:"intake_brief,omitempty"`
	// OriginalObjective is the request as the person wrote it before intake.
	OriginalObjective string `json:"original_objective,omitempty"`
}

// WorkUnit is one self-contained unit of work assigned to a target worker.
type WorkUnit struct {
	ID                   string                  `json:"id"`
	Phase                string                  `json:"phase,omitempty"`
	Title                string                  `json:"title"`
	TargetWorkerID       string                  `json:"target_worker_id"`
	RequiredCapabilities []string                `json:"required_capabilities,omitempty"`
	Worktree             *WorktreeSpec           `json:"worktree,omitempty"`
	VerificationCriteria []VerificationCriterion `json:"verification_criteria,omitempty"`
	ItemPaths            []string                `json:"item_paths"`
	LineStart            int                     `json:"line_start,omitempty"`
	LineEnd              int                     `json:"line_end,omitempty"`
	Payload              string                  `json:"payload"`
	PayloadTokens        int                     `json:"payload_tokens"`
	SharedContract       string                  `json:"shared_contract"`
	ContractTokens       int                     `json:"contract_tokens"`
	DependsOn            []string                `json:"depends_on,omitempty"`
	MergeHint            string                  `json:"merge_hint,omitempty"`
}

// DecompositionPlan is the validated execution plan produced either by the
// strongest available planner worker or by the deterministic fallback splitter.
type DecompositionPlan struct {
	JobID                  string                       `json:"job_id"`
	TaskClass              TaskClass                    `json:"task_class"`
	PlannerWorkerID        string                       `json:"planner_worker_id"`
	PrefilterBypassed      bool                         `json:"prefilter_bypassed"`
	PrefilterReason        string                       `json:"prefilter_reason,omitempty"`
	UsedFallback           bool                         `json:"used_fallback"`
	FallbackReason         string                       `json:"fallback_reason,omitempty"`
	CoordinationMode       CoordinationMode             `json:"coordination_mode"`
	StitchRule             StitchRule                   `json:"stitch_rule"`
	SharedContract         string                       `json:"shared_contract"`
	Units                  []WorkUnit                   `json:"units"`
	SwarmTiers             SwarmTiers                   `json:"swarm_tiers"`
	ResolvedModels         map[string]ModelBestSettings `json:"resolved_models,omitempty"`
	SwitchboardAllocations []WorkerAllocation           `json:"switchboard_allocations,omitempty"`
	CallUpSchedule         *CallUpSchedule              `json:"call_up_schedule,omitempty"`
	CapabilityGaps         []MissingCapabilityGap       `json:"capability_gaps,omitempty"`
	FleetProfile           *FleetProfile                `json:"fleet_profile,omitempty"`
}

// PlannerRequest is sent to the strongest available model/worker to propose a
// structured decomposition plan.
type PlannerRequest struct {
	Job         JobInput
	Planner     Worker
	Workers     []Worker
	Tuning      TuningParams
	SwarmTiers  SwarmTiers
	TotalTokens int
}

// PlannerClient abstracts the model call to the strongest available worker.
type PlannerClient interface {
	PlanDecomposition(ctx context.Context, req PlannerRequest) (DecompositionPlan, error)
}

// DetectTaskClass infers the dominant task class from input items when the
// caller did not explicitly specify one.
func DetectTaskClass(job JobInput) TaskClass {
	if job.TaskClass != "" {
		return NormalizeTaskClass(job.TaskClass)
	}
	if len(job.Items) == 0 {
		if cue := DetectTaskClassFromObjective(job.Objective); cue != "" {
			return cue
		}
		return TaskGeneral
	}
	counts := map[TaskClass]int{}
	for _, item := range job.Items {
		tc := item.TaskClass
		if tc == "" {
			tc = classifyItem(item.Path, item.Content)
		}
		counts[tc]++
	}
	if len(counts) > 1 {
		return TaskMixed
	}
	for tc := range counts {
		if tc == TaskCode || tc == TaskTable {
			return tc
		}
		if tc != TaskGeneral && tc != TaskProse {
			return tc
		}
	}
	if cue := DetectTaskClassFromObjective(job.Objective); cue != "" {
		return cue
	}
	return TaskGeneral
}

func classifyItem(path, content string) TaskClass {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".go", ".py", ".js", ".ts", ".tsx", ".jsx", ".rs", ".c", ".h", ".cc", ".cpp", ".java", ".cs", ".rb", ".php", ".sh", ".sql", ".kt", ".swift":
		return TaskCode
	case ".csv", ".tsv":
		return TaskTable
	case ".md", ".txt", ".rst", ".adoc":
		if looksLikeMarkdownTable(content) {
			return TaskTable
		}
		return TaskGeneral
	}
	if looksLikeCSV(content) || looksLikeMarkdownTable(content) {
		return TaskTable
	}
	return TaskGeneral
}

func looksLikeMarkdownTable(s string) bool {
	lines := strings.Split(s, "\n")
	pipeLines := 0
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "|") && strings.HasSuffix(t, "|") {
			pipeLines++
		}
	}
	return pipeLines >= 3
}

func looksLikeCSV(s string) bool {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) < 3 {
		return false
	}
	commas := strings.Count(lines[0], ",")
	if commas < 2 {
		return false
	}
	matches := 0
	for _, l := range lines[1:minInt(len(lines), 6)] {
		if strings.Count(l, ",") == commas {
			matches++
		}
	}
	return matches >= 2
}

// Decompose sizes the job against the swarm, passes whole jobs through without
// splitting when they fit, or invokes the strongest available model to plan
// decomposition under strict fail-closed Go guardrails with deterministic
// task-type-aware fallback and Switchboard capability routing.
func Decompose(
	ctx context.Context,
	job JobInput,
	ws []Worker,
	cfg PoolConfig,
	tuning TuningParams,
	planner PlannerClient,
) (DecompositionPlan, error) {
	return DecomposeWithSwitchboard(ctx, job, ws, cfg, tuning, planner, nil)
}

// DecomposeWithSwitchboard runs the full 3-step Chunker <-> Switchboard
// handshake (capability resolution, hardware-aware best-settings sizing, and
// ordered call-up scheduling) alongside fail-closed plan validation.
func DecomposeWithSwitchboard(
	ctx context.Context,
	job JobInput,
	ws []Worker,
	cfg PoolConfig,
	tuning TuningParams,
	planner PlannerClient,
	sb Switchboard,
) (DecompositionPlan, error) {
	if err := ValidateWorkers(ws, cfg); err != nil {
		return DecompositionPlan{}, err
	}
	if err := ValidateTuningParams(tuning); err != nil {
		return DecompositionPlan{}, err
	}
	if len(job.Items) == 0 {
		return DecompositionPlan{}, errors.New("job has no input items")
	}
	if job.SystemTokens < 0 {
		return DecompositionPlan{}, errors.New("system_tokens must be non-negative")
	}
	if sb == nil {
		var sbErr error
		sb, sbErr = NewRegistrySwitchboard(ws, cfg, nil)
		if sbErr != nil {
			return DecompositionPlan{}, sbErr
		}
	}

	tc := DetectTaskClass(job)
	job.TaskClass = tc

	totalPayload := joinAllItems(job.Items)
	totalTokens := EstimateTokens(totalPayload, tc)
	baseContract := buildSharedContract(job, tc)
	baseContractTokens := EstimateTokens(baseContract, tc)
	oh := BudgetOverhead{
		SystemTokens:   job.SystemTokens,
		ContractTokens: baseContractTokens,
	}

	reqCaps, isMultiPhase, _ := CollectJobCapabilities(job)
	var resolved *JobCapabilityResolution
	if len(reqCaps) > 0 {
		res, resErr := sb.ResolveJobCapabilities(ctx, reqCaps)
		if resErr != nil {
			return DecompositionPlan{}, resErr
		}
		resolved = &res
	}

	tiers, err := ComputeSwarmTiers(ws, job.RoleFilter, oh, tuning.WholeJobUtilization)
	if err != nil && !isMultiPhase && len(reqCaps) == 0 {
		return DecompositionPlan{}, err
	}

	// Front-door zero-LLM prefilter: small/normal single-specialty jobs bypass
	// the chunker and planner completely.
	pf := EvaluatePrefilter(job, ws, tuning, PrefilterConfig{})
	if pf.BypassChunker {
		paths := make([]string, 0, len(job.Items))
		for _, it := range job.Items {
			paths = append(paths, it.Path)
		}
		plan := DecompositionPlan{
			JobID:             job.JobID,
			TaskClass:         tc,
			PlannerWorkerID:   pf.WorkerID,
			PrefilterBypassed: true,
			PrefilterReason:   pf.Reason,
			UsedFallback:      false,
			CoordinationMode:  CoordWhole,
			StitchRule:        defaultStitchForTask(tc, tuning.StitchRule),
			SharedContract:    baseContract,
			SwarmTiers:        tiers,
			Units: []WorkUnit{
				{
					ID:                   "unit-1",
					Title:                "Whole job (prefilter bypass)",
					TargetWorkerID:       pf.WorkerID,
					RequiredCapabilities: reqCaps,
					ItemPaths:            paths,
					Payload:              totalPayload,
					PayloadTokens:        totalTokens,
					SharedContract:       baseContract,
					ContractTokens:       baseContractTokens,
					MergeHint:            "prefilter_bypass_whole",
				},
			},
		}
		if resolved != nil {
			plan.ResolvedModels = resolved.BestModels
		}
		if err := ValidatePlan(plan, job, ws); err != nil {
			return DecompositionPlan{}, err
		}
		if sched, sErr := sb.ScheduleCallUps(plan, nil); sErr == nil {
			plan.CallUpSchedule = sched
		}
		return plan, nil
	}

	// Pillar 1: whole-job pass-through when an eligible worker fits the entire
	// single-phase job (within utilization ceiling, when not ForceDecompose).
	if !job.ForceDecompose && !isMultiPhase && !pf.MultiPhase {
		if decision, pickErr := PickWorkerWithCapabilities(ws, job.RoleFilter, reqCaps, totalTokens, oh, tuning.WholeJobUtilization); pickErr == nil && decision.FitsWhole {
			paths := make([]string, 0, len(job.Items))
			for _, it := range job.Items {
				paths = append(paths, it.Path)
			}
			plan := DecompositionPlan{
				JobID:            job.JobID,
				TaskClass:        tc,
				PlannerWorkerID:  decision.WorkerID,
				UsedFallback:     false,
				CoordinationMode: CoordWhole,
				StitchRule:       defaultStitchForTask(tc, tuning.StitchRule),
				SharedContract:   baseContract,
				SwarmTiers:       tiers,
				Units: []WorkUnit{
					{
						ID:                   "unit-1",
						Title:                "Whole job",
						TargetWorkerID:       decision.WorkerID,
						RequiredCapabilities: reqCaps,
						ItemPaths:            paths,
						Payload:              totalPayload,
						PayloadTokens:        totalTokens,
						SharedContract:       baseContract,
						ContractTokens:       baseContractTokens,
						MergeHint:            "single_unit_passthrough",
					},
				},
			}
			if resolved != nil {
				plan.ResolvedModels = resolved.BestModels
			}
			if err := ValidatePlan(plan, job, ws); err != nil {
				return DecompositionPlan{}, err
			}
			if sched, sErr := sb.ScheduleCallUps(plan, nil); sErr == nil {
				plan.CallUpSchedule = sched
			}
			return plan, nil
		}
	}

	// Pillar 2: multi-unit / multi-phase decomposition using the strongest
	// available model with fail-closed validation and deterministic fallback.
	strongest, err := PickStrongestPlanner(ws)
	if err != nil {
		if resolved != nil && len(resolved.BestModels) > 0 {
			for _, bm := range resolved.BestModels {
				strongest = Worker{ID: bm.WorkerID}
				break
			}
		} else {
			return DecompositionPlan{}, err
		}
	}

	var fallbackReason string
	if planner != nil {
		proposed, planErr := planner.PlanDecomposition(ctx, PlannerRequest{
			Job:         job,
			Planner:     strongest,
			Workers:     ws,
			Tuning:      tuning,
			SwarmTiers:  tiers,
			TotalTokens: totalTokens,
		})
		if planErr == nil {
			proposed.JobID = job.JobID
			if proposed.TaskClass == "" {
				proposed.TaskClass = tc
			}
			proposed.PlannerWorkerID = strongest.ID
			proposed.SwarmTiers = tiers
			if resolved != nil {
				proposed.ResolvedModels = resolved.BestModels
			}
			if valErr := ValidatePlan(proposed, job, ws); valErr == nil {
				if job.WorktreeRoot != "" {
					attachWorktrees(&proposed, job)
				}
				if sched, sErr := sb.ScheduleCallUps(proposed, nil); sErr == nil {
					proposed.CallUpSchedule = sched
				}
				return proposed, nil
			} else {
				fallbackReason = "planner_plan_rejected: " + valErr.Error()
			}
		} else {
			fallbackReason = "planner_error: " + planErr.Error()
		}
	} else {
		fallbackReason = "no_planner_client"
	}

	plan, err := deterministicFallbackPlanWithSwitchboard(ctx, job, tc, ws, strongest, tiers, tuning, fallbackReason, sb, resolved, reqCaps, isMultiPhase)
	if err != nil {
		return DecompositionPlan{}, err
	}
	if job.WorktreeRoot != "" {
		attachWorktrees(&plan, job)
	}
	if err := ValidatePlan(plan, job, ws); err != nil {
		return DecompositionPlan{}, fmt.Errorf("fallback_validation_failed: %w", err)
	}
	if sched, sErr := sb.ScheduleCallUps(plan, nil); sErr == nil {
		plan.CallUpSchedule = sched
	}
	return plan, nil
}

func attachWorktrees(plan *DecompositionPlan, job JobInput) {
	if plan == nil || len(plan.Units) <= 1 || !stringsTrimNonEmpty(job.WorktreeRoot) {
		return
	}
	for i := range plan.Units {
		u := &plan.Units[i]
		isCodeUnit := plan.TaskClass == TaskCode
		if !isCodeUnit {
			for _, c := range u.RequiredCapabilities {
				if strings.EqualFold(c, "code") {
					isCodeUnit = true
					break
				}
			}
		}
		if !isCodeUnit {
			continue
		}
		if spec, err := BuildWorktreeSpec(job.WorktreeRoot, job.JobID, u.ID, job.BaseRef); err == nil {
			u.Worktree = &spec
		}
	}
}

// ValidatePlan enforces deterministic, fail-closed Go guardrails on any
// DecompositionPlan before it may execute.
func ValidatePlan(plan DecompositionPlan, job JobInput, ws []Worker) error {
	if len(plan.Units) == 0 {
		return errors.New("plan has zero units")
	}
	switch plan.CoordinationMode {
	case CoordWhole, CoordParallel, CoordStaged, CoordCheckpointed:
	default:
		return fmt.Errorf("invalid coordination_mode %q", plan.CoordinationMode)
	}
	switch plan.StitchRule {
	case StitchStrictBoundary, StitchOverlapDedup, StitchContractVerify, StitchTableUnion:
	default:
		return fmt.Errorf("invalid stitch_rule %q", plan.StitchRule)
	}
	if len(plan.Units) > 1 && !stringsTrimNonEmpty(plan.SharedContract) {
		return errors.New("multi-unit plan missing shared_contract")
	}

	workerByID := make(map[string]Worker, len(ws))
	for _, w := range ws {
		workerByID[w.ID] = w
	}
	wakeAllowed := make(map[string]bool, len(plan.SwitchboardAllocations))
	for _, alloc := range plan.SwitchboardAllocations {
		if alloc.Status == AllocationWakeRequested {
			wakeAllowed[alloc.UnitID+"|"+alloc.Worker.ID] = true
		}
	}

	requiredPaths := make(map[string]bool, len(job.Items))
	for _, it := range job.Items {
		requiredPaths[it.Path] = false
	}

	unitIndex := make(map[string]int, len(plan.Units))
	for i, u := range plan.Units {
		if !stringsTrimNonEmpty(u.ID) {
			return fmt.Errorf("unit[%d]: empty id", i)
		}
		if _, dup := unitIndex[u.ID]; dup {
			return fmt.Errorf("unit[%d]: duplicate id %q", i, u.ID)
		}
		unitIndex[u.ID] = i
		if !stringsTrimNonEmpty(u.Payload) {
			return fmt.Errorf("unit %q: empty payload", u.ID)
		}
		if len(u.ItemPaths) == 0 {
			return fmt.Errorf("unit %q: empty item_paths", u.ID)
		}
		w, ok := workerByID[u.TargetWorkerID]
		if !ok {
			return fmt.Errorf("unit %q: unknown target_worker_id %q", u.ID, u.TargetWorkerID)
		}
		if !w.Awake {
			if !wakeAllowed[u.ID+"|"+u.TargetWorkerID] {
				return fmt.Errorf("unit %q: target worker %q is asleep", u.ID, u.TargetWorkerID)
			}
		}
		if len(u.RequiredCapabilities) > 0 {
			normCaps, capErr := NormalizeCapabilities(u.RequiredCapabilities)
			if capErr != nil {
				return fmt.Errorf("unit %q: %w", u.ID, capErr)
			}
			if !WorkerSatisfiesCapabilities(w, normCaps) {
				return fmt.Errorf("unit %q: target worker %q lacks required capabilities %v", u.ID, u.TargetWorkerID, normCaps)
			}
		}
		if u.Worktree != nil {
			if bErr := ValidateBranchName(u.Worktree.BranchName); bErr != nil {
				return fmt.Errorf("unit %q: %w", u.ID, bErr)
			}
		}
		if len(plan.Units) > 1 && !stringsTrimNonEmpty(u.SharedContract) {
			return fmt.Errorf("unit %q: missing unit shared_contract", u.ID)
		}
		// Recompute token counts deterministically so a planner cannot spoof fit.
		tc := plan.TaskClass
		if tc == "" {
			tc = DetectTaskClass(job)
		}
		actualPayload := EstimateTokens(u.Payload, tc)
		actualContract := EstimateTokens(u.SharedContract, tc)
		payloadTokens := maxInt(u.PayloadTokens, actualPayload)
		contractTokens := maxInt(u.ContractTokens, actualContract)
		if len(plan.Units) > 1 {
			maxContract := int(float64(w.NCtx) * MaxContractBudgetRatio)
			if maxContract > 0 && contractTokens > maxContract {
				return fmt.Errorf("unit %q: contract_token_bomb: contract %d exceeds %.0f%% of worker %q n_ctx (%d)", u.ID, contractTokens, MaxContractBudgetRatio*100, w.ID, maxContract)
			}
		}
		if err := CheckUnitFit(w, job.SystemTokens, contractTokens, payloadTokens); err != nil {
			return fmt.Errorf("unit %q: %w", u.ID, err)
		}
		for _, p := range u.ItemPaths {
			if _, exists := requiredPaths[p]; exists {
				requiredPaths[p] = true
			}
		}
	}

	// Verify complete coverage of all input items.
	for path, covered := range requiredPaths {
		if !covered {
			return fmt.Errorf("incomplete_coverage: input item %q not covered by any unit", path)
		}
	}

	// Verify 1D line-range interval tiling whenever units explicitly slice a file by line range.
	itemLineCounts := make(map[string]int, len(job.Items))
	for _, it := range job.Items {
		itemLineCounts[it.Path] = strings.Count(it.Content, "\n") + 1
	}
	type lineInterval struct{ start, end int }
	byFileRanges := make(map[string][]lineInterval)
	for _, u := range plan.Units {
		if len(u.ItemPaths) == 1 && (u.LineStart > 0 || u.LineEnd > 0) {
			p := u.ItemPaths[0]
			lo := u.LineStart
			if lo <= 0 {
				lo = 1
			}
			hi := u.LineEnd
			if hi <= 0 {
				hi = itemLineCounts[p]
			}
			if hi < lo {
				return fmt.Errorf("unit %q: invalid line range [%d,%d] for %s", u.ID, lo, hi, p)
			}
			byFileRanges[p] = append(byFileRanges[p], lineInterval{start: lo, end: hi})
		}
	}
	for path, ranges := range byFileRanges {
		totalLines := itemLineCounts[path]
		sort.Slice(ranges, func(i, j int) bool { return ranges[i].start < ranges[j].start })
		cursor := 1
		for _, r := range ranges {
			if r.start > cursor {
				return fmt.Errorf("line_range_gap: %s lines %d..%d unassigned", path, cursor, r.start-1)
			}
			if cursor > 1 && (cursor-r.start) > MaxOverlapLines {
				return fmt.Errorf("line_range_excessive_overlap: %s overlap %d > max %d", path, cursor-r.start, MaxOverlapLines)
			}
			if r.end >= cursor {
				cursor = r.end + 1
			}
		}
		if cursor <= totalLines {
			return fmt.Errorf("line_range_tail_truncated: %s lines %d..%d unassigned", path, cursor, totalLines)
		}
	}

	// Verify DependsOn references exist and form a strict DAG (Kahn's algorithm).
	inDeg := make(map[string]int, len(plan.Units))
	adj := make(map[string][]string, len(plan.Units))
	for _, u := range plan.Units {
		if _, ok := inDeg[u.ID]; !ok {
			inDeg[u.ID] = 0
		}
		for _, dep := range u.DependsOn {
			if _, ok := unitIndex[dep]; !ok {
				return fmt.Errorf("unit %q: unknown dependency %q", u.ID, dep)
			}
			if dep == u.ID {
				return fmt.Errorf("unit %q: self-dependency cycle", u.ID)
			}
			adj[dep] = append(adj[dep], u.ID)
			inDeg[u.ID]++
		}
	}
	queue := make([]string, 0, len(plan.Units))
	for _, u := range plan.Units {
		if inDeg[u.ID] == 0 {
			queue = append(queue, u.ID)
		}
	}
	visited := 0
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		visited++
		for _, nxt := range adj[curr] {
			inDeg[nxt]--
			if inDeg[nxt] == 0 {
				queue = append(queue, nxt)
			}
		}
	}
	if visited != len(plan.Units) {
		return errors.New("dependency_cycle: unit dependencies contain a cycle")
	}
	return nil
}

func deterministicFallbackPlanWithSwitchboard(
	ctx context.Context,
	job JobInput,
	tc TaskClass,
	ws []Worker,
	strongest Worker,
	tiers SwarmTiers,
	tuning TuningParams,
	reason string,
	sb Switchboard,
	resolved *JobCapabilityResolution,
	reqCaps []string,
	isMultiPhase bool,
) (DecompositionPlan, error) {
	if !isMultiPhase && len(job.Phases) == 0 {
		filteredWS := ws
		if len(reqCaps) > 0 {
			filteredWS = make([]Worker, 0, len(ws))
			for _, w := range ws {
				if !w.HardwareOffline && WorkerSatisfiesCapabilities(w, reqCaps) {
					filteredWS = append(filteredWS, w)
				}
			}
		}
		plan, err := deterministicFallbackPlan(job, tc, filteredWS, strongest, tiers, tuning, reason)
		if err != nil {
			return DecompositionPlan{}, err
		}
		if len(reqCaps) > 0 {
			for i := range plan.Units {
				plan.Units[i].RequiredCapabilities = append([]string(nil), reqCaps...)
			}
		}
		if resolved != nil {
			plan.ResolvedModels = resolved.BestModels
		}
		return plan, nil
	}

	// Build ordered phase list from explicit job.Phases or detected capabilities.
	phases := job.Phases
	if len(phases) == 0 {
		phases = make([]PhaseSpec, 0, len(reqCaps))
		for _, capSlug := range reqCaps {
			phases = append(phases, PhaseSpec{
				Name:                 capSlug,
				RequiredCapabilities: []string{capSlug},
			})
		}
	}

	sharedContract := buildSharedContract(job, tc)
	contractTokens := EstimateTokens(sharedContract, tc)
	fullPayload := joinAllItems(job.Items)
	allPaths := make([]string, 0, len(job.Items))
	for _, it := range job.Items {
		allPaths = append(allPaths, it.Path)
	}

	var units []WorkUnit
	var allocs []WorkerAllocation
	unitSeq := 0
	prevPhaseLastUnit := ""

	for _, ph := range phases {
		phCaps, err := NormalizeCapabilities(ph.RequiredCapabilities)
		if err != nil {
			return DecompositionPlan{}, err
		}
		// Ask Switchboard for this phase's specialist worker (awake or wakeable).
		alloc, err := sb.RequestWorker(ctx, PhaseWorkerRequest{
			JobID:                job.JobID,
			Phase:                ph.Name,
			RequiredCapabilities: phCaps,
			Overhead: BudgetOverhead{
				SystemTokens:   job.SystemTokens,
				ContractTokens: contractTokens,
			},
			WholeJobUtilization: tuning.WholeJobUtilization,
			AllowWake:           true,
		})
		if err != nil {
			return DecompositionPlan{}, err
		}
		// Size chunks strictly against the Switchboard-returned worker settings.
		phaseWorker := alloc.Worker
		phaseBudget := TargetPayloadBudget(phaseWorker, BudgetOverhead{
			SystemTokens:   job.SystemTokens,
			ContractTokens: contractTokens,
		}, tuning.WholeJobUtilization)
		if phaseBudget <= 0 {
			return DecompositionPlan{}, fmt.Errorf("no_budget: specialist worker %q for phase %q has zero usable payload budget", phaseWorker.ID, ph.Name)
		}
		chunks := splitItemByType(ph.Name, fullPayload, tc, phaseBudget, tuning.OverlapLines, tuning.SeamStrategy)
		for ci, chunk := range chunks {
			unitSeq++
			uid := fmt.Sprintf("unit-%d", unitSeq)
			tok := EstimateTokens(chunk, tc)
			var deps []string
			if prevPhaseLastUnit != "" {
				deps = []string{prevPhaseLastUnit}
			}
			units = append(units, WorkUnit{
				ID:                   uid,
				Phase:                ph.Name,
				Title:                fmt.Sprintf("Phase %s (part %d/%d)", ph.Name, ci+1, len(chunks)),
				TargetWorkerID:       phaseWorker.ID,
				RequiredCapabilities: phCaps,
				ItemPaths:            allPaths,
				Payload:              chunk,
				PayloadTokens:        tok,
				SharedContract:       sharedContract,
				ContractTokens:       contractTokens,
				DependsOn:            deps,
				MergeHint:            fmt.Sprintf("phase=%s;part=%d/%d", ph.Name, ci+1, len(chunks)),
			})
			unitAlloc := alloc
			unitAlloc.UnitID = uid
			allocs = append(allocs, unitAlloc)
			prevPhaseLastUnit = uid
		}
	}

	plan := DecompositionPlan{
		JobID:                  job.JobID,
		TaskClass:              tc,
		PlannerWorkerID:        strongest.ID,
		UsedFallback:           true,
		FallbackReason:         reason,
		CoordinationMode:       CoordStaged,
		StitchRule:             defaultStitchForTask(tc, tuning.StitchRule),
		SharedContract:         sharedContract,
		Units:                  units,
		SwarmTiers:             tiers,
		SwitchboardAllocations: allocs,
	}
	if resolved != nil {
		plan.ResolvedModels = resolved.BestModels
	}
	return plan, nil
}

func deterministicFallbackPlan(
	job JobInput,
	tc TaskClass,
	ws []Worker,
	strongest Worker,
	tiers SwarmTiers,
	tuning TuningParams,
	reason string,
) (DecompositionPlan, error) {
	eligible := make([]Worker, 0, len(ws))
	for _, w := range ws {
		if !w.Awake {
			continue
		}
		if job.RoleFilter != "" && w.Role != job.RoleFilter && w.Role != RoleGeneral {
			continue
		}
		eligible = append(eligible, w)
	}
	if len(eligible) == 0 {
		return DecompositionPlan{}, errors.New("no_worker: no awake eligible worker for fallback")
	}
	sort.Slice(eligible, func(i, j int) bool {
		if eligible[i].NCtx != eligible[j].NCtx {
			return eligible[i].NCtx > eligible[j].NCtx
		}
		return eligible[i].ID < eligible[j].ID
	})

	sharedContract := buildSharedContract(job, tc)
	contractTokens := EstimateTokens(sharedContract, tc)

	primary := eligible[0]
	rawBudget := TargetPayloadBudget(primary, BudgetOverhead{
		SystemTokens:   job.SystemTokens,
		ContractTokens: contractTokens,
	}, tuning.WholeJobUtilization)
	if rawBudget <= 0 {
		return DecompositionPlan{}, fmt.Errorf("no_budget: worker %q has zero usable payload budget after overhead", primary.ID)
	}
	// Non-coding pieces are sized to the smallest awake model so that model
	// can take a piece too. Coding keeps its existing sizing.
	if NormalizeTaskClass(tc) != TaskCode {
		if small := smallestWorkerBudget(eligible, tc, BudgetOverhead{SystemTokens: job.SystemTokens, ContractTokens: contractTokens}); small > 0 && small < rawBudget {
			rawBudget = small
		}
	}

	var units []WorkUnit
	unitSeq := 0
	hasAnyDeps := false

	for _, item := range job.Items {
		itemTC := item.TaskClass
		if itemTC == "" {
			itemTC = classifyItem(item.Path, item.Content)
		}
		chunks := splitItemByType(item.Path, item.Content, itemTC, rawBudget, tuning.OverlapLines, tuning.SeamStrategy)
		// Only chain chunks within the same oversized item; independent items
		// stay dependency-free so distinct free workers execute them in parallel.
		prevChunkUnitID := ""
		for ci, chunk := range chunks {
			unitSeq++
			tok := EstimateTokens(chunk, tc)
			target := primary
			var fitting []Worker
			for k := len(eligible) - 1; k >= 0; k-- {
				cand := eligible[k]
				if TargetPayloadBudget(cand, BudgetOverhead{SystemTokens: job.SystemTokens, ContractTokens: contractTokens}, tuning.WholeJobUtilization) >= tok {
					fitting = append(fitting, cand)
				}
			}
			if len(fitting) > 0 {
				target = fitting[(unitSeq-1)%len(fitting)]
			}
			uid := fmt.Sprintf("unit-%d", unitSeq)
			var deps []string
			if (tuning.CoordinationMode == CoordStaged || tuning.CoordinationMode == CoordCheckpointed) && prevChunkUnitID != "" {
				deps = []string{prevChunkUnitID}
				hasAnyDeps = true
			}
			units = append(units, WorkUnit{
				ID:             uid,
				Title:          fmt.Sprintf("%s (part %d/%d)", item.Path, ci+1, len(chunks)),
				TargetWorkerID: target.ID,
				ItemPaths:      []string{item.Path},
				Payload:        chunk,
				PayloadTokens:  tok,
				SharedContract: sharedContract,
				ContractTokens: contractTokens,
				DependsOn:      deps,
				MergeHint:      fmt.Sprintf("path=%s;part=%d/%d", item.Path, ci+1, len(chunks)),
			})
			prevChunkUnitID = uid
		}
	}

	coordMode := tuning.CoordinationMode
	if len(units) == 1 {
		coordMode = CoordWhole
	} else if len(units) > 1 && !hasAnyDeps {
		coordMode = CoordParallel
	}
	return DecompositionPlan{
		JobID:            job.JobID,
		TaskClass:        tc,
		PlannerWorkerID:  strongest.ID,
		UsedFallback:     true,
		FallbackReason:   reason,
		CoordinationMode: coordMode,
		StitchRule:       defaultStitchForTask(tc, tuning.StitchRule),
		SharedContract:   sharedContract,
		Units:            units,
		SwarmTiers:       tiers,
	}, nil
}

// Language-general top-level structural boundary pattern covering Go, Python,
// JS/TS, Rust, C/C++, Java, C#, SQL, Shell, Ruby, etc.
var codeBoundaryRe = regexp.MustCompile(`^(?:funcs|types|defs|asyncs+defs|classs|exports+(?:defaults+)?(?:asyncs+)?(?:function|class|interface|type|const)s|functions|fns|pubs+(?:asyncs+)?(?:fn|struct|enum|trait|impl)s|impl|structs|enums|interfaces|modules|CREATEs+(?:TABLE|VIEW|FUNCTION|INDEX))`)

var headingBoundaryRe = regexp.MustCompile(`^#{1,6}s+`)

func splitItemByType(path, content string, tc TaskClass, maxTokens int, overlapLines int, seam SeamStrategy) []string {
	if EstimateTokens(content, tc) <= maxTokens {
		return []string{content}
	}
	maxBytes := int(float64(maxTokens) * EffectiveBytesPerToken(content, tc))
	if maxBytes < 64 {
		maxBytes = 64
	}
	switch tc {
	case TaskTable:
		return splitTable(content, maxBytes)
	case TaskCode:
		return splitByBoundaries(content, maxBytes, overlapLines, func(line string) bool {
			t := strings.TrimSpace(line)
			if seam == SeamCoarseModule {
				return codeBoundaryRe.MatchString(t)
			}
			return t == "" || codeBoundaryRe.MatchString(t)
		})
	case TaskProse, TaskResearch, TaskWriting, TaskReview, TaskPlanning, TaskGeneral:
		return splitByBoundaries(content, maxBytes, overlapLines, func(line string) bool {
			t := strings.TrimSpace(line)
			if seam == SeamCoarseModule {
				return headingBoundaryRe.MatchString(t)
			}
			return t == "" || headingBoundaryRe.MatchString(t) || strings.HasPrefix(t, "---")
		})
	default:
		return splitByBoundaries(content, maxBytes, overlapLines, func(line string) bool {
			t := strings.TrimSpace(line)
			return t == "" || headingBoundaryRe.MatchString(t) || codeBoundaryRe.MatchString(t)
		})
	}
}

func splitTable(content string, maxBytes int) []string {
	lines := strings.Split(content, "\n")
	if len(lines) <= 2 {
		return []string{content}
	}
	headerLines := []string{lines[0]}
	startIdx := 1
	if len(lines) > 1 && strings.Contains(lines[1], "---") && strings.Contains(lines[1], "|") {
		headerLines = append(headerLines, lines[1])
		startIdx = 2
	}
	header := strings.Join(headerLines, "\n")
	var chunks []string
	cur := []string{header}
	curBytes := len(header)

	for i := startIdx; i < len(lines); i++ {
		row := lines[i]
		if curBytes+len(row)+1 > maxBytes && len(cur) > 1 {
			chunks = append(chunks, strings.Join(cur, "\n"))
			cur = []string{header, row}
			curBytes = len(header) + len(row) + 1
		} else {
			cur = append(cur, row)
			curBytes += len(row) + 1
		}
	}
	if len(cur) > 1 || len(chunks) == 0 {
		chunks = append(chunks, strings.Join(cur, "\n"))
	}
	return chunks
}

func splitByBoundaries(content string, maxBytes int, overlapLines int, isBoundary func(string) bool) []string {
	lines := strings.Split(content, "\n")
	if overlapLines < 0 {
		overlapLines = 0
	}
	var chunks []string
	start := 0
	for start < len(lines) {
		end := start
		bytes := 0
		lastBoundary := -1
		for end < len(lines) {
			lineLen := len(lines[end]) + 1
			if bytes+lineLen > maxBytes && end > start {
				break
			}
			if end > start && isBoundary(lines[end]) {
				lastBoundary = end
			}
			bytes += lineLen
			end++
		}
		if end == start {
			line := lines[start]
			for off := 0; off < len(line); off += maxBytes {
				hi := minInt(off+maxBytes, len(line))
				chunks = append(chunks, line[off:hi])
			}
			start++
			continue
		}
		cut := end
		if end < len(lines) && lastBoundary > start {
			cut = lastBoundary
		}
		chunks = append(chunks, strings.Join(lines[start:cut], "\n"))
		if cut >= len(lines) {
			break
		}
		nextStart := cut - overlapLines
		if nextStart <= start {
			nextStart = cut
		}
		start = nextStart
	}
	return chunks
}

// Recombine stitches unit outputs back together according to the plan's
// StitchRule (handling overlap deduplication and table header deduplication).
func Recombine(plan DecompositionPlan, unitOutputs map[string]string) (string, error) {
	if len(plan.Units) == 0 {
		return "", errors.New("cannot recombine empty plan")
	}
	ordered := make([]string, 0, len(plan.Units))
	for _, u := range plan.Units {
		out, ok := unitOutputs[u.ID]
		if !ok {
			return "", fmt.Errorf("missing output for unit %q", u.ID)
		}
		ordered = append(ordered, out)
	}
	if len(ordered) == 1 {
		return ordered[0], nil
	}
	switch plan.StitchRule {
	case StitchTableUnion:
		return stitchTableUnion(ordered), nil
	case StitchOverlapDedup, StitchContractVerify:
		return stitchOverlapDedup(ordered), nil
	default:
		return strings.Join(ordered, "\n"), nil
	}
}

func stitchTableUnion(parts []string) string {
	if len(parts) == 0 {
		return ""
	}
	firstLines := strings.Split(parts[0], "\n")
	header := ""
	if len(firstLines) > 0 {
		header = firstLines[0]
	}
	hasMdSep := len(firstLines) > 1 && strings.Contains(firstLines[1], "---") && strings.Contains(firstLines[1], "|")
	out := append([]string(nil), firstLines...)
	for _, p := range parts[1:] {
		lines := strings.Split(p, "\n")
		skip := 0
		if len(lines) > 0 && lines[0] == header {
			skip = 1
			if hasMdSep && len(lines) > 1 && lines[1] == firstLines[1] {
				skip = 2
			}
		}
		out = append(out, lines[skip:]...)
	}
	return strings.Join(out, "\n")
}

func stitchOverlapDedup(parts []string) string {
	acc := strings.Split(parts[0], "\n")
	for _, p := range parts[1:] {
		next := strings.Split(p, "\n")
		maxOv := minInt(len(acc), len(next))
		if maxOv > 60 {
			maxOv = 60
		}
		overlap := 0
		for k := maxOv; k >= 1; k-- {
			match := true
			for j := 0; j < k; j++ {
				if acc[len(acc)-k+j] != next[j] {
					match = false
					break
				}
			}
			if match {
				overlap = k
				break
			}
		}
		acc = append(acc, next[overlap:]...)
	}
	return strings.Join(acc, "\n")
}

func joinAllItems(items []InputItem) string {
	if len(items) == 1 {
		return items[0].Content
	}
	var b strings.Builder
	for i, it := range items {
		if i > 0 {
			b.WriteString("\n")
		}
		b.WriteString("=== FILE: ")
		b.WriteString(it.Path)
		b.WriteString(" ===\n")
		b.WriteString(it.Content)
	}
	return b.String()
}

func buildSharedContract(job JobInput, tc TaskClass) string {
	paths := make([]string, 0, len(job.Items))
	for _, it := range job.Items {
		paths = append(paths, it.Path)
	}
	sort.Strings(paths)
	return fmt.Sprintf("Objective: %s | TaskClass: %s | Items: %s | Invariants: preserve interfaces, terminology, schema, and fail-closed safety.",
		strings.TrimSpace(job.Objective), tc, strings.Join(paths, ", ")) + intakeContractSuffix(job)
}

// intakeContractSuffix adds the intake brief and the original request to the shared contract.
func intakeContractSuffix(job JobInput) string {
	out := ""
	if strings.TrimSpace(job.IntakeBrief) != "" {
		out += " | Intake brief: " + strings.TrimSpace(job.IntakeBrief)
	}
	if strings.TrimSpace(job.OriginalObjective) != "" && strings.TrimSpace(job.OriginalObjective) != strings.TrimSpace(job.Objective) {
		out += " | Original request: " + strings.TrimSpace(job.OriginalObjective)
	}
	return out
}

func defaultStitchForTask(tc TaskClass, tuned StitchRule) StitchRule {
	if tc == TaskTable {
		return StitchTableUnion
	}
	if tuned != "" {
		return tuned
	}
	return StitchStrictBoundary
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
