package swarmdecomp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// JobStatus is the lifecycle state of a chunked swarm job.
type JobStatus string

const (
	JobStatusQueued      JobStatus = "queued"
	JobStatusPlanning    JobStatus = "planning"
	JobStatusRunning     JobStatus = "running"
	JobStatusRecombining JobStatus = "recombining"
	JobStatusChecking    JobStatus = "checking"
	JobStatusCompleted   JobStatus = "completed"
	JobStatusFailed      JobStatus = "failed"
	JobStatusCanceled    JobStatus = "canceled"
	JobStatusInterrupted JobStatus = "interrupted"
)

// UnitStatus is the lifecycle state of one decomposed WorkUnit.
type UnitStatus string

const (
	UnitStatusPending   UnitStatus = "pending"
	UnitStatusRunning   UnitStatus = "running"
	UnitStatusVerifying UnitStatus = "verifying"
	UnitStatusRetrying  UnitStatus = "retrying"
	UnitStatusCompleted UnitStatus = "completed"
	UnitStatusFailed    UnitStatus = "failed"
	UnitStatusCanceled  UnitStatus = "canceled"
)

// DispatchLimits bounds a single unit dispatch to a worker.
type DispatchLimits struct {
	MaxTokens      int `json:"max_tokens,omitempty"`
	MaxWallSeconds int `json:"max_wall_seconds,omitempty"`
	MaxBytes       int `json:"max_bytes,omitempty"`
}

// UnitDispatchRequest carries one WorkUnit execution request to a local or
// remote worker. Shaped to align directly with internal/node/remotejob.Unit.
type UnitDispatchRequest struct {
	DispatchID          string         `json:"dispatch_id"`
	JobID               string         `json:"job_id"`
	UnitID              string         `json:"unit_id"`
	Attempt             int            `json:"attempt"`
	Role                WorkerRole     `json:"role"`
	Worker              Worker         `json:"worker"`
	SystemPrompt        string         `json:"system_prompt"`
	Prompt              string         `json:"prompt"`
	RequiredModelFamily string         `json:"required_model_family,omitempty"`
	ExcludeModelFamily  string         `json:"exclude_model_family,omitempty"`
	PassCondition       string         `json:"pass_condition,omitempty"`
	Limits              DispatchLimits `json:"limits,omitempty"`
	DisableThinking     bool           `json:"disable_thinking,omitempty"`
	ResponseSchema      map[string]any `json:"response_schema,omitempty"`
}

// UnitDispatchResult is the raw model response and usage evidence from one
// unit dispatch. Shaped to align directly with internal/node/remotejob.Result.
type UnitDispatchResult struct {
	DispatchID       string `json:"dispatch_id"`
	Content          string `json:"content"`
	FinishReason     string `json:"finish_reason,omitempty"`
	PromptTokens     int    `json:"prompt_tokens,omitempty"`
	CompletionTokens int    `json:"completion_tokens,omitempty"`
	// ReasoningTokens is the thinking part of CompletionTokens when the
	// server reports it separately; 0 when it is not reported.
	ReasoningTokens int    `json:"reasoning_tokens,omitempty"`
	DurationMS       int64  `json:"duration_ms,omitempty"`
	MachineID        string `json:"machine_id,omitempty"`
	MachineLabel     string `json:"machine_label,omitempty"`
	Model            string `json:"model,omitempty"`
	ModelFamily      string `json:"model_family,omitempty"`
}

// UnitDispatcher submits work units to local or paired remote machines.
// Swappable: default HTTPUnitDispatcher talks to OpenAI-compatible endpoints;
// a remotejob.Dispatcher adapter plugs in for paired cross-machine execution.
type UnitDispatcher interface {
	Submit(ctx context.Context, req UnitDispatchRequest) (UnitDispatchResult, error)
	Cancel(ctx context.Context, dispatchID string) error
}

// SwapRequest asks either the local lifecycle manager or a paired machine to
// switch to an already-configured model profile. Never carries binary paths,
// raw argv, or addresses.
type SwapRequest struct {
	JobID       string `json:"job_id"`
	UnitID      string `json:"unit_id"`
	MachineID   string `json:"machine_id"`
	ProfileName string `json:"profile_name"`
	Reason      string `json:"reason"`
	RequestedBy string `json:"requested_by,omitempty"`
}

// SwapState records a model swap attempt for user visibility.
type SwapState struct {
	MachineID   string    `json:"machine_id"`
	ProfileName string    `json:"profile_name"`
	Status      string    `json:"status"`
	Reason      string    `json:"reason,omitempty"`
	StartedAt   time.Time `json:"started_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// ModelSwapper is the narrow hook for local (lifecycle.ExecuteSchedule) or
// remote profile-name-only model swaps. Refusals are normal outcomes.
type ModelSwapper interface {
	RequestSwap(ctx context.Context, req SwapRequest) (SwapState, error)
}

// WorkerProvider returns the current live, awake, job-accepting workers from
// placement / pairing state. Called before every unit placement and retry so
// newly paired machines can receive work and departed machines stop getting it.
type WorkerProvider func(ctx context.Context) []Worker

// ChunkedJobRequest is the input to start a split-do-recombine job.
type ChunkedJobRequest struct {
	JobID            string      `json:"job_id,omitempty"`
	Objective        string      `json:"objective"`
	PassCondition    string      `json:"pass_condition"`
	TaskClass        TaskClass   `json:"task_class,omitempty"`
	RepoDir          string      `json:"repo_dir,omitempty"`
	BaseRef          string      `json:"base_ref,omitempty"`
	WorktreeRoot     string      `json:"worktree_root,omitempty"`
	BranchPrefix     string      `json:"branch_prefix,omitempty"`
	Files            []string    `json:"files,omitempty"`
	AllowedNewFiles  []string    `json:"allowed_new_files,omitempty"`
	Items            []InputItem `json:"items,omitempty"`
	VerifyCommand    []string    `json:"verify_command,omitempty"`
	VerifyWorkDir    string      `json:"verify_workdir,omitempty"`
	VerifyCheckName  string      `json:"verify_check_name,omitempty"`
	ForceDecompose   bool        `json:"force_decompose,omitempty"`
	MaxRetries       int         `json:"max_retries,omitempty"`
	MaxConflictRetry int         `json:"max_conflict_retries,omitempty"`
	UnitTimeoutSec   int         `json:"unit_timeout_sec,omitempty"`
	MaxOutputTokens  int         `json:"max_output_tokens,omitempty"`
	RequireChecker   bool        `json:"require_checker,omitempty"`
	Priority         int         `json:"priority,omitempty"`
	CheckBaseline    bool        `json:"check_baseline,omitempty"`
	Workers          []Worker    `json:"workers,omitempty"`
	// HandoffStyle selects "normal" (default) or "compact" for messages that
	// models pass to each other. Empty uses the runner default, which is normal.
	HandoffStyle string `json:"handoff_style,omitempty"`
	// HandoffNormalModels lists model or worker ids that stay on normal
	// English even when compact handoffs are on (per-model fallback).
	HandoffNormalModels []string `json:"handoff_normal_models,omitempty"`
	// IntakeBrief is the rewritten brief from prompt intake, added to the
	// shared contract every worker gets. Empty when intake did not run.
	IntakeBrief string `json:"intake_brief,omitempty"`
	// OriginalObjective is the objective as the person wrote it, kept for reference.
	OriginalObjective string `json:"original_objective,omitempty"`
	// AllowCloud lets this one job use cloud models. Default false.
	AllowCloud bool `json:"allow_cloud,omitempty"`
	// LocalOnly marks a job whose files are private and must stay on the
	// owner's own machines. Cloud models are blocked even if AllowCloud is set.
	LocalOnly bool `json:"local_only,omitempty"`
}

// UnitProgress tracks live status, placement, retries, and evidence for one unit.
type UnitProgress struct {
	UnitID           string                 `json:"unit_id"`
	Title            string                 `json:"title"`
	Status           UnitStatus             `json:"status"`
	MachineID        string                 `json:"machine_id,omitempty"`
	ModelID          string                 `json:"model_id,omitempty"`
	ModelFamily      string                 `json:"model_family,omitempty"`
	AllowedPaths     []string               `json:"allowed_paths,omitempty"`
	ModifiedPaths    []string               `json:"modified_paths,omitempty"`
	DependsOn        []string               `json:"depends_on,omitempty"`
	BranchName       string                 `json:"branch_name,omitempty"`
	WorktreePath     string                 `json:"worktree_path,omitempty"`
	Attempts         int                    `json:"attempts"`
	PromptTokens     int                    `json:"prompt_tokens"`
	CompletionTokens int                    `json:"completion_tokens"`
	DurationMS       int64                  `json:"duration_ms"`
	FinishReason     string                 `json:"finish_reason,omitempty"`
	FailureReason    string                 `json:"failure_reason,omitempty"`
	FailureHistory   []string               `json:"failure_history,omitempty"`
	Verification     []VerificationEvidence `json:"verification,omitempty"`
	StartedAt        *time.Time             `json:"started_at,omitempty"`
	FinishedAt       *time.Time             `json:"finished_at,omitempty"`
}

// CheckerReview records the independent cross-family review of the combined result.
type CheckerReview struct {
	Status           string    `json:"status"`
	MachineID        string    `json:"machine_id,omitempty"`
	ModelID          string    `json:"model_id,omitempty"`
	ModelFamily      string    `json:"model_family,omitempty"`
	WorkerFamilies   []string  `json:"worker_families,omitempty"`
	Summary          string    `json:"summary,omitempty"`
	Reason           string    `json:"reason,omitempty"`
	PromptTokens     int       `json:"prompt_tokens,omitempty"`
	CompletionTokens int       `json:"completion_tokens,omitempty"`
	DurationMS       int64     `json:"duration_ms,omitempty"`
	ReviewedAt       time.Time `json:"reviewed_at,omitempty"`
}

// RecombineState records the git merge, conflict handling, combined verification,
// and detector output.
type RecombineState struct {
	Status               string                `json:"status"`
	MergedBranch         string                `json:"merged_branch,omitempty"`
	MergedWorktree       string                `json:"merged_worktree,omitempty"`
	OverlappingFiles     []string              `json:"overlapping_files,omitempty"`
	ConflictEvents       []string              `json:"conflict_events,omitempty"`
	CombinedVerification *VerificationEvidence `json:"combined_verification,omitempty"`
	PreRecombineReview   *PlanReviewReport     `json:"pre_recombine_review,omitempty"`
	Detection            *DetectionReport      `json:"detection,omitempty"`
	MergedText           string                `json:"merged_text,omitempty"`
	Error                string                `json:"error,omitempty"`
}

// JobState is the full restart-durable state of a chunked job.
type JobState struct {
	JobID                 string             `json:"job_id"`
	Status                JobStatus          `json:"status"`
	Phase                 string             `json:"phase"`
	Objective             string             `json:"objective"`
	PassCondition         string             `json:"pass_condition"`
	TaskClass             TaskClass          `json:"task_class,omitempty"`
	RepoDir               string             `json:"repo_dir,omitempty"`
	BaseRef               string             `json:"base_ref,omitempty"`
	Plan                  *DecompositionPlan `json:"plan,omitempty"`
	Units                 []UnitProgress     `json:"units"`
	ActiveSwaps           []SwapState        `json:"active_swaps,omitempty"`
	Recombine             RecombineState     `json:"recombine"`
	Checker               CheckerReview      `json:"checker"`
	// HandoffStyle is the style requested for this job ("normal" or "compact").
	HandoffStyle string `json:"handoff_style,omitempty"`
	// Handoffs keeps every raw model reply that was passed on, with the
	// plain-English rendering shown to the user.
	Handoffs []HandoffRecord `json:"handoffs,omitempty"`
	// UserView is the combined result in plain English for the user.
	UserView string `json:"user_view,omitempty"`
	// DetectedTaskClass is the kind the runner used after alias and cue detection.
	DetectedTaskClass TaskClass `json:"detected_task_class,omitempty"`
	// MissingParts names independent parts that failed, for partial results.
	MissingParts []string `json:"missing_parts,omitempty"`
	// Notices are visible notes, such as when a model was given less than the full text.
	Notices []string `json:"notices,omitempty"`
	// ArtifactPath is the full result saved on disk, never cut short.
	ArtifactPath   string `json:"artifact_path,omitempty"`
	ArtifactBytes  int    `json:"artifact_bytes,omitempty"`
	ArtifactSHA256 string `json:"artifact_sha256,omitempty"`
	TotalPromptTokens     int                `json:"total_prompt_tokens"`
	TotalCompletionTokens int                `json:"total_completion_tokens"`
	WaitingForModel       string             `json:"waiting_for_model,omitempty"`
	WaitingSince          *time.Time         `json:"waiting_since,omitempty"`
	SplitReason           string             `json:"split_reason,omitempty"`
	VerifyCommand         []string           `json:"verify_command,omitempty"`
	AppliedAt             *time.Time         `json:"applied_at,omitempty"`
	Error                 string             `json:"error,omitempty"`
	CreatedAt             time.Time          `json:"created_at"`
	UpdatedAt             time.Time          `json:"updated_at"`
	FinishedAt            *time.Time         `json:"finished_at,omitempty"`
}

// JobSummary is the compact view returned by ListJobs.
type JobSummary struct {
	JobID          string     `json:"job_id"`
	Status         JobStatus  `json:"status"`
	Phase          string     `json:"phase"`
	Objective      string     `json:"objective"`
	TotalUnits     int        `json:"total_units"`
	CompletedUnits int        `json:"completed_units"`
	FailedUnits    int        `json:"failed_units"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
	Error          string     `json:"error,omitempty"`
}

// JobRunnerConfig configures a JobRunner.
type JobRunnerConfig struct {
	StateDir       string
	WorktreeRoot   string
	Planner        PlannerClient
	Refiner        *Refiner
	Watchdog       *StallWatchdog
	Dispatcher     UnitDispatcher
	CommandRunner  CommandRunner
	WorkerProvider WorkerProvider
	Swapper        ModelSwapper
	// BusyProbe checks whether a worker is currently busy. If known is false
	// (probe failed), the runner treats the worker as unknown, never as free.
	BusyProbe      func(ctx context.Context, w Worker) (busy bool, known bool)
	// HandoffStyle is the default style for model-to-model handoffs.
	// Empty or "normal" keeps today's prompts unchanged.
	HandoffStyle HandoffStyle
	// HandoffNormalModels lists model or worker ids that stay on normal English.
	HandoffNormalModels []string
	ModelBusyProbe ModelBusyProbe
	MaxQueueWait   time.Duration
	PoolConfig     PoolConfig
	Clock          func() time.Time
}

// JobRunner orchestrates split -> dispatch -> sandboxed verify -> git merge &
// conflict bounce-back -> cross-family checker -> RecombineAndRecord, with
// durable JSON persistence on disk.
type JobRunner struct {
	cfg         JobRunnerConfig
	mu          sync.Mutex
	jobs        map[string]*jobEntry
	slots       map[string]chan struct{}
	waitingPrio map[string]int
	slotsMu     sync.Mutex
}

type jobEntry struct {
	state      JobState
	req        ChunkedJobRequest
	cancel     context.CancelFunc
	done       chan struct{}
	accepted   map[string]bool
	activeDisp map[string]string
	// handoffNormalModels holds models that fell back to normal English
	// during this job because a compact reply was incomplete.
	handoffNormalModels map[string]bool
}

// NewJobRunner creates a JobRunner and reloads any persisted job states from
// <StateDir>/jobs so state survives a restart of HandySwarm.
func NewJobRunner(cfg JobRunnerConfig) (*JobRunner, error) {
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.Dispatcher == nil {
		cfg.Dispatcher = NewHTTPUnitDispatcher(HTTPUnitDispatcherConfig{})
	}
	if cfg.CommandRunner == nil {
		cfg.CommandRunner = NewSandboxedCommandRunner(SandboxRunnerConfig{})
	}
	if cfg.Refiner == nil {
		var err error
		cfg.Refiner, err = OpenRefiner(cfg.StateDir)
		if err != nil {
			return nil, err
		}
	}
	if cfg.Watchdog == nil {
		cfg.Watchdog = NewStallWatchdog(WatchdogConfig{}, nil)
	}
	r := &JobRunner{
		cfg:         cfg,
		jobs:        make(map[string]*jobEntry),
		slots:       make(map[string]chan struct{}),
		waitingPrio: make(map[string]int),
	}
	if stringsTrimNonEmpty(cfg.StateDir) {
		if err := os.MkdirAll(r.jobsDir(), 0o700); err != nil {
			return nil, fmt.Errorf("create jobs state dir: %w", err)
		}
		if err := r.loadPersistedJobs(); err != nil {
			return nil, err
		}
	}
	mq := NewModelQueue(ModelQueueConfig{
		MaxQueueWait: cfg.MaxQueueWait,
		BusyProbe:    cfg.ModelBusyProbe,
		Clock:        cfg.Clock,
		OnWaitChange: func(jobID, waitingModel string) {
			r.mu.Lock()
			entry, ok := r.jobs[jobID]
			r.mu.Unlock()
			if !ok {
				return
			}
			r.updateState(entry, func(st *JobState) {
				st.WaitingForModel = waitingModel
				if waitingModel != "" {
					now := r.cfg.Clock()
					st.WaitingSince = &now
				} else {
					st.WaitingSince = nil
				}
			})
		},
	})
	if _, already := r.cfg.Dispatcher.(*QueuedDispatcher); !already {
		r.cfg.Dispatcher = &QueuedDispatcher{Inner: r.cfg.Dispatcher, Queue: mq}
	}
	return r, nil
}

func (r *JobRunner) jobsDir() string {
	return filepath.Join(r.cfg.StateDir, "jobs")
}

func (r *JobRunner) jobFilePath(jobID string) string {
	return filepath.Join(r.jobsDir(), SanitizeBranchSegment(jobID)+".json")
}

func (r *JobRunner) loadPersistedJobs() error {
	entries, err := os.ReadDir(r.jobsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	now := r.cfg.Clock()
	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(r.jobsDir(), de.Name()))
		if err != nil {
			continue
		}
		var st JobState
		if err := json.Unmarshal(raw, &st); err != nil || st.JobID == "" {
			continue
		}
		if st.Status == JobStatusQueued || st.Status == JobStatusPlanning ||
			st.Status == JobStatusRunning || st.Status == JobStatusRecombining ||
			st.Status == JobStatusChecking {
			st.Status = JobStatusInterrupted
			st.Error = "interrupted by node restart"
			st.UpdatedAt = now
			_ = r.persistStateLocked(st)
		}
		done := make(chan struct{})
		close(done)
		r.jobs[st.JobID] = &jobEntry{
			state:      st,
			done:       done,
			accepted:   make(map[string]bool),
			activeDisp: make(map[string]string),
		}
	}
	return nil
}

func (r *JobRunner) persistStateLocked(st JobState) error {
	if !stringsTrimNonEmpty(r.cfg.StateDir) {
		return nil
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	target := r.jobFilePath(st.JobID)
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, target)
}

func cloneJobState(st JobState) JobState {
	raw, err := json.Marshal(st)
	if err != nil {
		return st
	}
	var out JobState
	if err := json.Unmarshal(raw, &out); err != nil {
		return st
	}
	return out
}

// StartJob validates the request, persists initial state, and begins running
// the job asynchronously. Use WaitJob to block until completion.
func (r *JobRunner) StartJob(_ context.Context, req ChunkedJobRequest) (JobState, error) {
	if !stringsTrimNonEmpty(req.Objective) {
		return JobState{}, errors.New("objective is required")
	}
	if _, ok := NormalizeHandoffStyle(req.HandoffStyle); !ok {
		return JobState{}, fmt.Errorf("handoff_style must be \"normal\" or \"compact\", got %q", req.HandoffStyle)
	}
	if !stringsTrimNonEmpty(req.PassCondition) {
		return JobState{}, errors.New("pass_condition is required")
	}
	if len(req.Files) == 0 && len(req.Items) == 0 {
		return JobState{}, errors.New("at least one file or input item is required")
	}
	if len(req.Files) > 0 && !stringsTrimNonEmpty(req.RepoDir) {
		return JobState{}, errors.New("repo_dir is required when files are specified")
	}
	if req.JobID == "" {
		req.JobID = fmt.Sprintf("job-%d", r.cfg.Clock().UnixNano())
	}
	if len(req.VerifyCommand) > 0 {
		if err := PreflightVerifyCommand(req.VerifyCommand); err != nil {
			return JobState{}, err
		}
	}
	if req.BaseRef == "" {
		req.BaseRef = "HEAD"
	}
	if stringsTrimNonEmpty(req.RepoDir) && req.BaseRef == "HEAD" {
		if sha, err := resolveGitHEAD(req.RepoDir); err == nil && sha != "" {
			req.BaseRef = sha
		}
	}
	if req.MaxRetries <= 0 {
		req.MaxRetries = 2
	}
	if req.MaxConflictRetry <= 0 {
		req.MaxConflictRetry = 1
	}
	if req.UnitTimeoutSec <= 0 {
		req.UnitTimeoutSec = 180
	}
	if req.MaxOutputTokens <= 0 {
		req.MaxOutputTokens = 8192
	}
	if req.VerifyCheckName == "" {
		req.VerifyCheckName = "unit_tests"
	}

	now := r.cfg.Clock()
	st := JobState{
		JobID:         req.JobID,
		Status:        JobStatusQueued,
		Phase:         "queued",
		Objective:     req.Objective,
		PassCondition: req.PassCondition,
		TaskClass:     req.TaskClass,
		RepoDir:       req.RepoDir,
		BaseRef:       req.BaseRef,
		VerifyCommand: append([]string(nil), req.VerifyCommand...),
		Recombine:     RecombineState{Status: "pending"},
		Checker:       CheckerReview{Status: "pending"},
		HandoffStyle:  string(r.requestedHandoffStyle(req)),
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	runCtx, cancel := context.WithCancel(context.Background())
	entry := &jobEntry{
		state:      st,
		req:        req,
		cancel:     cancel,
		done:       make(chan struct{}),
		accepted:   make(map[string]bool),
		activeDisp: make(map[string]string),
	}

	r.mu.Lock()
	if _, exists := r.jobs[req.JobID]; exists {
		r.mu.Unlock()
		cancel()
		return JobState{}, fmt.Errorf("job %q already exists", req.JobID)
	}
	r.jobs[req.JobID] = entry
	if err := r.persistStateLocked(st); err != nil {
		delete(r.jobs, req.JobID)
		r.mu.Unlock()
		cancel()
		return JobState{}, fmt.Errorf("persist initial job state: %w", err)
	}
	snap := cloneJobState(st)
	r.mu.Unlock()

	go r.runJob(runCtx, entry, req)
	return snap, nil
}

// WaitJob waits for a job to finish or ctx to expire and returns its latest state.
func (r *JobRunner) WaitJob(ctx context.Context, jobID string) (JobState, error) {
	r.mu.Lock()
	entry, ok := r.jobs[jobID]
	r.mu.Unlock()
	if !ok {
		return JobState{}, fmt.Errorf("job %q not found", jobID)
	}
	select {
	case <-entry.done:
		return r.GetJob(jobID)
	case <-ctx.Done():
		return JobState{}, ctx.Err()
	}
}

// GetJob returns a deep copy of a job state.
func (r *JobRunner) GetJob(jobID string) (JobState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.jobs[jobID]
	if !ok {
		return JobState{}, fmt.Errorf("job %q not found", jobID)
	}
	return cloneJobState(entry.state), nil
}

// ListJobs returns summaries of all known jobs, newest first.
func (r *JobRunner) ListJobs() []JobSummary {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]JobSummary, 0, len(r.jobs))
	for _, entry := range r.jobs {
		st := entry.state
		var completed, failed int
		for _, u := range st.Units {
			switch u.Status {
			case UnitStatusCompleted:
				completed++
			case UnitStatusFailed:
				failed++
			}
		}
		out = append(out, JobSummary{
			JobID:          st.JobID,
			Status:         st.Status,
			Phase:          st.Phase,
			Objective:      st.Objective,
			TotalUnits:     len(st.Units),
			CompletedUnits: completed,
			FailedUnits:    failed,
			CreatedAt:      st.CreatedAt,
			UpdatedAt:      st.UpdatedAt,
			FinishedAt:     st.FinishedAt,
			Error:          st.Error,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

// CancelJob cancels an in-flight job and any active unit dispatches.
func (r *JobRunner) CancelJob(ctx context.Context, jobID string) (JobState, error) {
	r.mu.Lock()
	entry, ok := r.jobs[jobID]
	if !ok {
		r.mu.Unlock()
		return JobState{}, fmt.Errorf("job %q not found", jobID)
	}
	cancel := entry.cancel
	done := entry.done
	active := make([]string, 0, len(entry.activeDisp))
	for _, dispID := range entry.activeDisp {
		if dispID != "" {
			active = append(active, dispID)
		}
	}
	if entry.state.Status != JobStatusCompleted && entry.state.Status != JobStatusFailed {
		now := r.cfg.Clock()
		entry.state.Status = JobStatusCanceled
		entry.state.Phase = "canceled"
		entry.state.UpdatedAt = now
		entry.state.FinishedAt = &now
		for i := range entry.state.Units {
			if entry.state.Units[i].Status == UnitStatusPending || entry.state.Units[i].Status == UnitStatusRunning ||
				entry.state.Units[i].Status == UnitStatusVerifying || entry.state.Units[i].Status == UnitStatusRetrying {
				entry.state.Units[i].Status = UnitStatusCanceled
			}
		}
		_ = r.persistStateLocked(entry.state)
	}
	snap := cloneJobState(entry.state)
	r.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	for _, dispID := range active {
		_ = r.cfg.Dispatcher.Cancel(ctx, dispID)
	}
	// Wait for the job goroutine to stop so it cannot write the job file after
	// the caller considers the job finished.
	if done != nil && cancel != nil {
		select {
		case <-done:
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
		if latest, gErr := r.GetJob(jobID); gErr == nil {
			snap = latest
		}
	}
	return snap, nil
}

func (r *JobRunner) updateState(entry *jobEntry, fn func(*JobState)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	fn(&entry.state)
	entry.state.UpdatedAt = r.cfg.Clock()
	_ = r.persistStateLocked(entry.state)
}

func (r *JobRunner) failJob(entry *jobEntry, phase, reason string) {
	now := r.cfg.Clock()
	r.updateState(entry, func(st *JobState) {
		if st.Status == JobStatusCanceled {
			return
		}
		st.Status = JobStatusFailed
		st.Phase = phase
		st.Error = reason
		st.FinishedAt = &now
	})
}

func (r *JobRunner) liveWorkers(ctx context.Context, req ChunkedJobRequest) []Worker {
	var raw []Worker
	if r.cfg.WorkerProvider != nil {
		raw = r.cfg.WorkerProvider(ctx)
	} else {
		raw = req.Workers
	}
	out := make([]Worker, 0, len(raw))
	for _, w := range raw {
		if !w.Awake || w.HardwareOffline {
			continue
		}
		if w.IsCloud && !cloudAllowed(req) {
			continue
		}
		out = append(out, w)
	}
	return out
}

func (r *JobRunner) workerProbeFree(ctx context.Context, w Worker) bool {
	if r.cfg.BusyProbe == nil {
		return true
	}
	busy, known := r.cfg.BusyProbe(ctx, w)
	// If a busy check fails (known == false), treat as unknown, never as free.
	return known && !busy
}

func (r *JobRunner) acquireWorkerSlot(ctx context.Context, w Worker) (func(), error) {
	return r.acquireWorkerSlotPriority(ctx, w, 0, false)
}

func (r *JobRunner) acquireWorkerSlotPriority(ctx context.Context, w Worker, priority int, isRetry bool) (func(), error) {
	limit := w.MaxConcurrency
	if limit <= 0 {
		limit = 1
	}
	r.slotsMu.Lock()
	ch, ok := r.slots[w.ID]
	if !ok || cap(ch) != limit {
		ch = make(chan struct{}, limit)
		r.slots[w.ID] = ch
	}
	if priority > r.waitingPrio[w.ID] {
		r.waitingPrio[w.ID] = priority
	}
	r.slotsMu.Unlock()

	// If this is a retry and a higher-priority job is waiting for this worker,
	// yield briefly so the higher-priority job goes first.
	if isRetry {
		for i := 0; i < 20; i++ {
			r.slotsMu.Lock()
			higher := r.waitingPrio[w.ID] > priority
			r.slotsMu.Unlock()
			if !higher {
				break
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(50 * time.Millisecond):
			}
		}
	}

	select {
	case ch <- struct{}{}:
		r.slotsMu.Lock()
		if r.waitingPrio[w.ID] == priority {
			delete(r.waitingPrio, w.ID)
		}
		r.slotsMu.Unlock()
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (r *JobRunner) runJob(ctx context.Context, entry *jobEntry, req ChunkedJobRequest) {
	defer close(entry.done)

	r.updateState(entry, func(st *JobState) {
		st.Status = JobStatusPlanning
		st.Phase = "planning"
	})

	initialWorkers := r.liveWorkers(ctx, req)
	if len(initialWorkers) == 0 {
		r.failJob(entry, "planning", "no live awake workers available")
		return
	}

	items, err := loadJobInputItems(req)
	if err != nil {
		r.failJob(entry, "planning", fmt.Sprintf("load input files: %v", err))
		return
	}

	wtRoot := req.WorktreeRoot
	if wtRoot == "" && stringsTrimNonEmpty(req.RepoDir) {
		if stringsTrimNonEmpty(r.cfg.WorktreeRoot) {
			wtRoot = r.cfg.WorktreeRoot
		} else if stringsTrimNonEmpty(r.cfg.StateDir) {
			wtRoot = filepath.Join(r.cfg.StateDir, "worktrees")
		}
	}

	statedKind := req.TaskClass
	tc := NormalizeTaskClass(req.TaskClass)
	if tc == "" {
		if cue := DetectTaskClassFromObjective(req.Objective); cue != "" && !stringsTrimNonEmpty(req.RepoDir) {
			tc = cue
		}
	}
	req.TaskClass = tc
	r.updateState(entry, func(st *JobState) {
		st.DetectedTaskClass = tc
	})

	jobIn := JobInput{
		JobID:          req.JobID,
		Objective:      req.Objective,
		TaskClass:      tc,
		WorktreeRoot:   wtRoot,
		BaseRef:        req.BaseRef,
		ForceDecompose: req.ForceDecompose,
		Items:          items,
		IntakeBrief:       req.IntakeBrief,
		OriginalObjective: req.OriginalObjective,
	}

	pipe, err := NewPipeline(r.cfg.PoolConfig, initialWorkers, r.cfg.Planner, r.cfg.Refiner)
	if err != nil {
		r.failJob(entry, "planning", fmt.Sprintf("init pipeline: %v", err))
		return
	}

	plan, err := pipe.PlanAndSize(ctx, jobIn)
	if err != nil {
		r.failJob(entry, "planning", fmt.Sprintf("decompose failed: %v", err))
		return
	}

	isCoding := stringsTrimNonEmpty(req.RepoDir)
	if !isCoding {
		for _, n := range fitTextUnitsToSmallestWorker(&plan, initialWorkers) {
			r.addNotice(entry, n)
		}
		for _, n := range reserveCheckerForChecking(&plan, initialWorkers) {
			r.addNotice(entry, n)
		}
		if k := slice2KindFor(statedKind, req, &plan); k != "" {
			plan.TaskClass = k
			if k == TaskTable {
				// Remember that this is a data processing job for the join.
				plan.TaskClass = "data_processing"
			}
			for _, n := range splitSlice2Plan(&plan, items, initialWorkers, k) {
				r.addNotice(entry, n)
			}
		}
	}
	for i := range plan.Units {
		if len(req.VerifyCommand) > 0 {
			plan.Units[i].VerificationCriteria = append(plan.Units[i].VerificationCriteria, VerificationCriterion{
				Name:            req.VerifyCheckName,
				Command:         strings.Join(req.VerifyCommand, " "),
				Required:        true,
				RequireNonEmpty: true,
			})
		}
		if isCoding && wtRoot != "" {
			if plan.Units[i].Worktree == nil {
				if spec, sErr := BuildWorktreeSpec(wtRoot, req.JobID, plan.Units[i].ID, req.BaseRef); sErr == nil {
					plan.Units[i].Worktree = &spec
				}
			}
			if plan.Units[i].Worktree != nil && stringsTrimNonEmpty(req.BranchPrefix) {
				prefix := SanitizeBranchSegment(req.BranchPrefix)
				plan.Units[i].Worktree.BranchName = fmt.Sprintf("%s/%s/%s",
					prefix, SanitizeBranchSegment(req.JobID), SanitizeBranchSegment(plan.Units[i].ID))
			}
		}
	}

	unitProgress := make([]UnitProgress, len(plan.Units))
	for i, u := range plan.Units {
		allowed := append([]string(nil), u.ItemPaths...)
		for _, nf := range req.AllowedNewFiles {
			if len(plan.Units) == 1 || newFileMatchesUnit(nf, u.ItemPaths) {
				allowed = append(allowed, nf)
			}
		}
		up := UnitProgress{
			UnitID:       u.ID,
			Title:        u.Title,
			Status:       UnitStatusPending,
			AllowedPaths: dedupePaths(allowed),
			DependsOn:    append([]string(nil), u.DependsOn...),
		}
		if u.Worktree != nil {
			up.BranchName = u.Worktree.BranchName
			up.WorktreePath = u.Worktree.WorktreePath
		}
		unitProgress[i] = up
	}

	r.updateState(entry, func(st *JobState) {
		st.Status = JobStatusRunning
		st.Phase = "executing_units"
		st.TaskClass = plan.TaskClass
		if st.DetectedTaskClass == "" {
			st.DetectedTaskClass = plan.TaskClass
		}
		planCopy := plan
		st.Plan = &planCopy
		if len(plan.Units) <= 1 {
			if (len(req.Workers) > 0 && len(req.Workers) <= 1) || (len(req.Workers) == 0 && r.cfg.WorkerProvider != nil && len(r.cfg.WorkerProvider(ctx)) <= 1) {
				st.SplitReason = "Only one suitable machine was available, so this job ran in one part."
			} else if !req.ForceDecompose {
				st.SplitReason = "HandySwarm kept this small job in one part on one machine. Choose Split across machines to force parallel parts."
			} else {
				st.SplitReason = "This task could not be split into independent parallel parts."
			}
		} else {
			st.SplitReason = ""
		}
		st.Units = unitProgress
	})

	var wtMgr *WorktreeManager
	if isCoding && wtRoot != "" {
		wtMgr, err = NewWorktreeManager(req.RepoDir, wtRoot)
		if err != nil {
			r.failJob(entry, "executing_units", fmt.Sprintf("init worktree manager: %v", err))
			return
		}
	}

	resultsByUnit, unitWorkers, err := r.executeUnitsDAG(ctx, entry, req, &plan, wtMgr)
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return
		}
		r.failJob(entry, "executing_units", err.Error())
		return
	}

	if err := r.recombineAndCheck(ctx, entry, req, pipe, &plan, wtMgr, resultsByUnit, unitWorkers); err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return
		}
		r.failJob(entry, "recombining", err.Error())
		return
	}

	now := r.cfg.Clock()
	r.updateState(entry, func(st *JobState) {
		if st.Status == JobStatusCanceled {
			return
		}
		if len(st.MissingParts) > 0 {
			st.Status = JobStatusCompletedPartial
			st.Phase = "completed_partial"
			st.FinishedAt = &now
			return
		}
		st.Status = JobStatusCompleted
		st.Phase = "completed"
		st.FinishedAt = &now
	})
}

func (r *JobRunner) executeUnitsDAG(
	ctx context.Context,
	entry *jobEntry,
	req ChunkedJobRequest,
	plan *DecompositionPlan,
	wtMgr *WorktreeManager,
) (map[string]UnitResult, map[string]Worker, error) {
	total := len(plan.Units)
	results := make(map[string]UnitResult, total)
	usedWorkers := make(map[string]Worker, total)
	completed := make(map[string]bool, total)
	launched := make(map[string]bool, total)
	failed := make(map[string]string)
	kind := kindOf(req, plan)
	codingJob := wtMgr != nil
	partialOK := allowsPartial(kind, codingJob)

	var mu sync.Mutex
	var firstErr error
	var wg sync.WaitGroup

	for {
		if ctx.Err() != nil {
			wg.Wait()
			return nil, nil, ctx.Err()
		}

		mu.Lock()
		if firstErr != nil {
			err := firstErr
			mu.Unlock()
			wg.Wait()
			return nil, nil, err
		}
		if len(completed) == total {
			mu.Unlock()
			break
		}

		readyIdx := make([]int, 0)
		for i, u := range plan.Units {
			if launched[u.ID] {
				continue
			}
			depsOK := true
			depFailed := false
			for _, dep := range u.DependsOn {
				if _, bad := failed[dep]; bad {
					depFailed = true
				}
				if !completed[dep] {
					depsOK = false
					break
				}
			}
			if depsOK && depFailed && partialOK {
				// A part that needed a failed part cannot be done honestly.
				launched[u.ID] = true
				failed[u.ID] = "depends on a part that failed"
				completed[u.ID] = true
				continue
			}
			if depsOK {
				readyIdx = append(readyIdx, i)
				launched[u.ID] = true
			}
		}
		mu.Unlock()

		for _, idx := range readyIdx {
			uIdx := idx
			wg.Add(1)
			mu.Lock()
			upstream := make(map[string]UnitResult, len(results))
			for k, v := range results {
				upstream[k] = v
			}
			missingUp := make(map[string]string, len(failed))
			for k, v := range failed {
				missingUp[k] = v
			}
			mu.Unlock()
			depText := ""
			if !codingJob {
				depText = dependencyBlock(plan.Units[uIdx], upstream, missingUp)
			}
			go func() {
				defer wg.Done()
				res, worker, err := r.executeOneUnit(ctx, entry, req, plan, uIdx, wtMgr, depText)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					if partialOK && ctx.Err() == nil {
						failed[plan.Units[uIdx].ID] = err.Error()
						completed[plan.Units[uIdx].ID] = true
						return
					}
					if firstErr == nil {
						firstErr = err
					}
					return
				}
				results[plan.Units[uIdx].ID] = res
				usedWorkers[plan.Units[uIdx].ID] = worker
				completed[plan.Units[uIdx].ID] = true
			}()
		}

		if len(readyIdx) == 0 {
			select {
			case <-ctx.Done():
				wg.Wait()
				return nil, nil, ctx.Err()
			case <-time.After(25 * time.Millisecond):
			}
		}
	}

	wg.Wait()
	if len(failed) > 0 {
		var missing []string
		for _, u := range plan.Units {
			if reason, bad := failed[u.ID]; bad {
				missing = append(missing, u.ID+" ("+u.Title+"): "+reason)
			}
		}
		if len(results) == 0 {
			return nil, nil, fmt.Errorf("every part failed: %s", strings.Join(missing, "; "))
		}
		r.updateState(entry, func(st *JobState) {
			st.MissingParts = missing
		})
	}
	return results, usedWorkers, nil
}

func (r *JobRunner) pickLiveWorkerForUnit(
	ctx context.Context,
	req ChunkedJobRequest,
	unit WorkUnit,
	preferredID string,
	excluded map[string]bool,
) (Worker, error) {
	live := r.liveWorkers(ctx, req)
	if len(live) == 0 {
		return Worker{}, errors.New("no live awake workers available")
	}

	candidates := make([]Worker, 0, len(live))
	for _, w := range live {
		if !excluded[w.ID] {
			candidates = append(candidates, w)
		}
	}
	if len(candidates) == 0 {
		candidates = live
	}
	// Keep checker workers out of ordinary parts whenever another worker is
	// available, including on retries.
	candidates = nonCheckerWorkers(candidates)

	if preferredID != "" {
		for _, w := range candidates {
			if w.ID == preferredID {
				return w, nil
			}
		}
	}

	oh := BudgetOverhead{ContractTokens: unit.ContractTokens}
	dec, err := PickWorkerWithCapabilities(candidates, RoleCoder, unit.RequiredCapabilities, unit.PayloadTokens, oh, DefaultWholeJobUtilization)
	if err == nil {
		for _, w := range candidates {
			if w.ID == dec.WorkerID {
				return w, nil
			}
		}
	}
	dec, err = PickWorkerWithCapabilities(candidates, "", unit.RequiredCapabilities, unit.PayloadTokens, oh, DefaultWholeJobUtilization)
	if err == nil {
		for _, w := range candidates {
			if w.ID == dec.WorkerID {
				return w, nil
			}
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].CapabilityScore > candidates[j].CapabilityScore
	})
	return candidates[0], nil
}

func (r *JobRunner) acceptUnitOnce(entry *jobEntry, unitID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if entry.accepted[unitID] {
		return false
	}
	entry.accepted[unitID] = true
	return true
}

func (r *JobRunner) resetUnitAccepted(entry *jobEntry, unitID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(entry.accepted, unitID)
}

// HTTPUnitDispatcherConfig configures the default OpenAI-compatible HTTP dispatcher.
type HTTPUnitDispatcherConfig struct {
	Timeout          time.Duration
	MaxResponseBytes int64
	KeyResolver      func(workerID string) string
	Client           *http.Client
}

// HTTPUnitDispatcher sends unit prompts to an OpenAI-compatible /v1/chat/completions endpoint.
type HTTPUnitDispatcher struct {
	cfg    HTTPUnitDispatcherConfig
	client *http.Client
	mu     sync.Mutex
	active map[string]context.CancelFunc
}

// NewHTTPUnitDispatcher creates an HTTPUnitDispatcher.
func NewHTTPUnitDispatcher(cfg HTTPUnitDispatcherConfig) *HTTPUnitDispatcher {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 180 * time.Second
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = 4 << 20
	}
	cl := cfg.Client
	if cl == nil {
		cl = &http.Client{Timeout: cfg.Timeout}
	}
	return &HTTPUnitDispatcher{
		cfg:    cfg,
		client: cl,
		active: make(map[string]context.CancelFunc),
	}
}

type unitChatReq struct {
	Model              string         `json:"model"`
	Temperature        float64        `json:"temperature"`
	MaxTokens          int            `json:"max_tokens,omitempty"`
	Messages           []chatMessage  `json:"messages"`
	ChatTemplateKwargs map[string]any `json:"chat_template_kwargs,omitempty"`
	ReasoningBudget    *int           `json:"reasoning_budget,omitempty"`
	ReasoningFormat    string         `json:"reasoning_format,omitempty"`
	ResponseFormat     map[string]any `json:"response_format,omitempty"`
}

type unitChatResp struct {
	Model   string `json:"model,omitempty"`
	Choices []struct {
		Message struct {
			Content          string `json:"content"`
			ReasoningContent string `json:"reasoning_content,omitempty"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens            int `json:"prompt_tokens"`
		CompletionTokens        int `json:"completion_tokens"`
		CompletionTokensDetails struct {
			ReasoningTokens int `json:"reasoning_tokens"`
		} `json:"completion_tokens_details"`
	} `json:"usage"`
}

// Submit invokes /v1/chat/completions on req.Worker.Endpoint.
func (d *HTTPUnitDispatcher) Submit(ctx context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
	if !stringsTrimNonEmpty(req.Worker.Endpoint) {
		return UnitDispatchResult{}, fmt.Errorf("worker %q has no endpoint configured", req.Worker.ID)
	}
	if err := validateEndpoint(req.Worker.Endpoint); err != nil {
		return UnitDispatchResult{}, fmt.Errorf("invalid worker endpoint: %w", err)
	}

	timeout := d.cfg.Timeout
	if req.Limits.MaxWallSeconds > 0 {
		timeout = time.Duration(req.Limits.MaxWallSeconds) * time.Second
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if req.DispatchID != "" {
		d.mu.Lock()
		d.active[req.DispatchID] = cancel
		d.mu.Unlock()
		defer func() {
			d.mu.Lock()
			delete(d.active, req.DispatchID)
			d.mu.Unlock()
		}()
	}

	model := req.Worker.Model
	if model == "" {
		model = req.Worker.ID
	}

	payload := unitChatReq{
		Model:       model,
		Temperature: 0.15,
		MaxTokens:   req.Limits.MaxTokens,
		Messages: []chatMessage{
			{Role: "system", Content: req.SystemPrompt},
			{Role: "user", Content: req.Prompt},
		},
	}
	hasOptional := false
	if req.DisableThinking {
		zero := 0
		payload.ChatTemplateKwargs = map[string]any{"enable_thinking": false}
		payload.ReasoningBudget = &zero
		payload.ReasoningFormat = "none"
		hasOptional = true
	}
	if len(req.ResponseSchema) > 0 {
		payload.ResponseFormat = map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name":   "structured_output",
				"strict": true,
				"schema": req.ResponseSchema,
			},
		}
		hasOptional = true
	}

	endpoint := strings.TrimRight(req.Worker.Endpoint, "/") + "/v1/chat/completions"
	doPost := func(p unitChatReq) (int, []byte, error) {
		bodyBytes, mErr := json.Marshal(p)
		if mErr != nil {
			return 0, nil, fmt.Errorf("marshal dispatch request: %w", mErr)
		}
		httpReq, rErr := http.NewRequestWithContext(callCtx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
		if rErr != nil {
			return 0, nil, fmt.Errorf("build dispatch request: %w", rErr)
		}
		httpReq.Header.Set("Content-Type", "application/json")
		if d.cfg.KeyResolver != nil {
			if key := strings.TrimSpace(d.cfg.KeyResolver(req.Worker.ID)); key != "" {
				httpReq.Header.Set("Authorization", "Bearer "+key)
			}
		}
		resp, dErr := d.client.Do(httpReq)
		if dErr != nil {
			return 0, nil, fmt.Errorf("dispatch http call failed: %w", dErr)
		}
		defer func() { _ = resp.Body.Close() }()
		limited := io.LimitReader(resp.Body, d.cfg.MaxResponseBytes+1)
		raw, readErr := io.ReadAll(limited)
		if readErr != nil {
			return 0, nil, fmt.Errorf("read dispatch response: %w", readErr)
		}
		return resp.StatusCode, raw, nil
	}

	start := time.Now()
	statusCode, rawResp, err := doPost(payload)
	if err != nil {
		return UnitDispatchResult{}, err
	}
	if hasOptional && (statusCode == http.StatusBadRequest || statusCode == http.StatusUnprocessableEntity) {
		payload.ChatTemplateKwargs = nil
		payload.ReasoningBudget = nil
		payload.ReasoningFormat = ""
		payload.ResponseFormat = nil
		statusCode, rawResp, err = doPost(payload)
		if err != nil {
			return UnitDispatchResult{}, err
		}
	}
	if statusCode != http.StatusOK {
		return UnitDispatchResult{}, fmt.Errorf("dispatch http status %d", statusCode)
	}
	if int64(len(rawResp)) > d.cfg.MaxResponseBytes {
		return UnitDispatchResult{}, fmt.Errorf("dispatch response exceeded max bytes (%d)", d.cfg.MaxResponseBytes)
	}

	var parsed unitChatResp
	if err := json.Unmarshal(rawResp, &parsed); err != nil {
		return UnitDispatchResult{}, fmt.Errorf("decode dispatch response: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return UnitDispatchResult{}, errors.New("worker returned zero choices")
	}
	content := strings.TrimSpace(parsed.Choices[0].Message.Content)
	return UnitDispatchResult{
		DispatchID:       req.DispatchID,
		Content:          content,
		FinishReason:     parsed.Choices[0].FinishReason,
		PromptTokens:     parsed.Usage.PromptTokens,
		CompletionTokens: parsed.Usage.CompletionTokens,
		ReasoningTokens:  parsed.Usage.CompletionTokensDetails.ReasoningTokens,
		DurationMS:       time.Since(start).Milliseconds(),
		MachineID:        req.Worker.HostID,
		Model:            model,
		ModelFamily:      req.Worker.ModelFamily,
	}, nil
}

// Cancel cancels an active HTTP request by dispatch ID.
func (d *HTTPUnitDispatcher) Cancel(_ context.Context, dispatchID string) error {
	d.mu.Lock()
	cancel, ok := d.active[dispatchID]
	d.mu.Unlock()
	if ok && cancel != nil {
		cancel()
	}
	return nil
}
