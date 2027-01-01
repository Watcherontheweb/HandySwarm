package swarmdecomp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// DefaultMaxDiagnosisAttempts is the proposed default hard cap on consecutive
// model diagnosis attempts per stall episode before forcing owner escalation.
const (
	DefaultMaxDiagnosisAttempts = 3
	// DefaultMaxLifetimeRetries bounds cumulative retries per unit across re-queues
	// to break Sisyphus reset loops (proposed default: 5).
	DefaultMaxLifetimeRetries = 5
)

// DiagnosticEvidence carries deterministic host/runtime telemetry when available.
type DiagnosticEvidence struct {
	ExitCode        int  `json:"exit_code,omitempty"`
	OOMKilled       bool `json:"oom_killed,omitempty"`
	ContextExceeded bool `json:"context_exceeded,omitempty"`
	LifetimeRetries int  `json:"lifetime_retries,omitempty"`
}

// DiagnosisActionKind is the bounded set of actions a woken diagnostic model
// may propose.
type DiagnosisActionKind string

const (
	ActionRequeueOrReplan DiagnosisActionKind = "requeue_or_replan"
	ActionRetryWorker     DiagnosisActionKind = "retry_worker"
	ActionEscalateOwner   DiagnosisActionKind = "escalate_owner"
)

// DiagnosisSnapshot is the compact, bounded context packet handed to the
// strongest available model when StallWatchdog fires a WakeEvent.
type DiagnosisSnapshot struct {
	Wake          WakeEvent          `json:"wake"`
	Project       ProjectSnapshot    `json:"project"`
	RecentErrors  []string           `json:"recent_errors,omitempty"`
	RemainingWork string             `json:"remaining_work,omitempty"`
	Evidence      DiagnosticEvidence `json:"evidence,omitempty"`
	AttemptNumber int                `json:"attempt_number"`
	MaxAttempts   int                `json:"max_attempts"`
}

// DiagnosisAction is the structured decision returned by the woken model (or
// produced deterministically on cap/error fail-closed escalation).
type DiagnosisAction struct {
	Kind           DiagnosisActionKind `json:"kind"`
	TargetWorkerID string              `json:"target_worker_id,omitempty"`
	RootCause      string              `json:"root_cause,omitempty"`
	Summary        string              `json:"summary"`
	NextWaveHint   string              `json:"next_wave_hint,omitempty"`
	AutoEscalated  bool                `json:"auto_escalated,omitempty"`
	DiagnosedBy    string              `json:"diagnosed_by,omitempty"`
}

// DiagnosticClient abstracts the model call used to diagnose a stall.
type DiagnosticClient interface {
	DiagnoseStall(ctx context.Context, strongest Worker, snap DiagnosisSnapshot, ws []Worker) (DiagnosisAction, error)
}

// OwnerEscalator receives owner-level blocker alerts when the model escalates
// or when the hard attempt cap is reached.
type OwnerEscalator func(ev WakeEvent, action DiagnosisAction)

// DiagnosticWakeHandler coordinates waking the strongest available model on
// StallWatchdog wakes while enforcing a hard cap on consecutive model attempts
// per stall episode so a stuck project never spins or burns tokens overnight.
type DiagnosticWakeHandler struct {
	mu          sync.Mutex
	maxAttempts int
	client      DiagnosticClient
	workersFn   func() []Worker
	onEscalate  OwnerEscalator
	attempts    map[string]int // projectID -> consecutive diagnosis attempts in current stall episode
}

// NewDiagnosticWakeHandler builds a DiagnosticWakeHandler.
func NewDiagnosticWakeHandler(
	maxAttempts int,
	client DiagnosticClient,
	workersFn func() []Worker,
	onEscalate OwnerEscalator,
) *DiagnosticWakeHandler {
	if maxAttempts <= 0 {
		maxAttempts = DefaultMaxDiagnosisAttempts
	}
	return &DiagnosticWakeHandler{
		maxAttempts: maxAttempts,
		client:      client,
		workersFn:   workersFn,
		onEscalate:  onEscalate,
		attempts:    make(map[string]int),
	}
}

// ResetEpisode clears the consecutive-attempt counter for projectID once
// forward progress resumes or the project completes.
func (h *DiagnosticWakeHandler) ResetEpisode(projectID string) {
	h.mu.Lock()
	delete(h.attempts, projectID)
	h.mu.Unlock()
}

// AttemptsFor returns the current stall-episode attempt count for projectID.
func (h *DiagnosticWakeHandler) AttemptsFor(projectID string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.attempts[projectID]
}

// HandleWake processes one WakeEvent by waking the strongest available model
// (up to maxAttempts per stall episode), validating the returned action
// fail-closed, and escalating automatically to the owner on cap/error/invalid
// output.
func (h *DiagnosticWakeHandler) HandleWake(ctx context.Context, snap DiagnosisSnapshot) DiagnosisAction {
	pid := snap.Wake.ProjectID

	// P0 Sisyphus loop breaker: cumulative lifetime retries across re-queues
	// immediately escalate to owner without waking the LLM.
	if snap.Evidence.LifetimeRetries >= DefaultMaxLifetimeRetries {
		act := DiagnosisAction{
			Kind:          ActionEscalateOwner,
			Summary:       fmt.Sprintf("unit lifetime retry cap (%d) exceeded for project %s; breaking re-queue loop", DefaultMaxLifetimeRetries, pid),
			AutoEscalated: true,
		}
		if h.onEscalate != nil {
			h.onEscalate(snap.Wake, act)
		}
		return act
	}

	// P1 deterministic OS/runtime telemetry short-circuit: never ask an LLM to
	// guess when host telemetry already proved OOM or context exhaustion.
	if snap.Evidence.OOMKilled || snap.Evidence.ContextExceeded {
		cause := "context_exceeded"
		if snap.Evidence.OOMKilled {
			cause = "oom_killed"
		}
		return DiagnosisAction{
			Kind:         ActionRequeueOrReplan,
			RootCause:    "host_telemetry:" + cause,
			Summary:      fmt.Sprintf("deterministic telemetry (%s) detected for project %s; re-planning with smaller chunk budget", cause, pid),
			NextWaveHint: "reduce_chunk_budget",
			DiagnosedBy:  "deterministic_telemetry",
		}
	}

	h.mu.Lock()
	attempt := h.attempts[pid] + 1
	if attempt > h.maxAttempts {
		h.mu.Unlock()
		act := DiagnosisAction{
			Kind:          ActionEscalateOwner,
			Summary:       fmt.Sprintf("stall diagnosis attempt cap (%d) reached for project %s: %s", h.maxAttempts, pid, snap.Wake.Reason),
			AutoEscalated: true,
		}
		if h.onEscalate != nil {
			h.onEscalate(snap.Wake, act)
		}
		return act
	}
	h.attempts[pid] = attempt
	h.mu.Unlock()

	snap.AttemptNumber = attempt
	snap.MaxAttempts = h.maxAttempts

	var ws []Worker
	if h.workersFn != nil {
		ws = h.workersFn()
	}
	strongest, err := PickStrongestPlanner(ws)
	if err != nil || h.client == nil {
		act := DiagnosisAction{
			Kind:          ActionEscalateOwner,
			Summary:       fmt.Sprintf("no diagnostic model available for project %s: %s", pid, snap.Wake.Reason),
			AutoEscalated: true,
		}
		if h.onEscalate != nil {
			h.onEscalate(snap.Wake, act)
		}
		return act
	}

	act, err := h.client.DiagnoseStall(ctx, strongest, snap, ws)
	if err != nil {
		act = DiagnosisAction{
			Kind:          ActionEscalateOwner,
			Summary:       fmt.Sprintf("diagnostic model %s failed (%v); escalating project %s", strongest.ID, err, pid),
			AutoEscalated: true,
			DiagnosedBy:   strongest.ID,
		}
		if h.onEscalate != nil {
			h.onEscalate(snap.Wake, act)
		}
		return act
	}
	act.DiagnosedBy = strongest.ID

	if valErr := validateDiagnosisAction(act, ws); valErr != nil {
		act = DiagnosisAction{
			Kind:          ActionEscalateOwner,
			Summary:       fmt.Sprintf("diagnostic model %s returned invalid action (%v); escalating project %s", strongest.ID, valErr, pid),
			AutoEscalated: true,
			DiagnosedBy:   strongest.ID,
		}
		if h.onEscalate != nil {
			h.onEscalate(snap.Wake, act)
		}
		return act
	}

	if act.Kind == ActionEscalateOwner && h.onEscalate != nil {
		h.onEscalate(snap.Wake, act)
	}
	return act
}

func validateDiagnosisAction(act DiagnosisAction, ws []Worker) error {
	if !stringsTrimNonEmpty(act.Summary) {
		return errors.New("empty diagnosis summary")
	}
	switch act.Kind {
	case ActionEscalateOwner:
		return nil
	case ActionRequeueOrReplan:
		if len(strings.TrimSpace(act.RootCause)) < 4 {
			return errors.New("requeue_or_replan requires non-empty root_cause diagnosis")
		}
		return nil
	case ActionRetryWorker:
		if len(strings.TrimSpace(act.RootCause)) < 4 {
			return errors.New("retry_worker requires non-empty root_cause diagnosis")
		}
		if !stringsTrimNonEmpty(act.TargetWorkerID) {
			return errors.New("retry_worker requires target_worker_id")
		}
		for _, w := range ws {
			if w.ID == act.TargetWorkerID && w.Awake {
				return nil
			}
		}
		return fmt.Errorf("target_worker_id %q is not an awake worker", act.TargetWorkerID)
	default:
		return fmt.Errorf("unknown diagnosis action kind %q", act.Kind)
	}
}

// DiagnoseStall implements DiagnosticClient on HTTPPlannerClient via
// /v1/chat/completions with bounded reads and strict timeouts.
func (c *HTTPPlannerClient) DiagnoseStall(
	ctx context.Context,
	strongest Worker,
	snap DiagnosisSnapshot,
	ws []Worker,
) (DiagnosisAction, error) {
	if strings.TrimSpace(strongest.Endpoint) == "" {
		return DiagnosisAction{}, errors.New("diagnostic worker has no endpoint configured")
	}
	if err := validateEndpoint(strongest.Endpoint); err != nil {
		return DiagnosisAction{}, fmt.Errorf("invalid diagnostic endpoint: %w", err)
	}

	callCtx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()

	model := c.cfg.Model
	if model == "" {
		model = strongest.ID
	}

	var userPrompt strings.Builder
	fmt.Fprintf(&userPrompt, "StallKind: %s\nProjectID: %s\nStatus: %s\nReason: %s\nAttempt: %d/%d\n",
		snap.Wake.Kind, snap.Wake.ProjectID, snap.Project.Status, snap.Wake.Reason, snap.AttemptNumber, snap.MaxAttempts)
	if len(snap.RecentErrors) > 0 {
		userPrompt.WriteString("RecentErrors:\n")
		for _, e := range snap.RecentErrors {
			userPrompt.WriteString("- " + e + "\n")
		}
	}
	if snap.RemainingWork != "" {
		userPrompt.WriteString("RemainingWork: " + snap.RemainingWork + "\n")
	}
	userPrompt.WriteString("AwakeWorkers:\n")
	for _, w := range ws {
		if w.Awake {
			fmt.Fprintf(&userPrompt, "- id=%s role=%s n_ctx=%d\n", w.ID, w.Role, w.NCtx)
		}
	}

	payload := chatCompletionReq{
		Model:       model,
		Temperature: 0.1,
		Messages: []chatMessage{
			{
				Role: "system",
				Content: "You are a stall diagnostician. Return ONLY a single valid JSON object with keys: " +
					"kind (requeue_or_replan|retry_worker|escalate_owner), target_worker_id (required for retry_worker), " +
					"root_cause (required concrete root-cause diagnosis for retry_worker and requeue_or_replan), " +
					"summary (concise explanation), next_wave_hint (optional). No prose outside JSON.",
			},
			{Role: "user", Content: userPrompt.String()},
		},
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return DiagnosisAction{}, fmt.Errorf("marshal diagnosis request: %w", err)
	}

	endpoint := strings.TrimRight(strongest.Endpoint, "/") + "/v1/chat/completions"
	httpReq, err := http.NewRequestWithContext(callCtx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return DiagnosisAction{}, fmt.Errorf("build diagnosis request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.cfg.APIKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	}

	resp, err := c.client.Do(httpReq)
	if err != nil {
		return DiagnosisAction{}, fmt.Errorf("diagnosis http call failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return DiagnosisAction{}, fmt.Errorf("diagnosis http status %d", resp.StatusCode)
	}
	limited := io.LimitReader(resp.Body, c.cfg.MaxResponseBytes+1)
	rawResp, err := io.ReadAll(limited)
	if err != nil {
		return DiagnosisAction{}, fmt.Errorf("read diagnosis response: %w", err)
	}
	if int64(len(rawResp)) > c.cfg.MaxResponseBytes {
		return DiagnosisAction{}, fmt.Errorf("diagnosis response exceeded max bytes (%d)", c.cfg.MaxResponseBytes)
	}
	var chatResp chatCompletionResp
	if err := json.Unmarshal(rawResp, &chatResp); err != nil {
		return DiagnosisAction{}, fmt.Errorf("decode diagnosis completion: %w", err)
	}
	if len(chatResp.Choices) == 0 {
		return DiagnosisAction{}, errors.New("diagnosis returned zero choices")
	}
	jsonText, err := extractJSONObject(chatResp.Choices[0].Message.Content)
	if err != nil {
		return DiagnosisAction{}, fmt.Errorf("extract diagnosis json: %w", err)
	}
	var act DiagnosisAction
	if err := json.Unmarshal([]byte(jsonText), &act); err != nil {
		return DiagnosisAction{}, fmt.Errorf("decode diagnosis action: %w", err)
	}
	return act, nil
}

// Keep unused time import avoided if needed.
var _ = time.Second
