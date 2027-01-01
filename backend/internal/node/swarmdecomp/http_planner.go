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
	"time"
)

const (
	// DefaultPlannerTimeout is the proposed default HTTP timeout for the
	// strongest-model planner call.
	DefaultPlannerTimeout = 30 * time.Second
	// DefaultPlannerMaxResponseBytes bounds response reads (proposed default 2 MiB).
	DefaultPlannerMaxResponseBytes int64 = 2 << 20
)

// HTTPPlannerConfig configures the OpenAI-compatible /v1/chat/completions
// adapter for the strongest available worker.
type HTTPPlannerConfig struct {
	Timeout          time.Duration
	MaxResponseBytes int64
	Model            string       // optional override; defaults to req.Planner.ID
	APIKey           string       // optional bearer token; never logged
	Client           *http.Client // optional custom HTTP client
}

// HTTPPlannerClient implements PlannerClient against any OpenAI-compatible
// local or remote worker endpoint speaking /v1/chat/completions.
type HTTPPlannerClient struct {
	cfg    HTTPPlannerConfig
	client *http.Client
}

// NewHTTPPlannerClient constructs a production HTTPPlannerClient.
func NewHTTPPlannerClient(cfg HTTPPlannerConfig) *HTTPPlannerClient {
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultPlannerTimeout
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = DefaultPlannerMaxResponseBytes
	}
	cl := cfg.Client
	if cl == nil {
		cl = &http.Client{Timeout: cfg.Timeout}
	}
	return &HTTPPlannerClient{cfg: cfg, client: cl}
}

type chatCompletionReq struct {
	Model       string        `json:"model"`
	Temperature float64       `json:"temperature"`
	Messages    []chatMessage `json:"messages"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatCompletionResp struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
}

type plannerWirePlan struct {
	CoordinationMode CoordinationMode  `json:"coordination_mode"`
	StitchRule       StitchRule        `json:"stitch_rule"`
	SharedContract   string            `json:"shared_contract"`
	Units            []plannerWireUnit `json:"units"`
}

type plannerWireUnit struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	TargetWorkerID string   `json:"target_worker_id"`
	ItemPaths      []string `json:"item_paths"`
	LineStart      int      `json:"line_start,omitempty"`
	LineEnd        int      `json:"line_end,omitempty"`
	Payload        string   `json:"payload,omitempty"`
	DependsOn      []string `json:"depends_on,omitempty"`
	MergeHint      string   `json:"merge_hint,omitempty"`
}

// PlanDecomposition calls the strongest awake worker's /v1/chat/completions
// endpoint and returns a structured DecompositionPlan for fail-closed
// validation by ValidatePlan.
func (c *HTTPPlannerClient) PlanDecomposition(ctx context.Context, req PlannerRequest) (DecompositionPlan, error) {
	if strings.TrimSpace(req.Planner.Endpoint) == "" {
		return DecompositionPlan{}, errors.New("planner worker has no endpoint configured")
	}
	if err := validateEndpoint(req.Planner.Endpoint); err != nil {
		return DecompositionPlan{}, fmt.Errorf("invalid planner endpoint: %w", err)
	}

	callCtx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()

	model := c.cfg.Model
	if model == "" {
		model = req.Planner.Model
	}
	if model == "" {
		model = req.Planner.ID
	}

	payload := chatCompletionReq{
		Model:       model,
		Temperature: 0.1,
		Messages: []chatMessage{
			{Role: "system", Content: buildPlannerSystemPrompt()},
			{Role: "user", Content: buildPlannerUserPrompt(req)},
		},
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return DecompositionPlan{}, fmt.Errorf("marshal planner request: %w", err)
	}

	endpoint := strings.TrimRight(req.Planner.Endpoint, "/") + "/v1/chat/completions"
	httpReq, err := http.NewRequestWithContext(callCtx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return DecompositionPlan{}, fmt.Errorf("build planner request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.cfg.APIKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	}

	resp, err := c.client.Do(httpReq)
	if err != nil {
		return DecompositionPlan{}, fmt.Errorf("planner http call failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return DecompositionPlan{}, fmt.Errorf("planner http status %d", resp.StatusCode)
	}

	limited := io.LimitReader(resp.Body, c.cfg.MaxResponseBytes+1)
	rawResp, err := io.ReadAll(limited)
	if err != nil {
		return DecompositionPlan{}, fmt.Errorf("read planner response: %w", err)
	}
	if int64(len(rawResp)) > c.cfg.MaxResponseBytes {
		return DecompositionPlan{}, fmt.Errorf("planner response exceeded max bytes (%d)", c.cfg.MaxResponseBytes)
	}

	var chatResp chatCompletionResp
	if err := json.Unmarshal(rawResp, &chatResp); err != nil {
		return DecompositionPlan{}, fmt.Errorf("decode planner completion: %w", err)
	}
	if len(chatResp.Choices) == 0 {
		return DecompositionPlan{}, errors.New("planner returned zero choices")
	}
	content := strings.TrimSpace(chatResp.Choices[0].Message.Content)
	if content == "" {
		return DecompositionPlan{}, errors.New("planner returned empty content")
	}

	jsonText, err := extractJSONObject(content)
	if err != nil {
		return DecompositionPlan{}, fmt.Errorf("extract planner json: %w", err)
	}

	var wire plannerWirePlan
	if err := json.Unmarshal([]byte(jsonText), &wire); err != nil {
		return DecompositionPlan{}, fmt.Errorf("decode planner plan json: %w", err)
	}
	return materializeWirePlan(wire, req)
}

func buildPlannerSystemPrompt() string {
	return "You are a deterministic task decomposition planner. Return ONLY a single valid JSON object with keys: " +
		"coordination_mode (parallel|staged|checkpointed), stitch_rule (strict_boundary|overlap_dedup|contract_verify|table_union_dedup_header), " +
		"shared_contract (concise 1-2 sentence string), and units (array of {id, title, target_worker_id, item_paths, depends_on, merge_hint}). " +
		"NEVER echo file contents in the JSON; reference files only by item_paths. " +
		"Assign independent items to distinct available workers in parallel (depends_on: []). " +
		"Do not assign units to a worker whose role is checker when any other worker is listed; checker workers are kept for the independent check. " +
		"When one unit requires the actual result of an earlier unit, set coordination_mode to staged and list that earlier unit id in depends_on. " +
		"Every input item must be covered, every unit must fit inside target_worker_id's usable token budget, and depends_on must be acyclic. No prose outside JSON."
}

func plannerResponseSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"coordination_mode", "stitch_rule", "shared_contract", "units"},
		"properties": map[string]any{
			"coordination_mode": map[string]any{
				"type": "string",
				"enum": []string{"parallel", "staged", "checkpointed"},
			},
			"stitch_rule": map[string]any{
				"type": "string",
				"enum": []string{"strict_boundary", "overlap_dedup", "contract_verify", "table_union_dedup_header"},
			},
			"shared_contract": map[string]any{
				"type": "string",
			},
			"units": map[string]any{
				"type": "array",
				"items": map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"required":             []string{"id", "title", "target_worker_id", "item_paths", "depends_on", "merge_hint"},
					"properties": map[string]any{
						"id":               map[string]any{"type": "string"},
						"title":            map[string]any{"type": "string"},
						"target_worker_id": map[string]any{"type": "string"},
						"item_paths": map[string]any{
							"type":  "array",
							"items": map[string]any{"type": "string"},
						},
						"depends_on": map[string]any{
							"type":  "array",
							"items": map[string]any{"type": "string"},
						},
						"merge_hint": map[string]any{"type": "string"},
					},
				},
			},
		},
	}
}

func buildPlannerUserPrompt(req PlannerRequest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Objective: %s\nTaskClass: %s\nTotalEstimatedTokens: %d\n", req.Job.Objective, req.Job.TaskClass, req.TotalTokens)
	fmt.Fprintf(&b, "TuningHints: utilization=%.2f overlap_lines=%d seam=%s coord=%s stitch=%s\n",
		req.Tuning.WholeJobUtilization, req.Tuning.OverlapLines, req.Tuning.SeamStrategy, req.Tuning.CoordinationMode, req.Tuning.StitchRule)
	b.WriteString("AwakeWorkers:\n")
	for _, w := range req.Workers {
		if !w.Awake {
			continue
		}
		usable := TargetPayloadBudget(w, BudgetOverhead{SystemTokens: req.Job.SystemTokens}, req.Tuning.WholeJobUtilization)
		fmt.Fprintf(&b, "- id=%s role=%s n_ctx=%d output_reservation=%d usable_payload=%d\n",
			w.ID, w.Role, w.NCtx, w.OutputReservation, usable)
	}
	b.WriteString("Items:\n")
	for _, it := range req.Job.Items {
		lines := strings.Count(it.Content, "\n") + 1
		tok := EstimateTokens(it.Content, req.Job.TaskClass)
		fmt.Fprintf(&b, "- path=%s lines=%d tokens=%d\n", it.Path, lines, tok)
	}
	return b.String()
}

func extractJSONObject(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "```") {
		if nl := strings.Index(s, "\n"); nl >= 0 {
			s = s[nl+1:]
		}
		if end := strings.LastIndex(s, "```"); end >= 0 {
			s = s[:end]
		}
		s = strings.TrimSpace(s)
	}
	start := strings.IndexByte(s, '{')
	if start < 0 {
		return "", errors.New("no JSON object found in planner reply")
	}
	depth := 0
	inStr := false
	escaped := false
	for i := start; i < len(s); i++ {
		ch := s[i]
		if inStr {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inStr = false
			}
			continue
		}
		switch ch {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[start : i+1], nil
			}
		}
	}
	return "", errors.New("unterminated JSON object in planner reply")
}

func materializeWirePlan(wire plannerWirePlan, req PlannerRequest) (DecompositionPlan, error) {
	if len(wire.Units) == 0 {
		return DecompositionPlan{}, errors.New("planner returned zero units")
	}
	byPath := make(map[string]InputItem, len(req.Job.Items))
	for _, it := range req.Job.Items {
		byPath[it.Path] = it
	}
	tc := req.Job.TaskClass
	if tc == "" {
		tc = DetectTaskClass(req.Job)
	}
	contractTokens := EstimateTokens(wire.SharedContract, tc)
	units := make([]WorkUnit, 0, len(wire.Units))
	for _, wu := range wire.Units {
		payload := wu.Payload
		if strings.TrimSpace(payload) == "" {
			payload = sliceItemsForUnit(byPath, wu.ItemPaths, wu.LineStart, wu.LineEnd)
		}
		units = append(units, WorkUnit{
			ID:             wu.ID,
			Title:          wu.Title,
			TargetWorkerID: wu.TargetWorkerID,
			ItemPaths:      wu.ItemPaths,
			LineStart:      wu.LineStart,
			LineEnd:        wu.LineEnd,
			Payload:        payload,
			PayloadTokens:  EstimateTokens(payload, tc),
			SharedContract: wire.SharedContract,
			ContractTokens: contractTokens,
			DependsOn:      wu.DependsOn,
			MergeHint:      wu.MergeHint,
		})
	}
	return DecompositionPlan{
		JobID:            req.Job.JobID,
		TaskClass:        tc,
		PlannerWorkerID:  req.Planner.ID,
		UsedFallback:     false,
		CoordinationMode: wire.CoordinationMode,
		StitchRule:       wire.StitchRule,
		SharedContract:   wire.SharedContract,
		Units:            units,
		SwarmTiers:       req.SwarmTiers,
	}, nil
}

func sliceItemsForUnit(byPath map[string]InputItem, paths []string, lineStart, lineEnd int) string {
	if len(paths) == 1 {
		it, ok := byPath[paths[0]]
		if !ok {
			return ""
		}
		if lineStart > 0 || lineEnd > 0 {
			lines := strings.Split(it.Content, "\n")
			lo := lineStart - 1
			if lo < 0 {
				lo = 0
			}
			hi := lineEnd
			if hi <= 0 || hi > len(lines) {
				hi = len(lines)
			}
			if lo < hi {
				return strings.Join(lines[lo:hi], "\n")
			}
		}
		return it.Content
	}
	var b strings.Builder
	for i, p := range paths {
		it, ok := byPath[p]
		if !ok {
			continue
		}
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

// DispatcherPlannerClient implements PlannerClient by routing decomposition
// calls through a UnitDispatcher (such as RemoteJobDispatcherAdapter) so
// planning uses paired/local engine routing instead of direct model URLs.
type DispatcherPlannerClient struct {
	Dispatcher UnitDispatcher
	Fallback   PlannerClient
}

// NewDispatcherPlannerClient constructs a DispatcherPlannerClient.
func NewDispatcherPlannerClient(disp UnitDispatcher, fallback PlannerClient) *DispatcherPlannerClient {
	return &DispatcherPlannerClient{Dispatcher: disp, Fallback: fallback}
}

// PlanDecomposition asks the planner worker for a structured DecompositionPlan via Dispatcher.
func (c *DispatcherPlannerClient) PlanDecomposition(ctx context.Context, req PlannerRequest) (DecompositionPlan, error) {
	if c.Dispatcher == nil {
		if c.Fallback != nil {
			return c.Fallback.PlanDecomposition(ctx, req)
		}
		return DecompositionPlan{}, errors.New("planner dispatcher is nil")
	}
	parsePlan := func(content string) (DecompositionPlan, error) {
		trimmed := strings.TrimSpace(content)
		if trimmed == "" {
			return DecompositionPlan{}, errors.New("planner returned empty content")
		}
		jsonText, err := extractJSONObject(trimmed)
		if err != nil {
			return DecompositionPlan{}, fmt.Errorf("extract planner json: %w", err)
		}
		var wire plannerWirePlan
		if err := json.Unmarshal([]byte(jsonText), &wire); err != nil {
			return DecompositionPlan{}, fmt.Errorf("decode planner plan json: %w", err)
		}
		return materializeWirePlan(wire, req)
	}

	sysPrompt := buildPlannerSystemPrompt()
	usrPrompt := buildPlannerUserPrompt(req)

	// Primary attempt: disable thinking + enforce strict JSON schema (no payload
	// field) so reasoning models emit compact, complete plan JSON without
	// exhausting output tokens in thinking blocks.
	res, err := c.Dispatcher.Submit(ctx, UnitDispatchRequest{
		DispatchID:      "plan-" + SanitizeBranchSegment(req.Job.JobID),
		JobID:           req.Job.JobID,
		UnitID:          "planner",
		Attempt:         1,
		Role:            RolePlanner,
		Worker:          req.Planner,
		SystemPrompt:    sysPrompt,
		Prompt:          usrPrompt,
		DisableThinking: true,
		ResponseSchema:  plannerResponseSchema(),
		Limits: DispatchLimits{
			MaxTokens:      2048,
			MaxWallSeconds: 120,
		},
	})
	if err == nil {
		if plan, perr := parsePlan(res.Content); perr == nil {
			return plan, nil
		} else {
			err = perr
		}
	}
	// General server-compatibility fallback: if a server or model rejected
	// constrained schema or returned empty/invalid output, retry once without
	// DisableThinking/ResponseSchema and a larger token budget.
	res2, err2 := c.Dispatcher.Submit(ctx, UnitDispatchRequest{
		DispatchID:   "plan-" + SanitizeBranchSegment(req.Job.JobID) + "-retry",
		JobID:        req.Job.JobID,
		UnitID:       "planner",
		Attempt:      2,
		Role:         RolePlanner,
		Worker:       req.Planner,
		SystemPrompt: sysPrompt,
		Prompt:       usrPrompt,
		Limits: DispatchLimits{
			MaxTokens:      4096,
			MaxWallSeconds: 120,
		},
	})
	if err2 != nil {
		return DecompositionPlan{}, err
	}
	plan2, perr2 := parsePlan(res2.Content)
	if perr2 != nil {
		return DecompositionPlan{}, perr2
	}
	return plan2, nil
}
