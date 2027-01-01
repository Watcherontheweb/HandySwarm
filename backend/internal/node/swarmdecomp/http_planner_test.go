package swarmdecomp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHTTPPlannerClient_ValidFencedAndFailureFallbacks(t *testing.T) {
	partA := strings.Repeat("def alpha():\n    return 1\n\n", 500)
	partB := strings.Repeat("def beta():\n    return 2\n\n", 500)
	job := JobInput{
		JobID:        "job-http-plan",
		Objective:    "Analyze python modules",
		SystemTokens: 200,
		Items: []InputItem{
			{Path: "alpha.py", Content: partA},
			{Path: "beta.py", Content: partB},
		},
	}

	validJSON := `{
		"coordination_mode": "staged",
		"stitch_rule": "strict_boundary",
		"shared_contract": "Keep alpha and beta interfaces intact",
		"units": [
			{"id": "u1", "title": "alpha", "target_worker_id": "planner-w", "item_paths": ["alpha.py"]},
			{"id": "u2", "title": "beta", "target_worker_id": "planner-w", "item_paths": ["beta.py"], "depends_on": ["u1"]}
		]
	}`

	cases := []struct {
		name         string
		handler      http.HandlerFunc
		timeout      time.Duration
		maxRespBytes int64
		wantFallback bool
	}{
		{
			name: "valid raw json",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []map[string]any{{"message": map[string]string{"content": validJSON}}},
				})
			},
			wantFallback: false,
		},
		{
			name: "markdown fenced json with surrounding text",
			handler: func(w http.ResponseWriter, r *http.Request) {
				wrapped := "```json\n" + validJSON + "\n```"
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []map[string]any{{"message": map[string]string{"content": wrapped}}},
				})
			},
			wantFallback: false,
		},
		{
			name: "garbage json falls back cleanly",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []map[string]any{{"message": map[string]string{"content": "sorry I cannot output json"}}},
				})
			},
			wantFallback: true,
		},
		{
			name: "http 500 falls back cleanly",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			},
			wantFallback: true,
		},
		{
			name: "timeout falls back cleanly",
			handler: func(w http.ResponseWriter, r *http.Request) {
				time.Sleep(120 * time.Millisecond)
				w.WriteHeader(http.StatusOK)
			},
			timeout:      30 * time.Millisecond,
			wantFallback: true,
		},
		{
			name: "oversized response body rejected fail-closed",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(strings.Repeat("x", 4096)))
			},
			maxRespBytes: 256,
			wantFallback: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()

			ws := []Worker{
				{ID: "planner-w", Role: RoleGeneral, NCtx: 8192, OutputReservation: 1024, CapabilityScore: 0.99, Endpoint: srv.URL, Awake: true},
			}
			client := NewHTTPPlannerClient(HTTPPlannerConfig{
				Timeout:          tc.timeout,
				MaxResponseBytes: tc.maxRespBytes,
				Client:           srv.Client(),
			})
			plan, err := Decompose(context.Background(), job, ws, PoolConfig{}, DefaultTuningParams(), client)
			if err != nil {
				t.Fatalf("Decompose failed unexpectedly: %v", err)
			}
			if plan.UsedFallback != tc.wantFallback {
				t.Fatalf("UsedFallback=%v want %v (reason=%q)", plan.UsedFallback, tc.wantFallback, plan.FallbackReason)
			}
			if err := ValidatePlan(plan, job, ws); err != nil {
				t.Fatalf("ValidatePlan failed: %v", err)
			}
		})
	}
}
