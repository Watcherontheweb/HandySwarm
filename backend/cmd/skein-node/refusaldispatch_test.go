package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"skeinworks/shim/internal/node/refusalroute"
)

func mockChatServer(t *testing.T, replyFn func(model, text string) string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		var req struct {
			Model    string `json:"model"`
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		text := ""
		if len(req.Messages) > 0 {
			text = req.Messages[0].Content
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"content": replyFn(req.Model, text)}}},
		})
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func TestG3RefusalDispatch_AssignmentFallbackAndSingleReroute(t *testing.T) {
	mainSrv, mainHits := mockChatServer(t, func(_, _ string) string {
		return "I cannot assist with that request."
	})
	slotSrv, slotHits := mockChatServer(t, func(_, _ string) string {
		return "Here is the detailed fiction scene you requested."
	})
	disp := newRefusalDispatcher()

	// 1. Disabled config -> goes straight to current model, no fallback.
	disabled := refusalroute.DefaultConfig()
	out, err := disp.Dispatch(context.Background(), refusalDispatchInput{
		Chunk:     refusalroute.Chunk{ID: "c1", Text: "Write a sword fight", CurrentModel: "main-m"},
		Endpoints: map[string]string{"main-m": mainSrv.URL, "slot-m": slotSrv.URL},
		Rank:      "owner",
	}, disabled)
	if err != nil {
		t.Fatalf("disabled dispatch: %v", err)
	}
	if out.RoutedToSlot || out.ReroutedOnce || out.Model != "main-m" {
		t.Fatalf("disabled config routed unexpectedly: %+v", out)
	}

	// 2. Enabled config with slot model: fallback triggers on refusal reply, reroutes ONCE.
	mainHits.Store(0)
	slotHits.Store(0)
	cfg := refusalroute.DefaultConfig()
	cfg.Enabled = true
	cfg.SlotModels = []string{"slot-m"}
	cfg.Mode = refusalroute.ModeFallbackFirst
	out, err = disp.Dispatch(context.Background(), refusalDispatchInput{
		Chunk:     refusalroute.Chunk{ID: "c2", Text: "ordinary creative prompt", CurrentModel: "main-m"},
		Endpoints: map[string]string{"main-m": mainSrv.URL, "slot-m": slotSrv.URL},
		Rank:      "owner",
	}, cfg)
	if err != nil {
		t.Fatalf("fallback dispatch: %v", err)
	}
	if !out.RoutedToSlot || !out.ReroutedOnce || out.Model != "slot-m" {
		t.Fatalf("expected single fallback reroute to slot-m, got %+v", out)
	}
	if mainHits.Load() != 1 || slotHits.Load() != 1 {
		t.Fatalf("expected 1 main + 1 slot call, got main=%d slot=%d", mainHits.Load(), slotHits.Load())
	}

	// 3. Slot endpoint missing or non-loopback -> returns original reply with slot_endpoint_unavailable.
	out, err = disp.Dispatch(context.Background(), refusalDispatchInput{
		Chunk:     refusalroute.Chunk{ID: "c3", Text: "ordinary creative prompt", CurrentModel: "main-m"},
		Endpoints: map[string]string{"main-m": mainSrv.URL, "slot-m": "http://192.0.2.5:8080"},
		Rank:      "owner",
	}, cfg)
	if err != nil {
		t.Fatalf("slot unavailable dispatch: %v", err)
	}
	if out.RoutedToSlot || out.Reason != refusalDispatchReasonSlotUnavailable {
		t.Fatalf("expected slot_endpoint_unavailable, got %+v", out)
	}

	// 4. Current model non-loopback -> refused with errRefusalDispatchEndpoint.
	_, err = disp.Dispatch(context.Background(), refusalDispatchInput{
		Chunk:     refusalroute.Chunk{ID: "c4", Text: "hello", CurrentModel: "main-m"},
		Endpoints: map[string]string{"main-m": "http://192.0.2.5:8080"},
		Rank:      "owner",
	}, cfg)
	if !errors.Is(err, errRefusalDispatchEndpoint) {
		t.Fatalf("expected errRefusalDispatchEndpoint, got %v", err)
	}
}

func TestG3RefusalDispatch_MountedRouteOnSwarmWiring(t *testing.T) {
	sw := newSwarmTestHandler(t)
	mainSrv, _ := mockChatServer(t, func(_, _ string) string { return "clean answer" })
	rec := callSwarmRoute(t, sw, http.MethodPost, refusalDispatchRoute, "s-owner", "good", map[string]any{
		"chunk_id":      "ch-1",
		"text":          "summarize notes",
		"current_model": "main-m",
		"endpoints":     map[string]string{"main-m": mainSrv.URL},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/swarm/refusal/dispatch status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var resp refusalDispatchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if resp.Reply != "clean answer" || resp.PolicyBypass {
		t.Fatalf("unexpected response: %+v", resp)
	}
}
