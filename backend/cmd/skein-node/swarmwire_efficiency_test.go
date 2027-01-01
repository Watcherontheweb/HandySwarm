//go:build devnode

package main

import (
	"net/http"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/swarmdecomp"
)

func TestSwarmEfficiencyTricks_HTTPFleetAndRecommendations(t *testing.T) {
	sw := newSwarmTestHandler(t)
	sw.sess = &swarmRecSess{}
	store, err := swarmdecomp.OpenRecommendationStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sw.recs = store

	workers := []map[string]any{{
		"id": "coder", "role": "coder", "capabilities": []string{"code"}, "host_id": "gpu", "max_concurrency": 1,
		"vram_mb": 12000, "kv_mb_per_1k_tokens": 200.0, "n_ctx": 65536, "output_reservation": 4096, "capability_score": 0.9, "awake": true,
	}}
	fleetReq := map[string]any{"roles": []map[string]any{{"role_name": "coder", "capabilities": []string{"code"}, "min_count": 1, "min_n_ctx": 8192, "preferred_n_ctx": 65536}}}

	fleetNCtx := func(hosts []map[string]any) (int, string) {
		rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/switchboard/workers", "s-owner", "good", map[string]any{
			"workers": workers, "hosts": hosts, "fleet_request": fleetReq,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("fleet: %d %s", rec.Code, rec.Body.String())
		}
		return rec.Code, rec.Body.String()
	}
	_, base := fleetNCtx([]map[string]any{{"host_id": "gpu", "available_vram_mb": 16000, "max_slots": 2}})
	_, basin := fleetNCtx([]map[string]any{{"host_id": "gpu", "available_vram_mb": 16000, "max_slots": 2, "enabled_tricks": []string{"basin_kv"}}})
	if strings.Contains(base, "applied_tricks") {
		t.Fatalf("baseline fleet must not report applied_tricks: %s", base)
	}
	if !strings.Contains(basin, "\"applied_tricks\":[\"basin_kv\"]") {
		t.Fatalf("basin fleet must report applied_tricks: %s", basin)
	}
	nctx := func(body string) string {
		i := strings.Index(body, "\"n_ctx\":")
		return body[i : i+14]
	}
	if nctx(base) == nctx(basin) {
		t.Fatalf("expected different NCtx: %s vs %s", nctx(base), nctx(basin))
	}

	// Invalid trick slug on host registration is rejected.
	rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/switchboard/workers", "s-owner", "good", map[string]any{
		"register": true, "hosts": []map[string]any{{"host_id": "gpu", "available_vram_mb": 16000, "enabled_tricks": []string{"Bad Slug!"}}},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid trick slug must be 400, got %d %s", rec.Code, rec.Body.String())
	}

	// Recommendations: query tricks restrict suggestions.
	rec = callSwarmGet(sw, "/v1/swarm/recommendations?capability=code&host_vram_mb=10240&host_ram_mb=4096&enabled_tricks=flash_attention,basin_kv", "s-owner", "good")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "recommended_tricks") || !strings.Contains(rec.Body.String(), "efficiency_tricks") {
		t.Fatalf("recommendations with tricks: %d %s", rec.Code, rec.Body.String())
	}
	rec = callSwarmGet(sw, "/v1/swarm/recommendations?enabled_tricks=Bad!", "s-owner", "good")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid enabled_tricks must be 400, got %d", rec.Code)
	}

	// /v1/swarm/plan accepts hosts with trick declarations.
	rec = callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/plan", "s-owner", "good", map[string]any{
		"workers": workers,
		"hosts":   []map[string]any{{"host_id": "gpu", "available_vram_mb": 16000, "supported_tricks": []string{"flash_attention", "basin_kv"}}},
		"job":     map[string]any{"job_id": "j", "objective": "Refactor parser", "items": []map[string]any{{"path": "a.go", "content": "package p\n"}}},
	})
	if rec.Code != http.StatusOK && rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("plan with host tricks: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "supported_tricks") {
		t.Fatalf("plan snapshot should expose supported_tricks: %s", rec.Body.String())
	}
}
