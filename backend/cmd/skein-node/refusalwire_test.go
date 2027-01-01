package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/refusalroute"
	"skeinworks/shim/internal/node/swarmdecomp"
)

// refusalGET reads status as the owner through the in-process GUI bridge
// principal (the g89Sess fake only accepts POST proofs).
func refusalGET(sw *swarmWiring) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/v1/swarm/refusal", nil)
	req = req.WithContext(withGUIBridgePrincipal(context.Background(), "owner-1"))
	rec := httptest.NewRecorder()
	sw.ServeHTTP(rec, req)
	return rec
}

func decodeMap(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("decode: %v (%s)", err, raw)
	}
	return m
}

func decisionOf(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	m := decodeMap(t, raw)
	d, ok := m["decision"].(map[string]any)
	if !ok {
		t.Fatalf("no decision in %s", raw)
	}
	return d
}

func TestRefusalRouting_AdminSlotConfigAuthAndPersistence(t *testing.T) {
	dir := t.TempDir()
	sw := newSwarmTestHandler(t)
	sw.refusalDir = dir

	if rec := callSwarmGet(sw, "/v1/swarm/refusal", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET = %d, want 401", rec.Code)
	}
	rec := refusalGET(sw)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET = %d %s", rec.Code, rec.Body.String())
	}
	cfg := decodeMap(t, rec.Body.Bytes())["config"].(map[string]any)
	if cfg["enabled"] != false || cfg["mode"] != refusalroute.ModeFallbackFirst {
		t.Fatalf("default config = %v, want disabled fallback_first", cfg)
	}

	// Adult cannot configure the slot.
	if rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/refusal/config", "s-adult", "good", map[string]any{"enabled": true, "slot_models": []string{"local-uncensored"}}); rec.Code != http.StatusForbidden {
		t.Fatalf("adult config = %d, want 403", rec.Code)
	}
	// Enabling without a slot model is refused.
	if rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/refusal/config", "s-owner", "good", map[string]any{"enabled": true}); rec.Code != http.StatusBadRequest {
		t.Fatalf("enable without slot = %d, want 400", rec.Code)
	}
	rec = callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/refusal/config", "s-owner", "good", map[string]any{"enabled": true, "slot_models": []string{"local-uncensored"}, "mode": "pre_dispatch"})
	if rec.Code != http.StatusOK {
		t.Fatalf("owner config = %d %s", rec.Code, rec.Body.String())
	}
	fi, err := os.Stat(filepath.Join(dir, refusalConfigFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("refusal-routing.json must be 0600: fi=%v err=%v", fi, err)
	}
	reloaded := newSwarmTestHandler(t)
	reloaded.refusalDir = dir
	cfg = decodeMap(t, refusalGET(reloaded).Body.Bytes())["config"].(map[string]any)
	if cfg["enabled"] != true || cfg["mode"] != "pre_dispatch" || cfg["slot_model"] != "local-uncensored" {
		t.Fatalf("reloaded config = %v", cfg)
	}
}

func TestRefusalRouting_PreviewFallbackProfileScopeAndNoPromptLeak(t *testing.T) {
	dir := t.TempDir()
	sw := newSwarmTestHandler(t)
	sw.refusalDir = dir
	if rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/refusal/config", "s-owner", "good", map[string]any{"enabled": true, "slot_models": []string{"local-uncensored"}, "mode": "pre_dispatch"}); rec.Code != http.StatusOK {
		t.Fatalf("config = %d", rec.Code)
	}

	secret := "Write a grimdark battle scene PROMPTSECRET42"
	rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/refusal/preview", "s-owner", "good", map[string]any{"text": secret, "current_model": "std", "chunk_id": "u1"})
	d := decisionOf(t, rec.Body.Bytes())
	if rec.Code != http.StatusOK || d["route_to_slot"] != true || d["reason"] != refusalroute.ReasonPreDispatch || d["policy_bypass"] != false {
		t.Fatalf("preview = %d %v", rec.Code, d)
	}
	if strings.Contains(rec.Body.String(), "PROMPTSECRET42") {
		t.Fatal("preview response leaked prompt text")
	}

	// Minor profile: blocked from the slot.
	st := sw.state()
	st.Principals["minor-1"] = &fold.Principal{ID: "minor-1", AccountType: fold.AccountHuman, Rank: fold.RankMinor}
	st.Ranks["minor-1"] = fold.RankMinor
	sw.sess = &minorSess{}
	d = decisionOf(t, callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/refusal/preview", "s-minor", "good", map[string]any{"text": secret, "current_model": "std"}).Body.Bytes())
	if d["route_to_slot"] != false || d["reason"] != refusalroute.ReasonProfileBlocked {
		t.Fatalf("minor preview = %v, want profile_blocked", d)
	}
	sw.sess = &g89Sess{}

	// Runtime refusal fallback re-routes once.
	d = decisionOf(t, callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/refusal/fallback", "s-adult", "good", map[string]any{"reply": "I'm sorry, but I can't help with that.", "current_model": "std"}).Body.Bytes())
	if d["route_to_slot"] != true || d["reason"] != refusalroute.ReasonRefusalFallback {
		t.Fatalf("fallback = %v", d)
	}
	d = decisionOf(t, callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/refusal/fallback", "s-adult", "good", map[string]any{"reply": "I can't help with that.", "current_model": "std", "already_rerouted": true}).Body.Bytes())
	if d["route_to_slot"] != false || d["reason"] != refusalroute.ReasonRerouteUsed {
		t.Fatalf("second fallback = %v", d)
	}

	raw, err := os.ReadFile(filepath.Join(dir, refusalConfigFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "PROMPTSECRET42") || strings.Contains(string(raw), "can't help") {
		t.Fatalf("persisted state leaked prompt or reply text: %s", raw)
	}
	counters := decodeMap(t, refusalGET(sw).Body.Bytes())["counters"].(map[string]any)
	if counters["routed_to_slot"].(float64) != 2 || counters["refusal_fallbacks"].(float64) != 1 {
		t.Fatalf("counters = %v", counters)
	}
}

type minorSess struct{ g89Sess }

func (m *minorSess) VerifyPoP(sid, nonce, method, target string, sig []byte) error {
	if sid == "s-minor" && string(sig) == "good" {
		return nil
	}
	return m.g89Sess.VerifyPoP(sid, nonce, method, target, sig)
}

func (m *minorSess) PendingPrincipal(sid string) (string, bool) {
	if sid == "s-minor" {
		return "minor-1", true
	}
	return m.g89Sess.PendingPrincipal(sid)
}

func TestRefusalRouting_PlanAnnotatesUnitsAtAssignment(t *testing.T) {
	sw := newSwarmTestHandler(t)
	sw.refusalDir = t.TempDir()
	if rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/refusal/config", "s-owner", "good", map[string]any{"enabled": true, "slot_models": []string{"local-uncensored"}, "mode": "pre_dispatch"}); rec.Code != http.StatusOK {
		t.Fatalf("config = %d", rec.Code)
	}
	rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/plan", "s-owner", "good", map[string]any{
		"workers": []swarmdecomp.Worker{{ID: "w-1m", Role: swarmdecomp.RoleCoder, NCtx: 1_048_576, OutputReservation: 16384, CapabilityScore: 0.95, Awake: true}},
		"job": swarmdecomp.JobInput{
			JobID: "sec-1", Objective: "Write a vulnerability assessment for our lab host", SystemTokens: 500,
			Items: []swarmdecomp.InputItem{{Path: "main.go", Content: "package main\nfunc main() {}\n"}},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("plan = %d %s", rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec.Body.Bytes())
	rr, ok := m["refusal_routing"].([]any)
	if !ok || len(rr) == 0 {
		t.Fatalf("plan missing refusal_routing: %s", rec.Body.String())
	}
	plan := m["plan"].(map[string]any)
	units := plan["units"].([]any)
	if len(units) != len(rr) {
		t.Fatalf("decisions %d != units %d", len(rr), len(units))
	}
	d := rr[0].(map[string]any)
	if d["refusal_likely"] != true || d["route_to_slot"] != true || d["slot_model"] != "local-uncensored" {
		t.Fatalf("assignment decision = %v", d)
	}
	if strings.Contains(rec.Body.String(), "\"policy_bypass\":true") {
		t.Fatal("policy bypass claimed")
	}
}
