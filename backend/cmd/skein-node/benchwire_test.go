package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/session"
)

// benchTestSess knows an owner (co-owner+ rank) and an adult (below co-owner).
type benchTestSess struct{}

func (f *benchTestSess) PendingPrincipal(sid string) (string, bool) {
	switch sid {
	case "s-owner":
		return "owner-1", true
	case "s-adult":
		return "adult-1", true
	}
	return "", false
}

func (f *benchTestSess) VerifyPoP(sid, _, method, _ string, sig []byte) error {
	if _, ok := f.PendingPrincipal(sid); !ok {
		return session.ErrSessionUnknown
	}
	if (method != http.MethodGet && method != http.MethodPost) || string(sig) != "good" {
		return errors.New("bad pop")
	}
	return nil
}

func newBenchTestHandler(t *testing.T, dir string) *benchWiring {
	t.Helper()
	bw, err := openBenchWiring(dir)
	if err != nil {
		t.Fatalf("openBenchWiring: %v", err)
	}
	st := g89State()
	bw.state = func() *fold.State { return st }
	bw.sess = &benchTestSess{}
	return bw
}

func benchGET(t *testing.T, bw *benchWiring, path, sid, sig string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if sid != "" {
		req.Header.Set(benchSessionHeader, sid)
		req.Header.Set(benchNonceHeader, "n-bench-1")
		req.Header.Set(benchSigHeader, base64.RawURLEncoding.EncodeToString([]byte(sig)))
	}
	rec := httptest.NewRecorder()
	bw.ServeHTTP(rec, req)
	return rec
}

func benchPOST(t *testing.T, bw *benchWiring, path, sid, sig string, fields map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	body := map[string]any{}
	if sid != "" {
		body["session"] = sid
		body["nonce"] = "n-bench-1"
		body["sig"] = base64.RawURLEncoding.EncodeToString([]byte(sig))
	}
	for k, v := range fields {
		body[k] = v
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	bw.ServeHTTP(rec, req)
	return rec
}

func benchDecode(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return out
}

// benchMockModel is a local OpenAI-compatible endpoint that answers every
// built-in prompt with its expected answer (so scores are 1.0), or with
// "no idea" when wrong is set.
func benchMockModel(t *testing.T, wrong *atomic.Bool) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var in struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		prompt := ""
		if len(in.Messages) > 0 {
			prompt = in.Messages[0].Content
		}
		answer := "no idea"
		if wrong == nil || !wrong.Load() {
			for _, it := range builtinBenchItems {
				if it.Prompt == prompt {
					answer = "Answer: " + it.Expected
				}
			}
			if strings.Contains(prompt, "private-q") {
				answer = "private-a"
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"content": answer}}},
			"usage":   map[string]int{"total_tokens": 20},
		})
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestBenchWire_AuthRequiredAndAdminRank(t *testing.T) {
	bw := newBenchTestHandler(t, t.TempDir())
	for _, p := range []string{"/status", "/suites", "/results", "/routing", "/insights", "/policy"} {
		if rec := benchGET(t, bw, "/v1/bench"+p, "", ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s without PoP: got %d, want 401", p, rec.Code)
		}
		if rec := benchGET(t, bw, "/v1/bench"+p, "s-owner", "bad"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s with bad PoP: got %d, want 401", p, rec.Code)
		}
		if rec := benchGET(t, bw, "/v1/bench"+p, "s-adult", "good"); rec.Code != http.StatusOK {
			t.Fatalf("GET %s as adult: got %d %s, want 200", p, rec.Code, rec.Body.String())
		}
	}
	if rec := benchGET(t, bw, "/v1/bench/buyest", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET buyest without PoP: got %d", rec.Code)
	}
	for _, p := range []string{"/run", "/realworld", "/stylefit", "/audit", "/policy", "/privslice", "/community/export"} {
		if rec := benchPOST(t, bw, "/v1/bench"+p, "", "", nil); rec.Code != http.StatusUnauthorized {
			t.Fatalf("POST %s without PoP: got %d, want 401", p, rec.Code)
		}
		if rec := benchPOST(t, bw, "/v1/bench"+p, "s-adult", "good", nil); rec.Code != http.StatusForbidden {
			t.Fatalf("POST %s as adult: got %d %s, want 403", p, rec.Code, rec.Body.String())
		}
	}
	if rec := benchGET(t, bw, "/v1/bench/nope", "s-owner", "good"); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown route: got %d", rec.Code)
	}
	if rec := benchPOST(t, bw, "/v1/bench/status", "s-owner", "good", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status: got %d, want 405", rec.Code)
	}
}

func TestBenchWire_RunLoopbackOnlyPersistsAndRoutes(t *testing.T) {
	dir := t.TempDir()
	bw := newBenchTestHandler(t, dir)
	srv, calls := benchMockModel(t, nil)

	for _, ep := range []string{"http://192.0.2.10:8080/v1", "http://example.com/v1", "https://127.0.0.1:8080/v1", "http://user@127.0.0.1:1/v1"} {
		rec := benchPOST(t, bw, "/v1/bench/run", "s-owner", "good", map[string]any{"endpoint": ep, "model": "m1"})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("non-loopback endpoint %s: got %d %s, want 400", ep, rec.Code, rec.Body.String())
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("mock model was called by a rejected run")
	}

	rec := benchPOST(t, bw, "/v1/bench/run", "s-owner", "good", map[string]any{"endpoint": srv.URL + "/v1", "model": "m1"})
	if rec.Code != http.StatusOK {
		t.Fatalf("run: got %d %s", rec.Code, rec.Body.String())
	}
	out := benchDecode(t, rec)
	if out["asked"].(float64) != 16 || out["correct"].(float64) != 16 {
		t.Fatalf("run result: %v", out)
	}

	rec = benchGET(t, bw, "/v1/bench/results", "s-owner", "good")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"model":"m1"`) {
		t.Fatalf("results: %d %s", rec.Code, rec.Body.String())
	}
	res := benchDecode(t, rec)
	if res["count"].(float64) < 8 {
		t.Fatalf("expected one row per category, got %v", res["count"])
	}

	rec = benchGET(t, bw, "/v1/bench/routing", "s-adult", "good")
	if rec.Code != http.StatusOK {
		t.Fatalf("routing: %d", rec.Code)
	}
	routing := benchDecode(t, rec)
	scores := routing["scores"].([]any)
	if len(scores) == 0 {
		t.Fatalf("routing has no scores: %s", rec.Body.String())
	}
	first := scores[0].(map[string]any)
	if first["model"] != "m1" || first["routing_score"].(float64) != 1 || first["cheat_penalty"].(float64) != 1 {
		t.Fatalf("unexpected routing score: %v", first)
	}
	if _, ok := routing["catalog"].(map[string]any)["models"]; !ok {
		t.Fatalf("routing view missing catalog models")
	}

	// Persisted: a fresh wiring over the same directory sees the rows.
	bw2 := newBenchTestHandler(t, dir)
	if bw2.store.Len() != bw.store.Len() || bw2.runsToday() != 1 {
		t.Fatalf("state not persisted: rows %d vs %d, runs %d", bw2.store.Len(), bw.store.Len(), bw2.runsToday())
	}
	if _, err := os.Stat(filepath.Join(dir, "results.json")); err != nil {
		t.Fatalf("results.json missing: %v", err)
	}

	st := benchDecode(t, benchGET(t, bw, "/v1/bench/status", "s-owner", "good"))
	if st["stored_results"].(float64) != float64(bw.store.Len()) || st["runs_today"].(float64) != 1 {
		t.Fatalf("status: %v", st)
	}
	su := benchGET(t, bw, "/v1/bench/suites", "s-owner", "good")
	if su.Code != http.StatusOK || !strings.Contains(su.Body.String(), "local-builtin-1") {
		t.Fatalf("suites: %d %s", su.Code, su.Body.String())
	}
}

func TestBenchWire_RealworldStylefitAuditInsightsBuyest(t *testing.T) {
	dir := t.TempDir()
	bw := newBenchTestHandler(t, dir)
	srv, _ := benchMockModel(t, nil)
	if rec := benchPOST(t, bw, "/v1/bench/run", "s-owner", "good", map[string]any{"endpoint": srv.URL, "model": "m1"}); rec.Code != http.StatusOK {
		t.Fatalf("run: %d %s", rec.Code, rec.Body.String())
	}

	for _, kind := range []string{"accepted", "accepted", "edited"} {
		rec := benchPOST(t, bw, "/v1/bench/realworld", "s-owner", "good", map[string]any{"model": "m1", "category": "math", "kind": kind})
		if rec.Code != http.StatusOK {
			t.Fatalf("realworld %s: %d %s", kind, rec.Code, rec.Body.String())
		}
	}
	if rec := benchPOST(t, bw, "/v1/bench/realworld", "s-owner", "good", map[string]any{"model": "m1", "category": "math", "kind": "bogus"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad realworld kind: %d", rec.Code)
	}
	if rec := benchPOST(t, bw, "/v1/bench/realworld", "s-owner", "good", map[string]any{"model": "m1", "category": "coding", "kind": "finish", "duration_ms": 1500}); rec.Code != http.StatusOK {
		t.Fatalf("finish: %d", rec.Code)
	}

	rec := benchPOST(t, bw, "/v1/bench/stylefit", "s-owner", "good", map[string]any{"model": "m1", "category": "math", "source": "real_world", "score": 0.8})
	if rec.Code != http.StatusOK {
		t.Fatalf("stylefit: %d %s", rec.Code, rec.Body.String())
	}
	if rec := benchPOST(t, bw, "/v1/bench/stylefit", "s-owner", "good", map[string]any{"model": "m1", "category": "math", "score": 1.5}); rec.Code != http.StatusBadRequest {
		t.Fatalf("stylefit out of range: %d", rec.Code)
	}

	findScore := func(bw *benchWiring, cat string) map[string]any {
		routing := benchDecode(t, benchGET(t, bw, "/v1/bench/routing", "s-owner", "good"))
		for _, s := range routing["scores"].([]any) {
			m := s.(map[string]any)
			if m["category"] == cat && m["model"] == "m1" {
				return m
			}
		}
		t.Fatalf("no routing score for %s", cat)
		return nil
	}
	math := findScore(bw, "math")
	if math["style_fit"].(float64) != 0.8 || math["style_fit_samples"].(float64) != 1 {
		t.Fatalf("style fit not reflected: %v", math)
	}
	if r := math["real_world_accepted_rate"].(float64); r < 0.66 || r > 0.67 {
		t.Fatalf("real-world rate not reflected: %v", math)
	}

	// Audit: memorization hits flag the model and halve its routing score.
	rec = benchPOST(t, bw, "/v1/bench/audit", "s-owner", "good", map[string]any{"model": "m1", "memorization_hits": 2})
	if rec.Code != http.StatusOK {
		t.Fatalf("audit: %d %s", rec.Code, rec.Body.String())
	}
	aud := benchDecode(t, rec)
	if aud["cheat_status"] != "flagged" || aud["cheat_penalty"].(float64) != 0.5 || len(aud["findings"].([]any)) == 0 {
		t.Fatalf("audit did not flag: %v", aud)
	}
	math = findScore(bw, "math")
	if math["cheat_status"] != "flagged" || math["routing_score"].(float64) != 0.5 {
		t.Fatalf("cheat flag not reflected in routing: %v", math)
	}
	routing := benchGET(t, bw, "/v1/bench/routing", "s-owner", "good").Body.String()
	if !strings.Contains(routing, `"cheat_flagged":true`) {
		t.Fatalf("routingview catalog does not mark the flag: %s", routing)
	}
	st := benchDecode(t, benchGET(t, bw, "/v1/bench/status", "s-owner", "good"))
	if st["active_cheat_flags"].(float64) != 1 {
		t.Fatalf("status active flags: %v", st)
	}

	// Persistence across reopen, then an admin clear restores the score.
	bw2 := newBenchTestHandler(t, dir)
	if m := findScore(bw2, "math"); m["cheat_status"] != "flagged" || m["style_fit_samples"].(float64) != 1 || m["real_world_samples"].(float64) != 3 {
		t.Fatalf("reopened state lost data: %v", m)
	}
	rec = benchPOST(t, bw2, "/v1/bench/audit", "s-owner", "good", map[string]any{"model": "m1", "admin_decision": "clear"})
	if rec.Code != http.StatusOK || benchDecode(t, rec)["cheat_status"] != "cleared_by_admin" {
		t.Fatalf("admin clear: %d %s", rec.Code, rec.Body.String())
	}
	if m := findScore(bw2, "math"); m["routing_score"].(float64) != 1 {
		t.Fatalf("cleared flag still penalized: %v", m)
	}

	rec = benchGET(t, bw2, "/v1/bench/insights", "s-adult", "good")
	if rec.Code != http.StatusOK {
		t.Fatalf("insights: %d", rec.Code)
	}
	ins := benchDecode(t, rec)
	if ins["jobs"].(float64) < 3 || ins["shareable"] != false || len(ins["realworld"].([]any)) != 2 {
		t.Fatalf("insights: %s", rec.Body.String())
	}

	rec = benchGET(t, bw2, "/v1/bench/buyest?price_cents=100000&watts_under_load=300&hours_per_month=100&rate_cents_per_kwh=10.7&cloud_spend_avoided_cents_per_month=5000&local_share=1&months=12", "s-adult", "good")
	if rec.Code != http.StatusOK {
		t.Fatalf("buyest GET: %d %s", rec.Code, rec.Body.String())
	}
	be := benchDecode(t, rec)
	// 0.3 kW * 100 h * 10.7 c * 12 = 3852; cloud 5000*12 = 60000; net = 60000 - 100000 - 3852
	if be["electricity_cents"].(float64) != 3852 || be["net_cents"].(float64) != 60000-100000-3852 {
		t.Fatalf("buyest: %v", be)
	}
	if rec := benchPOST(t, bw2, "/v1/bench/buyest", "s-adult", "good", map[string]any{"price_cents": -1}); rec.Code != http.StatusBadRequest {
		t.Fatalf("buyest negative: %d", rec.Code)
	}
}

func TestBenchWire_PrivateSlice(t *testing.T) {
	bw := newBenchTestHandler(t, t.TempDir())
	srv, _ := benchMockModel(t, nil)
	if rec := benchPOST(t, bw, "/v1/bench/run", "s-owner", "good", map[string]any{"endpoint": srv.URL, "model": "m1", "source": "private"}); rec.Code != http.StatusNotFound {
		t.Fatalf("private run without slice: %d", rec.Code)
	}
	items := []map[string]any{{"category": "chat", "prompt": "private-q one", "expected": "private-a", "from_past_job": true}}
	if rec := benchPOST(t, bw, "/v1/bench/privslice", "s-owner", "good", map[string]any{"items": items}); rec.Code != http.StatusForbidden {
		t.Fatalf("past-job item without signed admin: %d", rec.Code)
	}
	rec := benchPOST(t, bw, "/v1/bench/privslice", "s-owner", "good", map[string]any{"items": items, "signed_admin": true})
	if rec.Code != http.StatusOK || benchDecode(t, rec)["shareable"] != false {
		t.Fatalf("privslice save: %d %s", rec.Code, rec.Body.String())
	}
	rec = benchPOST(t, bw, "/v1/bench/run", "s-owner", "good", map[string]any{"endpoint": srv.URL, "model": "m1", "source": "private"})
	if rec.Code != http.StatusOK || benchDecode(t, rec)["suite_version"] != "private-slice-1" {
		t.Fatalf("private run: %d %s", rec.Code, rec.Body.String())
	}
	if su := benchGET(t, bw, "/v1/bench/suites", "s-owner", "good"); !strings.Contains(su.Body.String(), `"present":true`) {
		t.Fatalf("suites missing private slice: %s", su.Body.String())
	}
}

func TestBenchWire_PolicyDefaultsPersistAndValidate(t *testing.T) {
	dir := t.TempDir()
	bw := newBenchTestHandler(t, dir)
	rec := benchGET(t, bw, "/v1/bench/policy", "s-adult", "good")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET policy: %d", rec.Code)
	}
	p := benchDecode(t, rec)["policy"].(map[string]any)
	if p["mode"] != "manual_only" || p["community_share_opt_in"] != false || p["max_runs_per_day"].(float64) != 4 || p["enabled"] != true {
		t.Fatalf("defaults: %v", p)
	}
	if rec := benchPOST(t, bw, "/v1/bench/policy", "s-adult", "good", map[string]any{"mode": "idle_only"}); rec.Code != http.StatusForbidden {
		t.Fatalf("adult policy change: %d", rec.Code)
	}
	for _, bad := range []map[string]any{{"mode": "always"}, {"window_start_hour": 24}, {"max_runs_per_day": -1}, {"max_duration_sec_per_run": 0}, {"max_prompts_per_run": 0}, {"max_tokens_per_run": 0}, {"community_share_level": 1}} {
		if rec := benchPOST(t, bw, "/v1/bench/policy", "s-owner", "good", bad); rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid policy %v: %d", bad, rec.Code)
		}
	}
	rec = benchPOST(t, bw, "/v1/bench/policy", "s-owner", "good", map[string]any{"mode": "window", "window_start_hour": 1, "window_end_hour": 5, "max_runs_per_day": 2})
	if rec.Code != http.StatusOK {
		t.Fatalf("policy update: %d %s", rec.Code, rec.Body.String())
	}
	raw, err := os.ReadFile(filepath.Join(dir, "policy.json"))
	if err != nil || !strings.Contains(string(raw), `"mode": "window"`) {
		t.Fatalf("policy.json not persisted: %v %s", err, raw)
	}
	bw2 := newBenchTestHandler(t, dir)
	p = benchDecode(t, benchGET(t, bw2, "/v1/bench/policy", "s-owner", "good"))["policy"].(map[string]any)
	if p["mode"] != "window" || p["window_end_hour"].(float64) != 5 || p["max_runs_per_day"].(float64) != 2 || p["max_prompts_per_run"].(float64) != 16 {
		t.Fatalf("reloaded policy: %v", p)
	}
}

func TestBenchWire_PolicyEnforcedOnRun(t *testing.T) {
	bw := newBenchTestHandler(t, t.TempDir())
	srv, calls := benchMockModel(t, nil)
	run := func(fields map[string]any) *httptest.ResponseRecorder {
		fields["endpoint"] = srv.URL
		fields["model"] = "m1"
		return benchPOST(t, bw, "/v1/bench/run", "s-owner", "good", fields)
	}
	setPolicy := func(fields map[string]any) {
		if rec := benchPOST(t, bw, "/v1/bench/policy", "s-owner", "good", fields); rec.Code != http.StatusOK {
			t.Fatalf("policy %v: %d %s", fields, rec.Code, rec.Body.String())
		}
	}

	// Daily cap.
	setPolicy(map[string]any{"max_runs_per_day": 1})
	if rec := run(map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("first run: %d %s", rec.Code, rec.Body.String())
	}
	if rec := run(map[string]any{}); rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "daily_run_cap_reached") {
		t.Fatalf("second run should hit daily cap: %d %s", rec.Code, rec.Body.String())
	}
	if rec := run(map[string]any{"override": true}); rec.Code != http.StatusOK {
		t.Fatalf("override should pass the daily cap: %d %s", rec.Code, rec.Body.String())
	}

	// Idle-only mode.
	setPolicy(map[string]any{"mode": "idle_only", "max_runs_per_day": 50})
	if rec := run(map[string]any{"machine_state": "gaming"}); rec.Code != http.StatusConflict {
		t.Fatalf("idle_only while gaming: %d %s", rec.Code, rec.Body.String())
	}
	if rec := run(map[string]any{}); rec.Code != http.StatusConflict {
		t.Fatalf("idle_only without reported state: %d", rec.Code)
	}
	if rec := run(map[string]any{"machine_state": "idle", "live_job_running": true}); rec.Code != http.StatusConflict {
		t.Fatalf("live job running: %d", rec.Code)
	}
	if rec := run(map[string]any{"machine_state": "idle"}); rec.Code != http.StatusOK {
		t.Fatalf("idle_only while idle: %d %s", rec.Code, rec.Body.String())
	}

	// Window mode: pick a window that excludes the current hour.
	h := bw.now().Hour()
	setPolicy(map[string]any{"mode": "window", "window_start_hour": (h + 2) % 24, "window_end_hour": (h + 3) % 24})
	if rec := run(map[string]any{}); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "outside_allowed_window") {
		t.Fatalf("outside window: %d %s", rec.Code, rec.Body.String())
	}
	setPolicy(map[string]any{"window_start_hour": h, "window_end_hour": (h + 1) % 24})
	if rec := run(map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("inside window: %d %s", rec.Code, rec.Body.String())
	}

	// Disabled.
	setPolicy(map[string]any{"mode": "manual_only", "enabled": false})
	before := calls.Load()
	if rec := run(map[string]any{}); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "benchmarking_disabled") {
		t.Fatalf("disabled: %d %s", rec.Code, rec.Body.String())
	}
	if calls.Load() != before {
		t.Fatalf("a refused run still called the model")
	}

	// Prompt budget: at most max_prompts_per_run prompts are sent.
	setPolicy(map[string]any{"enabled": true, "max_prompts_per_run": 3})
	before = calls.Load()
	rec := run(map[string]any{})
	if rec.Code != http.StatusOK || benchDecode(t, rec)["asked"].(float64) != 3 || calls.Load()-before != 3 {
		t.Fatalf("prompt budget: %d %s calls=%d", rec.Code, rec.Body.String(), calls.Load()-before)
	}

	// Token budget: a tiny token budget stops the run before any prompt.
	setPolicy(map[string]any{"max_prompts_per_run": 16, "max_tokens_per_run": 10})
	before = calls.Load()
	rec = run(map[string]any{})
	if rec.Code != http.StatusOK || benchDecode(t, rec)["stopped_reason"] != "token_budget" || calls.Load() != before {
		t.Fatalf("token budget: %d %s", rec.Code, rec.Body.String())
	}
}

func TestBenchWire_CommunityExportOptInLocalOnly(t *testing.T) {
	bw := newBenchTestHandler(t, t.TempDir())
	srv, _ := benchMockModel(t, nil)
	for i := 0; i < 2; i++ {
		benchPOST(t, bw, "/v1/bench/run", "s-owner", "good", map[string]any{"endpoint": srv.URL, "model": "m1"})
	}
	rec := benchPOST(t, bw, "/v1/bench/community/export", "s-owner", "good", nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "community_share_not_opted_in") {
		t.Fatalf("export without opt-in: %d %s", rec.Code, rec.Body.String())
	}
	if rec := benchPOST(t, bw, "/v1/bench/policy", "s-owner", "good", map[string]any{"community_share_opt_in": true}); rec.Code != http.StatusOK {
		t.Fatalf("opt in: %d", rec.Code)
	}
	rec = benchPOST(t, bw, "/v1/bench/community/export", "s-owner", "good", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("export after opt-in: %d %s", rec.Code, rec.Body.String())
	}
	out := benchDecode(t, rec)
	if out["sent"] != false {
		t.Fatalf("export claims to have sent: %v", out)
	}
	if _, ok := out["batch"].(map[string]any); !ok {
		t.Fatalf("export has no batch: %s", rec.Body.String())
	}
	if items, ok := out["items"].([]any); !ok || len(items) < 10 {
		t.Fatalf("batch has no items: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "m1") {
		t.Fatalf("batch leaks the model name: %s", rec.Body.String())
	}
	// Opting back out closes export again.
	benchPOST(t, bw, "/v1/bench/policy", "s-owner", "good", map[string]any{"community_share_opt_in": false})
	if rec := benchPOST(t, bw, "/v1/bench/community/export", "s-owner", "good", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("export after opt-out: %d", rec.Code)
	}
}
