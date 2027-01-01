package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"skeinworks/shim/internal/collector"
	"skeinworks/shim/internal/node/community"
	"skeinworks/shim/internal/node/honesty"
)

type fakeTelemetryPoster struct {
	gotURL  string
	gotBody []byte
	err     error
	calls   int
}

func (f *fakeTelemetryPoster) Post(_ context.Context, endpoint string, body []byte) error {
	f.calls++
	f.gotURL = endpoint
	f.gotBody = append([]byte(nil), body...)
	return f.err
}

func seedHonestyReports(b *benchWiring, n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := 0; i < n; i++ {
		model := fmt.Sprintf("local-model-%d", i)
		b.honestyReports[model] = honesty.BatteryReport{
			SuiteVersion:     "v1",
			Role:             honesty.RoleStandard,
			Mode:             "quick",
			Model:            model,
			SetupProfileHash: "must-stay-local-only-hash",
			Setup: &collector.SetupProfile{
				ProfileHash:  "must-stay-local-only-hash",
				ProfileLabel: "balanced",
			},
		}
	}
}

func TestG3TelemetrySend_PrivacyCheckRejectsForbiddenKeys(t *testing.T) {
	for _, key := range []string{"profile_hash", "prompt", "prompts", "skill", "skill_text", "messages", "response", "hostname"} {
		payload := []byte(fmt.Sprintf(`{"batch_id":"b1","nested":{"%s":"secret"}}`, key))
		if err := checkTelemetryPrivacyJSON(payload); err == nil {
			t.Fatalf("expected privacy rejection for key %q", key)
		}
	}
	okPayload := []byte(`{"batch_id":"b1","submitted_day":"2026-12-19","rows":[]}`)
	if err := checkTelemetryPrivacyJSON(okPayload); err != nil {
		t.Fatalf("unexpected rejection for clean payload: %v", err)
	}
}

func TestG3TelemetrySend_GatesAndStrippedHTTPSDelivery(t *testing.T) {
	b := newBenchTestHandler(t, t.TempDir())
	fp := &fakeTelemetryPoster{}
	b.directPoster = fp

	post := func(fields map[string]any) *httptest.ResponseRecorder {
		return benchPOST(t, b, benchPrefix+"/honesty/telemetry/send", "s-owner", "good", fields)
	}

	// 1. Not opted in -> 403 community_share_not_opted_in
	rec := post(map[string]any{"endpoint": "http://127.0.0.1:9999"})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "community_share_not_opted_in") {
		t.Fatalf("expected 403 community_share_not_opted_in, got %d %s", rec.Code, rec.Body.String())
	}

	// 2. Opted in, missing endpoint -> 400 missing_endpoint
	b.mu.Lock()
	b.policy.CommunityShareOpt = true
	b.mu.Unlock()
	rec = post(map[string]any{})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "missing_endpoint") {
		t.Fatalf("expected 400 missing_endpoint, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. Opted in, no reports -> 403 nothing_to_share
	rec = post(map[string]any{"endpoint": "http://127.0.0.1:9999"})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "nothing_to_share") {
		t.Fatalf("expected 403 nothing_to_share, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. Seed MinRows honesty reports and send through real StrippedHTTPSPoster to loopback TLS collector.
	seedHonestyReports(b, collector.MinRows)
	var gotHeaders http.Header
	var gotPath string
	var gotBody []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotHeaders = r.Header.Clone()
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	b.directPoster = community.NewStrippedHTTPSPoster(srv.Client())

	rec = post(map[string]any{"endpoint": srv.URL})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d %s", rec.Code, rec.Body.String())
	}
	if gotPath != "/v1/collect/batch" {
		t.Fatalf("collector path = %q, want /v1/collect/batch", gotPath)
	}
	if ua := gotHeaders.Get("User-Agent"); ua != "" {
		t.Fatalf("expected stripped User-Agent, got %q", ua)
	}
	if bytes.Contains(gotBody, []byte("profile_hash")) || bytes.Contains(gotBody, []byte("must-stay-local-only-hash")) {
		t.Fatalf("profile_hash leaked onto wire: %s", string(gotBody))
	}
	var batch collector.Batch
	if err := json.Unmarshal(gotBody, &batch); err != nil {
		t.Fatalf("unmarshal sent batch: %v", err)
	}
	if err := collector.ValidateBatch(batch); err != nil {
		t.Fatalf("sent batch failed ValidateBatch: %v", err)
	}

	// 5. Poster failure -> 502 send_failed (one attempt only)
	fp.err = fmt.Errorf("collector unavailable")
	b.directPoster = fp
	rec = post(map[string]any{"endpoint": "http://127.0.0.1:9999"})
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "send_failed") {
		t.Fatalf("expected 502 send_failed, got %d %s", rec.Code, rec.Body.String())
	}
	if fp.calls != 1 {
		t.Fatalf("expected 1 attempt (no retries), got %d", fp.calls)
	}
}
