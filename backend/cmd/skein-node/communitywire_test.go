package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"skeinworks/shim/internal/node/community"
	"skeinworks/shim/internal/node/results"
)

func TestCommunityScout_IntakeTestAndRestartPersist(t *testing.T) {
	dir := t.TempDir()
	bw := newBenchTestHandler(t, dir)

	// Non-admin cannot intake
	rec := benchPOST(t, bw, benchPrefix+"/community/scout/intake", "s-adult", "good", map[string]any{
		"id": "tip-1", "text": "try speed_mode=fast",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("adult intake = %d, want 403", rec.Code)
	}

	// Admin intake sanitizes control chars and marks unproven
	rec = benchPOST(t, bw, benchPrefix+"/community/scout/intake", "s-owner", "good", map[string]any{
		"id": "tip-1", "text": "\x1b[31mtry\x1b[0m   speed_mode=fast\n",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("owner intake = %d: %s", rec.Code, rec.Body.String())
	}

	// Failed local test does not promote
	rec = benchPOST(t, bw, benchPrefix+"/community/scout/test", "s-owner", "good", map[string]any{
		"tip_id": "tip-1", "idle_ms": 500, "passed": false,
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("failed test = %d, want 409", rec.Code)
	}

	// A passing result claimed by the screen does not promote the tip.
	rec = benchPOST(t, bw, benchPrefix+"/community/scout/test", "s-owner", "good", map[string]any{
		"tip_id": "tip-1", "idle_ms": 1200, "passed": true,
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("claimed passing test = %d, want 409: %s", rec.Code, rec.Body.String())
	}
	if got := bw.scoutTips["tip-1"].Status; got == string(community.StatusOffer) {
		t.Fatal("claimed passing test promoted the tip")
	}

	// Verify 0600 file permissions and restart persistence
	info, err := os.Stat(filepath.Join(dir, "scout.json"))
	if err != nil {
		t.Fatalf("stat scout.json: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("scout.json perm = %o, want 0600", info.Mode().Perm())
	}

	bw2 := newBenchTestHandler(t, dir)
	rec = benchGET(t, bw2, benchPrefix+"/community/scout", "s-owner", "good")
	if rec.Code != http.StatusOK {
		t.Fatalf("scout list after reopen = %d", rec.Code)
	}
	body := benchDecode(t, rec)
	offers, _ := body["offers"].([]any)
	if len(offers) != 0 {
		t.Fatalf("expected no persisted offers, got %v", offers)
	}
	tips, _ := body["tips"].([]any)
	if len(tips) != 1 {
		t.Fatalf("expected 1 persisted tip, got %v", tips)
	}
}

func TestCommunityOptimize_FiltersWideningAndModelRequiresPasskey(t *testing.T) {
	dir := t.TempDir()
	bw := newBenchTestHandler(t, dir)

	rec := benchPOST(t, bw, benchPrefix+"/community/optimize/load", "s-owner", "good", map[string]any{
		"items": []map[string]any{
			{"ID": "opt-tweak", "Kind": "tweak", "Label": "Warm cache"},
			{"ID": "opt-model", "Kind": "model", "Label": "Switch coding model"},
			{"ID": "opt-widen", "Kind": "tweak", "Label": "Allow cloud", "Widens": "cloud"},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("load optfile = %d: %s", rec.Code, rec.Body.String())
	}
	out := benchDecode(t, rec)
	if len(out["options"].([]any)) != 2 || len(out["drops"].([]any)) != 1 {
		t.Fatalf("unexpected options/drops: %v", out)
	}

	// Pick safe tweak
	rec = benchPOST(t, bw, benchPrefix+"/community/optimize/pick", "s-owner", "good", map[string]any{
		"option_id": "opt-tweak", "user_picked": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("pick tweak = %d: %s", rec.Code, rec.Body.String())
	}
	if applied, _ := benchDecode(t, rec)["applied"].(bool); !applied {
		t.Fatalf("expected tweak applied=true")
	}

	// Pick model option -> never applied, returns passkey approval requirement
	rec = benchPOST(t, bw, benchPrefix+"/community/optimize/pick", "s-owner", "good", map[string]any{
		"option_id": "opt-model", "user_picked": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("pick model = %d: %s", rec.Code, rec.Body.String())
	}
	modelOut := benchDecode(t, rec)
	if modelOut["applied"] != false || modelOut["needs_passkey_approval"] != true {
		t.Fatalf("expected model needs_passkey_approval=true, got %v", modelOut)
	}
}

func TestCommunityMaxOpt_EnableApplyRevertAndPersist(t *testing.T) {
	dir := t.TempDir()
	bw := newBenchTestHandler(t, dir)

	// Unsigned enable is refused
	rec := benchPOST(t, bw, benchPrefix+"/community/maxopt/enable", "s-owner", "good", map[string]any{
		"enabled": true, "signed_admin": false,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unsigned enable = %d, want 403", rec.Code)
	}

	// Signed enable succeeds
	rec = benchPOST(t, bw, benchPrefix+"/community/maxopt/enable", "s-owner", "good", map[string]any{
		"enabled": true, "signed_admin": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("signed enable = %d: %s", rec.Code, rec.Body.String())
	}

	// Without idle A/B win is refused
	rec = benchPOST(t, bw, benchPrefix+"/community/maxopt/apply", "s-owner", "good", map[string]any{
		"tweak": map[string]any{"key": "settings.speed_mode", "value": "fast", "verified": true},
		"ab":    map[string]any{"key": "settings.speed_mode", "won": false, "idle_only": true},
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("no ab win = %d, want 409", rec.Code)
	}

	// Model tweak is refused and queued
	rec = benchPOST(t, bw, benchPrefix+"/community/maxopt/apply", "s-owner", "good", map[string]any{
		"tweak": map[string]any{"key": "model.coding", "value": "m2", "verified": true, "model": true},
		"ab":    map[string]any{"key": "model.coding", "won": true, "idle_only": true},
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("model tweak = %d, want 403", rec.Code)
	}

	// A claim from the screen is not a server-run A/B test.
	rec = benchPOST(t, bw, benchPrefix+"/community/maxopt/apply", "s-owner", "good", map[string]any{
		"tweak": map[string]any{"key": "settings.speed_mode", "value": "fast", "verified": true},
		"ab":    map[string]any{"key": "settings.speed_mode", "won": true, "idle_only": true},
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("claimed A/B win = %d, want 409: %s", rec.Code, rec.Body.String())
	}
	if n := len(bw.maxOpt.Applied()); n != 0 {
		t.Fatalf("claimed A/B win applied %d tweaks", n)
	}

	// Previously stored tweaks must still persist and remain reversible.
	if _, err := bw.maxOpt.AutoApply(
		community.Tweak{Key: "settings.speed_mode", Value: "fast", Verified: true},
		community.ABResult{Key: "settings.speed_mode", Won: true, IdleOnly: true},
		community.Limits{Allowed: bw.maxOptLimits},
	); err != nil {
		t.Fatal(err)
	}
	if err := bw.saveMaxOptLocked(); err != nil {
		t.Fatal(err)
	}

	// Reopen and verify persistence + revert
	bw2 := newBenchTestHandler(t, dir)
	rec = benchGET(t, bw2, benchPrefix+"/community/maxopt", "s-owner", "good")
	if rec.Code != http.StatusOK {
		t.Fatalf("maxopt get after reopen = %d", rec.Code)
	}
	st := benchDecode(t, rec)
	if st["enabled"] != true || len(st["applied"].([]any)) != 1 {
		t.Fatalf("unexpected persisted maxopt state: %v", st)
	}

	// Revert last applied
	rec = benchPOST(t, bw2, benchPrefix+"/community/maxopt/revert", "s-owner", "good", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("revert = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestCommunitySend_DirectHTTPSStrippedDefaultAndOptionalTorFailClosed(t *testing.T) {
	dir := t.TempDir()
	bw := newBenchTestHandler(t, dir)

	// Seed enough results for MinContributionBatch
	for i := 0; i < community.MinContributionBatch; i++ {
		_ = bw.store.Put(results.Row{
			Key: results.Key{
				Model:               "m1",
				Settings:            "s1",
				Category:            "coding",
				Subtype:             string(rune('a' + i)),
				SuiteVersion:        benchLocalSuiteVersion,
				CategoryListVersion: benchLocalListVersion,
			},
			SuiteCorrectness: results.Score{Value: 0.9, Samples: 1},
			Speed:            results.Score{Value: 40, Samples: 1},
			Memory:           results.Score{Value: float64(4 << 30), Samples: 1},
		})
	}

	// Opt-in required
	rec := benchPOST(t, bw, benchPrefix+"/community/send", "s-owner", "good", map[string]any{
		"endpoint": "https://127.0.0.1:1/collect",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("send without opt-in = %d, want 403", rec.Code)
	}

	// Enable opt-in
	rec = benchPOST(t, bw, benchPrefix+"/policy", "s-owner", "good", map[string]any{
		"community_share_opt_in": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("enable opt-in = %d", rec.Code)
	}

	// Direct HTTPS server verifies stripped headers
	var gotUA string
	var gotLen int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		b, _ := io.ReadAll(r.Body)
		gotLen = len(b)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	bw.directPoster = community.NewStrippedHTTPSPoster(srv.Client())

	rec = benchPOST(t, bw, benchPrefix+"/community/send", "s-owner", "good", map[string]any{
		"endpoint": srv.URL + "/collect",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("direct https send = %d: %s", rec.Code, rec.Body.String())
	}
	out := benchDecode(t, rec)
	if out["transport"] != "direct_https_stripped" || out["headers_stripped"] != true || gotUA != "" || gotLen == 0 {
		t.Fatalf("unexpected direct send result: out=%v ua=%q len=%d", out, gotUA, gotLen)
	}

	// Explicit use_tor=true fails closed when no torPoster configured
	rec = benchPOST(t, bw, benchPrefix+"/community/send", "s-owner", "good", map[string]any{
		"endpoint": srv.URL + "/collect",
		"use_tor":  true,
	})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("use_tor without poster = %d, want 503", rec.Code)
	}
}
