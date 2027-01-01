package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/swarmdecomp"
)

// swarmRecSess accepts PoP for both GET and POST when sig == "good".
type swarmRecSess struct{ g89Sess }

func (f *swarmRecSess) VerifyPoP(sid, _, method string, _ string, sig []byte) error {
	if _, ok := f.PendingPrincipal(sid); !ok {
		return session.ErrSessionUnknown
	}
	if (method != http.MethodPost && method != http.MethodGet) || string(sig) != "good" {
		return errSwarmRecBadPoP
	}
	return nil
}

var errSwarmRecBadPoP = &errGate89{status: http.StatusUnauthorized, code: "bad"}

func callSwarmGet(sw *swarmWiring, path, sid, sig string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if sid != "" {
		req.Header.Set(swarmSessionHeader, sid)
		req.Header.Set(swarmNonceHeader, "n-1")
		req.Header.Set(swarmSigHeader, base64.RawURLEncoding.EncodeToString([]byte(sig)))
	}
	sw.ServeHTTP(rec, req)
	return rec
}

func TestSwarmRecommendations_GetPostSignedCatalogAndGapEnrichment(t *testing.T) {
	sw := newSwarmTestHandler(t)
	sw.sess = &swarmRecSess{}
	dir := t.TempDir()
	store, err := swarmdecomp.OpenRecommendationStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	sw.recs = store
	sw.switchboard.SetRecommendationStore(store)

	if rec := callSwarmGet(sw, "/v1/swarm/recommendations", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET without PoP must be 401, got %d", rec.Code)
	}
	if rec := callSwarmGet(sw, "/v1/swarm/recommendations", "s-owner", "bad"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET with bad PoP must be 401, got %d", rec.Code)
	}
	rec := callSwarmGet(sw, "/v1/swarm/recommendations?capability=voice_train&host_vram_mb=12288&host_ram_mb=32768", "s-adult", "good")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "piper-training-vits-medium") || !strings.Contains(rec.Body.String(), swarmdecomp.BaselineCatalogSource) {
		t.Fatalf("GET recommendations: %d %s", rec.Code, rec.Body.String())
	}
	if rec := callSwarmGet(sw, "/v1/swarm/recommendations?capability=Bad!", "s-owner", "good"); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid capability must be 400, got %d", rec.Code)
	}
	if rec := callSwarmGet(sw, "/v1/swarm/recommendations", "s-owner", "good"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "\"entries\"") {
		t.Fatalf("GET all entries: %d %s", rec.Code, rec.Body.String())
	}
	if rec := callSwarmRoute(t, sw, http.MethodDelete, "/v1/swarm/recommendations", "s-owner", "good", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE must be 405, got %d", rec.Code)
	}

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	mk := func(version int, bundled bool) json.RawMessage {
		c := swarmdecomp.SignedRecommendationCatalog{
			Version: version,
			KeyID:   "net-key-1",
			Entries: []swarmdecomp.ModelRecommendationEntry{{
				ModelID: "net-tts-voice", DisplayName: "Network TTS", Capabilities: []string{"tts"}, MinRAMMB: 1024,
				License: "Apache-2.0", QualityTier: 3, SourceURL: "https://example.com/net-tts", Bundled: bundled,
			}, {
				ModelID: "net-voice-trainer", DisplayName: "Network voice trainer", Capabilities: []string{"voice_train"}, MinVRAMMB: 8192, RecommendedVRAMMB: 12288, MinRAMMB: 16384,
				License: "MIT", QualityTier: 3, SourceURL: "https://example.com/net-voice-trainer",
			},
			},
		}
		signed, err := swarmdecomp.SignRecommendationCatalog(withPublishedNow(c), priv)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(signed)
		return b
	}

	// No trusted keys configured: refuse.
	if rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/recommendations", "s-owner", "good", map[string]any{"catalog": mk(1, false)}); rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "no_trusted_catalog_keys") {
		t.Fatalf("no trusted keys must refuse, got %d %s", rec.Code, rec.Body.String())
	}
	store.SetTrustedKeys(map[string]ed25519.PublicKey{"net-key-1": pub})

	if rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/recommendations", "s-adult", "good", map[string]any{"catalog": mk(1, false)}); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin POST must be 403, got %d", rec.Code)
	}
	if rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/recommendations", "s-owner", "bad", mk0()); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad PoP POST must be 401, got %d", rec.Code)
	}
	if rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/recommendations", "s-owner", "good", map[string]any{"catalog": mk(1, true)}); rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "catalog_malformed") {
		t.Fatalf("bundled entry must be rejected, got %d %s", rec.Code, rec.Body.String())
	}
	tampered := bytes.Replace(mk(1, false), []byte("net-tts-voice"), []byte("net-tts-voicX"), 1)
	if rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/recommendations", "s-owner", "good", map[string]any{"catalog": json.RawMessage(tampered)}); rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "catalog_signature_invalid") {
		t.Fatalf("tampered catalog must be rejected, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/recommendations", "s-owner", "good", map[string]any{"catalog": mk(1, false)}); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), swarmdecomp.SignedCatalogSource) {
		t.Fatalf("valid signed catalog must be accepted, got %d %s", rec.Code, rec.Body.String())
	}
	fi, err := os.Stat(filepath.Join(dir, swarmdecomp.RecommendationCatalogFileName))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("persisted catalog missing or wrong mode: %v", err)
	}
	rec = callSwarmGet(sw, "/v1/swarm/recommendations?capability=tts", "s-owner", "good")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "net-tts-voice") {
		t.Fatalf("GET should serve signed catalog: %d %s", rec.Code, rec.Body.String())
	}

	// Register hosts, then request a plan missing voice_train: 422 gap carries recommendations.
	reg := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/switchboard/workers", "s-owner", "good", map[string]any{
		"register": true,
		"workers": []swarmdecomp.Worker{
			{ID: "w-code", Role: swarmdecomp.RoleCoder, Capabilities: []string{"code"}, HostID: "gpu-0", NCtx: 32768, OutputReservation: 2048, CapabilityScore: 0.9, Awake: true},
			{ID: "w-tts", Role: swarmdecomp.RoleGeneral, Capabilities: []string{"tts"}, HostID: "gpu-0", NCtx: 8192, OutputReservation: 1024, CapabilityScore: 0.8, Awake: true},
		},
		"hosts": []swarmdecomp.HostHardware{{HostID: "gpu-0", AvailableVRAMMB: 12288, AvailableRAMMB: 32768}},
	})
	if reg.Code != http.StatusOK {
		t.Fatalf("register: %d %s", reg.Code, reg.Body.String())
	}
	recGap := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/plan", "s-owner", "good", map[string]any{
		"job": swarmdecomp.JobInput{
			JobID:        "job-missing-voice",
			Objective:    "Harvest free videos, clean the dataset, train a private voice model, and wire it into the app",
			SystemTokens: 200,
			Items:        []swarmdecomp.InputItem{{Path: "brief.txt", Content: "short brief"}},
		},
	})
	if recGap.Code != http.StatusUnprocessableEntity || !strings.Contains(recGap.Body.String(), "missing_capability_gap") {
		t.Fatalf("expected 422 gap, got %d %s", recGap.Code, recGap.Body.String())
	}
	if !strings.Contains(recGap.Body.String(), "\"recommendations\"") || !strings.Contains(recGap.Body.String(), "net-voice-trainer") || !strings.Contains(recGap.Body.String(), "\"target_host_id\":\"gpu-0\"") {
		t.Fatalf("plan gap missing hardware-fit recommendations: %s", recGap.Body.String())
	}

	resGap := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/switchboard/workers", "s-owner", "good", map[string]any{
		"model_types": []string{"voice_train"},
	})
	if resGap.Code != http.StatusUnprocessableEntity || !strings.Contains(resGap.Body.String(), "net-voice-trainer") {
		t.Fatalf("resolve gap missing recommendations: %d %s", resGap.Code, resGap.Body.String())
	}
	fleetGap := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/switchboard/workers", "s-owner", "good", map[string]any{
		"fleet_request": swarmdecomp.FleetSummonRequest{JobID: "f", Roles: []swarmdecomp.FleetRoleRequest{{RoleName: "voice_train", Capabilities: []string{"voice_train"}, MinCount: 1, MaxCount: 1}}},
	})
	if fleetGap.Code != http.StatusUnprocessableEntity || !strings.Contains(fleetGap.Body.String(), "net-voice-trainer") {
		t.Fatalf("fleet gap missing recommendations from signed catalog: %d %s", fleetGap.Code, fleetGap.Body.String())
	}
}

func mk0() map[string]any { return nil }

func withPublishedNow(c swarmdecomp.SignedRecommendationCatalog) swarmdecomp.SignedRecommendationCatalog {
	c.PublishedAt = time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	return c
}
