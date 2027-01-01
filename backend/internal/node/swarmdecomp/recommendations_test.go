package swarmdecomp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecommendations_BaselineCatalogCoverageAndLicensing(t *testing.T) {
	cat := BaselineRecommendationCatalog()
	if err := ValidateRecommendationCatalog(cat); err != nil {
		t.Fatalf("baseline invalid: %v", err)
	}
	for _, capName := range []string{"code", "checker", "planner", "research", "vision", "speech_in", "tts", "audio_cleanup", "voice_train", "media_harvest", "general"} {
		found := false
		for _, e := range cat {
			if entryHasCapability(e, capName) {
				found = true
			}
		}
		if !found {
			t.Errorf("baseline catalog has no entry for capability %q", capName)
		}
	}
	for _, e := range cat {
		if e.Bundled {
			t.Errorf("%s bundled", e.ModelID)
		}
		if e.License == "" || e.SourceURL == "" {
			t.Errorf("%s missing license/source", e.ModelID)
		}
	}
	raw, _ := json.Marshal(cat)
	var probe []map[string]any
	_ = json.Unmarshal(raw, &probe)
	for _, m := range probe {
		if b, ok := m["bundled"]; !ok || b != false {
			t.Errorf("entry %v must explicitly carry bundled:false", m["model_id"])
		}
	}
	bad := cat[0]
	bad.Bundled = true
	if err := ValidateRecommendationEntry(bad); err == nil {
		t.Fatal("bundled=true must be rejected")
	}
}

func TestRecommendations_HardwareFitLevelsAndRanking(t *testing.T) {
	cat := BaselineRecommendationCatalog()

	// 24 GB host: 32B coder fits recommended -> optimal; 72B exceeds.
	recs := RecommendForCapability("code", []HostBudget{{HostID: "gpu-a", AvailableVRAMMB: 24576, AvailableRAMMB: 65536}}, cat, 10)
	if len(recs) != 7 || recs[0].FitLevel != FitVRAMOptimal || recs[0].Model.ModelID != "nemotron-cascade-3-30b-q4_k_m" {
		t.Fatalf("unexpected 24GB code ranking: %+v", recs)
	}
	if recs[0].TargetHostID != "gpu-a" || recs[0].HeadroomMB != 0 || !recs[0].Runnable {
		t.Fatalf("unexpected target/headroom: %+v", recs[0])
	}
	// INTELLECT-4 is listed last on a 24 GB host, labeled non-runnable upgrade guidance.
	if last := recs[len(recs)-1]; last.Model.ModelID != "intellect-4-mxfp8" || last.FitLevel != FitExceedsHardware || last.Runnable {
		t.Fatalf("INTELLECT-4 must be last and non-runnable on 24 GB: %+v", last)
	}

	// 6 GB VRAM, 32 GB RAM: 7B coder (min 6144) is tight; 1.5B optimal;
	// 14B (11264+16384 MB) can CPU-offload; 32B exceeds.
	recs = RecommendForCapability("code", []HostBudget{{HostID: "gpu-small", AvailableVRAMMB: 6144, AvailableRAMMB: 32768}}, cat, 10)
	levels := map[string]FitLevel{}
	for _, r := range recs {
		levels[r.Model.ModelID] = r.FitLevel
	}
	if levels["qwen2.5-coder-7b-instruct-q4_k_m"] != FitVRAMTight {
		t.Fatalf("expected 7b tight, got %v", levels)
	}
	if levels["qwen2.5-coder-1.5b-instruct-q4_k_m"] != FitVRAMOptimal {
		t.Fatalf("expected 1.5b optimal, got %v", levels)
	}
	if levels["qwen2.5-coder-14b-instruct-q4_k_m"] != FitRAMOffload {
		t.Fatalf("expected 14b ram_offload, got %v", levels)
	}
	if levels["qwen2.5-coder-32b-instruct-q4_k_m"] != FitExceedsHardware {
		t.Fatalf("expected 32b exceeds, got %v", levels)
	}
	for i := 1; i < len(recs); i++ {
		if fitRank(recs[i-1].FitLevel) > fitRank(recs[i].FitLevel) {
			t.Fatalf("ranking not by fit level: %+v", recs)
		}
	}
	last := recs[len(recs)-1]
	if last.FitLevel != FitExceedsHardware || last.Runnable || last.FitReason == "" {
		t.Fatalf("exceeds_hardware must be labeled non-runnable with reason: %+v", last)
	}

	// CPU-only host: no VRAM, 16 GB RAM.
	recs = RecommendForCapability("speech_in", []HostBudget{{HostID: "cpu", AvailableVRAMMB: 0, AvailableRAMMB: 16384}}, cat, 3)
	if len(recs) == 0 || recs[0].FitLevel != FitRAMOffload {
		t.Fatalf("expected CPU ram_offload for speech_in: %+v", recs)
	}

	// Best host chosen across multiple hosts; offline hosts ignored.
	recs = RecommendForCapability("voice_train", []HostBudget{
		{HostID: "small", AvailableVRAMMB: 8192, AvailableRAMMB: 16384},
		{HostID: "big", AvailableVRAMMB: 24576, AvailableRAMMB: 65536},
		{HostID: "offline-huge", AvailableVRAMMB: 96000, Offline: true},
	}, cat, 1)
	if len(recs) != 1 || recs[0].Model.ModelID != "styletts2-finetune" || recs[0].TargetHostID != "big" || recs[0].FitLevel != FitVRAMOptimal {
		t.Fatalf("expected styletts2 optimal on big: %+v", recs)
	}

	// No hosts: cannot confirm fit.
	recs = RecommendForCapability("tts", nil, cat, 5)
	for _, r := range recs {
		if r.FitLevel != FitExceedsHardware || r.Runnable {
			t.Fatalf("no hosts must not claim runnable: %+v", r)
		}
	}

	// Deterministic tie-break by ModelID for equal fit and tier.
	tie := []ModelRecommendationEntry{
		{ModelID: "b-model", Capabilities: []string{"code"}, MinVRAMMB: 1024, RecommendedVRAMMB: 2048, MinRAMMB: 2048, License: "MIT", QualityTier: 2, SourceURL: "https://example.com/b"},
		{ModelID: "a-model", Capabilities: []string{"code"}, MinVRAMMB: 1024, RecommendedVRAMMB: 2048, MinRAMMB: 2048, License: "MIT", QualityTier: 2, SourceURL: "https://example.com/a"},
		{ModelID: "bundled", Capabilities: []string{"code"}, MinVRAMMB: 1, RecommendedVRAMMB: 1, License: "MIT", QualityTier: 9, SourceURL: "https://example.com/c", Bundled: true},
	}
	recs = RecommendForCapability("code", []HostBudget{{HostID: "h", AvailableVRAMMB: 8192}}, tie, 5)
	if len(recs) != 2 || recs[0].Model.ModelID != "a-model" || recs[1].Model.ModelID != "b-model" {
		t.Fatalf("tie-break/bundled skip failed: %+v", recs)
	}
	if got := RecommendForCapability("Bad Slug!", nil, cat, 3); got != nil {
		t.Fatalf("invalid capability must return nil")
	}
}

func signedTestCatalog(t *testing.T, priv ed25519.PrivateKey, keyID string, version int, mutate func(*SignedRecommendationCatalog)) []byte {
	t.Helper()
	c := SignedRecommendationCatalog{
		Version:     version,
		PublishedAt: time.Now().UTC().Add(-time.Hour).Truncate(time.Second),
		KeyID:       keyID,
		Entries: []ModelRecommendationEntry{
			{ModelID: "net-voice-trainer", DisplayName: "Network voice trainer", Capabilities: []string{"voice_train"}, MinVRAMMB: 4096, RecommendedVRAMMB: 8192, MinRAMMB: 8192, License: "Apache-2.0", QualityTier: 3, SourceURL: "https://example.com/net-voice-trainer"},
		},
	}
	if mutate != nil {
		mutate(&c)
	}
	signed, err := SignRecommendationCatalog(c, priv)
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil && c.Algorithm != "" && c.Algorithm != RecommendationSignatureAlgorithm {
		// signing normalizes the algorithm; re-apply a non-Ed25519 algorithm after signing
		signed.Algorithm = c.Algorithm
	}
	raw, _ := json.Marshal(signed)
	return raw
}

func TestRecommendations_SignedCatalogVerificationFailClosed(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	trusted := map[string]ed25519.PublicKey{"net-key-1": pub}

	good := signedTestCatalog(t, priv, "net-key-1", 1, nil)
	c, err := VerifyAndLoadCatalog(good, trusted)
	if err != nil || c.Version != 1 || len(c.Entries) != 1 {
		t.Fatalf("valid catalog rejected: %v", err)
	}

	// Hex-encoded signature accepted.
	var env SignedRecommendationCatalog
	_ = json.Unmarshal(good, &env)
	sig, _ := base64.StdEncoding.DecodeString(env.Signature)
	env.Signature = hex.EncodeToString(sig)
	hexRaw, _ := json.Marshal(env)
	if _, err := VerifyAndLoadCatalog(hexRaw, trusted); err != nil {
		t.Fatalf("hex signature rejected: %v", err)
	}

	cases := map[string]struct {
		raw     []byte
		trusted map[string]ed25519.PublicKey
		want    error
	}{
		"unknown key":  {signedTestCatalog(t, priv, "rogue", 1, nil), trusted, ErrCatalogUnknownKey},
		"no trusted":   {good, nil, ErrCatalogUnknownKey},
		"wrong pubkey": {good, map[string]ed25519.PublicKey{"net-key-1": otherPub}, ErrCatalogSignature},
		"tampered payload": {func() []byte {
			var m map[string]any
			_ = json.Unmarshal(good, &m)
			m["version"] = 7
			b, _ := json.Marshal(m)
			return b
		}(), trusted, ErrCatalogSignature},
		"tampered entry": {func() []byte {
			var e SignedRecommendationCatalog
			_ = json.Unmarshal(good, &e)
			e.Entries[0].MinVRAMMB = 1
			b, _ := json.Marshal(e)
			return b
		}(), trusted, ErrCatalogSignature},
		"missing signature": {func() []byte {
			var e SignedRecommendationCatalog
			_ = json.Unmarshal(good, &e)
			e.Signature = ""
			b, _ := json.Marshal(e)
			return b
		}(), trusted, ErrCatalogSignature},
		"non-ed25519 algorithm": {signedTestCatalog(t, priv, "net-key-1", 1, func(c *SignedRecommendationCatalog) { c.Algorithm = "rsa-pss" }), trusted, ErrCatalogSignature},
		"expired": {signedTestCatalog(t, priv, "net-key-1", 1, func(c *SignedRecommendationCatalog) {
			exp := time.Now().UTC().Add(-time.Minute)
			c.ExpiresAt = &exp
		}), trusted, ErrCatalogExpired},
		"bundled entry": {signedTestCatalog(t, priv, "net-key-1", 1, func(c *SignedRecommendationCatalog) {
			c.Entries[0].Bundled = true
		}), trusted, ErrCatalogMalformed},
		"missing license": {signedTestCatalog(t, priv, "net-key-1", 1, func(c *SignedRecommendationCatalog) {
			c.Entries[0].License = ""
		}), trusted, ErrCatalogMalformed},
		"malformed json": {[]byte("{not json"), trusted, ErrCatalogMalformed},
		"unknown field":  {append([]byte(`{"extra":1,`), good[1:]...), trusted, ErrCatalogMalformed},
	}
	for name, tc := range cases {
		if _, err := VerifyAndLoadCatalog(tc.raw, tc.trusted); !errors.Is(err, tc.want) {
			t.Errorf("%s: want %v, got %v", name, tc.want, err)
		}
	}
}

func TestRecommendations_StorePersistenceAndReload(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	trust := RecommendationTrustFile{Keys: map[string]string{"net-key-1": base64.StdEncoding.EncodeToString(pub)}}
	tb, _ := json.Marshal(trust)
	if err := os.WriteFile(filepath.Join(dir, RecommendationTrustFileName), tb, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := OpenRecommendationStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, info := store.ActiveCatalog(); info.Source != BaselineCatalogSource {
		t.Fatalf("expected baseline before load, got %+v", info)
	}
	if store.TrustedKeyCount() != 1 {
		t.Fatalf("expected 1 trusted key, got %d", store.TrustedKeyCount())
	}
	if _, err := store.Accept([]byte(`{"algorithm":"ed25519"}`)); err == nil {
		t.Fatal("invalid catalog accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, RecommendationCatalogFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rejected catalog must not be persisted")
	}
	if _, err := store.Accept(signedTestCatalog(t, priv, "net-key-1", 2, nil)); err != nil {
		t.Fatalf("accept: %v", err)
	}
	fi, err := os.Stat(filepath.Join(dir, RecommendationCatalogFileName))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("persisted catalog mode %o, want 0600", fi.Mode().Perm())
	}
	if _, err := store.Accept(signedTestCatalog(t, priv, "net-key-1", 2, nil)); err == nil {
		t.Fatal("replay of same version must be refused")
	}
	reopened, err := OpenRecommendationStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	entries, info := reopened.ActiveCatalog()
	if info.Source != SignedCatalogSource || info.Version != 2 || entries[0].ModelID != "net-voice-trainer" {
		t.Fatalf("reload failed: %+v %+v", info, entries)
	}

	// Tamper the persisted file: reload must fall back to baseline.
	p := filepath.Join(dir, RecommendationCatalogFileName)
	raw, _ := os.ReadFile(p)
	var e SignedRecommendationCatalog
	_ = json.Unmarshal(raw, &e)
	e.Entries[0].QualityTier = 1
	bad, _ := json.Marshal(e)
	_ = os.WriteFile(p, bad, 0o600)
	tampered, err := OpenRecommendationStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, info := tampered.ActiveCatalog(); info.Source != BaselineCatalogSource || tampered.LoadWarning() == "" {
		t.Fatalf("tampered persisted catalog must fall back to baseline: %+v", info)
	}
}

func TestRecommendations_GapsEnrichedBySwitchboard(t *testing.T) {
	sb, err := NewRegistrySwitchboardWithHosts(
		[]Worker{{ID: "w-code", Role: RoleCoder, Capabilities: []string{"code"}, HostID: "gpu-0", NCtx: 32768, OutputReservation: 2048, CapabilityScore: 0.9, Awake: true}},
		[]HostHardware{{HostID: "gpu-0", AvailableVRAMMB: 12288, AvailableRAMMB: 32768}},
		PoolConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	res, err := sb.ResolveJobCapabilities(ctx, []string{"code", "voice_train"})
	var gapErr *CapabilityGapError
	if !errors.As(err, &gapErr) || len(res.Gaps) != 1 {
		t.Fatalf("expected gap, got %v %+v", err, res)
	}
	recs := res.Gaps[0].Recommendations["voice_train"]
	if len(recs) == 0 || res.Gaps[0].RecommendationCatalog == nil || res.Gaps[0].RecommendationCatalog.Source != BaselineCatalogSource {
		t.Fatalf("ResolveJobCapabilities gap not enriched: %+v", res.Gaps[0])
	}
	if recs[0].Model.ModelID != "piper-training-vits-medium" || recs[0].FitLevel != FitVRAMOptimal {
		t.Fatalf("expected piper training optimal on 12 GB: %+v", recs[0])
	}
	if len(gapErr.Gaps[0].Recommendations["voice_train"]) == 0 {
		t.Fatal("error gaps not enriched")
	}

	_, err = sb.SummonFleet(ctx, FleetSummonRequest{JobID: "f", Roles: []FleetRoleRequest{
		{RoleName: "vision", Capabilities: []string{"vision"}, MinCount: 1, MaxCount: 1},
	}})
	if !errors.As(err, &gapErr) || len(gapErr.Gaps) == 0 || len(gapErr.Gaps[0].Recommendations["vision"]) == 0 {
		t.Fatalf("SummonFleet gap not enriched: %v %+v", err, gapErr)
	}

	_, gaps, err := sb.CheckPlanCapabilities(ctx, []PhaseWorkerRequest{{UnitID: "u1", RequiredCapabilities: []string{"tts"}, AllowWake: true}})
	if err == nil || len(gaps) != 1 || len(gaps[0].Recommendations["tts"]) == 0 {
		t.Fatalf("CheckPlanCapabilities gap not enriched: %v %+v", err, gaps)
	}
}

func TestRecommendations_Intellect4LargeMultiGPUOnly(t *testing.T) {
	cat := BaselineRecommendationCatalog()
	var entry *ModelRecommendationEntry
	for i := range cat {
		if cat[i].ModelID == "intellect-4-mxfp8" {
			entry = &cat[i]
		}
	}
	if entry == nil {
		t.Fatal("baseline catalog is missing intellect-4-mxfp8")
	}
	if entry.License != "MIT" || entry.SourceURL != "huggingface.co/PrimeIntellect/INTELLECT-4" || entry.Bundled || !entry.IsMoE {
		t.Fatalf("unexpected INTELLECT-4 metadata: %+v", *entry)
	}
	if strings.Contains(entry.SourceURL, "://") {
		t.Fatalf("built-in source_url must stay scheme-less: %q", entry.SourceURL)
	}
	if err := ValidateRecommendationEntry(*entry); err != nil {
		t.Fatalf("INTELLECT-4 entry invalid: %v", err)
	}

	find := func(recs []HardwareFitRecommendation) *HardwareFitRecommendation {
		for i := range recs {
			if recs[i].Model.ModelID == "intellect-4-mxfp8" {
				return &recs[i]
			}
		}
		return nil
	}

	// Small and single/dual consumer-GPU rigs must never see INTELLECT-4 as runnable,
	// even with very large system RAM and every efficiency trick available.
	small := []struct {
		name string
		host HostBudget
	}{
		{"8 GB single GPU", HostBudget{HostID: "gpu-8", AvailableVRAMMB: 8192, AvailableRAMMB: 32768}},
		{"11 GB single GPU", HostBudget{HostID: "gpu-11", AvailableVRAMMB: 11264, AvailableRAMMB: 32768}},
		{"24 GB dual GPU", HostBudget{HostID: "gpu-24", AvailableVRAMMB: 24576, AvailableRAMMB: 32768}},
		{"24 GB dual GPU, 512 GB RAM", HostBudget{HostID: "gpu-24-ram", AvailableVRAMMB: 24576, AvailableRAMMB: 524288}},
		{"48 GB", HostBudget{HostID: "gpu-48", AvailableVRAMMB: 49152, AvailableRAMMB: 131072}},
		{"96 GB", HostBudget{HostID: "gpu-96", AvailableVRAMMB: 98304, AvailableRAMMB: 262144}},
	}
	for _, tc := range small {
		for _, capName := range []string{"code", "planner", "general"} {
			rec := find(RecommendForCapability(capName, []HostBudget{tc.host}, cat, 50))
			if rec == nil {
				t.Fatalf("%s/%s: INTELLECT-4 missing from full listing", tc.name, capName)
			}
			if rec.Runnable || rec.FitLevel != FitExceedsHardware {
				t.Errorf("%s/%s: INTELLECT-4 must be exceeds_hardware and not runnable, got %+v", tc.name, capName, *rec)
			}
			for _, top := range RecommendForCapability(capName, []HostBudget{tc.host}, cat, 0) {
				if top.Model.ModelID == "intellect-4-mxfp8" && top.Runnable {
					t.Errorf("%s/%s: INTELLECT-4 recommended as runnable in default top list", tc.name, capName)
				}
			}
		}
	}

	// Large multi-GPU rigs with enough aggregate VRAM: eligible.
	big := RecommendForCapability("code", []HostBudget{{HostID: "rig-320", AvailableVRAMMB: 327680, AvailableRAMMB: 524288}}, cat, 50)
	rec := find(big)
	if rec == nil || !rec.Runnable || rec.FitLevel != FitVRAMOptimal || rec.TargetHostID != "rig-320" {
		t.Fatalf("320 GB multi-GPU rig should fit INTELLECT-4 optimally: %+v", rec)
	}
	tight := find(RecommendForCapability("planner", []HostBudget{{HostID: "rig-296", AvailableVRAMMB: 303104, AvailableRAMMB: 524288}}, cat, 50))
	if tight == nil || !tight.Runnable || tight.FitLevel != FitVRAMTight {
		t.Fatalf("296 GB multi-GPU rig should fit INTELLECT-4 tightly: %+v", tight)
	}
	// 288 GB is just under the minimum: not a native fit (runnable only if runtime
	// overhead tricks are credited, and then labeled with those prerequisites).
	below := find(RecommendForCapability("general", []HostBudget{{HostID: "rig-288", AvailableVRAMMB: 294912, AvailableRAMMB: 524288}}, cat, 50))
	if below == nil || (below.Runnable && (below.NativeFitLevel != FitExceedsHardware || len(below.RecommendedTricks) == 0)) {
		t.Fatalf("288 GB rig must not be a native INTELLECT-4 fit: %+v", below)
	}
	lower := find(RecommendForCapability("general", []HostBudget{{HostID: "rig-256", AvailableVRAMMB: 262144, AvailableRAMMB: 524288}}, cat, 50))
	if lower == nil || lower.Runnable {
		t.Fatalf("256 GB rig must not run INTELLECT-4: %+v", lower)
	}
}

func TestRecommendations_Mistral5NanoHybridMoEFit(t *testing.T) {
	cat := BaselineRecommendationCatalog()
	var entry *ModelRecommendationEntry
	for i := range cat {
		if cat[i].ModelID == "mistral-5-nano-mxfp4" {
			entry = &cat[i]
		}
	}
	if entry == nil {
		t.Fatal("baseline catalog is missing mistral-5-nano-mxfp4")
	}
	if entry.SourceURL != "huggingface.co/mistralai/NemoChonk-Nano-95B-A7B-Preview" || strings.Contains(entry.SourceURL, "://") {
		t.Fatalf("Mistral 5 Nano source_url must be the verified scheme-less upstream reference: %q", entry.SourceURL)
	}
	if entry.Bundled || !entry.IsMoE || !entry.SupportsMTP || !strings.HasPrefix(entry.License, "Mistral 5 Ecosystem Open-Weight License") {
		t.Fatalf("unexpected Mistral 5 Nano metadata: %+v", *entry)
	}
	for _, capName := range []string{"code", "planner", "general", "vision"} {
		if !entryHasCapability(*entry, capName) {
			t.Errorf("Mistral 5 Nano missing capability %q", capName)
		}
	}
	if err := ValidateRecommendationEntry(*entry); err != nil {
		t.Fatalf("Mistral 5 Nano entry invalid: %v", err)
	}

	find := func(capName string, host HostBudget) *HardwareFitRecommendation {
		for _, r := range RecommendForCapability(capName, []HostBudget{host}, cat, 50) {
			if r.Model.ModelID == "mistral-5-nano-mxfp4" {
				return &r
			}
		}
		return nil
	}
	hasMoETrick := func(r *HardwareFitRecommendation) bool {
		for _, tr := range r.RecommendedTricks {
			if tr.TrickID == TrickMoEExpertOffload {
				return true
			}
		}
		return false
	}

	// Small GPUs with 64 GB system RAM: runnable through hybrid MoE expert offload.
	for _, host := range []HostBudget{
		{HostID: "gpu-8-ram-64", AvailableVRAMMB: 8192, AvailableRAMMB: 65536},
		{HostID: "gpu-12-ram-64", AvailableVRAMMB: 12288, AvailableRAMMB: 65536},
		{HostID: "gpu-24-ram-64", AvailableVRAMMB: 24576, AvailableRAMMB: 65536},
	} {
		for _, capName := range []string{"code", "planner", "general", "vision"} {
			rec := find(capName, host)
			if rec == nil || !rec.Runnable || rec.FitLevel == FitExceedsHardware {
				t.Errorf("%s/%s: Mistral 5 Nano should fit with MoE offload: %+v", host.HostID, capName, rec)
				continue
			}
			if !hasMoETrick(rec) {
				t.Errorf("%s/%s: hybrid fit must be labeled with MoE expert offload: %+v", host.HostID, capName, *rec)
			}
		}
	}

	// Single 64-80 GB GPU or 64+ GB unified-memory rigs: native VRAM fit.
	if rec := find("code", HostBudget{HostID: "gpu-80", AvailableVRAMMB: 81920, AvailableRAMMB: 131072}); rec == nil || !rec.Runnable || rec.FitLevel != FitVRAMOptimal {
		t.Errorf("80 GB GPU should fit Mistral 5 Nano optimally: %+v", rec)
	}
	if rec := find("general", HostBudget{HostID: "unified-64", AvailableVRAMMB: 65536, AvailableRAMMB: 65536}); rec == nil || !rec.Runnable || rec.FitLevel != FitVRAMOptimal {
		t.Errorf("64 GB unified-memory rig should fit Mistral 5 Nano optimally: %+v", rec)
	}
	if rec := find("planner", HostBudget{HostID: "gpu-56", AvailableVRAMMB: 57344, AvailableRAMMB: 131072}); rec == nil || !rec.Runnable || rec.FitLevel != FitVRAMTight {
		t.Errorf("56 GB GPU should fit Mistral 5 Nano tightly: %+v", rec)
	}

	// 24 GB VRAM + 32 GB RAM (and smaller-RAM small GPUs): needs larger hardware.
	for _, host := range []HostBudget{
		{HostID: "gpu-24-ram-32", AvailableVRAMMB: 24576, AvailableRAMMB: 32768},
		{HostID: "gpu-8-ram-32", AvailableVRAMMB: 8192, AvailableRAMMB: 32768},
		{HostID: "gpu-12-ram-48", AvailableVRAMMB: 12288, AvailableRAMMB: 49152},
	} {
		for _, capName := range []string{"code", "planner", "general", "vision"} {
			rec := find(capName, host)
			if rec == nil || rec.Runnable || rec.FitLevel != FitExceedsHardware {
				t.Errorf("%s/%s: Mistral 5 Nano must need larger hardware: %+v", host.HostID, capName, rec)
			}
		}
	}
}
