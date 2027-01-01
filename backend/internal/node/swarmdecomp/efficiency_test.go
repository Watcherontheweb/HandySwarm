package swarmdecomp

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func approx(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func TestEfficiency_MultipliersBoundsAndValidation(t *testing.T) {
	if m := KVMultiplierForTricks(nil); m != 1 {
		t.Fatalf("baseline multiplier = %v", m)
	}
	if m := KVMultiplierForTricks([]string{TrickKVQuantQ8}); m != 1 {
		t.Fatalf("kv quant without flash_attention must not be credited, got %v", m)
	}
	if m := KVMultiplierForTricks([]string{TrickFlashAttention, TrickKVQuantQ8}); !approx(m, 0.55) {
		t.Fatalf("q8 = %v", m)
	}
	if m := KVMultiplierForTricks([]string{TrickFlashAttention, TrickKVQuantQ4}); !approx(m, 0.35) {
		t.Fatalf("q4 = %v", m)
	}
	if m := KVMultiplierForTricks([]string{TrickFlashAttention, TrickKVQuantQ8, TrickKVQuantQ4}); !approx(m, 0.55) {
		t.Fatalf("both quants must pick conservative q8, got %v", m)
	}
	if m := KVMultiplierForTricks([]string{TrickBasinKV}); !approx(m, 0.40) {
		t.Fatalf("basin = %v", m)
	}
	if m := KVMultiplierForTricks([]string{TrickFlashAttention, TrickKVQuantQ4, TrickBasinKV}); !approx(m, 0.20) {
		t.Fatalf("stacked must respect 0.20 floor, got %v", m)
	}
	if m := KVMultiplierForTricks([]string{"future_trick", TrickMTPSpeculative}); m != 1 {
		t.Fatalf("unknown/throughput-only tricks must not change KV, got %v", m)
	}
	if v := EffectiveKVMBPer1K(1.0, []string{TrickSharedPrefixKV}, 3); !approx(v, 2.6/3) {
		t.Fatalf("shared prefix 3 slots = %v", v)
	}
	if v := EffectiveKVMBPer1K(1.0, []string{TrickSharedPrefixKV}, 1); v != 1 {
		t.Fatalf("shared prefix single slot = %v", v)
	}
	if v := EffectiveKVMBPer1K(-1, nil, 1); v != 0 {
		t.Fatalf("negative base = %v", v)
	}
	if v := EffectiveKVMBPer1K(math.NaN(), nil, 1); v != 0 {
		t.Fatalf("NaN base = %v", v)
	}
	if v := EffectiveKVMBPer1K(2, []string{TrickFlashAttention, TrickKVQuantQ4, TrickBasinKV, TrickSharedPrefixKV}, 8); v < 2*MinStackedKVMultiplier*SharedPrefixExtraSlotMultiplier-1e-9 || v > 2 {
		t.Fatalf("effective KV out of bounds: %v", v)
	}
	if _, err := NormalizeTricks([]string{"Bad Slug!"}); err == nil {
		t.Fatal("invalid slug must be rejected")
	}
	got, _ := NormalizeTricks([]string{" Basin_KV ", "basin_kv", "FLASH_ATTENTION"})
	if len(got) != 2 || got[0] != TrickBasinKV || got[1] != TrickFlashAttention {
		t.Fatalf("normalize = %v", got)
	}
	if e := EffectiveTricks([]string{TrickBasinKV}, []string{TrickBasinKV, TrickKVQuantQ4}); len(e) != 1 || e[0] != TrickBasinKV {
		t.Fatalf("supported must act as allow-list: %v", e)
	}
	if e := EffectiveTricks(nil, nil); len(e) != 0 {
		t.Fatalf("undeclared = %v", e)
	}

	dense := MoEProfile{FullMinVRAMMB: 20000}
	if v, r := EffectiveModelVRAM(dense, []string{TrickMoEExpertOffload}); v != 20000 || r != 0 {
		t.Fatalf("dense model must not offload: %d %d", v, r)
	}
	moe := MoEProfile{IsMoE: true, MoEActiveVRAMMB: 8000, MoEOffloadRAMMB: 20000, FullMinVRAMMB: 20000}
	if v, r := EffectiveModelVRAM(moe, nil); v != 20000 || r != 0 {
		t.Fatalf("moe without trick: %d %d", v, r)
	}
	if v, r := EffectiveModelVRAM(moe, []string{TrickMoEExpertOffload}); v != 8000 || r != 20000 {
		t.Fatalf("moe offload: %d %d", v, r)
	}
	missing := MoEProfile{IsMoE: true, MoEActiveVRAMMB: 8000, FullMinVRAMMB: 20000}
	if v, r := EffectiveModelVRAM(missing, []string{TrickMoEExpertOffload}); v != 20000 || r != 0 {
		t.Fatalf("moe missing RAM metadata must fail closed: %d %d", v, r)
	}
	if len(EfficiencyTrickCatalog()) != 7 {
		t.Fatalf("catalog size %d", len(EfficiencyTrickCatalog()))
	}
}

func trickFleetSetup(t *testing.T, hosts []HostHardware, ws []Worker) *RegistrySwitchboard {
	t.Helper()
	sb, err := NewRegistrySwitchboardWithHosts(ws, hosts, PoolConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return sb
}

func TestEfficiency_FleetBasinKVUnlocksLargerNCtxAndSlots(t *testing.T) {
	ws := []Worker{{ID: "coder", Role: RoleCoder, Capabilities: []string{"code"}, HostID: "gpu", MaxConcurrency: 4, VRAMMB: 12000, KVMBPer1KTokens: 200, NCtx: 65536, OutputReservation: 4096, CapabilityScore: 0.9, Awake: true}}
	req := FleetSummonRequest{Roles: []FleetRoleRequest{{RoleName: "coder", Capabilities: []string{"code"}, MinCount: 1, MaxCount: 1, MinNCtx: 8192, PreferredNCtx: 65536}}}
	base, err := trickFleetSetup(t, []HostHardware{{HostID: "gpu", AvailableVRAMMB: 16000, MaxSlots: 4}}, ws).SummonFleet(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	basin, err := trickFleetSetup(t, []HostHardware{{HostID: "gpu", AvailableVRAMMB: 16000, MaxSlots: 4, EnabledTricks: []string{TrickBasinKV}}}, ws).SummonFleet(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(base.AppliedTricks) != 0 || len(base.Instances[0].AppliedTricks) != 0 {
		t.Fatalf("baseline must record no tricks: %+v", base)
	}
	if basin.Instances[0].NCtx <= base.Instances[0].NCtx {
		t.Fatalf("BasinKV should unlock larger NCtx: base %d basin %d", base.Instances[0].NCtx, basin.Instances[0].NCtx)
	}
	if len(basin.AppliedTricks) != 1 || basin.AppliedTricks[0] != TrickBasinKV {
		t.Fatalf("applied tricks = %v", basin.AppliedTricks)
	}
	if basin.Instances[0].ReservedVRAMMB > 16000 {
		t.Fatalf("overcommitted VRAM: %d", basin.Instances[0].ReservedVRAMMB)
	}

	// Request restriction cannot enable undeclared tricks, and can disable declared ones.
	restricted := req
	restricted.EnabledTricks = []string{TrickFlashAttention}
	r, err := trickFleetSetup(t, []HostHardware{{HostID: "gpu", AvailableVRAMMB: 16000, MaxSlots: 4, EnabledTricks: []string{TrickBasinKV}}}, ws).SummonFleet(context.Background(), restricted)
	if err != nil || r.Instances[0].NCtx != base.Instances[0].NCtx || len(r.AppliedTricks) != 0 {
		t.Fatalf("request restriction failed: %+v %v", r, err)
	}

	scale := FleetSummonRequest{Roles: []FleetRoleRequest{{RoleName: "coder", Capabilities: []string{"code"}, MinCount: 1, MaxCount: 4, ScaleToHardware: true, MinNCtx: 8192, PreferredNCtx: 16384}}}
	b2, err := trickFleetSetup(t, []HostHardware{{HostID: "gpu", AvailableVRAMMB: 16000, MaxSlots: 4}}, ws).SummonFleet(context.Background(), scale)
	if err != nil {
		t.Fatal(err)
	}
	q8, err := trickFleetSetup(t, []HostHardware{{HostID: "gpu", AvailableVRAMMB: 16000, MaxSlots: 4, SupportedTricks: []string{TrickFlashAttention, TrickKVQuantQ8, TrickSharedPrefixKV}}}, ws).SummonFleet(context.Background(), scale)
	if err != nil {
		t.Fatal(err)
	}
	if len(q8.Instances) <= len(b2.Instances) {
		t.Fatalf("Q8 KV + shared prefix should unlock extra slots: base %d tricks %d", len(b2.Instances), len(q8.Instances))
	}
	total := 0
	for _, in := range q8.Instances {
		total += in.ReservedVRAMMB
	}
	if total > 16000 {
		t.Fatalf("overcommitted VRAM: %d", total)
	}
}

func TestEfficiency_FleetKeepsCheckerLiveOnTightVRAM(t *testing.T) {
	ws := []Worker{
		{ID: "coder", Role: RoleCoder, Capabilities: []string{"code"}, HostID: "gpu", MaxConcurrency: 1, VRAMMB: 7000, KVMBPer1KTokens: 200, NCtx: 65536, OutputReservation: 4096, CapabilityScore: 0.9, Awake: true},
		{ID: "checker", Role: RoleChecker, Capabilities: []string{"checker"}, HostID: "gpu", MaxConcurrency: 1, VRAMMB: 6000, KVMBPer1KTokens: 200, NCtx: 32768, OutputReservation: 4096, CapabilityScore: 0.9, Awake: true},
	}
	req := FleetSummonRequest{Roles: []FleetRoleRequest{
		{RoleName: "coder", Capabilities: []string{"code"}, MinCount: 1, MinNCtx: 16384, PreferredNCtx: 16384},
		{RoleName: "checker", Capabilities: []string{"checker"}, MinCount: 1, MinNCtx: 16384, PreferredNCtx: 16384, CompanionBatchable: true},
	}}
	base, err := trickFleetSetup(t, []HostHardware{{HostID: "gpu", AvailableVRAMMB: 16000, MaxSlots: 2}}, ws).SummonFleet(context.Background(), req)
	if err != nil || base.CheckerMode != CheckerModeBatched {
		t.Fatalf("baseline expected batched, got %+v %v", base, err)
	}
	live, err := trickFleetSetup(t, []HostHardware{{HostID: "gpu", AvailableVRAMMB: 16000, MaxSlots: 2, EnabledTricks: []string{TrickBasinKV}}}, ws).SummonFleet(context.Background(), req)
	if err != nil || live.CheckerMode != CheckerModeLive {
		t.Fatalf("BasinKV expected live checker, got %+v %v", live, err)
	}
}

func TestEfficiency_FleetMoEOffloadRequiresRAM(t *testing.T) {
	ws := []Worker{{ID: "moe", Role: RoleCoder, Capabilities: []string{"code"}, HostID: "gpu", MaxConcurrency: 1, VRAMMB: 20000, KVMBPer1KTokens: 1, NCtx: 32768, OutputReservation: 4096, CapabilityScore: 0.9, Awake: true, IsMoE: true, MoEActiveVRAMMB: 8000, MoEOffloadRAMMB: 20000}}
	req := FleetSummonRequest{Roles: []FleetRoleRequest{{RoleName: "coder", Capabilities: []string{"code"}, MinCount: 1, MinNCtx: 8192}}}
	tricks := []string{TrickMoEExpertOffload}
	if _, err := trickFleetSetup(t, []HostHardware{{HostID: "gpu", AvailableVRAMMB: 12000, AvailableRAMMB: 65536, MaxSlots: 2}}, ws).SummonFleet(context.Background(), req); err == nil {
		t.Fatal("baseline 12 GB must not fit a 20 GB MoE")
	}
	f, err := trickFleetSetup(t, []HostHardware{{HostID: "gpu", AvailableVRAMMB: 12000, AvailableRAMMB: 65536, MaxSlots: 2, EnabledTricks: tricks}}, ws).SummonFleet(context.Background(), req)
	if err != nil || len(f.Instances) != 1 || len(f.Instances[0].AppliedTricks) != 1 || f.Instances[0].AppliedTricks[0] != TrickMoEExpertOffload {
		t.Fatalf("MoE offload should fit with ample RAM: %+v %v", f, err)
	}
	if _, err := trickFleetSetup(t, []HostHardware{{HostID: "gpu", AvailableVRAMMB: 12000, AvailableRAMMB: 8192, MaxSlots: 2, EnabledTricks: tricks}}, ws).SummonFleet(context.Background(), req); err == nil {
		t.Fatal("MoE offload must fail closed when RAM is too small")
	}
}

func moeCatalog() []ModelRecommendationEntry {
	return []ModelRecommendationEntry{{ModelID: "test-moe-30b-a3b", DisplayName: "Test MoE 30B-A3B", Capabilities: []string{"code"}, MinVRAMMB: 20480, RecommendedVRAMMB: 24576, MinRAMMB: 16384, License: "Apache-2.0", QualityTier: 4, SourceURL: "example.invalid/test-moe", IsMoE: true, MoEActiveVRAMMB: 8192, MoEOffloadRAMMB: 20480, SupportsKVQuant: true, SupportsBasinKV: true}}
}

func TestEfficiency_RecommendationsMoEOffloadAndKVTricks(t *testing.T) {
	cat := moeCatalog()
	recs := RecommendForCapability("code", []HostBudget{{HostID: "modest", AvailableVRAMMB: 16384, AvailableRAMMB: 49152}}, cat, 3)
	if len(recs) != 1 || !recs[0].Runnable || recs[0].FitLevel == FitExceedsHardware {
		t.Fatalf("MoE offload should make modest GPU + ample RAM runnable: %+v", recs)
	}
	if len(recs[0].RecommendedTricks) != 1 || recs[0].RecommendedTricks[0].TrickID != TrickMoEExpertOffload || recs[0].NativeFitLevel == FitVRAMOptimal || recs[0].NativeFitLevel == FitVRAMTight {
		t.Fatalf("expected moe_expert_offload recommendation: %+v", recs[0])
	}
	small := RecommendForCapability("code", []HostBudget{{HostID: "modest", AvailableVRAMMB: 16384, AvailableRAMMB: 16384}}, cat, 3)
	if len(small) != 1 || small[0].Runnable || small[0].FitLevel != FitExceedsHardware || len(small[0].RecommendedTricks) != 0 {
		t.Fatalf("small RAM must fail closed: %+v", small)
	}
	// Host declares tricks that exclude MoE offload: no upgrade.
	noMoE := RecommendForCapability("code", []HostBudget{{HostID: "modest", AvailableVRAMMB: 16384, AvailableRAMMB: 49152, SupportedTricks: []string{TrickFlashAttention}}}, cat, 3)
	if len(noMoE[0].RecommendedTricks) != 0 || noMoE[0].FitLevel != FitRAMOffload {
		t.Fatalf("host without moe offload must not be upgraded: %+v", noMoE)
	}

	dense := []ModelRecommendationEntry{{ModelID: "dense-14b", Capabilities: []string{"code"}, MinVRAMMB: 11264, RecommendedVRAMMB: 16384, MinRAMMB: 16384, License: "Apache-2.0", QualityTier: 3, SourceURL: "example.invalid/dense", SupportsKVQuant: true, SupportsBasinKV: true}}
	native := RecommendForCapability("code", []HostBudget{{HostID: "g", AvailableVRAMMB: 10240, AvailableRAMMB: 4096, EnabledTricks: []string{"no_tricks"}}}, dense, 3)
	if native[0].FitLevel != FitExceedsHardware {
		t.Fatalf("dense native should exceed: %+v", native)
	}
	kv := RecommendForCapability("code", []HostBudget{{HostID: "g", AvailableVRAMMB: 10240, AvailableRAMMB: 4096, EnabledTricks: []string{TrickFlashAttention, TrickBasinKV}}}, dense, 3)
	if kv[0].FitLevel != FitVRAMTight || !kv[0].Runnable || len(kv[0].RecommendedTricks) == 0 {
		t.Fatalf("BasinKV should upgrade KV-bound dense fit: %+v", kv)
	}
	// Host restricts to a trick that does not reduce VRAM.
	mtp := RecommendForCapability("code", []HostBudget{{HostID: "g", AvailableVRAMMB: 10240, AvailableRAMMB: 4096, EnabledTricks: []string{TrickMTPSpeculative}}}, dense, 3)
	if mtp[0].FitLevel != FitExceedsHardware {
		t.Fatalf("throughput-only trick must not upgrade fit: %+v", mtp)
	}

	bad := moeCatalog()[0]
	bad.MoEActiveVRAMMB = 30000
	if ValidateRecommendationEntry(bad) == nil {
		t.Fatal("moe_active_vram_mb > min_vram_mb must be rejected")
	}
}

func TestEfficiency_BaselineCatalogMetadataBackwardCompatible(t *testing.T) {
	flagged := 0
	for _, e := range BaselineRecommendationCatalog() {
		if e.SupportsKVQuant {
			flagged++
		}
		if e.Bundled {
			t.Errorf("%s bundled", e.ModelID)
		}
	}
	if flagged == 0 {
		t.Fatal("baseline catalog should carry KV-quant support metadata")
	}
	// Signed catalogs created before architecture metadata existed keep their
	// canonical bytes: zero-valued metadata is omitted.
	old := ModelRecommendationEntry{ModelID: "x", Capabilities: []string{"code"}, License: "MIT", SourceURL: "example.invalid/x"}
	raw, _ := json.Marshal(old)
	for _, k := range []string{"is_moe", "moe_active_vram_mb", "supports_basin_kv", "supports_kv_quant", "supports_mtp"} {
		if strings.Contains(string(raw), k) {
			t.Errorf("zero metadata %s must be omitted", k)
		}
	}
}
