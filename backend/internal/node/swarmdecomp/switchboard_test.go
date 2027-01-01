package swarmdecomp

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestPrefilter_MultiPhaseDetectionAndSingleSpecialtyFastPath(t *testing.T) {
	ws := []Worker{
		{ID: "w-code", Role: RoleCoder, Capabilities: []string{"code"}, NCtx: 131072, OutputReservation: 8192, CapabilityScore: 0.90, Awake: true},
		{ID: "w-gen", Role: RoleGeneral, NCtx: 131072, OutputReservation: 8192, CapabilityScore: 0.85, Awake: true},
	}
	tuning := DefaultTuningParams()

	mpJob := JobInput{
		JobID:        "job-voice-pipeline",
		Objective:    "Harvest actor voice from free YouTube videos, clean the dataset, train a private voice model, and wire it into the app",
		SystemTokens: 400,
		Items:        []InputItem{{Path: "notes.txt", Content: "Short prompt spec"}},
	}
	dec := EvaluatePrefilter(mpJob, ws, tuning, PrefilterConfig{})
	if dec.BypassChunker || !dec.MultiPhase {
		t.Fatalf("expected multi-phase job to NOT bypass prefilter, got %+v", dec)
	}
	if len(dec.DetectedCapabilities) < 3 {
		t.Fatalf("expected >=3 detected capabilities, got %v", dec.DetectedCapabilities)
	}

	explicitJob := JobInput{
		JobID:        "job-explicit",
		Objective:    "Build pipeline",
		SystemTokens: 200,
		Phases: []PhaseSpec{
			{Name: "research", RequiredCapabilities: []string{"research"}},
			{Name: "implement", RequiredCapabilities: []string{"code"}},
		},
		Items: []InputItem{{Path: "brief.md", Content: "tiny brief"}},
	}
	decExplicit := EvaluatePrefilter(explicitJob, ws, tuning, PrefilterConfig{})
	if decExplicit.BypassChunker || !decExplicit.MultiPhase {
		t.Fatalf("expected explicit multi-phase job to NOT bypass, got %+v", decExplicit)
	}

	shortCodeJob := JobInput{
		JobID:        "job-short-code",
		Objective:    "Refactor parser error handling",
		SystemTokens: 200,
		Items:        []InputItem{{Path: "parser.go", Content: "package p\nfunc Parse() error { return nil }\n"}},
	}
	decShort := EvaluatePrefilter(shortCodeJob, ws, tuning, PrefilterConfig{})
	if !decShort.BypassChunker || decShort.MultiPhase {
		t.Fatalf("expected single-specialty short job to bypass prefilter, got %+v", decShort)
	}
}

func TestSwitchboard_ResolveJobCapabilitiesAndFailClosedGap(t *testing.T) {
	ws := []Worker{
		{ID: "w-gen", Role: RoleGeneral, HostID: "node-a", NCtx: 65536, OutputReservation: 4096, CapabilityScore: 0.99, Awake: true},
		{ID: "w-research", Role: RoleGeneral, Capabilities: []string{"research"}, HostID: "node-a", NCtx: 65536, OutputReservation: 4096, CapabilityScore: 0.88, Awake: true},
		{ID: "w-harvest", Role: RoleGeneral, Capabilities: []string{"media_harvest"}, HostID: "node-b", NCtx: 32768, OutputReservation: 2048, CapabilityScore: 0.82, EstimatedWarmupSec: 12, Awake: false},
		{ID: "w-offline-train", Role: RoleGeneral, Capabilities: []string{"voice_train"}, HostID: "node-c", HardwareOffline: true, NCtx: 32768, OutputReservation: 2048, CapabilityScore: 0.95, Awake: false},
	}
	sb, err := NewRegistrySwitchboard(ws, PoolConfig{}, nil)
	if err != nil {
		t.Fatalf("NewRegistrySwitchboard: %v", err)
	}

	res, err := sb.ResolveJobCapabilities(context.Background(), []string{"research", "media_harvest"})
	if err != nil {
		t.Fatalf("ResolveJobCapabilities failed: %v", err)
	}
	if res.BestModels["research"].WorkerID != "w-research" || !res.BestModels["research"].Awake {
		t.Fatalf("unexpected research best model: %+v", res.BestModels["research"])
	}
	if res.BestModels["media_harvest"].WorkerID != "w-harvest" || !res.BestModels["media_harvest"].Wakeable || res.BestModels["media_harvest"].EstimatedWarmupSec != 12 {
		t.Fatalf("unexpected media_harvest best model: %+v", res.BestModels["media_harvest"])
	}

	_, err = sb.ResolveJobCapabilities(context.Background(), []string{"research", "voice_train"})
	var gapErr *CapabilityGapError
	if !errors.As(err, &gapErr) || len(gapErr.Gaps) != 1 || gapErr.Gaps[0].Phase != "voice_train" {
		t.Fatalf("expected CapabilityGapError for voice_train, got %v", err)
	}
}

func TestSwitchboard_MultiPhaseDecomposeAndSharedHostCallUpSchedule(t *testing.T) {
	ws := []Worker{
		{ID: "w-research", Role: RolePlanner, Capabilities: []string{"research"}, HostID: "gpu-0", NCtx: 65536, OutputReservation: 4096, CapabilityScore: 0.95, Awake: true},
		{ID: "w-harvest", Role: RoleGeneral, Capabilities: []string{"media_harvest"}, HostID: "gpu-0", NCtx: 32768, OutputReservation: 2048, CapabilityScore: 0.85, EstimatedWarmupSec: 15, Awake: false},
		{ID: "w-audio", Role: RoleGeneral, Capabilities: []string{"audio_cleanup"}, HostID: "gpu-1", NCtx: 32768, OutputReservation: 2048, CapabilityScore: 0.86, EstimatedWarmupSec: 10, Awake: false},
		{ID: "w-voice", Role: RoleGeneral, Capabilities: []string{"voice_train"}, HostID: "gpu-0", NCtx: 16384, OutputReservation: 2048, CapabilityScore: 0.92, EstimatedWarmupSec: 30, Awake: false},
		{ID: "w-code", Role: RoleCoder, Capabilities: []string{"code"}, HostID: "gpu-1", NCtx: 65536, OutputReservation: 4096, CapabilityScore: 0.94, Awake: true},
	}
	var woken []string
	sb, err := NewRegistrySwitchboard(ws, PoolConfig{}, func(ctx context.Context, w Worker, req PhaseWorkerRequest) error {
		woken = append(woken, w.ID)
		return nil
	})
	if err != nil {
		t.Fatalf("NewRegistrySwitchboard: %v", err)
	}

	job := JobInput{
		JobID:        "job-voice-e2e",
		Objective:    "Research sources, harvest clips, clean audio dataset, train local voice model, and integrate into service",
		SystemTokens: 300,
		Phases: []PhaseSpec{
			{Name: "research", RequiredCapabilities: []string{"research"}},
			{Name: "harvest", RequiredCapabilities: []string{"media_harvest"}},
			{Name: "cleanup", RequiredCapabilities: []string{"audio_cleanup"}},
			{Name: "train", RequiredCapabilities: []string{"voice_train"}},
			{Name: "integrate", RequiredCapabilities: []string{"code"}},
		},
		Items: []InputItem{{Path: "spec.md", Content: "Build private local voice pipeline."}},
	}

	plan, err := DecomposeWithSwitchboard(context.Background(), job, ws, PoolConfig{}, DefaultTuningParams(), nil, sb)
	if err != nil {
		t.Fatalf("DecomposeWithSwitchboard: %v", err)
	}
	if len(plan.Units) != 5 {
		t.Fatalf("expected 5 staged phase units, got %d", len(plan.Units))
	}
	if plan.CallUpSchedule == nil || len(plan.CallUpSchedule.Steps) != 5 {
		t.Fatalf("expected 5 ordered call-up steps, got %+v", plan.CallUpSchedule)
	}

	steps := plan.CallUpSchedule.Steps
	if steps[0].Wave != 0 || steps[0].WorkerID != "w-research" || steps[0].Action != CallUpUseAwake {
		t.Fatalf("unexpected step 0: %+v", steps[0])
	}
	if steps[1].Wave != 1 || steps[1].WorkerID != "w-harvest" || steps[1].Action != CallUpWakeModel || !steps[1].SharedHostHandoff {
		t.Fatalf("expected step 1 to wake w-harvest with shared-host handoff from w-research, got %+v", steps[1])
	}
	if len(steps[1].StandbyWorkerIDs) != 1 || steps[1].StandbyWorkerIDs[0] != "w-research" {
		t.Fatalf("expected w-research stood down on gpu-0, got %+v", steps[1].StandbyWorkerIDs)
	}
	if steps[3].Wave != 3 || steps[3].WorkerID != "w-voice" || steps[3].Action != CallUpWakeModel || !steps[3].SharedHostHandoff {
		t.Fatalf("expected step 3 to wake w-voice with shared-host handoff, got %+v", steps[3])
	}
	if len(woken) != 3 {
		t.Fatalf("expected 3 sleeping specialists woken via hook, got %v", woken)
	}
}

func TestSwitchboard_FleetSummoningLiveVsBatchedChecker(t *testing.T) {
	roomyWorkers := []Worker{
		{ID: "coder-pro", Role: RoleCoder, Capabilities: []string{"code"}, HostID: "host-a", MaxConcurrency: 4, VRAMMB: 12000, KVMBPer1KTokens: 1.0, NCtx: 65536, OutputReservation: 4096, CapabilityScore: 0.94, Awake: true},
		{ID: "checker-fast", Role: RoleChecker, Capabilities: []string{"checker"}, HostID: "host-b", MaxConcurrency: 2, VRAMMB: 6000, KVMBPer1KTokens: 0.5, NCtx: 32768, OutputReservation: 4096, CapabilityScore: 0.88, Awake: true},
	}
	roomyHosts := []HostHardware{
		{HostID: "host-a", AvailableVRAMMB: 24000, MaxSlots: 4},
		{HostID: "host-b", AvailableVRAMMB: 16000, MaxSlots: 2},
	}
	sbRoomy, err := NewRegistrySwitchboardWithHosts(roomyWorkers, roomyHosts, PoolConfig{}, nil)
	if err != nil {
		t.Fatalf("NewRegistrySwitchboardWithHosts roomy: %v", err)
	}

	fleetReq := FleetSummonRequest{
		JobID: "big-code-job",
		Roles: []FleetRoleRequest{
			{RoleName: "coder", Capabilities: []string{"code"}, MinCount: 1, MaxCount: 4, ScaleToHardware: true, MinNCtx: 16384, PreferredNCtx: 32768},
			{RoleName: "checker", Capabilities: []string{"checker"}, MinCount: 1, MaxCount: 1, MinNCtx: 16384, CompanionBatchable: true},
		},
		BatchTriggerUnits:  3,
		BatchTriggerTokens: 24576,
	}

	liveFleet, err := sbRoomy.SummonFleet(context.Background(), fleetReq)
	if err != nil {
		t.Fatalf("SummonFleet roomy: %v", err)
	}
	if liveFleet.CheckerMode != CheckerModeLive {
		t.Fatalf("expected CheckerModeLive on roomy hardware, got %q", liveFleet.CheckerMode)
	}
	liveCoders := 0
	for _, inst := range liveFleet.Instances {
		if inst.RoleName == "coder" && inst.Mode == "live" {
			liveCoders++
			if inst.NCtx < 16384 {
				t.Fatalf("expected coder NCtx >= 16384, got %d", inst.NCtx)
			}
		}
	}
	if liveCoders < 2 {
		t.Fatalf("expected multiple scaled coders on roomy hardware, got %d", liveCoders)
	}

	tightWorkers := []Worker{
		{ID: "coder-pro", Role: RoleCoder, Capabilities: []string{"code"}, HostID: "single-gpu", MaxConcurrency: 2, VRAMMB: 12000, KVMBPer1KTokens: 1.0, NCtx: 65536, OutputReservation: 4096, CapabilityScore: 0.94, Awake: true},
		{ID: "checker-pro", Role: RoleChecker, Capabilities: []string{"checker"}, HostID: "single-gpu", MaxConcurrency: 1, VRAMMB: 10000, KVMBPer1KTokens: 1.0, NCtx: 32768, OutputReservation: 4096, CapabilityScore: 0.90, EstimatedWarmupSec: 8, Awake: false},
	}
	tightHosts := []HostHardware{
		{HostID: "single-gpu", AvailableVRAMMB: 16000, MaxSlots: 2},
	}
	pipeTight, err := NewPipeline(PoolConfig{}, tightWorkers, nil, nil)
	if err != nil {
		t.Fatalf("NewPipeline tight: %v", err)
	}
	if err := pipeTight.Switchboard.RegisterHosts(tightHosts); err != nil {
		t.Fatalf("RegisterHosts tight: %v", err)
	}

	bigJob := JobInput{
		JobID:        "big-code-tight",
		Objective:    "Refactor service modules",
		SystemTokens: 200,
		Items: []InputItem{
			{Path: "a.go", Content: strings.Repeat("func alpha() int { return 1 }\n\n", 400)},
			{Path: "b.go", Content: strings.Repeat("func beta() int { return 2 }\n\n", 400)},
		},
	}
	plan, err := pipeTight.PlanWithFleet(context.Background(), bigJob, fleetReq)
	if err != nil {
		t.Fatalf("PlanWithFleet tight: %v", err)
	}
	if plan.FleetProfile == nil || plan.FleetProfile.CheckerMode != CheckerModeBatched {
		t.Fatalf("expected CheckerModeBatched on tight single-GPU VRAM, got %+v", plan.FleetProfile)
	}
	if len(plan.FleetProfile.BatchPolicies) != 1 || plan.FleetProfile.BatchPolicies[0].BatchTriggerUnits != 3 || !plan.FleetProfile.BatchPolicies[0].FlushAtWaveEnd {
		t.Fatalf("unexpected batch policies: %+v", plan.FleetProfile.BatchPolicies)
	}
	if plan.CallUpSchedule == nil || plan.CallUpSchedule.CheckerMode != CheckerModeBatched {
		t.Fatalf("expected CallUpSchedule with CheckerModeBatched, got %+v", plan.CallUpSchedule)
	}
	foundSwapIn := false
	for _, st := range plan.CallUpSchedule.Steps {
		if st.Action == CallUpBatchedSwapIn && st.WorkerID == "checker-pro" && st.BatchTriggerUnits == 3 && st.BatchTriggerTokens == 24576 {
			foundSwapIn = true
		}
	}
	if !foundSwapIn {
		t.Fatalf("expected CallUpBatchedSwapIn step for checker-pro in schedule: %+v", plan.CallUpSchedule.Steps)
	}
}

func TestValidatePlan_RejectsMismatchedCapabilities(t *testing.T) {
	ws := []Worker{
		{ID: "w-gen", Role: RoleGeneral, NCtx: 32768, OutputReservation: 2048, CapabilityScore: 0.9, Awake: true},
	}
	job := JobInput{
		JobID: "j-cap", Objective: "Train voice", SystemTokens: 100,
		Items: []InputItem{{Path: "a.txt", Content: "sample"}},
	}
	plan := DecompositionPlan{
		JobID:            "j-cap",
		TaskClass:        TaskMixed,
		CoordinationMode: CoordWhole,
		StitchRule:       StitchStrictBoundary,
		Units: []WorkUnit{{
			ID:                   "unit-1",
			TargetWorkerID:       "w-gen",
			RequiredCapabilities: []string{"voice_train"},
			ItemPaths:            []string{"a.txt"},
			Payload:              "sample",
			PayloadTokens:        10,
		}},
	}
	if err := ValidatePlan(plan, job, ws); err == nil || !strings.Contains(err.Error(), "lacks required capabilities") {
		t.Fatalf("expected ValidatePlan to reject mismatched capability, got %v", err)
	}
}
