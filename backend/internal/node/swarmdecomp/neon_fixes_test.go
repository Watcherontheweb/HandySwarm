package swarmdecomp

import (
	"context"
	"strings"
	"testing"
)

func TestNeonFixes_CJKAndMinifiedJSONEstimationAndExpansionRatio(t *testing.T) {
	// CJK text: 3000 bytes of Chinese characters must estimate conservatively (~1.1 bpt, >2500 tokens), not 750.
	cjk := strings.Repeat("测试中文字符", 167) // ~3006 bytes
	estCJK := EstimateTokens(cjk, TaskProse)
	if estCJK < 2500 {
		t.Fatalf("CJK token estimation too low: got %d for %d bytes", estCJK, len(cjk))
	}

	// Minified JSON: dense punctuation without whitespace must use ~2.0 bpt.
	minJSON := strings.Repeat(`{"a":1,"b":[2,3,4],"c":"xyz"},`, 50)
	estJSON := EstimateTokens(minJSON, TaskCode)
	if estJSON < len(minJSON)/2 {
		t.Fatalf("minified JSON token estimation too low: got %d for %d bytes", estJSON, len(minJSON))
	}

	// ExpansionRatio >= 1.5 scales output reservation so prefilter does not bypass an expansive job.
	ws := []Worker{{ID: "w1", Role: RoleGeneral, NCtx: 8192, OutputReservation: 1024, CapabilityScore: 0.9, Awake: true}}
	expJob := JobInput{
		JobID: "exp-1", Objective: "Translate entire file", SystemTokens: 200,
		ExpansionRatio: 1.5,
		Items:          []InputItem{{Path: "doc.md", Content: strings.Repeat("Hello world paragraph. ", 500)}},
	}
	pf := EvaluatePrefilter(expJob, ws, DefaultTuningParams(), PrefilterConfig{})
	if pf.BypassChunker {
		t.Fatalf("expected expansive job to escalate out of prefilter, got %+v", pf)
	}
}

func TestNeonFixes_1DLineRangeTilingAndContractTokenBomb(t *testing.T) {
	ws := []Worker{{ID: "w1", Role: RoleGeneral, NCtx: 8192, OutputReservation: 1024, CapabilityScore: 0.9, Awake: true}}
	content := strings.Repeat("line\n", 99) + "line" // 100 lines
	job := JobInput{JobID: "tile-1", Objective: "Check tiling", SystemTokens: 100, Items: []InputItem{{Path: "a.go", Content: content}}}

	// Gap in line range (1..40, 60..100 => lines 41..59 dropped) must fail closed.
	gapPlan := DecompositionPlan{
		JobID: "tile-1", TaskClass: TaskCode, CoordinationMode: CoordParallel, StitchRule: StitchStrictBoundary, SharedContract: "contract",
		Units: []WorkUnit{
			{ID: "u1", TargetWorkerID: "w1", ItemPaths: []string{"a.go"}, LineStart: 1, LineEnd: 40, Payload: "a", SharedContract: "contract"},
			{ID: "u2", TargetWorkerID: "w1", ItemPaths: []string{"a.go"}, LineStart: 60, LineEnd: 100, Payload: "b", SharedContract: "contract"},
		},
	}
	if err := ValidatePlan(gapPlan, job, ws); err == nil || !strings.Contains(err.Error(), "line_range_gap") {
		t.Fatalf("expected line_range_gap error, got %v", err)
	}

	// Contract token bomb (>30% of worker NCtx) must fail closed.
	hugeContract := strings.Repeat("contract rule text ", 2000)
	bombPlan := DecompositionPlan{
		JobID: "tile-1", TaskClass: TaskCode, CoordinationMode: CoordParallel, StitchRule: StitchStrictBoundary, SharedContract: hugeContract,
		Units: []WorkUnit{
			{ID: "u1", TargetWorkerID: "w1", ItemPaths: []string{"a.go"}, LineStart: 1, LineEnd: 50, Payload: "a", SharedContract: hugeContract},
			{ID: "u2", TargetWorkerID: "w1", ItemPaths: []string{"a.go"}, LineStart: 51, LineEnd: 100, Payload: "b", SharedContract: hugeContract},
		},
	}
	if err := ValidatePlan(bombPlan, job, ws); err == nil || !strings.Contains(err.Error(), "contract_token_bomb") {
		t.Fatalf("expected contract_token_bomb error, got %v", err)
	}
}

func TestNeonFixes_CommentSafeBracesGoReceiversAndPythonTruncation(t *testing.T) {
	// Comments with unbalanced parens + two Go methods on different receivers must pass cleanly!
	plan := DecompositionPlan{
		JobID: "det-clean", TaskClass: TaskCode, StitchRule: StitchStrictBoundary, SharedContract: "ok",
		Units: []WorkUnit{{ID: "u1", ItemPaths: []string{"a.go"}}, {ID: "u2", ItemPaths: []string{"b.go"}}},
	}
	results := []UnitResult{
		{UnitID: "u1", Content: "// Note: call Foo( to initialize\nfunc (a *WorkerA) Execute() error { return nil }", FinishReason: "stop"},
		{UnitID: "u2", Content: "/* unclosed [ in comment */\nfunc (b *WorkerB) Execute() error { return nil }", FinishReason: "stop"},
	}
	rep, sig := InspectOutputs(plan, "large-1m-w2", results, 0, 0)
	if !sig.CompletedCleanly || rep.Truncations != 0 || rep.Contradictions != 0 {
		t.Fatalf("false positive on comment/receiver methods: rep=%+v sig=%+v", rep, sig)
	}

	// Python dangling block opener at EOF must be caught as truncation.
	pyPlan := DecompositionPlan{
		JobID: "det-py", TaskClass: TaskCode, StitchRule: StitchStrictBoundary, SharedContract: "ok",
		Units: []WorkUnit{{ID: "u1", ItemPaths: []string{"run.py"}}},
	}
	pyRep, _ := InspectOutputs(pyPlan, "large-1m-w2", []UnitResult{
		{UnitID: "u1", Content: "def process(items):\n    for x in items:\n        if x.valid:", FinishReason: "stop"},
	}, 0, 0)
	if pyRep.Truncations != 1 {
		t.Fatalf("expected Python dangling block truncation, got %+v", pyRep)
	}
}

func TestNeonFixes_RefinerDeescalationAndIgnoreBypassedJobs(t *testing.T) {
	r, err := OpenRefiner("")
	if err != nil {
		t.Fatalf("OpenRefiner: %v", err)
	}
	// Escalate to staged + overlap_dedup via contradiction + seam mismatch.
	pEsc, _, _ := r.RecordOutcome(OutcomeSignal{
		TaskClass: TaskCode, SwarmProfile: "large-1m-w2", Contradictions: 1, SeamMismatches: 1, CompletedCleanly: false,
	})
	if pEsc.CoordinationMode != CoordStaged || pEsc.StitchRule != StitchOverlapDedup {
		t.Fatalf("expected staged + overlap_dedup, got %+v", pEsc)
	}

	// 10 prefilter-bypassed clean runs must NOT relax chunker parameters!
	for i := 0; i < 10; i++ {
		p, _, _ := r.RecordOutcome(OutcomeSignal{
			TaskClass: TaskCode, SwarmProfile: "large-1m-w2", CompletedCleanly: true, PrefilterBypassed: true,
		})
		if p != pEsc {
			t.Fatalf("prefilter-bypassed job relaxed chunker params at run %d: %+v", i+1, p)
		}
	}

	// 10 genuine chunked clean runs clear cooldown and de-escalate structural modes back to parallel + strict_boundary!
	var pFinal TuningParams
	for i := 0; i < 10; i++ {
		pFinal, _, _ = r.RecordOutcome(OutcomeSignal{
			TaskClass: TaskCode, SwarmProfile: "large-1m-w2", CompletedCleanly: true, PrefilterBypassed: false,
		})
	}
	if pFinal.CoordinationMode != CoordParallel || pFinal.StitchRule != StitchStrictBoundary {
		t.Fatalf("expected bidirectional de-escalation back to parallel+strict_boundary, got %+v", pFinal)
	}
}

func TestNeonFixes_WatchdogSisyphusBreakerAndTelemetryShortCircuit(t *testing.T) {
	calledLLM := false
	handler := NewDiagnosticWakeHandler(3, nil, func() []Worker {
		calledLLM = true
		return nil
	}, nil)

	// 1. Sisyphus loop breaker: LifetimeRetries >= 5 escalates immediately without calling LLM.
	actSisyphus := handler.HandleWake(context.Background(), DiagnosisSnapshot{
		Wake:     WakeEvent{ProjectID: "p-sisyphus", Kind: WakeInProgressStall, Reason: "hung"},
		Evidence: DiagnosticEvidence{LifetimeRetries: DefaultMaxLifetimeRetries},
	})
	if actSisyphus.Kind != ActionEscalateOwner || !actSisyphus.AutoEscalated || calledLLM {
		t.Fatalf("expected immediate Sisyphus auto-escalation without LLM, got %+v calledLLM=%v", actSisyphus, calledLLM)
	}

	// 2. Deterministic OOM telemetry short-circuits to requeue_or_replan without calling LLM.
	actOOM := handler.HandleWake(context.Background(), DiagnosisSnapshot{
		Wake:     WakeEvent{ProjectID: "p-oom", Kind: WakeInProgressStall, Reason: "oom"},
		Evidence: DiagnosticEvidence{OOMKilled: true},
	})
	if actOOM.Kind != ActionRequeueOrReplan || actOOM.DiagnosedBy != "deterministic_telemetry" || calledLLM {
		t.Fatalf("expected deterministic OOM short-circuit, got %+v calledLLM=%v", actOOM, calledLLM)
	}
}
