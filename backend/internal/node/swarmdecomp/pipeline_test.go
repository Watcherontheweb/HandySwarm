package swarmdecomp

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestPipeline_EndToEndAndRaceSafety(t *testing.T) {
	dir := t.TempDir()
	refiner, err := OpenRefiner(dir)
	if err != nil {
		t.Fatalf("OpenRefiner failed: %v", err)
	}
	defer func() { _ = refiner.Close() }()

	ws := []Worker{
		{ID: "w-small", Role: RoleCoder, NCtx: 4096, OutputReservation: 512, CapabilityScore: 0.75, Endpoint: "http://192.0.2.11:8080", Awake: true},
		{ID: "w-big", Role: RoleGeneral, NCtx: 8192, OutputReservation: 1024, CapabilityScore: 0.95, Endpoint: "http://192.0.2.12:8080", Awake: true},
	}
	pipe, err := NewPipeline(PoolConfig{}, ws, nil, refiner)
	if err != nil {
		t.Fatalf("NewPipeline failed: %v", err)
	}

	doc := strings.Repeat("# Heading\nDetailed research findings and evidence.\n\n", 450)
	job := JobInput{
		JobID:        "job-e2e",
		Objective:    "Synthesize research notes",
		SystemTokens: 200,
		Items:        []InputItem{{Path: "research.md", Content: doc}},
	}

	plan1, err := pipe.PlanAndSize(context.Background(), job)
	if err != nil {
		t.Fatalf("PlanAndSize #1 failed: %v", err)
	}
	if plan1.CoordinationMode != CoordParallel {
		t.Fatalf("expected initial CoordParallel, got %s", plan1.CoordinationMode)
	}

	// Simulate user override + contradiction; pipeline should self-tune to checkpointed.
	if _, _, err := pipe.RecordOutcome(OutcomeSignal{
		RunID: "e2e-1", TaskClass: plan1.TaskClass,
		UnitCount: len(plan1.Units), Contradictions: 1, UserOverrides: 1, CompletedCleanly: false,
	}); err != nil {
		t.Fatalf("RecordOutcome failed: %v", err)
	}

	plan2, err := pipe.PlanAndSize(context.Background(), job)
	if err != nil {
		t.Fatalf("PlanAndSize #2 failed: %v", err)
	}
	if plan2.CoordinationMode != CoordCheckpointed {
		t.Fatalf("expected adapted CoordCheckpointed after override+contradiction, got %s", plan2.CoordinationMode)
	}

	// Concurrent stress test under -race.
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				if _, err := pipe.PlanAndSize(context.Background(), job); err != nil {
					t.Errorf("goroutine %d PlanAndSize failed: %v", id, err)
					return
				}
				if _, _, err := pipe.RecordOutcome(OutcomeSignal{
					RunID:            fmt.Sprintf("g%d-i%d", id, i),
					TaskClass:        TaskResearch,
					CompletedCleanly: i%2 == 0,
					SeamMismatches:   i % 2,
				}); err != nil {
					t.Errorf("goroutine %d RecordOutcome failed: %v", id, err)
					return
				}
				_ = refiner.History()
			}
		}(g)
	}
	wg.Wait()
}
