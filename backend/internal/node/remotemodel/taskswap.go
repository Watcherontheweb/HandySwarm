package remotemodel

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"skeinworks/shim/internal/node/placement"
)

// SwapWorthInput provides optional workload metrics for placement.ShouldSwapModel
// when weighing a task-driven model swap against waiting or keeping the current model.
type SwapWorthInput struct {
	JobTokens           int
	CurrentTokensPerSec float64
	TargetTokensPerSec  float64
	SinceLastSwap       time.Duration
	Cooldown            time.Duration
	EstimatedWaitSec    int
}

// PlanTaskDrivenSwap evaluates whether to swap a model on an idle permitted
// machine when no idle machine currently has neededModel loaded.
//
// It delegates the swap-worth-it & anti-flip-flop cooldown check to
// placement.ShouldSwapModel (and also compares load time against estimatedWaitSec
// when a busy machine already has the model loaded).
func PlanTaskDrivenSwap(neededModel string, candidates []PeerCandidate, estimatedWaitSec int) SwapDecision {
	return PlanTaskDrivenSwapWithMetrics(neededModel, candidates, SwapWorthInput{
		JobTokens:           1000,
		CurrentTokensPerSec: 0, // current model cannot serve neededModel
		TargetTokensPerSec:  20,
		SinceLastSwap:       10 * time.Minute,
		Cooldown:            5 * time.Minute,
		EstimatedWaitSec:    estimatedWaitSec,
	})
}

// PlanTaskDrivenSwapWithMetrics evaluates a task-driven swap using full
// placement.ShouldSwapModel metrics (token budget, speeds, load time, cooldown).
func PlanTaskDrivenSwapWithMetrics(neededModel string, candidates []PeerCandidate, metrics SwapWorthInput) SwapDecision {
	neededLower := strings.ToLower(strings.TrimSpace(neededModel))
	if neededLower == "" {
		return SwapDecision{ShouldSwap: false, Reason: "no_model_requested"}
	}

	// First check if an idle machine already has the model running.
	for _, c := range candidates {
		if !c.Online || !c.CanSendJobs {
			continue
		}
		if c.Inventory.BusyJobs > 0 || c.Inventory.QueuedJobs > 0 {
			continue
		}
		for _, p := range c.Inventory.Profiles {
			if p.Running && profileMatchesModel(p, neededLower) {
				return SwapDecision{
					ShouldSwap:      false,
					TargetMachineID: c.MachineID,
					TargetLabel:     c.Label,
					ProfileID:       p.WorkerID,
					Reason:          "already_running_on_idle_machine",
				}
			}
		}
	}

	type scored struct {
		cand         PeerCandidate
		prof         ProfileSummary
		currentModel string
		stopIDs      []string
		loadSec      int
		isRemote     bool
	}
	var viable []scored

	for _, c := range candidates {
		if !c.Online || !c.CanControl || !c.CanSendJobs {
			continue
		}
		if c.Inventory.BusyJobs > 0 || c.Inventory.QueuedJobs > 0 {
			continue
		}
		var runningManaged []ProfileSummary
		for _, p := range c.Inventory.Profiles {
			if p.Running {
				runningManaged = append(runningManaged, p)
			}
		}
		var freedVRAM, freedRAM int64
		var stopIDs []string
		currentModel := ""
		for _, rm := range runningManaged {
			stopIDs = append(stopIDs, rm.WorkerID)
			freedVRAM += rm.EstimatedVRAMBytes
			freedRAM += rm.EstimatedRAMBytes
			if currentModel == "" {
				currentModel = rm.WorkerID
			}
		}

		for _, p := range c.Inventory.Profiles {
			if !profileMatchesModel(p, neededLower) {
				continue
			}
			if p.ExternallyStarted && !p.HandedOver {
				continue
			}
			if !fitsInventory(p, c.Inventory, freedVRAM, freedRAM) {
				continue
			}
			loadSec := p.EstimatedLoadSec
			if loadSec <= 0 {
				loadSec = 15
			}
			viable = append(viable, scored{
				cand:         c,
				prof:         p,
				currentModel: currentModel,
				stopIDs:      stopIDs,
				loadSec:      loadSec,
				isRemote:     c.Transport != "local",
			})
		}
	}

	if len(viable) == 0 {
		return SwapDecision{
			ShouldSwap: false,
			Reason:     "no_idle_permitted_machine_with_fitting_profile",
		}
	}

	// Prefer fastest load time; break ties preferring idle remote peer over local,
	// then deterministic machine ID.
	sort.Slice(viable, func(i, j int) bool {
		if viable[i].loadSec != viable[j].loadSec {
			return viable[i].loadSec < viable[j].loadSec
		}
		if viable[i].isRemote != viable[j].isRemote {
			return viable[i].isRemote
		}
		return viable[i].cand.MachineID < viable[j].cand.MachineID
	})

	best := viable[0]

	// Consult placement.ShouldSwapModel (anti-flip-flop cooldown + load-time payback).
	jobTokens := metrics.JobTokens
	if jobTokens <= 0 {
		jobTokens = 1000
	}
	targetTPS := metrics.TargetTokensPerSec
	if targetTPS <= 0 {
		targetTPS = 20
	}
	worth, worthReason := placement.ShouldSwapModel(placement.ModelSwapInput{
		CurrentModel:        best.currentModel,
		TargetModel:         best.prof.WorkerID,
		Idle:                best.cand.Inventory.BusyJobs == 0 && best.cand.Inventory.QueuedJobs == 0,
		JobTokens:           jobTokens,
		CurrentTokensPerSec: metrics.CurrentTokensPerSec,
		TargetTokensPerSec:  targetTPS,
		LoadTime:            time.Duration(best.loadSec) * time.Second,
		SinceLastSwap:       metrics.SinceLastSwap,
		Cooldown:            metrics.Cooldown,
	})
	if !worth {
		return SwapDecision{
			ShouldSwap:       false,
			TargetMachineID:  best.cand.MachineID,
			TargetLabel:      best.cand.Label,
			ProfileID:        best.prof.WorkerID,
			EstimatedLoadSec: best.loadSec,
			EstimatedWaitSec: metrics.EstimatedWaitSec,
			Reason:           worthReason,
		}
	}

	// Also weigh load time against waiting when a busy machine already has the model.
	if metrics.EstimatedWaitSec > 0 && best.loadSec >= metrics.EstimatedWaitSec {
		return SwapDecision{
			ShouldSwap:       false,
			TargetMachineID:  best.cand.MachineID,
			TargetLabel:      best.cand.Label,
			ProfileID:        best.prof.WorkerID,
			EstimatedLoadSec: best.loadSec,
			EstimatedWaitSec: metrics.EstimatedWaitSec,
			Reason:           fmt.Sprintf("wait_faster_than_swap: estimated wait %ds <= load %ds", metrics.EstimatedWaitSec, best.loadSec),
		}
	}

	reason := fmt.Sprintf("task_driven_swap: no idle machine has %s; swapping %s onto %s (load ~%ds)",
		neededModel, best.prof.WorkerID, best.cand.Label, best.loadSec)
	if metrics.EstimatedWaitSec > 0 {
		reason = fmt.Sprintf("task_driven_swap: load ~%ds < wait ~%ds; swapping %s onto %s",
			best.loadSec, metrics.EstimatedWaitSec, best.prof.WorkerID, best.cand.Label)
	}

	return SwapDecision{
		ShouldSwap:       true,
		TargetMachineID:  best.cand.MachineID,
		TargetLabel:      best.cand.Label,
		ProfileID:        best.prof.WorkerID,
		StopProfileIDs:   best.stopIDs,
		EstimatedLoadSec: best.loadSec,
		EstimatedWaitSec: metrics.EstimatedWaitSec,
		Reason:           reason,
	}
}

// ExecuteTaskDrivenSwap plans and executes a task-driven swap using the given
// remote client (or local server if target is local).
func ExecuteTaskDrivenSwap(
	ctx context.Context,
	requestID string,
	neededModel string,
	candidates []PeerCandidate,
	estimatedWaitSec int,
	localServer *Server,
	remoteClient TransportClient,
) (SwapDecision, *ControlResult, error) {
	dec := PlanTaskDrivenSwap(neededModel, candidates, estimatedWaitSec)
	if !dec.ShouldSwap {
		return dec, nil, nil
	}

	var target PeerCandidate
	for _, c := range candidates {
		if c.MachineID == dec.TargetMachineID {
			target = c
			break
		}
	}

	action := ActionSwap
	if len(dec.StopProfileIDs) == 0 {
		action = ActionStart
	}
	req := ControlRequest{
		RequestID:      requestID,
		Action:         action,
		ProfileID:      dec.ProfileID,
		StopProfileIDs: dec.StopProfileIDs,
		Reason:         dec.Reason,
	}

	if target.Transport == "local" && localServer != nil {
		res, _ := localServer.ExecuteControl(ctx, target.MachineID, "task-swap", "owner", req, true)
		if res.Status != StatusSucceeded {
			return dec, &res, fmt.Errorf("local task-driven %s failed: %s", action, res.Reason)
		}
		return dec, &res, nil
	}

	if remoteClient == nil {
		return dec, nil, fmt.Errorf("no remote transport client configured")
	}
	res, err := remoteClient.SendControl(ctx, target.MachineID, target.BaseURL, target.Transport, req)
	if err != nil {
		return dec, &res, err
	}
	if res.Status != StatusSucceeded {
		return dec, &res, fmt.Errorf("remote task-driven %s on %s %s: %s", action, target.Label, res.Status, res.Reason)
	}
	return dec, &res, nil
}

func profileMatchesModel(p ProfileSummary, neededLower string) bool {
	if strings.ToLower(strings.TrimSpace(p.WorkerID)) == neededLower {
		return true
	}
	if p.ModelID != "" && strings.ToLower(strings.TrimSpace(p.ModelID)) == neededLower {
		return true
	}
	if p.ModelFamily != "" && strings.ToLower(strings.TrimSpace(p.ModelFamily)) == neededLower {
		return true
	}
	return false
}

func fitsInventory(p ProfileSummary, inv InventoryView, freedVRAM, freedRAM int64) bool {
	if p.EstimatedVRAMBytes > 0 {
		avail := inv.AvailableVRAMBytes + freedVRAM
		if inv.TotalVRAMBytes > 0 && avail > inv.TotalVRAMBytes {
			avail = inv.TotalVRAMBytes
		}
		if avail > 0 && p.EstimatedVRAMBytes > avail {
			return false
		}
		if inv.TotalVRAMBytes > 0 && p.EstimatedVRAMBytes > inv.TotalVRAMBytes {
			return false
		}
	}
	if p.EstimatedRAMBytes > 0 {
		avail := inv.AvailableRAMBytes + freedRAM
		if inv.TotalRAMBytes > 0 && avail > inv.TotalRAMBytes {
			avail = inv.TotalRAMBytes
		}
		if avail > 0 && p.EstimatedRAMBytes > avail {
			return false
		}
	}
	return true
}
