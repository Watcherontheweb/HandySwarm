package placement

import (
	"strings"

	"skeinworks/shim/internal/node/inventory"
	"skeinworks/shim/internal/node/policy"
)

// UnitRequirement describes what a unit of work needs from a placed machine.
type UnitRequirement struct {
	Role                string
	RequiredModel       string
	RequiredModelFamily string
	ExcludeModelFamily  string
	MinContextTokens    int
	MinVRAMBytes        int64
	PreferRemote        bool
}

// PlaceUnit picks the best eligible machine for a single unit of work.
//
// Multiple paired machines are the normal case; local execution is the fallback.
// When PreferRemote is true, eligible remote peers that accept jobs from this
// sender and expose their models are ranked ahead of the local machine.
func PlaceUnit(req UnitRequirement, machines []Candidate, pol policy.Settings, agent string, hour int, excludeNodeIDs map[string]bool) (Candidate, string, error) {
	roleName := req.Role
	if roleName == "" {
		roleName = RoleWorker
	}
	bestIdx := -1
	bestModel := ""
	bestScore := -1
	for i, m := range machines {
		if excludeNodeIDs != nil && m.NodeID != "" && excludeNodeIDs[m.NodeID] {
			continue
		}
		if !candidateUsableForUnit(m, req, pol, agent, hour) {
			continue
		}
		model, ok := pickModelForUnit(m, req)
		if !ok {
			continue
		}
		score := scoreCandidate(m, req)
		if bestIdx < 0 || score > bestScore || (score == bestScore && m.Label < machines[bestIdx].Label) {
			bestIdx = i
			bestModel = model
			bestScore = score
		}
	}
	if bestIdx < 0 {
		return Candidate{}, "", &NoPlacementError{Role: roleName, Reason: unitReason(machines, req, pol, agent, hour, excludeNodeIDs)}
	}
	return machines[bestIdx], bestModel, nil
}

func candidateUsableForUnit(m Candidate, req UnitRequirement, pol policy.Settings, agent string, hour int) bool {
	if !idle(m) || m.FreeSlots <= 0 {
		return false
	}
	if !m.Local && (!m.AcceptsRemoteJobs || !m.ModelsVisible) {
		return false
	}
	if len(pol.MachineRules) > 0 && !allowed(m, pol, agent, hour) {
		return false
	}
	if req.MinContextTokens > 0 && m.ContextTokens > 0 && m.ContextTokens < req.MinContextTokens {
		return false
	}
	if req.MinVRAMBytes > 0 && m.VRAMBytes > 0 && m.VRAMBytes < req.MinVRAMBytes {
		return false
	}
	return true
}

func pickModelForUnit(m Candidate, req UnitRequirement) (string, bool) {
	if req.RequiredModel != "" {
		if !hosts(m.Models, req.RequiredModel) {
			return "", false
		}
		fam := familyOf(m, req.RequiredModel)
		if req.RequiredModelFamily != "" && !strings.EqualFold(fam, req.RequiredModelFamily) {
			return "", false
		}
		if req.ExcludeModelFamily != "" && fam != "" && strings.EqualFold(fam, req.ExcludeModelFamily) {
			return "", false
		}
		return req.RequiredModel, true
	}
	for _, model := range m.Models {
		if strings.TrimSpace(model) == "" {
			continue
		}
		fam := familyOf(m, model)
		if req.RequiredModelFamily != "" && !strings.EqualFold(fam, req.RequiredModelFamily) {
			continue
		}
		if req.ExcludeModelFamily != "" && fam != "" && strings.EqualFold(fam, req.ExcludeModelFamily) {
			continue
		}
		return model, true
	}
	return "", false
}

func familyOf(m Candidate, model string) string {
	if m.ModelFamilies != nil {
		if f := strings.TrimSpace(m.ModelFamilies[model]); f != "" {
			return f
		}
	}
	return InferModelFamily(model)
}

// InferModelFamily derives a coarse model family name from a model identifier.
func InferModelFamily(model string) string {
	low := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.Contains(low, "mistral"), strings.Contains(low, "nemo"), strings.Contains(low, "mixtral"):
		return "mistral"
	case strings.Contains(low, "qwen"):
		return "qwen"
	case strings.Contains(low, "llama"):
		return "llama"
	case strings.Contains(low, "gemma"):
		return "gemma"
	case strings.Contains(low, "deepseek"):
		return "deepseek"
	case strings.Contains(low, "phi"):
		return "phi"
	default:
		return ""
	}
}

func scoreCandidate(m Candidate, req UnitRequirement) int {
	score := m.FreeSlots * 100
	if req.PreferRemote && !m.Local {
		score += 10000
	}
	if req.MinContextTokens > 0 && req.MinContextTokens <= 32768 && m.ContextTokens > 0 && m.ContextTokens <= 65536 {
		score += 200
	}
	if m.TokensPerSec > 0 {
		bonus := int(m.TokensPerSec)
		if bonus > 150 {
			bonus = 150
		}
		score += bonus
	}
	return score
}

func unitReason(machines []Candidate, req UnitRequirement, pol policy.Settings, agent string, hour int, exclude map[string]bool) string {
	if len(machines) == 0 {
		return "no enrolled machines were offered"
	}
	var nIdle, nVisible, nAccepting, nSlot int
	for _, m := range machines {
		if exclude != nil && m.NodeID != "" && exclude[m.NodeID] {
			continue
		}
		if !inventory.Available(m.Live) || m.Label == "" {
			continue
		}
		nIdle++
		if !m.Local && !m.ModelsVisible {
			continue
		}
		nVisible++
		if !m.Local && !m.AcceptsRemoteJobs {
			continue
		}
		nAccepting++
		if m.FreeSlots <= 0 {
			continue
		}
		nSlot++
	}
	switch {
	case nIdle == 0:
		return "no enrolled machine is idle"
	case nVisible == 0:
		return "paired machines have model visibility turned off"
	case nAccepting == 0:
		return "paired machines are not accepting remote jobs"
	case nSlot == 0:
		return "no eligible machine has a free slot"
	default:
		return "no eligible machine matches the required model and capability limits"
	}
}
