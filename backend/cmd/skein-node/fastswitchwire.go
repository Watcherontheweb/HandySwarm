package main

import (
	"encoding/json"
	"net/http"

	"skeinworks/shim/internal/node/fastswitch"
	"skeinworks/shim/internal/workers"
)

const fastSwitchPath = modelPrefix + "/fast-switch"

// observeModelUse feeds one answered model request into the frequent-switch detector.
func (m *modelWiring) observeModelUse(u workers.ModelUse) {
	if m == nil || m.fastSwitch == nil {
		return
	}
	m.fastSwitch.Observe(fastswitch.Use{MachineID: u.MachineID, MachineName: u.MachineName, Model: u.Model, Runtime: u.Runtime, Task: u.Task})
}

type fastSwitchMachine struct {
	fastswitch.MachineSetting
	Technique            string            `json:"technique"`
	TechniqueDescription string            `json:"technique_description"`
	Supported            bool              `json:"supported"`
	Launch               fastswitch.Launch `json:"launch"`
}

func (m *modelWiring) fastSwitchView(admin bool) map[string]any {
	out := map[string]any{"admin": admin, "suggestions": []fastswitch.Suggestion{}, "machines": []fastSwitchMachine{}}
	if !admin || m.fastSwitch == nil {
		return out
	}
	out["suggestions"] = m.fastSwitch.Suggestions()
	machines := []fastSwitchMachine{}
	for _, s := range m.fastSwitch.Machines() {
		c := fastswitch.CapabilityFor(s.Runtime)
		machines = append(machines, fastSwitchMachine{MachineSetting: s, Technique: c.Technique, TechniqueDescription: c.Description, Supported: c.Supported, Launch: fastswitch.LaunchPlan(s.Runtime, s.Enabled)})
	}
	out["machines"] = machines
	return out
}

func writeFastSwitchJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// handleFastSwitch: GET reports pending suggestions and per-machine settings to
// administrators; other signed-in people get an empty answer (never 403).
// POST (administrators only) enables, disables, or dismisses for one machine.
func (m *modelWiring) handleFastSwitch(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		principal, ok := m.readRoute(w, r)
		if !ok {
			return
		}
		writeFastSwitchJSON(w, m.fastSwitchView(m.isAdmin(principal)))
	case http.MethodPost:
		_, raw, ok := m.adminRoute(w, r)
		if !ok {
			return
		}
		var req struct {
			MachineID string   `json:"machine_id"`
			Enabled   *bool    `json:"enabled"`
			Dismiss   bool     `json:"dismiss"`
			Models    []string `json:"models"`
		}
		if err := json.Unmarshal(raw, &req); err != nil || req.MachineID == "" || (req.Enabled == nil && !req.Dismiss) {
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
			return
		}
		if m.fastSwitch == nil {
			writeBenchErr(w, refuse(http.StatusServiceUnavailable, "unavailable"))
			return
		}
		var err error
		if req.Dismiss {
			err = m.fastSwitch.Dismiss(req.MachineID, req.Models)
		} else {
			err = m.fastSwitch.SetEnabled(req.MachineID, *req.Enabled)
		}
		if err != nil {
			writeBenchErr(w, refuse(http.StatusInternalServerError, "save_failed"))
			return
		}
		writeFastSwitchJSON(w, m.fastSwitchView(true))
	default:
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
	}
}
