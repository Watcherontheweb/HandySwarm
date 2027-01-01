// Frontman (Ringleader) default v1 role wiring: mounts /v1/frontman/* on the
// models wiring. Persists Frontman + specialist model bindings and routing
// policy atomically under <stateDir>/frontman/config.json (0600 perms) and
// serves live route previews for the graphic UI.
package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"

	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/node/frontman"
)

const (
	frontmanPrefix     = "/v1/frontman"
	frontmanConfigPath = frontmanPrefix + "/config"
	frontmanRoutePath  = frontmanPrefix + "/route"
	frontmanMaxBody    = 64 << 10
)

func openFrontmanStore(modelsDir string) (*frontman.Store, error) {
	dir := ""
	if strings.TrimSpace(modelsDir) != "" {
		dir = filepath.Join(filepath.Dir(modelsDir), "frontman")
	}
	return frontman.OpenStore(dir)
}

func frontmanView(m *modelWiring) map[string]any {
	cfg := frontman.DefaultConfig()
	if m.frontmanStore != nil {
		cfg = m.frontmanStore.Get()
	}
	selectedEngine := engines.IDLlamaCpp
	engineOptions := []map[string]string{}
	if m.engineStore != nil {
		selectedEngine = m.engineStore.Selected()
		for _, e := range m.engineStore.Engines() {
			engineOptions = append(engineOptions, map[string]string{
				"id":   e.ID,
				"name": e.Name,
			})
		}
	}
	return map[string]any{
		"role":            cfg.Role,
		"frontman":        cfg.Frontman,
		"specialists":     cfg.Specialists,
		"routing":         cfg.Routing,
		"selected_engine": selectedEngine,
		"engines":         engineOptions,
		"notice":          "Lead model is the default v1 role: quick prompts stay on your lead model, while research, coding, and deep reasoning tasks delegate to configured specialists. Alternate modes are planned for v2.",
	}
}

func (m *modelWiring) handleFrontmanConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if _, ok := m.readRoute(w, r); !ok {
			return
		}
		writeBenchJSON(w, http.StatusOK, frontmanView(m))
	case http.MethodPut, http.MethodPost:
		raw, ok := m.memoryAdmin(w, r)
		if !ok {
			return
		}
		var patch frontman.Patch
		if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, &patch); err != nil {
				writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
				return
			}
		}
		if m.frontmanStore == nil {
			writeBenchErr(w, refuse(http.StatusServiceUnavailable, "frontman_unavailable"))
			return
		}
		if _, err := m.frontmanStore.Update(patch); err != nil {
			code := "bad_config"
			if errors.Is(err, frontman.ErrBadConfig) {
				code = "bad_config"
			}
			writeBenchJSON(w, http.StatusBadRequest, map[string]any{"error": code, "detail": strings.TrimPrefix(err.Error(), "frontman: ")})
			return
		}
		out := frontmanView(m)
		out["saved"] = true
		writeBenchJSON(w, http.StatusOK, out)
	default:
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
	}
}

func (m *modelWiring) handleFrontmanRoute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return
	}
	if _, ok := guiBridgePrincipal(r); !ok {
		if _, err := m.verifyPoPValues(r.Method, r.URL.Path,
			strings.TrimSpace(r.Header.Get(benchSessionHeader)),
			strings.TrimSpace(r.Header.Get(benchNonceHeader)),
			strings.TrimSpace(r.Header.Get(benchSigHeader))); err != nil {
			writeBenchErr(w, err)
			return
		}
	}
	raw, err := readLimited(r, frontmanMaxBody)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusRequestEntityTooLarge, "body_too_large"))
		return
	}
	var req struct {
		Prompt string `json:"prompt"`
	}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
			return
		}
	}
	cfg := frontman.DefaultConfig()
	if m.frontmanStore != nil {
		cfg = m.frontmanStore.Get()
	}
	selectedEngine := engines.IDLlamaCpp
	if m.engineStore != nil {
		selectedEngine = m.engineStore.Selected()
	}
	decision := frontman.Route(req.Prompt, cfg, selectedEngine, nil)
	out := map[string]any{"decision": decision}
	if needs := frontman.DetectNeeds(req.Prompt, false); len(needs) > 0 && m.engineStore != nil {
		inv := []frontman.EngineCapability{}
		for _, e := range m.engineStore.Engines() {
			ep := strings.TrimSpace(m.engineStore.EffectiveEndpoint(e.ID))
			if ep == "" {
				continue
			}
			inv = append(inv, frontman.ProbeEngine(r.Context(), frontman.ProbeTarget{ID: e.ID, Name: e.Name, Endpoint: ep, Key: m.engineAPIKey(e.ID)}))
		}
		chosen := decision.EngineID
		if strings.TrimSpace(chosen) == "" {
			chosen = selectedEngine
		}
		out["capability"] = frontman.CheckCapabilities(needs, chosen, inv)
	}
	writeBenchJSON(w, http.StatusOK, out)
}
