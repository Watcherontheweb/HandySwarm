// Local inference engine options: mounts /v1/models/engines* on the models
// wiring. Lists the engine catalog (llama.cpp and Magnitude), persists the
// selected engine and per-engine loopback endpoint overrides under
// <stateDir>/engines, probes engines without hanging when one is not running,
// and lists / forwards chat to an engine's OpenAI-compatible API.
//
// No engine binary or model weights are bundled (D135/D136).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"

	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/workers"
)

const (
	enginesPath         = modelPrefix + "/engines"
	enginesConfigPath   = enginesPath + "/config"
	enginesDiscoverPath = enginesPath + "/discover"
	enginesModelsPath   = enginesPath + "/models"
	enginesChatPath     = enginesPath + "/chat"
	enginesCustomPath   = enginesPath + "/custom"
	enginesCustomRmPath = enginesPath + "/custom/remove"
	enginesMaxBody      = 1 << 20
)

func openEngineStore(modelsDir string) (*engines.Store, error) {
	dir := ""
	if strings.TrimSpace(modelsDir) != "" {
		dir = filepath.Join(filepath.Dir(modelsDir), "engines")
	}
	return engines.OpenStore(dir)
}

// engineStatus is one catalog entry plus its effective endpoint and saved override.
type engineStatus struct {
	engines.Engine
	Endpoint  string `json:"endpoint"`
	Override  string `json:"override,omitempty"`
	Selected  bool   `json:"selected"`
	APIKeySet bool   `json:"api_key_set,omitempty"`
}

func (m *modelWiring) engineStatuses() (engines.Config, []engineStatus) {
	if m.engineStore == nil {
		cfg := engines.DefaultConfig()
		out := []engineStatus{}
		for _, e := range engines.Catalog() {
			out = append(out, engineStatus{Engine: e, Endpoint: cfg.EndpointFor(e.ID), Selected: cfg.Selected == e.ID})
		}
		return cfg, out
	}
	cfg := m.engineStore.Get()
	sel := m.engineStore.Selected()
	out := []engineStatus{}
	for _, e := range m.engineStore.Engines() {
		ep := m.engineStore.EffectiveEndpoint(e.ID)
		out = append(out, engineStatus{
			Engine:    e,
			Endpoint:  ep,
			Override:  cfg.Endpoints[e.ID],
			Selected:  sel == e.ID,
			APIKeySet: strings.TrimSpace(m.engineAPIKey(e.ID)) != "",
		})
	}
	return cfg, out
}

func (m *modelWiring) engineAPIKey(id string) string {
	if m.engineStore != nil {
		return m.engineStore.APIKeyFor(id)
	}
	return ""
}

func (m *modelWiring) enginePrefix(id string) string {
	if m.engineStore != nil {
		if e, ok := m.engineStore.Find(id); ok && e.APIPathPrefix != "" {
			return e.APIPathPrefix
		}
	}
	return engines.DefaultAPIPathPrefix
}

func (m *modelWiring) dropinProblems() []string {
	if m.engineStore == nil {
		return []string{}
	}
	p := m.engineStore.DropinProblems()
	if p == nil {
		return []string{}
	}
	return p
}

func (m *modelWiring) handleEnginesList(w http.ResponseWriter, r *http.Request) {
	if _, ok := m.readRoute(w, r); !ok {
		return
	}
	cfg, list := m.engineStatuses()
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"engines":         list,
		"selected":        cfg.Selected,
		"config":          cfg.Redacted(),
		"notice":          "Engine programs and model weights are installed by you; none are bundled in HandySwarm.",
		"dropin_problems": m.dropinProblems(),
	})
}

func (m *modelWiring) engineAdminPost(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.Method != http.MethodPost {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return nil, false
	}
	principal, ok := guiBridgePrincipal(r)
	if !ok {
		var err error
		principal, err = m.verifyPoPValues(r.Method, r.URL.Path,
			strings.TrimSpace(r.Header.Get(benchSessionHeader)),
			strings.TrimSpace(r.Header.Get(benchNonceHeader)),
			strings.TrimSpace(r.Header.Get(benchSigHeader)))
		if err != nil {
			writeBenchErr(w, err)
			return nil, false
		}
	}
	if !m.isAdmin(principal) {
		writeBenchErr(w, refuse(http.StatusForbidden, "not_admin"))
		return nil, false
	}
	raw, err := readLimited(r, enginesMaxBody)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusRequestEntityTooLarge, "body_too_large"))
		return nil, false
	}
	return raw, true
}

func (m *modelWiring) handleEnginesConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if _, ok := m.readRoute(w, r); !ok {
			return
		}
		cfg, list := m.engineStatuses()
		writeBenchJSON(w, http.StatusOK, map[string]any{"config": cfg.Redacted(), "engines": list, "selected": selectedOf(cfg, list)})
		return
	}
	raw, ok := m.engineAdminPost(w, r)
	if !ok {
		return
	}
	var patch engines.Patch
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &patch); err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
			return
		}
	}
	if m.engineStore == nil {
		writeBenchErr(w, refuse(http.StatusServiceUnavailable, "engines_unavailable"))
		return
	}
	if _, err := m.engineStore.Update(patch); err != nil {
		code := "bad_endpoint"
		if errors.Is(err, engines.ErrUnknownEngine) {
			code = "unknown_engine"
		}
		writeBenchErr(w, refuse(http.StatusBadRequest, code))
		return
	}
	cfg, list := m.engineStatuses()
	writeBenchJSON(w, http.StatusOK, map[string]any{"saved": true, "config": cfg.Redacted(), "engines": list, "selected": selectedOf(cfg, list)})
}

func selectedOf(cfg engines.Config, list []engineStatus) string {
	for _, e := range list {
		if e.Selected {
			return e.ID
		}
	}
	return cfg.Selected
}

// engineProbes probes every engine at its effective endpoint.
func (m *modelWiring) engineProbes(r *http.Request) []engines.ProbeResult {
	return m.engineProbeList(r.Context())
}

func (m *modelWiring) engineProbeList(ctx context.Context) []engines.ProbeResult {
	return m.engineProbeListFiltered(ctx, false)
}

func (m *modelWiring) engineProbeListFiltered(ctx context.Context, localOnly bool) []engines.ProbeResult {
	_, list := m.engineStatuses()
	targets := make([]engines.ProbeTarget, 0, len(list))
	for _, e := range list {
		if localOnly && (!isLocalModelEndpoint(e.Endpoint) || m.enginePaid(e.ID)) {
			continue
		}
		targets = append(targets, engines.ProbeTarget{ID: e.ID, Endpoint: e.Endpoint, Prefix: e.APIPathPrefix, APIKey: m.engineAPIKey(e.ID)})
	}
	return engines.ProbeAll(ctx, targets)
}

func (m *modelWiring) handleEnginesDiscover(w http.ResponseWriter, r *http.Request) {
	if _, ok := m.readRoute(w, r); !ok {
		return
	}
	cfg, list := m.engineStatuses()
	writeBenchJSON(w, http.StatusOK, map[string]any{"probes": m.engineProbes(r), "selected": selectedOf(cfg, list)})
}

// localContextBudget probes the selected local model server's per-slot context
// window and output reservation. Returns a zero ContextBudget when unknown.
func (m *modelWiring) localContextBudget(ctx context.Context) workers.ContextBudget {
	if m == nil {
		return workers.ContextBudget{}
	}
	id, ep, ok := m.resolveEngine("")
	if !ok || strings.TrimSpace(ep) == "" {
		return workers.ContextBudget{}
	}
	b := workers.ContextBudgetForEndpoint(ctx, workers.EngineEndpoint{
		ID:       id,
		Endpoint: ep,
		Prefix:   m.enginePrefix(id),
		APIKey:   m.engineAPIKey(id),
	})
	if !b.Known {
		return workers.ContextBudget{}
	}
	return b
}

// resolveEngine picks the engine named by id, or the selected one when empty.
func (m *modelWiring) resolveEngine(id string) (string, string, bool) {
	cfg, list := m.engineStatuses()
	if strings.TrimSpace(id) == "" {
		id = selectedOf(cfg, list)
	}
	n := engines.NormalizeID(id)
	for _, e := range list {
		if e.ID == n {
			return n, e.Endpoint, true
		}
	}
	return "", "", false
}

func (m *modelWiring) handleEnginesModels(w http.ResponseWriter, r *http.Request) {
	if _, ok := m.readRoute(w, r); !ok {
		return
	}
	id, ep, ok := m.resolveEngine(r.URL.Query().Get("engine"))
	if !ok {
		writeBenchErr(w, refuse(http.StatusBadRequest, "unknown_engine"))
		return
	}
	models, err := engines.ListModelsPrefixWithKey(m.withOpenRouter(r.Context(), id), ep, m.enginePrefix(id), m.engineAPIKey(id), engines.ProbeTimeout*4)
	if err != nil {
		writeBenchJSON(w, http.StatusOK, map[string]any{"engine": id, "endpoint": ep, "reachable": false, "models": []string{}, "error": "engine not reachable"})
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{"engine": id, "endpoint": ep, "reachable": true, "models": models})
}

func (m *modelWiring) handleEnginesChat(w http.ResponseWriter, r *http.Request) {
	raw, ok := m.engineAdminPost(w, r)
	if !ok {
		return
	}
	var req struct {
		Engine string `json:"engine"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	id, ep, ok := m.resolveEngine(req.Engine)
	if !ok {
		writeBenchErr(w, refuse(http.StatusBadRequest, "unknown_engine"))
		return
	}
	status, reply, err := engines.ChatPrefixWithKey(m.withOpenRouter(r.Context(), id), ep, m.enginePrefix(id), m.engineAPIKey(id), raw)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusBadGateway, "engine_unreachable"))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Skein-Engine", id)
	w.WriteHeader(status)
	_, _ = w.Write(reply)
}

func readLimited(r *http.Request, max int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, errors.New("body too large")
	}
	return raw, nil
}

// discoverEngineModels probes every catalog engine and returns the models
// each reachable engine lists, for the Setup wizard and Benchmark Lab
// discovery lists. Engines that are not running contribute nothing.
func (m *modelWiring) discoverEngineModels() []WizardDiscoveredModel {
	out := []WizardDiscoveredModel{}
	_, list := m.engineStatuses()
	probes := m.engineProbeList(context.Background())
	for i, e := range list {
		if i >= len(probes) {
			break
		}
		pr := probes[i]
		if !pr.Reachable {
			continue
		}
		for _, id := range pr.Models {
			out = append(out, WizardDiscoveredModel{
				ModelID:  id,
				Endpoint: e.Endpoint,
				Source:   "engine:" + e.ID,
				Ready:    true,
			})
		}
	}
	return out
}

// handleEnginesCustom adds or edits an app-defined custom engine (admin only).
func (m *modelWiring) handleEnginesCustom(w http.ResponseWriter, r *http.Request) {
	raw, ok := m.engineAdminPost(w, r)
	if !ok {
		return
	}
	var c engines.CustomEngine
	if err := json.Unmarshal(raw, &c); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	if m.engineStore == nil {
		writeBenchErr(w, refuse(http.StatusServiceUnavailable, "engines_unavailable"))
		return
	}
	saved, err := m.engineStore.PutCustom(c)
	if err != nil {
		code := "bad_custom_engine"
		if errors.Is(err, engines.ErrUnknownEngine) {
			code = "unknown_engine"
		}
		writeBenchJSON(w, http.StatusBadRequest, map[string]any{"error": code, "detail": strings.TrimPrefix(err.Error(), "engines: ")})
		return
	}
	cfg, list := m.engineStatuses()
	writeBenchJSON(w, http.StatusOK, map[string]any{"saved": true, "custom_engine": saved, "config": cfg.Redacted(), "engines": list, "selected": selectedOf(cfg, list)})
}

// handleEnginesCustomRemove deletes an app-defined custom engine (admin only).
// Drop-in file engines are removed by deleting their file.
func (m *modelWiring) handleEnginesCustomRemove(w http.ResponseWriter, r *http.Request) {
	raw, ok := m.engineAdminPost(w, r)
	if !ok {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	if m.engineStore == nil {
		writeBenchErr(w, refuse(http.StatusServiceUnavailable, "engines_unavailable"))
		return
	}
	if err := m.engineStore.RemoveCustom(req.ID); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "unknown_engine"))
		return
	}
	cfg, list := m.engineStatuses()
	writeBenchJSON(w, http.StatusOK, map[string]any{"removed": true, "config": cfg.Redacted(), "engines": list, "selected": selectedOf(cfg, list)})
}

// enginePaid reports whether engine id counts as paid for the Spend Credits permission: an administrator marked it
// paid, or it is an external (not this computer or the local network) engine reached with an API key.
func (m *modelWiring) enginePaid(id string) bool {
	if m == nil || m.engineStore == nil {
		return false
	}
	cfg := m.engineStore.Get()
	n := engines.NormalizeID(id)
	if cfg.PaidEngines[n] {
		return true
	}
	for _, ce := range cfg.CustomEngines {
		if engines.NormalizeID(ce.ID) == n && ce.Paid {
			return true
		}
	}
	if strings.TrimSpace(m.engineAPIKey(id)) == "" {
		return false
	}
	return engines.ExternalEndpoint(m.engineStore.EffectiveEndpoint(id))
}

// paidEngineList lists engines that count as paid, for the roles screen.
func (m *modelWiring) paidEngineList() []map[string]any {
	out := []map[string]any{}
	if m == nil || m.engineStore == nil {
		return out
	}
	for _, e := range m.engineStore.Engines() {
		if m.enginePaid(e.ID) {
			out = append(out, map[string]any{"id": e.ID, "name": e.Name})
		}
	}
	return out
}

func (m *modelWiring) withOpenRouter(ctx context.Context, id string) context.Context {
	if m == nil || m.engineStore == nil || engines.NormalizeID(id) != engines.IDOpenRouter {
		return ctx
	}
	return engines.WithOpenRouterRouting(ctx, m.engineStore.Get().OpenRouter)
}
