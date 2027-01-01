// Optional external Honcho memory connector: mounts /v1/memory/* on the
// models wiring. Persists the memory-backend choice under <stateDir>/memory,
// keeps any Honcho API key in a separate 0600 file, and probes a user-run
// Honcho server on this computer or the home LAN.
//
// SkeinWorks bundles no Honcho code and no AGPL dependencies; the external
// server is reached only over HTTP.
package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"

	"skeinworks/shim/internal/node/memory"
)

const (
	memoryPrefix     = "/v1/memory"
	memoryConfigPath = memoryPrefix + "/config"
	memoryTestPath   = memoryPrefix + "/honcho/test"
	memoryMaxBody    = 64 << 10
)

func openMemoryStore(modelsDir string) (*memory.Store, error) {
	dir := ""
	if strings.TrimSpace(modelsDir) != "" {
		dir = filepath.Join(filepath.Dir(modelsDir), "memory")
	}
	return memory.OpenStore(dir)
}

func memoryView(m *modelWiring) map[string]any {
	cfg := memory.DefaultConfig()
	if m.memoryStore != nil {
		cfg = m.memoryStore.Get()
	}
	return map[string]any{
		"backend": cfg.Backend,
		"honcho":  cfg.Honcho,
		"notice":  "HandySwarm bundles no Honcho code. External Honcho is optional and runs as your own separate server.",
	}
}

func (m *modelWiring) handleMemoryConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if _, ok := m.readRoute(w, r); !ok {
			return
		}
		out := memoryView(m)
		if m.memoryStore != nil {
			out["status"] = m.memoryStore.Status(r.Context())
		} else {
			out["status"] = memory.Status{State: memory.BackendBuiltin}
		}
		writeBenchJSON(w, http.StatusOK, out)
	case http.MethodPut, http.MethodPost:
		raw, ok := m.memoryAdmin(w, r)
		if !ok {
			return
		}
		var patch memory.Patch
		if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, &patch); err != nil {
				writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
				return
			}
		}
		if m.memoryStore == nil {
			writeBenchErr(w, refuse(http.StatusServiceUnavailable, "memory_unavailable"))
			return
		}
		if _, err := m.memoryStore.Update(patch); err != nil {
			code := "bad_config"
			if errors.Is(err, memory.ErrBadEndpoint) {
				code = "bad_endpoint"
			}
			writeBenchJSON(w, http.StatusBadRequest, map[string]any{"error": code, "detail": strings.TrimPrefix(err.Error(), "memory: ")})
			return
		}
		out := memoryView(m)
		out["saved"] = true
		out["status"] = m.memoryStore.Status(r.Context())
		writeBenchJSON(w, http.StatusOK, out)
	default:
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
	}
}

// memoryAdmin requires a signed-in admin and reads a small body.
func (m *modelWiring) memoryAdmin(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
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
	raw, err := readLimited(r, memoryMaxBody)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusRequestEntityTooLarge, "body_too_large"))
		return nil, false
	}
	return raw, true
}

// handleMemoryTest probes the saved Honcho server, or the endpoint/key in
// the request body when given (so the UI can test before saving).
func (m *modelWiring) handleMemoryTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return
	}
	raw, ok := m.memoryAdmin(w, r)
	if !ok {
		return
	}
	if m.memoryStore == nil {
		writeBenchErr(w, refuse(http.StatusServiceUnavailable, "memory_unavailable"))
		return
	}
	var req struct {
		Endpoint *string `json:"endpoint"`
		APIKey   *string `json:"api_key"`
	}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
			return
		}
	}
	cfg := m.memoryStore.Get()
	if req.Endpoint != nil && strings.TrimSpace(*req.Endpoint) != "" {
		ep := strings.TrimRight(strings.TrimSpace(*req.Endpoint), "/")
		if err := memory.ValidateEndpoint(ep); err != nil {
			writeBenchJSON(w, http.StatusBadRequest, map[string]any{"error": "bad_endpoint", "detail": strings.TrimPrefix(err.Error(), "memory: ")})
			return
		}
		cfg.Honcho.Endpoint = ep
	}
	c := m.memoryStore.ClientFor(cfg, req.APIKey)
	p := c.Probe(r.Context())
	state := "offline"
	switch {
	case p.Reachable:
		state = "connected"
	case cfg.Honcho.FallbackToBuiltin:
		state = "fallback"
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{"state": state, "probe": p, "api_key_set": cfg.Honcho.APIKeySet})
}
