package main

import (
	"encoding/json"
	"net/http"
	"strings"
)

func (s *localModelServers) serveRunRoutes(w http.ResponseWriter, r *http.Request, route string, raw []byte) bool {
	if s.serveImageEngineRoutes(w, r, route, raw) {
		return true
	}
	switch {
	case route == "/recommend" && r.Method == http.MethodGet:
		out, err := s.recommend(r.Context(), strings.TrimSpace(r.URL.Query().Get("download_id")))
		if err != nil {
			modelFlowError(w, 400, err.Error())
			return true
		}
		writeBenchJSON(w, 200, out)
		return true
	case route == "/engines/detect" && r.Method == http.MethodGet:
		found, choices, def := detectEngines(r.Context(), s.f.m)
		runs := scanRunFiles()
		saved := s.loadRuns()
		writeBenchJSON(w, 200, map[string]any{
			"engines": found, "choices": choices, "default_note": def,
			"run_files": runs, "saved_runs": saved,
			"admin_needed": false,
			"install_note": "Engines are installed in your user folder. No administrator permission is needed.",
		})
		return true
	case route == "/engines/browse" && r.Method == http.MethodGet:
		out, err := browseEnginePath(strings.TrimSpace(r.URL.Query().Get("path")))
		if err != nil {
			modelFlowError(w, 400, err.Error())
			return true
		}
		writeBenchJSON(w, 200, out)
		return true
	case route == "/engines/add" && r.Method == http.MethodPost:
		var req struct {
			Path string `json:"path"`
		}
		if json.Unmarshal(raw, &req) != nil {
			modelFlowError(w, 400, "Invalid request.")
			return true
		}
		eng, p, err := resolveEngineChoicePath(strings.TrimSpace(req.Path))
		if err != nil {
			modelFlowError(w, 400, err.Error())
			return true
		}
		if err := recordEnginePath(eng, p); err != nil {
			modelFlowError(w, 500, "Could not save that engine path.")
			return true
		}
		writeBenchJSON(w, 200, map[string]any{"engine": eng, "path": p})
		return true
	case route == "/engines/install" && r.Method == http.MethodGet:
		writeBenchJSON(w, 200, engineInstalls.snapshot())
		return true
	case route == "/engines/install" && r.Method == http.MethodPost:
		var req struct {
			Engine string `json:"engine"`
		}
		if json.Unmarshal(raw, &req) != nil || req.Engine == "" {
			modelFlowError(w, 400, "Choose an engine to install.")
			return true
		}
		if err := startEngineInstall(req.Engine); err != nil {
			modelFlowError(w, 409, err.Error())
			return true
		}
		writeBenchJSON(w, 200, engineInstalls.snapshot())
		return true
	case route == "/runs" && r.Method == http.MethodGet:
		writeBenchJSON(w, 200, map[string]any{"runs": s.loadRuns()})
		return true
	case route == "/runs/save" && r.Method == http.MethodPost:
		var in savedRun
		if json.Unmarshal(raw, &in) != nil {
			modelFlowError(w, 400, "Invalid request.")
			return true
		}
		saved, err := s.saveRun(in)
		if err != nil {
			modelFlowError(w, 400, err.Error())
			return true
		}
		writeBenchJSON(w, 200, saved)
		return true
	case route == "/runs/delete" && r.Method == http.MethodPost:
		var req struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(raw, &req)
		if err := s.deleteRun(req.ID); err != nil {
			modelFlowError(w, 500, err.Error())
			return true
		}
		writeBenchJSON(w, 200, map[string]any{"runs": s.loadRuns()})
		return true
	case route == "/runs/duplicate" && r.Method == http.MethodPost:
		var req struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(raw, &req)
		dup, err := s.duplicateRun(req.ID)
		if err != nil {
			modelFlowError(w, 404, err.Error())
			return true
		}
		writeBenchJSON(w, 200, dup)
		return true
	case route == "/runs/import" && r.Method == http.MethodPost:
		var in savedRun
		if json.Unmarshal(raw, &in) != nil {
			modelFlowError(w, 400, "That file is not a saved run.")
			return true
		}
		in.ID = ""
		saved, err := s.saveRun(in)
		if err != nil {
			modelFlowError(w, 400, err.Error())
			return true
		}
		writeBenchJSON(w, 200, saved)
		return true
	}
	return false
}
