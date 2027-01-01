package main

// Frontman capability guided setup. Nothing changes until the user clicks.
// Plan shows what would change. Apply backs up the settings, applies the fix
// (add the matching vision add-on file and restart the model, or send these
// tasks to a model that can do it), re-tests, and rolls back if the re-test fails.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/frontman"
	"skeinworks/shim/internal/node/modelsrc"
)

type capabilityRoute struct {
	EngineID string `json:"engine_id"`
	Previous string `json:"previous,omitempty"`
	SetMs    int64  `json:"set_ms"`
}

var capRouteMu sync.Mutex

func capRoutePath(dir string) string { return filepath.Join(dir, "capability-routes.json") }

func loadCapRoutes(dir string) map[string]capabilityRoute {
	out := map[string]capabilityRoute{}
	if dir == "" {
		return out
	}
	capRouteMu.Lock()
	defer capRouteMu.Unlock()
	_ = benchReadJSON(capRoutePath(dir), &out)
	return out
}

func saveCapRoutes(dir string, routes map[string]capabilityRoute) error {
	capRouteMu.Lock()
	defer capRouteMu.Unlock()
	data, err := json.MarshalIndent(routes, "", "  ")
	if err != nil {
		return err
	}
	return benchWriteAtomic(capRoutePath(dir), data)
}

// capabilityRouteFor returns an engine the user chose in guided setup for a need.
func (s *turnService) capabilityRouteFor(needs []string) string {
	if s.modelsDir == "" {
		return ""
	}
	routes := loadCapRoutes(s.modelsDir)
	for _, n := range needs {
		if r, ok := routes[n]; ok && r.EngineID != "" {
			return r.EngineID
		}
	}
	return ""
}

type capSetupRequest struct {
	EngineID   string `json:"engine_id"`
	Capability string `json:"capability"`
	Action     string `json:"action,omitempty"` // add_vision or route
	RouteTo    string `json:"route_to,omitempty"`
}

type capSetupPlan struct {
	EngineID     string   `json:"engine_id"`
	Capability   string   `json:"capability"`
	Managed      bool     `json:"managed_by_handyswarm"`
	ProfileID    string   `json:"profile_id,omitempty"`
	Actions      []string `json:"actions"`
	Changes      []string `json:"changes"`
	MMProjLocal  string   `json:"mmproj_local,omitempty"`
	MMProjRemote string   `json:"mmproj_remote,omitempty"`
	RouteChoices []string `json:"route_choices"`
	Notes        []string `json:"notes"`
}

func (m *modelWiring) managedProfileForEngine(engineID string) (localModelProfile, bool) {
	if m.engineStore == nil {
		return localModelProfile{}, false
	}
	s := m.flow().servers()
	ep := strings.TrimRight(m.engineStore.EffectiveEndpoint(engineID), "/")
	ep = strings.TrimSuffix(ep, "/v1")
	for _, p := range s.copies() {
		if p.ID == engineID || strings.TrimRight(p.endpoint(), "/") == ep {
			return p, true
		}
	}
	return localModelProfile{}, false
}

func (s *localModelServers) copies() []localModelProfile {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.copiesLocked()
}

func findLocalMMProj(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		n := strings.ToLower(e.Name())
		if strings.Contains(n, "mmproj") && strings.HasSuffix(n, ".gguf") && !e.IsDir() {
			return filepath.Join(dir, e.Name())
		}
	}
	return ""
}

func (m *modelWiring) downloadFor(id string) (modelDownload, bool) {
	f := m.flow()
	f.mu.Lock()
	defer f.mu.Unlock()
	if j, ok := f.jobs[id]; ok {
		return *j, true
	}
	return modelDownload{}, false
}

func (m *modelWiring) remoteMMProj(ctx context.Context, d modelDownload) (modelsrc.File, string) {
	repo := d.SourceModel
	if repo == "" || !strings.Contains(repo, "/") {
		return modelsrc.File{}, ""
	}
	f := m.flow()
	hc, _ := f.client(f.route())
	fetcher := &pinnedModelFetcher{f: f, route: f.route(), client: hc}
	details, err := modelsrc.NewHFSource(fetcher, "").Details(ctx, repo)
	if err != nil {
		return modelsrc.File{}, ""
	}
	for _, file := range details.Files {
		n := strings.ToLower(filepath.Base(file.Name))
		if strings.Contains(n, "mmproj") && strings.HasSuffix(n, ".gguf") {
			return file, "https://huggingface.co/" + repo + "/resolve/main/" + file.Name
		}
	}
	return modelsrc.File{}, ""
}

func (m *modelWiring) capableEngines(ctx context.Context, capability, except string) []string {
	out := []string{}
	if m.engineStore == nil {
		return out
	}
	for _, e := range m.engineStore.Engines() {
		if e.ID == except {
			continue
		}
		ep := strings.TrimSpace(m.engineStore.EffectiveEndpoint(e.ID))
		if ep == "" {
			continue
		}
		c := frontman.ProbeEngine(ctx, frontman.ProbeTarget{ID: e.ID, Name: e.Name, Endpoint: ep, Key: m.engineStore.APIKeyFor(e.ID)})
		if c.Reachable && c.Capabilities[capability] {
			out = append(out, e.ID)
		}
	}
	return out
}

func (m *modelWiring) buildCapPlan(ctx context.Context, req capSetupRequest) capSetupPlan {
	plan := capSetupPlan{EngineID: req.EngineID, Capability: req.Capability, Actions: []string{}, Changes: []string{}, RouteChoices: []string{}, Notes: []string{}}
	if req.Capability == "" {
		plan.Capability = frontman.CapVision
	}
	plan.RouteChoices = m.capableEngines(ctx, plan.Capability, req.EngineID)
	if plan.Capability == frontman.CapVision {
		if p, ok := m.managedProfileForEngine(req.EngineID); ok {
			plan.Managed = true
			plan.ProfileID = p.ID
			d, _ := m.downloadFor(p.DownloadID)
			dir := filepath.Join(m.flow().dir, p.DownloadID)
			if local := findLocalMMProj(dir); local != "" {
				plan.MMProjLocal = local
			} else {
				_, url := m.remoteMMProj(ctx, d)
				plan.MMProjRemote = url
			}
			if p.MMProj != "" {
				plan.Notes = append(plan.Notes, "This model already has a vision add-on file in its start settings: "+filepath.Base(p.MMProj))
			} else if plan.MMProjLocal != "" || plan.MMProjRemote != "" {
				plan.Actions = append(plan.Actions, "add_vision")
				what := plan.MMProjLocal
				if what == "" {
					what = plan.MMProjRemote
				}
				plan.Changes = append(plan.Changes,
					"Back up this model's current start settings.",
					"Use the vision add-on file "+filepath.Base(what)+func() string {
						if plan.MMProjLocal == "" {
							return " (downloaded from the model's own download page)"
						}
						return " (already on this computer)"
					}()+".",
					"Restart the model with the add-on, then test whether it can see images.",
					"If the test fails, put the backed-up settings back and restart again.")
			} else {
				plan.Notes = append(plan.Notes, "No matching vision add-on file (mmproj) was found for this model.")
			}
		} else {
			plan.Notes = append(plan.Notes, "HandySwarm did not start this engine, so it cannot change that engine's start settings. You can still send these tasks to a model that can do it.")
		}
	}
	if len(plan.RouteChoices) > 0 {
		plan.Actions = append(plan.Actions, "route")
	}
	return plan
}

func (m *modelWiring) handleCapabilitySetupPlan(w http.ResponseWriter, r *http.Request) {
	var req capSetupRequest
	if r.Method == http.MethodGet {
		if _, ok := m.readRoute(w, r); !ok {
			return
		}
		req.EngineID = r.URL.Query().Get("engine_id")
		req.Capability = r.URL.Query().Get("capability")
	} else {
		raw, ok := m.memoryAdmin(w, r)
		if !ok {
			return
		}
		_ = json.Unmarshal(raw, &req)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	writeBenchJSON(w, http.StatusOK, m.buildCapPlan(ctx, req))
}

func downloadTo(ctx context.Context, url, dest string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := (&http.Client{Timeout: 30 * time.Minute}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", errors.New("download answered " + resp.Status)
	}
	tmp := dest + ".part"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), resp.Body)
	cerr := f.Close()
	if err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	if err := os.Rename(tmp, dest); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func probeVision(ctx context.Context, endpoint, key string) bool {
	base := strings.TrimSuffix(strings.TrimRight(endpoint, "/"), "/v1")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/props", nil)
	if err != nil {
		return false
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var p struct {
		Modalities map[string]bool `json:"modalities"`
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = json.Unmarshal(raw, &p)
	return p.Modalities["vision"]
}

func (m *modelWiring) handleCapabilitySetupApply(w http.ResponseWriter, r *http.Request) {
	raw, ok := m.memoryAdmin(w, r)
	if !ok {
		return
	}
	var req capSetupRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	steps := []string{}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Minute)
	defer cancel()

	if req.Action == "route" {
		if req.RouteTo == "" {
			writeBenchErr(w, refuse(http.StatusBadRequest, "missing_route_to"))
			return
		}
		capable := m.capableEngines(ctx, req.Capability, req.EngineID)
		found := false
		for _, c := range capable {
			if c == req.RouteTo {
				found = true
			}
		}
		if !found {
			writeBenchJSON(w, http.StatusOK, map[string]any{"ok": false, "steps": []string{"The chosen model did not pass the capability test, so nothing was changed."}})
			return
		}
		routes := loadCapRoutes(m.dir)
		prev := routes[req.Capability]
		_ = benchWriteAtomic(filepath.Join(m.dir, "capability-routes-backup-"+time.Now().Format("20060102-150405")+".json"), mustJSON(routes))
		routes[req.Capability] = capabilityRoute{EngineID: req.RouteTo, Previous: prev.EngineID, SetMs: time.Now().UnixMilli()}
		if err := saveCapRoutes(m.dir, routes); err != nil {
			writeBenchErr(w, refuse(http.StatusInternalServerError, "save_failed"))
			return
		}
		steps = append(steps, "Backed up the routing choice.", "Tasks that need this will now go to "+req.RouteTo+".", "Re-tested "+req.RouteTo+": it can do this.")
		writeBenchJSON(w, http.StatusOK, map[string]any{"ok": true, "steps": steps, "rolled_back": false})
		return
	}

	if req.Action != "add_vision" {
		writeBenchErr(w, refuse(http.StatusBadRequest, "unknown_action"))
		return
	}
	p, ok := m.managedProfileForEngine(req.EngineID)
	if !ok {
		writeBenchJSON(w, http.StatusOK, map[string]any{"ok": false, "steps": []string{"HandySwarm did not start this engine, so it cannot change its start settings."}})
		return
	}
	s := m.flow().servers()
	dir := filepath.Join(m.flow().dir, p.DownloadID)
	mmproj := findLocalMMProj(dir)
	if mmproj == "" {
		d, _ := m.downloadFor(p.DownloadID)
		file, url := m.remoteMMProj(ctx, d)
		if url == "" {
			writeBenchJSON(w, http.StatusOK, map[string]any{"ok": false, "steps": []string{"No matching vision add-on file was found. Nothing was changed."}})
			return
		}
		mmproj = filepath.Join(dir, filepath.Base(file.Name))
		sum, err := downloadTo(ctx, url, mmproj)
		if err != nil {
			writeBenchJSON(w, http.StatusOK, map[string]any{"ok": false, "steps": []string{"The vision add-on could not be downloaded: " + err.Error() + ". Nothing was changed."}})
			return
		}
		if file.SHA256 != "" && !strings.EqualFold(file.SHA256, sum) {
			writeBenchJSON(w, http.StatusOK, map[string]any{"ok": false, "steps": []string{"The downloaded vision add-on did not match its checksum. Nothing was changed."}})
			return
		}
		steps = append(steps, "Downloaded "+filepath.Base(mmproj)+".")
	} else {
		steps = append(steps, "Found "+filepath.Base(mmproj)+" on this computer.")
	}

	backup := p
	backupPath := filepath.Join(dir, "start-settings-backup-"+time.Now().Format("20060102-150405")+".json")
	_ = benchWriteAtomic(backupPath, mustJSON(backup))
	steps = append(steps, "Backed up the start settings to "+backupPath+".")
	wasRunning := s.active(p.ID)

	next := p
	next.MMProj = mmproj
	next.Revision = p.Revision + 1
	if err := s.store(next); err != nil {
		writeBenchJSON(w, http.StatusOK, map[string]any{"ok": false, "steps": append(steps, "Could not save the new settings: "+err.Error())})
		return
	}
	steps = append(steps, "Added the vision add-on to the start settings.")
	_ = s.stop(p.ID)
	startCtx, startCancel := context.WithTimeout(ctx, 6*time.Minute)
	err := s.launch(startCtx, next)
	startCancel()
	passed := false
	if err == nil {
		steps = append(steps, "Restarted the model.")
		tctx, tc := context.WithTimeout(ctx, 10*time.Second)
		passed = probeVision(tctx, p.endpoint(), "")
		tc()
	} else {
		steps = append(steps, "The model did not restart: "+plainModelStartError(err))
	}
	if passed {
		steps = append(steps, "Re-tested: the model can now see images.")
		writeBenchJSON(w, http.StatusOK, map[string]any{"ok": true, "steps": steps, "rolled_back": false})
		return
	}
	steps = append(steps, "Re-test failed: the model still cannot see images. Rolling back.")
	_ = s.stop(p.ID)
	_ = s.store(backup)
	if wasRunning {
		rbCtx, rbCancel := context.WithTimeout(ctx, 6*time.Minute)
		if rerr := s.launch(rbCtx, backup); rerr != nil {
			steps = append(steps, "Restored the backed-up settings, but the model did not restart: "+plainModelStartError(rerr))
		} else {
			steps = append(steps, "Restored the backed-up settings and restarted the model.")
		}
		rbCancel()
	} else {
		steps = append(steps, "Restored the backed-up settings.")
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{"ok": false, "steps": steps, "rolled_back": true})
}

func mustJSON(v any) []byte {
	b, _ := json.MarshalIndent(v, "", "  ")
	return b
}
