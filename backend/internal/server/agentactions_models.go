package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"skeinworks/shim/internal/store"
)

// SetAgentNodeSessionCall lets node calls carry the person's own signed-in session.
var agentNodeSessionCall func(userID, sessionID, method, nodePath string, body []byte) (int, []byte)

func SetAgentNodeSessionCall(fn func(userID, sessionID, method, nodePath string, body []byte) (int, []byte)) {
	agentNodeSessionCall = fn
}

func (s *Server) aaRememberSession(me, sid string, r *http.Request) {
	if r.Method != http.MethodPost {
		return
	}
	p := r.URL.Path
	if !(strings.HasPrefix(p, "/api/channels/") && strings.HasSuffix(p, "/messages")) &&
		!strings.HasPrefix(p, "/api/agent-actions/") {
		return
	}
	rt := s.agentActions()
	rt.mu.Lock()
	if rt.sessions == nil {
		rt.sessions = map[string]string{}
	}
	rt.sessions[me] = sid
	rt.mu.Unlock()
}

func (s *Server) aaLimited(me string) bool {
	limited := false
	_ = s.view(func(db *store.DB) error { limited = chatOnly(db, me); return nil })
	return limited
}

// aaNode calls the same node route as the browser, with the same access limits.
func (s *Server) aaNode(me, method, nodePath string, body, out any) error {
	u, err := url.Parse(nodePath)
	if err != nil {
		return fail(http.StatusBadRequest, "Unknown action")
	}
	if s.aaLimited(me) && !chatOnlyAPIAllowed(method, "/api/node"+u.Path) {
		return fail(http.StatusForbidden, "This is only for administrators. Your account can use chat.")
	}
	if agentNodeCall == nil && agentNodeSessionCall == nil {
		return fail(http.StatusServiceUnavailable, "Model server settings aren't available here.")
	}
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	rt := s.agentActions()
	rt.mu.Lock()
	sid := rt.sessions[me]
	rt.mu.Unlock()
	if sid != "" {
		if who, ok := s.sessionUser(sid); !ok || who != me {
			sid = ""
		}
	}
	if sid == "" {
		var latest time.Time
		_ = s.view(func(db *store.DB) error {
			for _, id := range db.SessionsOf(me) {
				se := db.Session(id)
				if se == nil || !s.opt.Now().Before(se.ExpiresAt) {
					continue
				}
				at := se.LastSeenAt
				if at.IsZero() {
					at = se.CreatedAt
				}
				if sid == "" || at.After(latest) {
					sid, latest = id, at
				}
			}
			return nil
		})
	}
	var code int
	var data []byte
	if agentNodeSessionCall != nil {
		code, data = agentNodeSessionCall(me, sid, method, nodePath, raw)
	} else {
		code, data = agentNodeCall(me, method, nodePath, raw)
	}
	if code < 200 || code >= 300 {
		var e struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &e)
		msg := e.Message
		if msg == "" {
			msg = e.Error
		}
		switch msg {
		case "unknown_principal":
			msg = "HandySwarm couldn't link this account to the computer's owner. Sign in with the owner's passkey and try again."
		case "not_admin":
			msg = "Only an administrator can do this."
		case "":
			msg = "The computer couldn't complete this request."
		}
		if code == http.StatusUnauthorized {
			code = http.StatusForbidden
		}
		return fail(code, msg)
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fail(http.StatusBadGateway, "The computer returned an answer I couldn't read.")
		}
	}
	return nil
}

type aaFound struct {
	Name     string   `json:"name"`
	Endpoint string   `json:"endpoint"`
	Prefix   string   `json:"api_path_prefix"`
	Models   []string `json:"models"`
	EngineID string   `json:"engine_id"`
	Selected bool     `json:"selected"`
}

type aaProfile struct {
	ID         string         `json:"id"`
	DownloadID string         `json:"download_id"`
	Name       string         `json:"name"`
	Engine     string         `json:"engine"`
	Port       int            `json:"port"`
	Settings   map[string]any `json:"settings"`
	Status     string         `json:"status"`
	Error      string         `json:"error"`
}

type aaServers struct {
	Profiles         []aaProfile    `json:"profiles"`
	Defaults         map[string]any `json:"defaults"`
	EngineAvailable  bool           `json:"engine_available"`
	EngineMessage    string         `json:"engine_message"`
	SandboxAvailable bool           `json:"sandbox_available"`
	SandboxMessage   string         `json:"sandbox_message"`
}

type aaDownload struct {
	ID      string `json:"id"`
	ModelID string `json:"model_id"`
	Name    string `json:"name"`
	File    string `json:"file"`
	Status  string `json:"status"`
}

type aaModelEntry struct {
	ID   string `json:"model_id"`
	Name string `json:"display_name"`
}

type aaRecommendation struct {
	Model    aaModelEntry `json:"model"`
	Fit      string       `json:"fit_level"`
	Runnable bool         `json:"runnable"`
}

type aaEngine struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
	Selected bool   `json:"selected"`
}

type aaEngines struct {
	Selected string     `json:"selected"`
	Engines  []aaEngine `json:"engines"`
	Config   struct {
		Paid map[string]bool `json:"paid_engines"`
	} `json:"config"`
}

func (s *Server) aaScan(me, address string) ([]aaFound, error) {
	var out struct {
		Servers []aaFound `json:"servers"`
	}
	p := "/v1/models/scan"
	var body any = map[string]any{}
	if address != "" {
		p += "/check"
		body = map[string]any{"address": address}
	}
	err := s.aaNode(me, "POST", p, body, &out)
	return out.Servers, err
}

func (s *Server) aaDownloads(me string) ([]aaDownload, error) {
	var out struct {
		Downloads []aaDownload `json:"downloads"`
	}
	err := s.aaNode(me, "GET", "/v1/models/downloads", nil, &out)
	return out.Downloads, err
}

func (s *Server) aaRecommendations(me string) []aaRecommendation {
	var out struct {
		Recommendations []aaRecommendation `json:"recommendations"`
		Entries         []aaModelEntry     `json:"entries"`
	}
	_ = s.aaNode(me, "GET", "/v1/swarm/recommendations?limit=50", nil, &out)
	if len(out.Recommendations) == 0 {
		for _, e := range out.Entries {
			out.Recommendations = append(out.Recommendations, aaRecommendation{Model: e, Runnable: true})
		}
	}
	return out.Recommendations
}

func aaFirst(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func aaDownloadName(d aaDownload) string  { return aaFirst(d.Name, d.ModelID) }
func aaRecName(r aaRecommendation) string { return aaFirst(r.Model.Name, r.Model.ID) }

func isAgentReadAction(a string) bool {
	switch a {
	case "list_overview", "list_workspaces", "list_bots", "list_settings", "list_model_servers", "list_permissions", "list_web_bots", "where_is", "scan_models", "list_available_models":
		return true
	}
	return false
}

func (s *Server) aaModelRead(me string, c agentActionCall) string {
	if c.Action == "scan_models" {
		found, err := s.aaScan(me, argString(c.Args, "address"))
		if err != nil {
			return "I couldn't scan for models: " + errText(err)
		}
		var lines []string
		if len(found) == 0 {
			lines = append(lines, "I didn't find any running model servers on this computer.")
		} else {
			lines = append(lines, "Model servers found on this computer:")
			for _, f := range found {
				models := strings.Join(f.Models, ", ")
				if models == "" {
					models = "no models yet"
				}
				line := fmt.Sprintf("- %s at %s: %s", f.Name, f.Endpoint, models)
				if f.Selected {
					line += " (in use)"
				}
				lines = append(lines, line)
			}
		}
		if ds, err := s.aaDownloads(me); err == nil {
			var names []string
			for _, d := range ds {
				if d.Status == "verified" {
					names = append(names, aaDownloadName(d))
				}
			}
			if len(names) > 0 {
				lines = append(lines, "Downloaded models ready to use: "+strings.Join(names, ", ")+".")
			}
		}
		lines = append(lines, "Nothing was changed. You can ask me to use one of these or to set up a new model and server.")
		return strings.Join(lines, nl)
	}
	ds, err := s.aaDownloads(me)
	if err != nil {
		return "I couldn't read the available models: " + errText(err)
	}
	var lines, ready, recs []string
	for _, d := range ds {
		if d.Status == "verified" {
			ready = append(ready, aaDownloadName(d))
		}
	}
	if len(ready) == 0 {
		lines = append(lines, "There are no downloaded models ready to use.")
	} else {
		lines = append(lines, "Downloaded models: "+strings.Join(ready, ", ")+".")
	}
	for _, d := range ds {
		if d.Status == "downloading" || d.Status == "verifying" {
			lines = append(lines, "Downloading: "+aaDownloadName(d)+".")
		}
	}
	for _, r := range s.aaRecommendations(me) {
		if r.Fit == "exceeds_hardware" || !r.Runnable {
			continue
		}
		recs = append(recs, aaRecName(r))
		if len(recs) == 5 {
			break
		}
	}
	if len(recs) > 0 {
		lines = append(lines, "Models you can download: "+strings.Join(recs, ", ")+".")
	}
	return strings.Join(lines, nl)
}

func isModelChange(a string) bool {
	switch a {
	case "use_found_model_server", "setup_model_server", "start_model_server", "stop_model_server", "configure_model_server", "select_model_engine":
		return true
	}
	return false
}

// aaMatch finds one item by any of its names, preferring exact matches.
func aaMatch[T any](items []T, query string, keys func(T) []string) (T, string) {
	var zero T
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		if len(items) == 1 {
			return items[0], ""
		}
		return zero, "none"
	}
	var exact, partial []T
	for _, it := range items {
		isExact, isPartial := false, false
		for _, k := range keys(it) {
			k = strings.ToLower(strings.TrimSpace(k))
			if k == "" {
				continue
			}
			if k == q {
				isExact = true
			} else if strings.Contains(k, q) {
				isPartial = true
			}
		}
		if isExact {
			exact = append(exact, it)
		} else if isPartial {
			partial = append(partial, it)
		}
	}
	hits := exact
	if len(hits) == 0 {
		hits = partial
	}
	if len(hits) == 1 {
		return hits[0], ""
	}
	if len(hits) > 1 {
		return zero, "many"
	}
	return zero, "none"
}

func aaServerName(name string) string {
	var out []rune
	for _, r := range name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(" ._()-", r) {
			out = append(out, r)
		}
		if len(out) == 80 {
			break
		}
	}
	return aaFirst(strings.TrimSpace(string(out)), "Local model")
}

func aaNumber(a map[string]any, key string) (int, bool, bool) {
	v, exists := a[key]
	if !exists || v == nil {
		return 0, false, true
	}
	switch n := v.(type) {
	case float64:
		if n == float64(int(n)) {
			return int(n), true, true
		}
	case int:
		return n, true, true
	case string:
		i, err := strconv.Atoi(strings.TrimSpace(n))
		if err == nil {
			return i, true, true
		}
	}
	return 0, true, false
}

func (s *Server) aaPlanModel(me string, c *agentActionCall) aaPlan {
	original := c.Args
	if original == nil {
		original = map[string]any{}
	}
	// Store only values resolved here for the confirmed action.
	a := map[string]any{}
	c.Args = a
	if s.aaLimited(me) {
		return aaPlan{Problem: "Only an administrator can change model servers."}
	}
	minor := false
	_ = s.view(func(db *store.DB) error { minor = isMinorUser(db, me); return nil })
	if minor {
		return aaPlan{Problem: "Only an adult owner or co-owner can manage models. Ask an adult for help."}
	}
	problem := func(err error) aaPlan { return aaPlan{Problem: "I can't do that: " + errText(err)} }
	var engines aaEngines
	if err := s.aaNode(me, "GET", "/v1/models/engines/config", nil, &engines); err != nil {
		return problem(err)
	}
	a["previous_engine"] = engines.Selected

	switch c.Action {
	case "select_model_engine":
		q := argString(original, "engine", "server", "model", "name")
		if q == "" {
			return aaPlan{Problem: "Which model server should HandySwarm use by default?"}
		}
		e, why := aaMatch(engines.Engines, q, func(e aaEngine) []string { return []string{e.ID, e.Name, e.Endpoint} })
		if why != "" {
			return aaPlan{Problem: "I couldn't match that to one model server. Ask me to scan this computer for models to see what is running."}
		}
		a["engine_id"], a["name"] = e.ID, e.Name
		summary := fmt.Sprintf("make %q the default model server", e.Name)
		u, _ := url.Parse(e.Endpoint)
		local := false
		if u != nil {
			h := u.Hostname()
			local = h == "localhost" || h == "127.0.0.1" || h == "::1"
		}
		if engines.Config.Paid[e.ID] {
			summary += ", which may use paid credits"
		} else if !local && e.Endpoint != "" {
			summary += ", which runs on another computer"
		}
		return aaPlan{Summary: summary}

	case "use_found_model_server":
		address := argString(original, "address")
		q := argString(original, "server", "model", "name")
		if address == "" && (strings.HasPrefix(q, "http://") || strings.HasPrefix(q, "127.") || strings.HasPrefix(q, "localhost:")) {
			address, q = q, ""
		}
		found, err := s.aaScan(me, address)
		if err != nil {
			return problem(err)
		}
		if len(found) == 0 {
			return aaPlan{Problem: "I didn't find a running model server. You can ask me to set up a new model and server."}
		}
		f, why := aaMatch(found, q, func(f aaFound) []string {
			return append([]string{f.Name, f.Endpoint, f.EngineID}, f.Models...)
		})
		if why != "" {
			var names []string
			for _, f := range found {
				names = append(names, fmt.Sprintf("%s at %s (%s)", f.Name, f.Endpoint, strings.Join(f.Models, ", ")))
			}
			return aaPlan{Problem: "Which model server should I use? Tell me its address. I found: " + strings.Join(names, "; ") + "."}
		}
		if len(f.Models) == 0 {
			return aaPlan{Problem: "That model server is running but has no models. Choose another one."}
		}
		use := f.Endpoint
		if f.Prefix != "" && f.Prefix != "/v1" {
			use += f.Prefix
		}
		a["address"], a["name"] = use, f.Name
		return aaPlan{Summary: fmt.Sprintf("use the %s model server at %s (%s)", f.Name, f.Endpoint, strings.Join(f.Models, ", "))}

	case "setup_model_server":
		ds, err := s.aaDownloads(me)
		if err != nil {
			return problem(err)
		}
		var ready []aaDownload
		for _, d := range ds {
			if d.Status == "verified" {
				ready = append(ready, d)
			}
		}
		q := argString(original, "model", "model_id", "name")
		if q == "" {
			var choices []string
			for _, d := range ready {
				choices = append(choices, aaDownloadName(d)+" (downloaded)")
			}
			n := 0
			for _, r := range s.aaRecommendations(me) {
				if r.Runnable && r.Fit != "exceeds_hardware" && n < 3 {
					choices = append(choices, aaRecName(r)+" (download)")
					n++
				}
			}
			if len(choices) == 0 {
				return aaPlan{Problem: "Which model should I set up? You can see the available models on the Models page."}
			}
			return aaPlan{Problem: "Which model should I set up? " + strings.Join(choices, ", ") + "."}
		}
		d, why := aaMatch(ready, q, func(d aaDownload) []string { return []string{d.ID, d.Name, d.ModelID, d.File} })
		if why == "many" {
			return aaPlan{Problem: "More than one downloaded model matches that name. Which one should I use?"}
		}
		if why == "" {
			var servers aaServers
			if err := s.aaNode(me, "GET", "/v1/models/servers", nil, &servers); err != nil {
				return problem(err)
			}
			if !servers.EngineAvailable {
				return aaPlan{Problem: "I can't start a model server: " + aaFirst(servers.EngineMessage, "no supported engine is installed.")}
			}
			if !servers.SandboxAvailable {
				return aaPlan{Problem: "I can't start a model server: " + aaFirst(servers.SandboxMessage, "this computer cannot run the model in a sandbox.")}
			}
			a["download_id"], a["name"], a["mode"] = d.ID, aaServerName(aaDownloadName(d)), "local"
			return aaPlan{Summary: fmt.Sprintf("set up and start a sandboxed model server for %q and make it the default", aaDownloadName(d))}
		}
		r, why := aaMatch(s.aaRecommendations(me), q, func(r aaRecommendation) []string { return []string{r.Model.ID, r.Model.Name} })
		if why != "" {
			return aaPlan{Problem: fmt.Sprintf("I couldn't match %q to one model. Ask me to list available models to see your choices.", q)}
		}
		for _, d := range ds {
			if d.ModelID == r.Model.ID && (d.Status == "downloading" || d.Status == "verifying") {
				return aaPlan{Problem: aaDownloadName(d) + " is still downloading. Ask me again when the download finishes."}
			}
		}
		a["mode"], a["download_model"], a["name"] = "download", r.Model.ID, aaRecName(r)
		return aaPlan{Summary: fmt.Sprintf("open the download details for %q. Downloading it still needs your passkey", aaRecName(r))}
	}

	var servers aaServers
	if err := s.aaNode(me, "GET", "/v1/models/servers", nil, &servers); err != nil {
		return problem(err)
	}
	if len(servers.Profiles) == 0 {
		return aaPlan{Problem: "HandySwarm hasn't set up any model servers on this computer. You can ask me to set up a new model and server."}
	}
	q := argString(original, "server", "model", "name")
	p, why := aaMatch(servers.Profiles, q, func(p aaProfile) []string { return []string{p.ID, p.Name} })
	if why != "" {
		var names []string
		for _, p := range servers.Profiles {
			names = append(names, p.Name)
		}
		return aaPlan{Problem: "Which model server do you mean? " + strings.Join(names, ", ") + "."}
	}
	a["server_id"], a["name"] = p.ID, p.Name
	running := p.Status == "running" || p.Status == "starting"
	switch c.Action {
	case "start_model_server":
		if running {
			return aaPlan{Problem: fmt.Sprintf("The model server %q is already %s.", p.Name, p.Status)}
		}
		return aaPlan{Summary: fmt.Sprintf("start the model server %q", p.Name)}
	case "stop_model_server":
		if !running {
			return aaPlan{Problem: fmt.Sprintf("The model server %q is not running.", p.Name)}
		}
		return aaPlan{Summary: fmt.Sprintf("stop the model server %q", p.Name)}
	case "configure_model_server":
		if running {
			return aaPlan{Problem: fmt.Sprintf("The model server %q is running. Ask me to stop it first, then change its settings.", p.Name)}
		}
		next := map[string]any{}
		for k, v := range p.Settings {
			next[k] = v
		}
		var changes []string
		for _, f := range []struct{ key, label string }{
			{"context_size", "context size"}, {"threads", "processor threads"}, {"parallel", "number of lines"}, {"batch_size", "batch size"},
		} {
			n, exists, ok := aaNumber(original, f.key)
			if !exists {
				continue
			}
			if !ok || n < 1 {
				return aaPlan{Problem: "Give a positive whole number for " + f.label + "."}
			}
			next[f.key] = n
			changes = append(changes, fmt.Sprintf("%s to %d", f.label, n))
		}
		if device := strings.ToLower(argString(original, "device")); device != "" {
			if device != "cpu" && device != "nvidia" {
				return aaPlan{Problem: "Should the model server use the processor (cpu) or the NVIDIA graphics card (nvidia)?"}
			}
			next["device"] = device
			changes = append(changes, "device to "+device)
		}
		if len(changes) == 0 {
			return aaPlan{Problem: "What should I change? I can change the context size, processor threads, number of lines, batch size or device."}
		}
		a["settings"], a["previous_settings"] = next, p.Settings
		return aaPlan{Summary: fmt.Sprintf("change the model server %q: set %s", p.Name, strings.Join(changes, ", "))}
	}
	return aaPlan{Problem: "I don't know how to do that."}
}

func (s *Server) aaSelectEngine(me, id string) error {
	return s.aaNode(me, "POST", "/v1/models/engines/config", map[string]any{"selected": id}, nil)
}

func (s *Server) aaProfileByID(me, id string) (aaProfile, error) {
	var servers aaServers
	if err := s.aaNode(me, "GET", "/v1/models/servers", nil, &servers); err != nil {
		return aaProfile{}, err
	}
	for _, p := range servers.Profiles {
		if p.ID == id {
			return p, nil
		}
	}
	return aaProfile{}, fail(http.StatusNotFound, "Could not find that model server.")
}

func (s *Server) aaSaveModelSettings(me string, p aaProfile, settings any) error {
	return s.aaNode(me, "POST", "/v1/models/servers/save", map[string]any{
		"download_id": p.DownloadID, "name": p.Name, "engine": p.Engine, "port": p.Port, "settings": settings,
	}, nil)
}

var aaModelWait = 8 * time.Second

func (s *Server) aaApplyModel(me, action string, a map[string]any) (string, map[string]any, error) {
	str := func(k string) string { v, _ := a[k].(string); return v }
	previous, name := str("previous_engine"), str("name")
	switch action {
	case "select_model_engine", "use_found_model_server":
		var selected, message string
		if action == "select_model_engine" {
			if err := s.aaSelectEngine(me, str("engine_id")); err != nil {
				return "", nil, err
			}
			selected = str("engine_id")
			message = fmt.Sprintf("Done. The default model server is now %q.", name)
		} else {
			var f aaFound
			if err := s.aaNode(me, "POST", "/v1/models/scan/use", map[string]any{"address": str("address")}, &f); err != nil {
				return "", nil, err
			}
			selected = f.EngineID
			message = fmt.Sprintf("Done. HandySwarm is now using %s at %s.", f.Name, f.Endpoint)
		}
		if previous == "" {
			return message, nil, nil
		}
		return message, map[string]any{"restore_engine": previous, "selected_engine": selected}, nil

	case "setup_model_server":
		if str("mode") == "download" {
			return fmt.Sprintf("The download details for %q are ready below. After the download finishes, ask me to set up this model again.", name),
				map[string]any{"_download_model": str("download_model")}, nil
		}
		var servers aaServers
		if err := s.aaNode(me, "GET", "/v1/models/servers", nil, &servers); err != nil {
			return "", nil, err
		}
		if !servers.EngineAvailable {
			return "", nil, fail(http.StatusConflict, aaFirst(servers.EngineMessage, "No supported engine is installed."))
		}
		if !servers.SandboxAvailable {
			return "", nil, fail(http.StatusConflict, aaFirst(servers.SandboxMessage, "This computer cannot run the model in a sandbox."))
		}
		var p aaProfile
		for _, existing := range servers.Profiles {
			if existing.DownloadID == str("download_id") {
				p = existing
				break
			}
		}
		if p.ID == "" {
			if err := s.aaNode(me, "POST", "/v1/models/servers/save", map[string]any{
				"download_id": str("download_id"), "name": name, "engine": "llama.cpp", "port": 0, "settings": servers.Defaults,
			}, &p); err != nil {
				return "", nil, err
			}
		}
		if p.ID == "" {
			return "", nil, fail(http.StatusInternalServerError, "Could not create the model server.")
		}
		u := map[string]any{"selected_engine": p.ID}
		if previous != "" {
			u["restore_engine"] = previous
		}
		if p.Status != "running" && p.Status != "starting" {
			if err := s.aaNode(me, "POST", "/v1/models/servers/start", map[string]any{"id": p.ID}, nil); err != nil {
				return "", nil, err
			}
			u["stop_server"] = p.ID
		}
		deadline := time.Now().Add(aaModelWait)
		for {
			cur, err := s.aaProfileByID(me, p.ID)
			if err != nil {
				return "", nil, err
			}
			if cur.Status == "failed" || cur.Status == "stopped" {
				return "", nil, fail(http.StatusConflict, "The model server did not start. "+cur.Error)
			}
			if cur.Status == "running" {
				if err := s.aaSelectEngine(me, p.ID); err != nil {
					return "", nil, err
				}
				break
			}
			if !time.Now().Before(deadline) {
				// The saved server is already registered. Selecting it now lets the
				// person see its progress under Models while it finishes starting.
				if err := s.aaSelectEngine(me, p.ID); err != nil {
					return "", nil, err
				}
				return fmt.Sprintf("Done. The model server %q is starting and is now the default. Check the Models page for its progress.", p.Name), u, nil
			}
			time.Sleep(250 * time.Millisecond)
		}
		if previous == "" && u["stop_server"] == nil {
			u = nil
		}
		return fmt.Sprintf("Done. HandySwarm is now using the model server %q.", p.Name), u, nil

	case "start_model_server":
		if err := s.aaNode(me, "POST", "/v1/models/servers/start", map[string]any{"id": str("server_id")}, nil); err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("Done. The model server %q is starting.", name), map[string]any{"stop_server": str("server_id")}, nil

	case "stop_model_server":
		if err := s.aaNode(me, "POST", "/v1/models/servers/stop", map[string]any{"id": str("server_id")}, nil); err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("Done. The model server %q was stopped.", name), map[string]any{"start_server": str("server_id")}, nil

	case "configure_model_server":
		p, err := s.aaProfileByID(me, str("server_id"))
		if err != nil {
			return "", nil, err
		}
		if err := s.aaSaveModelSettings(me, p, a["settings"]); err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("Done. The settings of the model server %q were changed.", name),
			map[string]any{"server_id": p.ID, "settings": a["previous_settings"]}, nil

	case "undo_model_action":
		if id := str("stop_server"); id != "" {
			if err := s.aaNode(me, "POST", "/v1/models/servers/stop", map[string]any{"id": id}, nil); err != nil {
				return "", nil, err
			}
		}
		if id := str("restore_engine"); id != "" {
			var e aaEngines
			if err := s.aaNode(me, "GET", "/v1/models/engines/config", nil, &e); err != nil {
				return "", nil, err
			}
			if selected := str("selected_engine"); selected == "" || e.Selected == selected {
				if err := s.aaSelectEngine(me, id); err != nil {
					return "", nil, err
				}
			}
		}
		if id := str("start_server"); id != "" {
			if err := s.aaNode(me, "POST", "/v1/models/servers/start", map[string]any{"id": id}, nil); err != nil {
				return "", nil, err
			}
		}
		if id := str("server_id"); id != "" {
			p, err := s.aaProfileByID(me, id)
			if err != nil {
				return "", nil, err
			}
			if err := s.aaSaveModelSettings(me, p, a["settings"]); err != nil {
				return "", nil, err
			}
		}
		return "Undone. The previous model server settings are back.", nil, nil
	}
	return "", nil, fail(http.StatusBadRequest, "Unknown action")
}
