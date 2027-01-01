package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var cloudHardwareKeys = []string{"os_class", "arch", "cpu_cores", "ram_gb", "gpu_class", "gpu_count", "vram_gb", "hardware_tier"}
var cloudNameClean = regexp.MustCompile("[^A-Za-z0-9 ._()\\-]+")

func cloudSleep(r *http.Request) bool {
	select {
	case <-r.Context().Done():
		return false
	case <-time.After(500 * time.Millisecond):
		return true
	}
}

func (m *modelWiring) cloudReadTool(r *http.Request, name string) (any, error) {
	c := m.cloud()
	get := func(p string) (map[string]any, error) { return m.cloudNode(r, http.MethodGet, p, nil) }
	library := func() (any, error) {
		d, err := get("/v1/models/downloads")
		if err != nil {
			return nil, err
		}
		return cloudPickList(d["downloads"], 80, "id", "model_id", "name", "file", "size_bytes", "status", "received_bytes", "error", "notice"), nil
	}
	servers := func() (any, error) {
		d, err := get("/v1/models/servers")
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"profiles":          cloudPickList(d["profiles"], 50, "id", "download_id", "name", "engine", "status"),
			"sandbox":           d["sandbox"],
			"sandbox_available": d["sandbox_available"],
			"sandbox_message":   cloudSafeError(cs(d["sandbox_message"])),
			"engine_available":  d["engine_available"],
		}, nil
	}
	section := func(out map[string]any, key string, v any, err error) {
		if err != nil {
			out[key] = map[string]any{"error": err.Error()}
		} else {
			out[key] = v
		}
	}
	out := map[string]any{}
	switch name {
	case "detect_hardware":
		d, err := get("/v1/bench/wizard/status")
		if err != nil {
			return nil, err
		}
		return cloudPick(d["hardware"], cloudHardwareKeys...), nil

	case "scan_existing":
		f, err := get("/v1/models/find")
		if err == nil && cs(f["status"]) != "scanning" && cs(f["status"]) != "adding" && f["scanned"] != true {
			_, err = m.cloudNode(r, http.MethodPost, "/v1/models/find/scan", map[string]any{})
		}
		if err == nil {
			deadline := time.Now().Add(15 * time.Second)
			for {
				f, err = get("/v1/models/find")
				if err != nil || cs(f["status"]) != "scanning" || time.Now().After(deadline) {
					break
				}
				if !cloudSleep(r) {
					break
				}
			}
		}
		if err != nil {
			out["scan"] = map[string]any{"error": err.Error()}
		} else {
			found := []any{}
			for i, x := range ca(f["results"]) {
				if i >= 80 {
					break
				}
				p := cloudPick(x, "id", "size_bytes", "type", "in_library", "image", "kind", "image_family")
				p["file"] = cloudBase(cs(co(x)["path"]))
				found = append(found, p)
			}
			out["scan"] = map[string]any{"status": f["status"], "found": found}
		}
		e, err := get("/v1/models/servers/engines/detect")
		if err != nil {
			out["engines"] = map[string]any{"error": err.Error()}
		} else {
			engines := []any{}
			seen := map[string]bool{}
			for _, x := range cloudPickList(e["engines"], 200, "engine", "name", "version", "running") {
				key := cs(co(x)["engine"]) + "|" + cs(co(x)["name"]) + "|" + cs(co(x)["version"]) + "|" + cs(co(x)["running"])
				if !seen[key] && len(engines) < 30 {
					seen[key] = true
					engines = append(engines, x)
				}
			}
			out["engines"] = engines
			out["engine_choices"] = cloudPickList(e["choices"], 10, "id", "name", "installed", "version", "can_install", "recommended", "runnable", "note")
		}
		v, err := library()
		section(out, "library", v, err)
		v, err = servers()
		section(out, "model_servers", v, err)
		running := []any{}
		for _, x := range m.cloudLocalModels(r.Context()) {
			running = append(running, map[string]any{"model": cloudBase(x.Model), "on_this_computer": x.Machine == "this computer"})
		}
		out["running_models"] = running
		if m.frontmanStore != nil {
			l := m.frontmanStore.Get().Frontman
			out["lead_model"] = cloudBase(l.Model)
		}
		return out, nil

	case "recommend_setup":
		hw, err := get("/v1/bench/wizard/status")
		if err != nil {
			return nil, err
		}
		h := co(hw["hardware"])
		q := url.Values{}
		q.Set("limit", "10")
		n, _ := h["vram_gb"].(float64)
		if n > 0 {
			q.Set("host_vram_mb", fmt.Sprint(int(n*1024)))
		}
		n, _ = h["ram_gb"].(float64)
		if n > 0 {
			q.Set("host_ram_mb", fmt.Sprint(int(n*1024)))
		}
		first, err := get("/v1/swarm/recommendations?limit=10")
		if err == nil {
			online := false
			for _, host := range ca(first["hosts"]) {
				if co(host)["offline"] != true {
					online = true
				}
			}
			if cs(first["host_source"]) != "registered_hosts" || !online {
				first, err = get("/v1/swarm/recommendations?" + q.Encode())
			}
		}
		if err != nil {
			out["models"] = map[string]any{"error": err.Error()}
		} else {
			list := ca(first["recommendations"])
			if g := ca(co(first["recommendations_by_capability"])["general"]); len(g) > 0 {
				list = g
			}
			models := []any{}
			for i, x := range list {
				if i >= 10 {
					break
				}
				p := cloudPick(x, "fit_level", "fit_reason", "runnable")
				p["model"] = cloudPick(co(x)["model"], "model_id", "display_name", "min_vram_mb", "min_ram_mb", "quantization_note", "license", "bundled")
				models = append(models, p)
			}
			out["models"] = models
		}
		e, err := get("/v1/models/servers/engines/detect")
		section(out, "engines", cloudPickList(e["choices"], 10, "id", "name", "installed", "can_install", "recommended", "runnable", "note"), err)
		return out, nil

	case "installation_status":
		e, err := get("/v1/models/servers/engines/install")
		ep := cloudPick(e, "status", "received_bytes", "total_bytes", "reused")
		if msg := cs(e["message"]); msg != "" {
			ep["message"] = cloudSafeError(msg)
		}
		section(out, "engine_install", ep, err)
		v, err := library()
		section(out, "library", v, err)
		v, err = servers()
		section(out, "model_servers", v, err)
		return out, nil

	case "find_computers":
		d, err := get("/v1/swarm/lan/discovery")
		if err != nil {
			return nil, err
		}
		list := []any{}
		for _, x := range ca(d["discovered"]) {
			p := co(x)
			if p["dismissed"] == true {
				continue
			}
			addr := cs(p["addr"])
			c.pairs[cs(p["node_id"])] = addr
			list = append(list, map[string]any{"computer_id": p["node_id"], "name": p["display_name"], "paired": p["paired"]})
		}
		paired := []any{}
		for _, x := range ca(d["paired"]) {
			paired = append(paired, cloudPick(x, "display_name"))
		}
		return map[string]any{"discovered": list, "paired": paired}, nil
	}
	return nil, errors.New("Unknown setup tool.")
}

func cloudParseArgs(t cloudTool, raw string) (map[string]string, error) {
	args := map[string]string{}
	if strings.TrimSpace(raw) != "" && strings.TrimSpace(raw) != "null" {
		if err := jsonUnmarshalArgs(raw, &args); err != nil {
			return nil, errors.New("The tool arguments must be text values.")
		}
	}
	allowed := map[string]bool{}
	for _, a := range t.args {
		allowed[a] = true
		if t.name == "run_model" && a == cloudDeviceArg {
			if v, ok := args[a]; ok && v != "cpu" && v != "nvidia" {
				return nil, errors.New("Device must be cpu or nvidia.")
			}
			continue
		}
		if strings.TrimSpace(args[a]) == "" {
			return nil, fmt.Errorf("Missing argument: %s.", a)
		}
		if len(args[a]) > 500 {
			return nil, errors.New("A tool argument is too long.")
		}
	}
	for k := range args {
		if !allowed[k] {
			return nil, fmt.Errorf("Unknown argument: %s.", k)
		}
	}
	return args, nil
}

func (m *modelWiring) cloudPropose(r *http.Request, call cloudCall, args map[string]string) error {
	c := m.cloud()
	p := &cloudPending{ID: cloudRandom(), Tool: call.Function.Name, Args: args, Stage: "approval", call: call}
	find := func(path, field, id string) (map[string]any, error) {
		d, err := m.cloudNode(r, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		for _, x := range ca(d[field]) {
			if cs(co(x)["id"]) == id {
				return co(x), nil
			}
		}
		return nil, errors.New("That item was not found. Scan again to get current ids.")
	}
	switch p.Tool {
	case "install_engine":
		e, err := find("/v1/models/servers/engines/detect", "choices", args["engine"])
		if err != nil {
			return err
		}
		if e["installed"] == true {
			p.Summary = "Use the installed engine " + cs(e["name"])
		} else {
			if e["can_install"] != true {
				return errors.New("HandySwarm cannot install this engine automatically on this computer. " + cloudSafeError(cs(e["note"])))
			}
			p.Summary = "Download and install " + cs(e["name"]) + " from its official release"
		}
	case "add_existing_model":
		f, err := find("/v1/models/find", "results", args["found_id"])
		if err != nil {
			return err
		}
		p.Summary = "Add " + cloudBase(cs(f["path"])) + " to the Model Library"
	case "download_model":
		p.Summary = "Download model " + args["model_id"] + ", or reuse it if it is already on this computer"
	case "run_model":
		d, err := find("/v1/models/downloads", "downloads", args["download_id"])
		if err != nil {
			return err
		}
		if !supportedRunEngine(args["engine"]) {
			return errors.New("Choose a supported engine.")
		}
		p.Summary = "Start " + cs(d["name"]) + " with " + args["engine"] + " using recommended settings"
		if args[cloudDeviceArg] == "cpu" {
			p.Summary = "Start " + cs(d["name"]) + " with " + args["engine"] + " on the processor (CPU)"
		} else if args[cloudDeviceArg] == "nvidia" {
			p.Summary = "Start " + cs(d["name"]) + " with " + args["engine"] + " on the NVIDIA graphics card"
		}
	case "pair_computer":
		if addr, ok := c.pairs[args["computer_id"]]; !ok || !cloudPairAddr(addr) {
			return errors.New("Choose a discovered computer from find_computers.")
		}
		d, err := m.cloudNode(r, http.MethodGet, "/v1/swarm/lan/discovery", nil)
		if err != nil {
			return err
		}
		name := ""
		for _, x := range ca(d["discovered"]) {
			if cs(co(x)["node_id"]) == args["computer_id"] {
				name = cs(co(x)["display_name"])
				c.pairs[args["computer_id"]] = cs(co(x)["addr"])
			}
		}
		if name == "" {
			name = c.pairs[args["computer_id"]]
		}
		p.Summary = "Pair with computer " + name + " (" + c.pairs[args["computer_id"]] + ")"
	case "set_lead_model":
		cfg, err := m.loadCloudConfig()
		if err != nil || cfg == nil {
			return errors.New("No cloud connection.")
		}
		if args["model"] == "cloud" {
			p.Summary = "Set the lead model to the cloud model " + cfg.Model + ". Automatic Swarm chat messages will be sent to this cloud provider."
		} else {
			found := false
			for _, x := range m.cloudLocalModels(r.Context()) {
				if x.Model == args["model"] {
					found = true
				}
			}
			if !found {
				return errors.New("That local model is not running. Start it first.")
			}
			p.Summary = "Set the lead model to the local model " + args["model"]
		}
	default:
		return errors.New("Unknown setup tool.")
	}
	c.pending = p
	return nil
}

func cloudPairAddr(a string) bool { return strings.TrimSpace(a) != "" }

func (m *modelWiring) cloudApply(r *http.Request, p *cloudPending, pairCode string) (any, error) {
	c := m.cloud()
	a := p.Args
	switch p.Tool {
	case "install_engine":
		d, err := m.cloudNode(r, http.MethodPost, "/v1/models/servers/engines/install", map[string]any{"engine": a["engine"]})
		if err != nil {
			return nil, err
		}
		out := cloudPick(d, "status", "reused", "received_bytes", "total_bytes")
		out["message"] = cloudSafeError(cs(d["message"]))
		return out, nil
	case "add_existing_model":
		if _, err := m.cloudNode(r, http.MethodPost, "/v1/models/find/add", map[string]any{"ids": []string{a["found_id"]}}); err != nil {
			return nil, err
		}
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			d, err := m.cloudNode(r, http.MethodGet, "/v1/models/find", nil)
			if err != nil {
				return nil, err
			}
			if cs(d["status"]) != "adding" {
				break
			}
			if !cloudSleep(r) {
				break
			}
		}
		d, err := m.cloudNode(r, http.MethodGet, "/v1/models/downloads", nil)
		if err != nil {
			return nil, err
		}
		return map[string]any{"added_requested": true, "library": cloudPickList(d["downloads"], 80, "id", "name", "file", "status")}, nil
	case "download_model":
		d, err := m.cloudNode(r, http.MethodPost, "/v1/models/downloads/preview", map[string]any{"model_id": a["model_id"], "source": "", "source_model": ""})
		if err != nil {
			return nil, err
		}
		if probs := ca(d["problems"]); len(probs) > 0 {
			return nil, errors.New(cloudSafeError(cs(probs[0])))
		}
		file := cs(d["selected_file"])
		if file == "" {
			for _, f := range ca(d["files"]) {
				if cs(co(f)["problem"]) == "" {
					file = cs(co(f)["name"])
					break
				}
			}
		}
		if file == "" {
			return nil, errors.New("No downloadable file was found for this model.")
		}
		prep, err := m.cloudNode(r, http.MethodPost, "/v1/models/downloads/prepare", map[string]any{"preview_id": d["id"], "file": file})
		if err != nil {
			return nil, err
		}
		if reused := co(prep["reused"]); len(reused) > 0 {
			return map[string]any{"message": "Already on this computer", "model": cloudPick(reused, "id", "name", "status")}, nil
		}
		p.Stage = "download"
		p.File = file
		p.Download = prep
		// Do not start the download until the user completes the existing passkey approval.
		return nil, nil
	case "run_model":
		sv, err := m.cloudNode(r, http.MethodGet, "/v1/models/servers", nil)
		if err != nil {
			return nil, err
		}
		for _, x := range ca(sv["profiles"]) {
			pr := co(x)
			if cs(pr["download_id"]) == a["download_id"] && (pr["status"] == "running" || pr["status"] == "starting") {
				return cloudPick(pr, "id", "name", "status"), nil
			}
		}
		lib, err := m.cloudNode(r, http.MethodGet, "/v1/models/downloads", nil)
		if err != nil {
			return nil, err
		}
		var model map[string]any
		for _, x := range ca(lib["downloads"]) {
			if cs(co(x)["id"]) == a["download_id"] {
				model = co(x)
			}
		}
		if model == nil {
			return nil, errors.New("That model is not in the Model Library.")
		}
		settings := cloudPick(sv["defaults"], cloudSettingKeys...)
		rec, err := m.cloudNode(r, http.MethodGet, "/v1/models/servers/recommend?download_id="+url.QueryEscape(a["download_id"]), nil)
		if err == nil {
			if list := ca(rec["recommendations"]); len(list) > 0 {
				for k, v := range cloudPick(co(list[0])["settings"], cloudSettingKeys...) {
					settings[k] = v
				}
			}
		}
		if a[cloudDeviceArg] != "" {
			settings["device"] = a[cloudDeviceArg]
		}
		name := cs(model["name"])
		port := 0
		for _, x := range ca(sv["profiles"]) {
			pr := co(x)
			if cs(pr["download_id"]) == a["download_id"] {
				name = cs(pr["name"])
				if n, ok := pr["port"].(float64); ok {
					port = int(n)
				}
			}
		}
		name = strings.TrimSpace(cloudNameClean.ReplaceAllString(name, " "))
		if len([]rune(name)) > 80 {
			name = string([]rune(name)[:80])
		}
		if name == "" {
			name = "Local model"
		}
		saved, err := m.cloudNode(r, http.MethodPost, "/v1/models/servers/save", map[string]any{
			"download_id": a["download_id"], "name": name, "engine": a["engine"], "port": port, "settings": settings,
		})
		if err != nil {
			return nil, err
		}
		if _, err := m.cloudNode(r, http.MethodPost, "/v1/models/servers/start", map[string]any{"id": saved["id"]}); err != nil {
			return nil, err
		}
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			sv, err := m.cloudNode(r, http.MethodGet, "/v1/models/servers", nil)
			if err != nil {
				return nil, err
			}
			for _, x := range ca(sv["profiles"]) {
				pr := co(x)
				if cs(pr["id"]) == cs(saved["id"]) && pr["status"] != "starting" {
					if pr["status"] == "failed" {
						return nil, errors.New("The model could not start. " + cloudSafeError(cs(pr["error"])))
					}
					return cloudPick(pr, "id", "name", "status"), nil
				}
			}
			if !cloudSleep(r) {
				break
			}
		}
		return map[string]any{"id": saved["id"], "name": name, "status": "starting"}, nil
	case "pair_computer":
		d, err := m.cloudNode(r, http.MethodPost, "/v1/swarm/lan/pair", map[string]any{"addr": c.pairs[a["computer_id"]], "pair_code": pairCode})
		if err != nil {
			msg := err.Error()
			if pairCode != "" {
				msg = strings.ReplaceAll(msg, pairCode, "[redacted]")
			}
			return nil, errors.New(msg)
		}
		return map[string]any{"paired": true, "computer": co(d["peer"])["display_name"]}, nil
	case "set_lead_model":
		if a["model"] == "cloud" {
			cfg, err := m.loadCloudConfig()
			if err != nil || cfg == nil {
				return nil, errors.New("No cloud connection.")
			}
			if err := m.cloudSetLead(cloudSetupEngine, cfg.Model); err != nil {
				return nil, err
			}
			return map[string]any{"lead_model": cfg.Model, "cloud": true}, nil
		}
		for _, x := range m.cloudLocalModels(r.Context()) {
			if x.Model == a["model"] {
				if err := m.cloudSetLead("", x.Model); err != nil {
					return nil, err
				}
				return map[string]any{"lead_model": x.Model}, nil
			}
		}
		return nil, errors.New("That local model is no longer running.")
	}
	return nil, errors.New("Unknown setup tool.")
}

var cloudSettingKeys = []string{"context_size", "threads", "parallel", "batch_size", "device", "flash_attention", "cache_type"}

const cloudDeviceArg = "device"
