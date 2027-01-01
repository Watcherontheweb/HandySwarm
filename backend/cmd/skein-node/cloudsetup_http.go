package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

func jsonUnmarshalArgs(raw string, out *map[string]string) error {
	return json.Unmarshal([]byte(raw), out)
}

func (c *cloudSetup) result(call cloudCall, v any, err error) {
	if err != nil {
		v = map[string]any{"error": err.Error()}
		c.add("error", err.Error())
	}
	b, _ := json.Marshal(v)
	c.messages = append(c.messages, map[string]any{"role": "tool", "tool_call_id": call.ID, "content": string(b)})
}

func (c *cloudSetup) reset() {
	c.messages = nil
	c.display = nil
	c.queue = nil
	c.pending = nil
	c.pairs = map[string]string{}
	c.needsReply = false
}

func (m *modelWiring) cloudRun(r *http.Request, cfg *cloudConfig) error {
	c := m.cloud()
	rounds := 0
	for {
		for len(c.queue) > 0 {
			call := c.queue[0]
			c.queue = c.queue[1:]
			t, ok := findCloudTool(call.Function.Name)
			if !ok {
				c.result(call, nil, fmt.Errorf("Unknown setup tool: %s.", call.Function.Name))
				continue
			}
			args, err := cloudParseArgs(t, call.Function.Arguments)
			if err != nil {
				c.result(call, nil, err)
				continue
			}
			if t.mutation {
				if err := m.cloudPropose(r, call, args); err != nil {
					c.result(call, nil, err)
					continue
				}
				return nil
			}
			c.add("tool", t.name)
			v, err := m.cloudReadTool(r, t.name)
			c.result(call, v, err)
		}
		if !c.needsReply {
			return nil
		}
		if rounds >= 12 {
			c.needsReply = false
			c.add("assistant", "I have paused after several steps. Send a message to continue.")
			return nil
		}
		rounds++
		msgs := []map[string]any{{"role": "system", "content": cloudSystemPrompt}}
		msgs = append(msgs, c.messages...)
		var resp map[string]any
		err := cloudRequest(r.Context(), cfg, http.MethodPost, "/chat/completions", map[string]any{
			"model": cfg.Model, "messages": msgs, "tools": cloudToolDefs(), "stream": false,
		}, &resp)
		if err != nil {
			return err
		}
		choices := ca(resp["choices"])
		if len(choices) == 0 || co(co(choices[0])["message"]) == nil || len(co(co(choices[0])["message"])) == 0 {
			return errors.New("The cloud provider returned no answer.")
		}
		msg := co(co(choices[0])["message"])
		content, _ := msg["content"].(string)
		if a, ok := msg["content"].([]any); ok {
			parts := []string{}
			for _, p := range a {
				if s, ok := co(p)["text"].(string); ok {
					parts = append(parts, s)
				}
			}
			content = strings.Join(parts, "")
		}
		assistant := map[string]any{"role": "assistant", "content": content}
		rawCalls := ca(msg["tool_calls"])
		if len(rawCalls) > 16 {
			return errors.New("The cloud model requested too many actions at once.")
		}
		calls := []cloudCall{}
		for _, x := range rawCalls {
			rc := co(x)
			fn := co(rc["function"])
			if _, ok := fn["arguments"].(string); !ok {
				b, _ := json.Marshal(fn["arguments"])
				if fn["arguments"] == nil {
					b = []byte("{}")
				}
				fn["arguments"] = string(b)
			}
			if cs(rc["id"]) == "" {
				rc["id"] = "call_" + cloudRandom()
			}
			rc["type"] = "function"
			var call cloudCall
			b, _ := json.Marshal(rc)
			if json.Unmarshal(b, &call) != nil {
				return errors.New("The cloud model returned an invalid tool request.")
			}
			calls = append(calls, call)
		}
		if strings.TrimSpace(content) != "" {
			c.add("assistant", content)
		}
		if len(calls) > 0 {
			assistant["tool_calls"] = rawCalls
			c.queue = calls
			c.needsReply = true
		} else {
			c.needsReply = false
			if strings.TrimSpace(content) == "" {
				c.add("assistant", "The cloud model returned an empty answer.")
			}
		}
		c.messages = append(c.messages, assistant)
	}
}

func (m *modelWiring) serveCloudSetup(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, cloudSetupPrefix+"/") {
		return false
	}
	action := strings.TrimPrefix(r.URL.Path, cloudSetupPrefix+"/")
	var principal string
	var raw []byte
	if r.Method == http.MethodGet && action == "status" {
		p, ok := m.readRoute(w, r)
		if !ok {
			return true
		}
		if !m.isAdmin(p) {
			modelFlowError(w, http.StatusForbidden, "Only an owner can set up a cloud AI.")
			return true
		}
		principal = p
	} else {
		p, b, ok := m.adminRoute(w, r)
		if !ok {
			return true
		}
		principal, raw = p, b
	}
	if _, ok := guiBridgePrincipal(r); !ok {
		modelFlowError(w, http.StatusForbidden, "Use the HandySwarm app to set up a cloud AI.")
		return true
	}
	c := m.cloud()
	if !c.op.TryLock() {
		cfg, _ := m.loadCloudConfig()
		if cfg != nil && cfg.Owner != principal {
			modelFlowError(w, http.StatusForbidden, "This cloud connection belongs to another owner.")
			return true
		}
		if action == "status" {
			c.mu.Lock()
			b := append([]byte{}, c.lastView...)
			c.mu.Unlock()
			var v map[string]any
			if len(b) > 0 && json.Unmarshal(b, &v) == nil {
				v["busy"] = true
				writeBenchJSON(w, http.StatusOK, v)
				return true
			}
		}
		modelFlowError(w, http.StatusConflict, "The Setup assistant is busy. Wait for the current step to finish.")
		return true
	}
	defer c.op.Unlock()

	fail := func(status int, err error) bool {
		modelFlowError(w, status, err.Error())
		return true
	}
	cfg, loadErr := m.loadCloudConfig()
	if cfg != nil && cfg.Owner != principal {
		return fail(http.StatusForbidden, errors.New("This cloud connection belongs to another owner."))
	}
	var req struct {
		Provider string `json:"provider"`
		Endpoint string `json:"endpoint"`
		Model    string `json:"model"`
		APIKey   string `json:"api_key"`
		Message  string `json:"message"`
		ID       string `json:"id"`
		Approve  bool   `json:"approve"`
		PairCode string `json:"pair_code"`
		Choice   string `json:"choice"`
		FileName string `json:"file_name"`
		Content  string `json:"content"`
		Error    string `json:"error"`
	}
	if action != "status" && len(raw) > 0 {
		if json.Unmarshal(raw, &req) != nil {
			return fail(http.StatusBadRequest, errors.New("The request is not valid."))
		}
	}
	respond := func(err error) bool {
		writeBenchJSON(w, http.StatusOK, m.cloudView(r, err))
		return true
	}
	switch action {
	case "status":
		return respond(loadErr)
	case "models", "connect":
		if cfg != nil {
			return fail(http.StatusConflict, errors.New("A cloud AI is already connected. Remove it before connecting another."))
		}
		ep, err := cloudEndpoint(req.Provider, req.Endpoint)
		if err != nil {
			return fail(http.StatusBadRequest, err)
		}
		key := strings.TrimSpace(req.APIKey)
		if (key == "" && req.Provider != "custom") || len(key) > 4096 || strings.ContainsAny(key, "\r\n\t ") {
			return fail(http.StatusBadRequest, errors.New("Enter a valid API key."))
		}
		next := &cloudConfig{Provider: req.Provider, Endpoint: ep, Model: strings.TrimSpace(req.Model), Key: key, Owner: principal}
		if action == "models" {
			var list map[string]any
			if err := cloudRequest(r.Context(), next, http.MethodGet, "/models", nil, &list); err != nil {
				return fail(http.StatusBadGateway, err)
			}
			ids := []string{}
			for i, d := range ca(list["data"]) {
				if i >= 1000 {
					break
				}
				if id := cs(co(d)["id"]); id != "" {
					ids = append(ids, id)
				}
			}
			writeBenchJSON(w, http.StatusOK, map[string]any{"models": ids})
			return true
		}
		if next.Model == "" || len(next.Model) > 300 {
			return fail(http.StatusBadRequest, errors.New("Choose or enter a model."))
		}
		var test map[string]any
		if err := cloudRequest(r.Context(), next, http.MethodPost, "/chat/completions", map[string]any{
			"model": next.Model, "messages": []map[string]string{{"role": "user", "content": "Reply with the word OK."}}, "stream": false,
		}, &test); err != nil {
			return fail(http.StatusBadGateway, err)
		}
		choices := ca(test["choices"])
		if len(choices) == 0 || len(co(co(choices[0])["message"])) == 0 {
			return fail(http.StatusBadGateway, errors.New("The test call did not return an answer."))
		}
		if err := m.saveCloudConfig(next); err != nil {
			return fail(http.StatusInternalServerError, errors.New("The cloud connection could not be saved securely."))
		}
		c.reset()
		return respond(nil)
	}
	if cfg == nil {
		if action == "discard" {
			if err := m.saveCloudConfig(nil); err != nil {
				return fail(http.StatusInternalServerError, err)
			}
			c.reset()
			return respond(nil)
		}
		return fail(http.StatusConflict, errors.New("Connect a cloud AI first."))
	}
	switch action {
	case "message", "share":
		if c.pending != nil {
			return fail(http.StatusConflict, errors.New("Approve or decline the pending action first."))
		}
		text := strings.TrimSpace(req.Message)
		if action == "share" {
			if !req.Approve {
				return fail(http.StatusForbidden, errors.New("File contents are sent only after you approve."))
			}
			if len(req.Content) == 0 || len(req.Content) > 32<<10 {
				return fail(http.StatusBadRequest, errors.New("Choose a text file no larger than 32 KB."))
			}
			name := cloudBase(req.FileName)
			text = "I approved sending the contents of " + name + ":\n\n" + req.Content
			c.add("user", "Shared file: "+name)
		} else {
			if text == "" || len(text) > 8000 {
				return fail(http.StatusBadRequest, errors.New("Enter a message of up to 8,000 characters."))
			}
			c.add("user", text)
		}
		c.messages = append(c.messages, map[string]any{"role": "user", "content": text})
		c.needsReply = true
		return respond(m.cloudRun(r, cfg))

	case "decision":
		p := c.pending
		if p == nil || p.ID != req.ID || p.Stage != "approval" {
			return fail(http.StatusConflict, errors.New("This approval request is no longer pending."))
		}
		if !req.Approve {
			c.pending = nil
			c.add("tool", "Declined: "+p.Summary)
			c.result(p.call, map[string]any{"approved": false, "message": "The user declined this action. Nothing was changed."}, nil)
			return respond(m.cloudRun(r, cfg))
		}
		if p.Tool == "pair_computer" && strings.TrimSpace(req.PairCode) == "" {
			return fail(http.StatusBadRequest, errors.New("Enter the pairing code shown on the other computer."))
		}
		if len(req.PairCode) > 200 {
			return fail(http.StatusBadRequest, errors.New("The pairing code is too long."))
		}
		v, err := m.cloudApply(r, p, strings.TrimSpace(req.PairCode))
		if err == nil && p.Stage == "download" {
			return respond(nil)
		}
		c.pending = nil
		c.add("tool", "Approved: "+p.Summary)
		c.result(p.call, v, err)
		return respond(m.cloudRun(r, cfg))

	case "download-result":
		p := c.pending
		if p == nil || p.ID != req.ID || p.Stage != "download" {
			return fail(http.StatusConflict, errors.New("This download is no longer pending."))
		}
		c.pending = nil
		var found map[string]any
		if d, err := m.cloudNode(r, http.MethodGet, "/v1/models/downloads", nil); err == nil {
			for _, x := range ca(d["downloads"]) {
				o := co(x)
				if cs(o["file"]) == p.File && cs(o["model_id"]) == p.Args["model_id"] {
					found = cloudPick(o, "id", "name", "status")
					break
				}
			}
		}
		if found != nil {
			c.result(p.call, found, nil)
		} else {
			msg := "The download was not started."
			if req.Error != "" {
				msg += " " + cloudSafeError(req.Error)
			}
			c.result(p.call, nil, errors.New(msg))
		}
		return respond(m.cloudRun(r, cfg))

	case "finish":
		if cfg.Finished != "" {
			return fail(http.StatusConflict, errors.New("Setup has already finished."))
		}
		switch req.Choice {
		case "keep":
			hasLocalLead := false
			if m.frontmanStore != nil {
				l := m.frontmanStore.Get().Frontman
				for _, x := range m.cloudLocalModels(r.Context()) {
					if l.EngineID != cloudSetupEngine && l.Model != "" && l.Model == x.Model {
						hasLocalLead = true
					}
				}
			}
			prev := *cfg
			cfg.Member = true
			cfg.Finished = "keep"
			if err := m.saveCloudConfig(cfg); err != nil {
				return fail(http.StatusInternalServerError, errors.New("Could not save the cloud connection."))
			}
			if !hasLocalLead {
				if err := m.cloudSetLead(cloudSetupEngine, cfg.Model); err != nil {
					_ = m.saveCloudConfig(&prev)
					return fail(http.StatusInternalServerError, err)
				}
			}
		case "local":
			found := false
			var chosen cloudLocalModel
			for _, x := range m.cloudLocalModels(r.Context()) {
				if x.ID == req.ID {
					chosen = x
					found = true
				}
			}
			if !found {
				return fail(http.StatusBadRequest, errors.New("Choose a running local model."))
			}
			if err := m.cloudSetLead("", chosen.Model); err != nil {
				return fail(http.StatusInternalServerError, err)
			}
			if err := m.saveCloudConfig(nil); err != nil {
				return fail(http.StatusInternalServerError, errors.New("The local lead model was set, but the cloud connection could not be removed."))
			}
		default:
			return fail(http.StatusBadRequest, errors.New("Choose whether to keep the cloud model or hand routing to a local model."))
		}
		c.reset()
		return respond(nil)

	case "discard":
		if m.frontmanStore != nil && m.frontmanStore.Get().Frontman.EngineID == cloudSetupEngine {
			if err := m.cloudSetLead("", ""); err != nil {
				return fail(http.StatusInternalServerError, err)
			}
		}
		if err := m.saveCloudConfig(nil); err != nil {
			return fail(http.StatusInternalServerError, err)
		}
		c.reset()
		return respond(nil)
	}
	return fail(http.StatusNotFound, errors.New("Not found."))
}
