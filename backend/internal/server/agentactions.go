package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
	"skeinworks/shim/internal/workers"
)

// AgentNodeCall calls one node API route as the signed-in person, exactly as
// the browser bridge does (same principal mapping and permission checks).
type AgentNodeCall func(userID, method, nodePath string, body []byte) (int, []byte)

var agentNodeCall AgentNodeCall

// SetAgentNodeCall wires the node API for agent actions (model servers, permissions list).
func SetAgentNodeCall(fn AgentNodeCall) { agentNodeCall = fn }

const (
	agentActionCard = "app_action"
	agentPrefKey    = "ai_change_settings"
)

type agentActionRecord struct {
	ID          string         `json:"id"`
	Action      string         `json:"action"`
	Args        map[string]any `json:"args"`
	Summary     string         `json:"summary"`
	RequesterID string         `json:"requester_id"`
	Model       string         `json:"model"`
	BotID       string         `json:"bot_id"`
	ChannelID   string         `json:"channel_id"`
	MessageID   string         `json:"message_id"`
	Undo        *agentUndo     `json:"undo,omitempty"`
	ClientApply map[string]any `json:"client_apply,omitempty"`
	Permission  map[string]any `json:"permission,omitempty"`
}

type agentUndo struct {
	Action string         `json:"action"`
	Args   map[string]any `json:"args"`
	Label  string         `json:"label"`
}

type agentActionsRuntime struct {
	mu       sync.Mutex
	records  map[string]*agentActionRecord
	sessions map[string]string
}

func (s *Server) agentActions() *agentActionsRuntime {
	s.agentActionsOnce.Do(func() {
		s.agentActionsRT = &agentActionsRuntime{records: map[string]*agentActionRecord{}}
		s.handle("GET /api/agent-actions/settings", s.api(s.getAgentActionSettings))
		s.handle("PUT /api/agent-actions/settings", s.api(s.putAgentActionSettings))
		s.handle("POST /api/agent-actions/{id}/confirm", s.api(s.confirmAgentAction))
		s.handle("POST /api/agent-actions/{id}/cancel", s.api(s.cancelAgentAction))
		s.handle("POST /api/agent-actions/{id}/undo", s.api(s.undoAgentAction))
		s.handle("POST /api/agent-actions/{id}/client-result", s.api(s.clientResultAgentAction))
	})
	return s.agentActionsRT
}

// ---------------------------------------------------------------- toggle

func agentActionsAllowed(db *store.DB, me string) bool {
	u := db.User(me)
	if u == nil || u.AccountType != model.Human {
		return false
	}
	if v, ok := db.UserPref(me, agentPrefKey); ok {
		return v == "1"
	}
	return !isMinorUser(db, me)
}

func (s *Server) getAgentActionSettings(r *http.Request, me string) (any, error) {
	s.agentActions()
	out := map[string]any{}
	_ = s.view(func(db *store.DB) error {
		out["enabled"] = agentActionsAllowed(db, me)
		out["is_kid"] = isMinorUser(db, me)
		kids := []map[string]any{}
		if isAppAdmin(db, me) {
			for id, u := range db.AllUsers() {
				if u.AccountType == model.Human && isMinorUser(db, id) {
					kids = append(kids, map[string]any{"id": id, "name": u.DisplayName, "enabled": agentActionsAllowed(db, id)})
				}
			}
		}
		out["children"] = kids
		recent := []map[string]any{}
		gids := []string{""}
		for _, g := range db.GuildsOf(me) {
			gids = append(gids, g.ID)
		}
		all := []model.AuditEntry{}
		for _, gid := range gids {
			for _, e := range db.AuditOf(gid, -1) {
				if e.ActorID == me && strings.HasPrefix(e.Action, "agent_action.") {
					all = append(all, e)
				}
			}
		}
		sort.SliceStable(all, func(i, j int) bool { return all[i].CreatedAt > all[j].CreatedAt })
		for i, e := range all {
			if i == 20 {
				break
			}
			recent = append(recent, map[string]any{"id": e.ID, "detail": aaAuditSummary(e.Detail), "created_at": e.CreatedAt, "outcome": e.Outcome})
		}
		out["recent"] = recent
		return nil
	})
	return out, nil
}

func (s *Server) putAgentActionSettings(r *http.Request, me string) (any, error) {
	var body struct {
		Enabled *bool  `json:"enabled"`
		UserID  string `json:"user_id"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.Enabled == nil {
		return nil, fail(http.StatusBadRequest, "Choose on or off")
	}
	target := me
	if body.UserID != "" {
		target = body.UserID
	}
	err := s.update(me, func(t *tx) error {
		if target != me {
			if !isAppAdmin(t.db, me) || !isMinorUser(t.db, target) {
				return fail(http.StatusForbidden, "Only a parent or administrator can change this for a child account")
			}
		} else if isMinorUser(t.db, me) {
			return fail(http.StatusForbidden, "A parent or administrator controls this for a child account")
		}
		t.db.SetUserPref(target, agentPrefKey, map[bool]string{true: "1", false: "0"}[*body.Enabled])
		gid := ""
		if gs := t.db.GuildsOf(me); len(gs) > 0 {
			gid = gs[0].ID
		}
		t.audit(gid, "agent_actions.toggle", target, fmt.Sprintf("Let AI change settings: %v", *body.Enabled), "allowed")
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.getAgentActionSettings(r, me)
}

// ---------------------------------------------------------------- detection

var agentActionHintRe = regexp.MustCompile(`(?i)\b(workspaces?|rooms?|channels?|settings?|start hidden|hidden|tray|permissions?|grants?|intake|images?|picture quality|answer with|answers with|default model|model servers?|rename|where is|where do i|where can i|how do i (find|get to|open|change)|turn (on|off)|switch (on|off)|enable|disable|web ?bots?|(create|add|make|new|pause|resume|set up) (a |an |the )?(new )?(bot|agent))\b`)

var agentModelHintRe = regexp.MustCompile(`(?i)(\bscan|\b(set ?up|download|install|find|discover|start|stop|use|connect|configure|recommend|list|show|available|existing|new)\b.{0,40}\bmodels?\b|context size|processor threads|\bgpu\b|graphics card|default engine)`)

func looksLikeAppRequest(prompt string) bool {
	return agentActionHintRe.MatchString(prompt) || agentModelHintRe.MatchString(prompt)
}

const agentActionSystem = `You help the person use the HandySwarm app. Decide whether the person's latest message asks you to look at, change, or find something in HandySwarm itself (its workspaces, rooms, settings, bots, Answer with choices, model servers, permissions, intake, image quality), or is just ordinary conversation or work.
Reply with ONE JSON object and nothing else: {"action": "<name>", "args": {...}}

If it is ordinary conversation or a task that is not about HandySwarm's own settings, reply {"action": "none", "args": {}}.

Read actions (no change):
- list_overview: list workspaces, rooms, bots and main settings.
- list_workspaces: list workspaces and their rooms.
- list_bots: list bots and what each one answers with.
- list_settings: show intake mode, image quality, read-aloud and whether AI may change settings.
- list_model_servers: show the model servers and engines.
- list_permissions: show the permissions (standing grants).
- list_web_bots: list saved web bots.
- scan_models: scan this computer for existing models and model servers. Optional args {"address": "<address>"}.
- list_available_models: list downloaded models and recommended models to download.
- where_is: args {"topic": "<thing>"}. Explain where to find something in the app.

Change actions (the person confirms each one before it happens):
- create_workspace: args {"name": "...", "type": "blank" | "family" | "team" | "business"}. Only include type if the person said it.
- rename_workspace: args {"workspace": "<current name>", "new_name": "..."}
- create_room: args {"workspace": "<name>", "name": "..."}
- rename_room: args {"room": "<current name>", "new_name": "...", "workspace": "<name, optional>"}
- set_room_topic: args {"room": "...", "topic": "..."}
- set_start_hidden: args {"enabled": true | false}
- set_read_aloud: args {"enabled": true | false}
- set_intake_mode: args {"mode": "auto" | "always" | "off"}
- set_image_quality: args {"quality": "ask" | "fast" | "best"}
- set_answer_with: args {"bot": "<bot name, optional>", "choice": "<model or option name>", "question_type": "<optional: chat, code, writing, ...>"}
- create_bot: args {"name": "..."}
- rename_bot: args {"bot": "<current name>", "new_name": "..."}
- set_bot_instructions: args {"bot": "...", "instructions": "..."}
- pause_bot / resume_bot: args {"bot": "..."}
- set_bot_tools: args {"bot": "...", "enabled": true | false}
- use_found_model_server: args {"server": "<server name, model or address>"}. Connect to and use an existing running model server.
- setup_model_server: args {"model": "<model name>"}. Set up a new model and server. Include model only if the person named one.
- start_model_server / stop_model_server: args {"server": "<name>"}
- configure_model_server: args {"server": "<name>", "context_size": 4096, "threads": 4, "parallel": 2, "batch_size": 512, "device": "cpu" | "nvidia"}. Include only what the person asked to change.
- select_model_engine: args {"engine": "<name>"}. Change which registered model server is the default.
- create_permission: args {"tool": "write_file" | "read_file" | "run_command", "folder": "...", "command": "..."}
- revoke_permission: args {"permission": "<tool or folder>"}

Use the names exactly as the person wrote them. Do not invent names.

Important: the app carries out these actions for you after the person confirms, so choose the matching action whenever the person asks for one, even if you think you cannot do it yourself. Only reply none when the message is not asking about HandySwarm itself. Judge the person's latest message. When it refers back to the recent conversation (for example "the second one", "that one" or "yes do that"), use the recent conversation to work out what it refers to, and choose the action it agrees to or picks. Earlier refusals in the conversation do not matter.`

// agentPlannerTools is the native function-calling form of the same catalogue.
func agentPlannerTools() []map[string]any {
	names := []string{"none", "list_overview", "list_workspaces", "list_bots", "list_settings", "list_model_servers", "list_permissions", "list_web_bots", "where_is",
		"create_workspace", "rename_workspace", "create_room", "rename_room", "set_room_topic", "set_start_hidden", "set_read_aloud", "set_intake_mode",
		"set_image_quality", "set_answer_with", "create_bot", "rename_bot", "set_bot_instructions", "pause_bot", "resume_bot", "set_bot_tools",
		"create_permission", "revoke_permission", "scan_models", "list_available_models",
		"use_found_model_server", "setup_model_server", "start_model_server", "stop_model_server", "configure_model_server", "select_model_engine"}
	return []map[string]any{{"type": "function", "function": map[string]any{
		"name":        "handyswarm_action",
		"description": "Choose the HandySwarm action the person asked for, or none for ordinary conversation.",
		"parameters": map[string]any{"type": "object", "properties": map[string]any{
			"action": map[string]any{"type": "string", "enum": names},
			"args":   map[string]any{"type": "object"},
		}, "required": []string{"action"}},
	}}}
}

// askAgentPlanner asks the bot's own model which action the person wants.
func (s *Server) askAgentPlanner(ctx context.Context, req workers.JobRequest, prompt, state string) (agentActionCall, string, bool) {
	llm := s.localLLM()
	var ep workers.EngineEndpoint
	modelID := req.PinnedModel
	if a := req.Answer; a != nil {
		if a.Call == nil {
			ep = a.Endpoint
			if ep.Endpoint == "" {
				return agentActionCall{}, "", false
			}
		} else if a.Label == "unavailable" || a.NoAppActions {
			return agentActionCall{}, "", false
		}
		modelID = a.Model
		if modelID == "" {
			modelID = a.Label
		}
	} else {
		if llm == nil {
			return agentActionCall{}, "", false
		}
		ep = llm.EndpointForModel(req.PinnedModel)
		if ep.Endpoint == "" {
			ep = llm.Endpoint()
		}
		if ep.Endpoint == "" {
			return agentActionCall{}, "", false
		}
		if modelID == "" || modelID == "auto" {
			modelID = ep.ID
		}
	}
	prefix := ep.Prefix
	if prefix == "" {
		prefix = "/v1"
	}
	url := strings.TrimRight(ep.Endpoint, "/") + prefix + "/chat/completions"
	sys := agentActionSystem + "\n\nCurrent HandySwarm state for this person:\n" + state
	msgs := []map[string]string{{"role": "system", "content": sys}}
	if h := agentHistoryText(req.History); h != "" {
		prompt = "Recent conversation (oldest first), only to understand references such as the second one or yes do that:\n" + h + "\nLatest message from the person:\n" + prompt
	}
	msgs = append(msgs, map[string]string{"role": "user", "content": prompt})

	reportedModel := ""
	call := func(native bool) (agentActionCall, bool, bool) {
		body := map[string]any{
			"model": modelID, "messages": msgs, "temperature": 0.1, "max_tokens": 1500, "stream": false,
			"chat_template_kwargs": map[string]any{"enable_thinking": false},
		}
		if native {
			body["tools"] = agentPlannerTools()
		}
		b, _ := json.Marshal(body)
		cctx, cancel := context.WithTimeout(ctx, 120*time.Second)
		defer cancel()
		hr, err := http.NewRequestWithContext(cctx, http.MethodPost, url, bytes.NewReader(b))
		if err != nil {
			return agentActionCall{}, false, false
		}
		hr.Header.Set("Content-Type", "application/json")
		if ep.APIKey != "" {
			hr.Header.Set("Authorization", "Bearer "+ep.APIKey)
		}
		var resp *http.Response
		if req.Answer != nil && req.Answer.Call != nil {
			resp, err = req.Answer.Call(cctx, b)
		} else {
			resp, err = http.DefaultClient.Do(hr)
		}
		if err == nil && resp == nil {
			return agentActionCall{}, false, false
		}
		if err != nil {
			return agentActionCall{}, false, false
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode != http.StatusOK {
			return agentActionCall{}, false, false
		}
		var out struct {
			Model   string `json:"model"`
			Choices []struct {
				Message struct {
					Content          string `json:"content"`
					ReasoningContent string `json:"reasoning_content"`
					ToolCalls        []struct {
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"message"`
			} `json:"choices"`
		}
		if json.Unmarshal(raw, &out) != nil || len(out.Choices) == 0 {
			return agentActionCall{}, false, true
		}
		m := out.Choices[0].Message
		var nativeCalls []nativeToolCall
		for _, tc := range m.ToolCalls {
			nativeCalls = append(nativeCalls, nativeToolCall{Name: tc.Function.Name, Arguments: tc.Function.Arguments})
		}
		text := m.Content
		if strings.TrimSpace(stripThinking(text)) == "" && len(nativeCalls) == 0 {
			text = m.ReasoningContent
		}
		c, ok := parseAgentAction(nativeCalls, text)
		if ok && c.Action == "handyswarm_action" {
			if a, _ := c.Args["action"].(string); a != "" {
				c.Action = strings.ToLower(a)
			}
		}
		if ok && out.Model != "" && (modelID == ep.ID || modelID == "auto") {
			reportedModel = out.Model
		}
		return c, ok, true
	}
	c, ok, reached := call(true)
	if !ok {
		// Native function calling unavailable or the reply was not readable: ask for plain JSON text.
		c2, ok2, reached2 := call(false)
		if ok2 || reached2 {
			c, ok = c2, ok2
		}
		reached = reached || reached2
	}
	_ = reached
	if reportedModel != "" {
		return c, reportedModel, ok
	}
	return c, modelID, ok
}
