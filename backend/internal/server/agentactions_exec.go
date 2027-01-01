package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

// callAPI runs one existing API handler as the person me, so every validation,
// role and parental check that the screens get also applies here.
func (s *Server) callAPI(h handler, me, method, target string, pathVals map[string]string, body any) (any, error) {
	rd := strings.NewReader("")
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	}
	req := httptest.NewRequest(method, target, rd)
	req = req.WithContext(context.Background())
	for k, v := range pathVals {
		req.SetPathValue(k, v)
	}
	if s.aaLimited(me) && !chatOnlyAPIAllowed(method, req.URL.Path) {
		return nil, fail(http.StatusForbidden, "This is only for administrators. Your account can use chat.")
	}
	return h(req, me)
}

func errText(err error) string {
	if he, ok := err.(*httpError); ok {
		return he.msg
	}
	return "Something went wrong."
}

type aaWorkspace struct {
	ID    string
	Name  string
	Rooms []model.Channel
}

func (s *Server) aaWorkspaces(me string) []aaWorkspace {
	var out []aaWorkspace
	_ = s.view(func(db *store.DB) error {
		hidden := archivedWorkspaces(db)
		for _, g := range db.GuildsOf(me) {
			if hidden[g.ID] {
				continue
			}
			w := aaWorkspace{ID: g.ID, Name: g.Name}
			for _, c := range db.ChannelsOf(g.ID) {
				if c.Kind == "category" || canSee(db, c, me) == nil {
					w.Rooms = append(w.Rooms, *c)
				}
			}
			out = append(out, w)
		}
		return nil
	})
	return out
}

type aaBot struct {
	ID, Name, Answer string
}

func (s *Server) aaBots(me string) []aaBot {
	var out []aaBot
	_ = s.view(func(db *store.DB) error {
		seen := map[string]bool{}
		for _, g := range db.GuildsOf(me) {
			for _, uid := range db.MembersOf(g.ID) {
				u := db.User(uid)
				if u == nil || u.AccountType != model.Agent || seen[uid] || s.botProfiles.isDeleted(uid) || chatOnly(db, me) && !botAllowedForChatOnly(db, uid, me) {
					continue
				}
				seen[uid] = true
				m, _ := s.botProfiles.Get(uid)
				ans := m.AnswerWith
				if ans == "" && u.Agent != nil {
					ans = u.Agent.Model
				}
				out = append(out, aaBot{ID: uid, Name: u.DisplayName, Answer: ans})
			}
		}
		return nil
	})
	return out
}

func pickByName[T any](items []T, name string, get func(T) string) (T, []string, bool) {
	var zero T
	var names []string
	name = strings.TrimSpace(strings.Trim(name, "\"'#"))
	for _, it := range items {
		names = append(names, get(it))
		if strings.EqualFold(get(it), name) {
			return it, names, true
		}
	}
	if name != "" {
		var hits []T
		for _, it := range items {
			if strings.Contains(strings.ToLower(get(it)), strings.ToLower(name)) {
				hits = append(hits, it)
			}
		}
		if len(hits) == 1 {
			return hits[0], names, true
		}
	}
	return zero, names, false
}

func (s *Server) aaGuildOfChannel(channelID string) (guildID string) {
	_ = s.view(func(db *store.DB) error {
		if c := db.Channel(channelID); c != nil && c.GuildID != nil {
			guildID = *c.GuildID
		}
		return nil
	})
	return guildID
}

// aaState is a short plain summary of what this person can see, given to the planner.
func (s *Server) aaState(me, botID string) string {
	var b strings.Builder
	for _, w := range s.aaWorkspaces(me) {
		var rooms []string
		for _, r := range w.Rooms {
			if r.Kind == "text" {
				rooms = append(rooms, r.Name)
			}
		}
		fmt.Fprintf(&b, "- Workspace %q, rooms: %s\n", w.Name, strings.Join(rooms, ", "))
	}
	for _, bot := range s.aaBots(me) {
		fmt.Fprintf(&b, "- Bot %q answers with %q\n", bot.Name, bot.Answer)
	}
	if n := s.botDisplayName(botID); n != "" {
		fmt.Fprintf(&b, "- You are the bot %q.\n", n)
	}
	return b.String()
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

var aaWhere = []struct {
	keys []string
	text string
}{
	{[]string{"start hidden", "hidden", "tray"}, "Start hidden is in General Settings: open General Settings and look for \"Start hidden every time\"."},
	{[]string{"let ai", "ai change"}, "\"Let AI change settings for me\" is on the Permissions page, under Permissions & Workflow in the left sidebar."},
	{[]string{"permission", "grant"}, "Permissions are on the Permissions page, under Permissions & Workflow in the left sidebar."},
	{[]string{"workflow", "guardrail"}, "Workflow is under Permissions & Workflow in the left sidebar."},
	{[]string{"answer with", "answer"}, "\"Answer with\" is in Bot Control: open Bot Control in the left sidebar, pick the bot, and use the Answer with dropdown."},
	{[]string{"bot"}, "Bots are managed in Bot Control in the left sidebar."},
	{[]string{"intake", "rewrite"}, "Prompt intake settings are in General Settings, in the prompt intake section."},
	{[]string{"image"}, "Image generation settings are in General Settings, in the image generation section."},
	{[]string{"model server", "model", "engine"}, "Model servers are under Models & Voice in the left sidebar."},
	{[]string{"direct message", "dm"}, "Direct Messages is in the left sidebar, below Workspaces."},
	{[]string{"workspace"}, "Workspaces are listed in the left sidebar. Use \"Add workspace\" there to make a new one."},
	{[]string{"room", "channel"}, "Rooms are listed under the workspace name in the sidebar. Use the + next to the room list to add one."},
	{[]string{"tour"}, "The feature tour can be restarted from Help."},
}

func whereIs(topic string) string {
	t := strings.ToLower(topic)
	for _, w := range aaWhere {
		for _, k := range w.keys {
			if strings.Contains(t, k) {
				return w.text
			}
		}
	}
	return "I couldn't match that to a screen. The left sidebar has Workspaces, Direct Messages, Bot Control, Permissions & Workflow, Models & Voice and Computers & Overview, and General Settings holds the app-wide settings."
}

// aaRead runs a read action and returns the reply text.
func (s *Server) aaRead(me string, c agentActionCall) (string, bool) {
	switch c.Action {
	case "scan_models", "list_available_models":
		return s.aaModelRead(me, c), true
	case "where_is":
		return whereIs(argString(c.Args, "topic", "thing", "what", "name")), true
	case "list_workspaces", "list_overview":
		var b strings.Builder
		ws := s.aaWorkspaces(me)
		if len(ws) == 0 {
			b.WriteString("You have no workspaces yet.")
		} else {
			b.WriteString("Your workspaces:\n")
			for _, w := range ws {
				var rooms []string
				for _, r := range w.Rooms {
					if r.Kind == "text" {
						rooms = append(rooms, r.Name)
					}
				}
				fmt.Fprintf(&b, "- %s: %s\n", w.Name, strings.Join(rooms, ", "))
			}
		}
		if c.Action == "list_overview" {
			b.WriteString("\n" + s.aaBotsText(me) + "\n" + s.aaSettingsText(me))
		}
		return strings.TrimSpace(b.String()), true
	case "list_bots":
		return s.aaBotsText(me), true
	case "list_settings":
		return s.aaSettingsText(me), true
	case "list_web_bots":
		out, err := s.callAPI(s.listWebBots, me, "GET", "/api/webbots", nil, nil)
		if err != nil {
			return "I couldn't read the web bots: " + errText(err), true
		}
		b, _ := json.Marshal(out)
		var v struct {
			Contacts []struct {
				Name string `json:"name"`
			} `json:"contacts"`
		}
		_ = json.Unmarshal(b, &v)
		if len(v.Contacts) == 0 {
			return "There are no saved web bots.", true
		}
		var names []string
		for _, x := range v.Contacts {
			names = append(names, x.Name)
		}
		return "Saved web bots: " + strings.Join(names, ", ") + ".", true
	case "list_model_servers":
		var parts []string
		var engines aaEngines
		engineErr := s.aaNode(me, "GET", "/v1/models/engines/config", nil, &engines)
		if engineErr == nil && engines.Selected != "" {
			selected := engines.Selected
			for _, e := range engines.Engines {
				if e.ID == engines.Selected && e.Name != "" {
					selected = e.Name
				}
			}
			parts = append(parts, "Selected engine: "+selected+".")
		}
		var servers aaServers
		if err := s.aaNode(me, "GET", "/v1/models/servers", nil, &servers); err == nil {
			if len(servers.Profiles) == 0 {
				parts = append(parts, "No model servers are set up on this computer.")
			}
			for _, p := range servers.Profiles {
				parts = append(parts, strings.TrimSpace(fmt.Sprintf("Model server %s %s", aaFirst(p.Name, p.ID), p.Status)))
			}
		} else {
			parts = append(parts, "I couldn't read the model servers: "+errText(err))
		}
		return strings.Join(parts, nl), true
	case "list_permissions":
		var v struct {
			Grants []struct {
				Agent string   `json:"agent"`
				Tool  string   `json:"tool"`
				Args  []string `json:"argv_summary"`
			} `json:"grants"`
		}
		if err := s.aaNode(me, "POST", "/v1/tool/standing/list", map[string]any{}, &v); err != nil {
			return "I couldn't read the permissions: " + errText(err), true
		}
		if len(v.Grants) == 0 {
			return "You have no permissions set up yet.", true
		}
		lines := []string{"Your permissions:"}
		for _, g := range v.Grants {
			lines = append(lines, strings.TrimSpace(fmt.Sprintf("- %s for %s %s", g.Tool, g.Agent, strings.Join(g.Args, " "))))
		}
		return strings.Join(lines, nl), true
	}
	return "", false
}

func (s *Server) aaBotsText(me string) string {
	bots := s.aaBots(me)
	if len(bots) == 0 {
		return "There are no bots yet."
	}
	var b strings.Builder
	b.WriteString("Bots:" + nl)
	for _, x := range bots {
		ans := x.Answer
		if ans == "" || ans == "auto" {
			ans = "automatic"
		}
		fmt.Fprintf(&b, "- %s, answers with %s"+nl, x.Name, ans)
	}
	return strings.TrimSpace(b.String())
}

func (s *Server) aaSettingsText(me string) string {
	var parts []string
	if out, err := s.callAPI(s.getIntakeSettings, me, "GET", "/api/intake/settings", nil, nil); err == nil {
		if v, ok := out.(IntakeSettings); ok {
			parts = append(parts, "Prompt intake: "+v.Mode)
		}
	}
	if out, err := s.callAPI(s.getImageSettings, me, "GET", "/api/images/settings", nil, nil); err == nil {
		if m, ok := out.(map[string]any); ok {
			parts = append(parts, fmt.Sprintf("Image quality: %v", m["image_quality"]))
		}
	}
	if out, err := s.callAPI(s.getPrefs, me, "GET", "/api/users/@me/prefs", nil, nil); err == nil {
		if m, ok := out.(map[string]any); ok {
			if rb, ok := m["readback"].(bool); ok {
				parts = append(parts, "Read answers aloud: "+onOff(rb))
			}
		}
	}
	_ = s.view(func(db *store.DB) error {
		parts = append(parts, "Let AI change settings for me: "+onOff(agentActionsAllowed(db, me)))
		return nil
	})
	return "Settings: " + strings.Join(parts, "; ") + "."
}

var _ = http.StatusOK
