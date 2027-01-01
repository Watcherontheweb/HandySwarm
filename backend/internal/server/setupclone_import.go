package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"skeinworks/shim/internal/botpreset"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/setupclone"
	"skeinworks/shim/internal/workers"
)

func clipRunes(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

func botNameFrom(title string) string {
	for _, p := range []string{"Character: ", "Assistant: ", "Persona: ", "Preset: ", "Model preset: ", "Workspace: ", "System prompt: ", "Continue rule: ", "Cline rule: ", "OpenCode instructions: "} {
		title = strings.TrimPrefix(title, p)
	}
	title = strings.TrimSpace(title)
	if title == "" {
		title = "Imported bot"
	}
	return clipRunes(title, 40)
}

func (s *Server) nodeCall(me, method, path string, body any) (int, []byte) {
	if agentNodeCall == nil {
		return 0, nil
	}
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	return agentNodeCall(me, method, path, raw)
}

func (s *Server) postSetupCloneImport(r *http.Request, me string) (any, error) {
	if err := s.setupCloneAdult(me); err != nil {
		return nil, err
	}
	var body struct {
		ScanID string   `json:"scan_id"`
		IDs    []string `json:"ids"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	sc := s.setupCloneScanFor(me, body.ScanID)
	if sc == nil {
		return nil, fail(http.StatusNotFound, "That scan has expired. Scan again.")
	}
	want := map[string]bool{}
	for _, id := range body.IDs {
		want[id] = true
	}
	rec := setupCloneImportRecord{ID: "import-" + randID(), Owner: me, CreatedAt: time.Now()}
	var notes []string
	var personas []*setupclone.Item
	var presets []*setupclone.Item
	botFor := map[*setupclone.Item]string{}

	for _, it := range sc.res.Items() {
		if !want[it.ID] {
			continue
		}
		switch it.Kind {
		case setupclone.KindServer:
			if it.Endpoint == "" {
				notes = append(notes, it.Title+": nothing to connect.")
				continue
			}
			id, name, err := s.setupCloneAddEngine(me, it)
			if err != nil {
				notes = append(notes, it.Title+": "+err.Error())
				continue
			}
			if id != "" {
				rec.EngineIDs = append(rec.EngineIDs, id)
				rec.EngineNames = append(rec.EngineNames, name)
			} else {
				notes = append(notes, name)
			}
		case setupclone.KindModel:
			notes = append(notes, fmt.Sprintf("%s: %d model file(s) noted. They stay where they are.", it.Title, len(it.Models)))
		case setupclone.KindPersona, setupclone.KindPrompt:
			personas = append(personas, it)
		case setupclone.KindPreset:
			presets = append(presets, it)
		case setupclone.KindAgent:
			s.setupCloneImportAgent(me, it, &rec, &notes)
		case setupclone.KindCoding:
			if it.Model == "" {
				continue
			}
			if rec.RoutingBefore != nil {
				notes = append(notes, it.Title+": not used, because coding questions were already set from another app in this import.")
				continue
			}
			prev := workers.RoutingPrefsNow()
			if rec.RoutingBefore == nil {
				rec.RoutingBefore = &map[string]string{"mode": prev.Mode, "quickChatModel": prev.QuickChatModel, "codingModel": prev.CodingModel, "writingModel": prev.WritingModel}
			}
			next := prev
			next.CodingModel = it.Model
			s.saveRoutingPrefs(next)
			rec.Summary = append(rec.Summary, "Coding questions now use "+it.Model+" (from "+it.App+").")
		case setupclone.KindMCP:
			if it.MCP == nil {
				continue
			}
			tools := s.readSetupCloneTools()
			dup := false
			for _, t := range tools {
				if t.Name == it.MCP.Name {
					dup = true
				}
			}
			if dup {
				notes = append(notes, "Tool "+it.MCP.Name+" was already in the tools list.")
				continue
			}
			m := *it.MCP
			m.Enabled = false
			m.Env = nil // env values can hold keys; not copied
			tools = append(tools, setupCloneTool{MCPServer: m, ImportID: rec.ID})
			_ = s.writeSetupCloneTools(tools)
			rec.MCPNames = append(rec.MCPNames, m.Name)
		case setupclone.KindHistory:
			if err := s.setupCloneImportHistory(me, it, &rec); err != nil {
				notes = append(notes, it.Title+": could not copy chats.")
			}
		case setupclone.KindKey:
			if it.Secret() == "" {
				continue
			}
			keys := s.setupCloneOpen()
			keys[it.KeyName()] = it.Secret()
			if err := s.setupCloneSeal(keys); err != nil {
				notes = append(notes, it.Title+": could not save the key.")
				continue
			}
			rec.KeyNames = append(rec.KeyNames, it.KeyName())
		}
	}

	for _, it := range personas {
		id, err := s.setupCloneCreateBot(me, botNameFrom(it.Title), it.Text, it.Soul, it.Temperature, "")
		if err != nil {
			notes = append(notes, it.Title+": could not create the bot.")
			continue
		}
		botFor[it] = id
		_ = s.setupCloneSetBotSampling(id, it.Sampling)
		rec.BotIDs = append(rec.BotIDs, id)
		rec.BotNames = append(rec.BotNames, botNameFrom(it.Title))
	}
	for _, it := range presets {
		if it.Temperature == nil && it.Sampling == nil {
			continue
		}
		applied := false
		for p, id := range botFor {
			if p.App == it.App && (p.Temperature == nil || strings.Contains(p.Title, it.Model)) {
				_ = s.setupCloneSetBotTemp(id, it.Temperature)
				_ = s.setupCloneSetBotSampling(id, it.Sampling)
				applied = true
			}
		}
		if !applied {
			id, err := s.setupCloneCreateBot(me, botNameFrom(it.Model+" ("+it.App+")"), "", "", it.Temperature, "")
			if err == nil {
				_ = s.setupCloneSetBotSampling(id, it.Sampling)
				rec.BotIDs = append(rec.BotIDs, id)
				rec.BotNames = append(rec.BotNames, botNameFrom(it.Model+" ("+it.App+")"))
			}
		}
	}

	if len(rec.EngineNames) > 0 {
		rec.Summary = append(rec.Summary, "Model servers added: "+strings.Join(rec.EngineNames, ", ")+".")
	}
	if len(rec.BotNames) > 0 {
		rec.Summary = append(rec.Summary, "Bots created in Bot Control: "+strings.Join(rec.BotNames, ", ")+".")
	}
	if len(rec.AgentNames) > 0 {
		rec.Summary = append(rec.Summary, "Agents added through Bring your own agent: "+strings.Join(rec.AgentNames, ", ")+".")
	}
	if len(rec.MCPNames) > 0 {
		rec.Summary = append(rec.Summary, "Tools added (turned off until you turn them on): "+strings.Join(rec.MCPNames, ", ")+".")
	}
	if rec.WorkspaceID != "" {
		rec.Summary = append(rec.Summary, "Chats copied into the private workspace Imported.")
	}
	if len(rec.KeyNames) > 0 {
		rec.Summary = append(rec.Summary, "API keys saved in the encrypted key store: "+strings.Join(rec.KeyNames, ", ")+".")
	}
	rec.Summary = append(rec.Summary, notes...)
	if len(rec.Summary) == 0 {
		rec.Summary = append(rec.Summary, "Nothing was selected, so nothing changed.")
	}
	recs := append(s.readSetupCloneImports(), rec)
	_ = s.writeSetupCloneImports(recs)
	return map[string]any{"import": rec, "summary": rec.Summary}, nil
}

func (s *Server) saveRoutingPrefs(p workers.RoutingPrefs) {
	workers.SetRoutingPrefs(p)
	if routingPrefsPath != "" {
		_ = os.MkdirAll(filepath.Dir(routingPrefsPath), 0o700)
		if b, err := json.Marshal(p); err == nil {
			_ = os.WriteFile(routingPrefsPath, b, 0o600)
		}
	}
}

// setupCloneAddEngine adds a found server to the engine catalog through the
// node's own custom-engine route. Returns "" id when it was already there.
func (s *Server) setupCloneAddEngine(me string, it *setupclone.Item) (string, string, error) {
	if agentNodeCall == nil {
		return "", "", fmt.Errorf("model servers aren't available here")
	}
	code, raw := s.nodeCall(me, "GET", "/v1/models/engines", nil)
	if code == 200 {
		var list struct {
			Engines []struct {
				ID       string `json:"id"`
				Endpoint string `json:"endpoint"`
				Default  string `json:"default_endpoint"`
			} `json:"engines"`
		}
		_ = json.Unmarshal(raw, &list)
		for _, e := range list.Engines {
			ep := e.Endpoint
			if ep == "" {
				ep = e.Default
			}
			if strings.TrimRight(ep, "/") == strings.TrimRight(it.Endpoint, "/") && it.EngineID != "" && e.ID == it.EngineID {
				return "", it.Title + " is already in your model servers.", nil
			}
		}
	}
	name := it.Title
	id := "imported-" + setupCloneSlug(it.App) + "-" + portOf(it.Endpoint)
	body := map[string]any{"id": id, "name": name, "endpoint": it.Endpoint, "api_path_prefix": "/v1", "notes": "Imported from " + it.App + " by Bring your AI setup."}
	code, raw = s.nodeCall(me, "POST", "/v1/models/engines/custom", body)
	if code != 200 {
		return "", "", fmt.Errorf("could not add this model server")
	}
	return id, name, nil
}

func portOf(ep string) string {
	i := strings.LastIndex(ep, ":")
	if i < 0 {
		return "0"
	}
	p := ep[i+1:]
	for _, c := range p {
		if c < '0' || c > '9' {
			return "0"
		}
	}
	return p
}

func setupCloneSlug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		out = "server"
	}
	if len(out) > 24 {
		out = out[:24]
	}
	return out
}

func (s *Server) setupCloneCreateBot(me, name, directives, soul string, temp *float64, software string) (string, error) {
	body := map[string]any{"display_name": name}
	if software != "" {
		body["agent_software"] = software
	}
	out, err := s.callAPI(s.createAgent, me, "POST", "/api/agents", nil, body)
	if err != nil {
		return "", err
	}
	u, _ := out.(*model.User)
	if u == nil {
		return "", fmt.Errorf("no bot")
	}
	meta, _ := s.botProfiles.Get(u.ID)
	meta.Directives = clipRunes(directives, 4000)
	meta.SoulFile = clipRunes(soul, 8000)
	if software != "" {
		meta.AgentSoftware = software
	}
	if temp != nil {
		t := *temp
		meta.Temperature = &t
	}
	if err := s.botProfiles.Set(u.ID, meta); err != nil {
		return u.ID, err
	}
	return u.ID, nil
}

func (s *Server) setupCloneSetBotTemp(id string, temp *float64) error {
	meta, _ := s.botProfiles.Get(id)
	if temp != nil {
		t := *temp
		meta.Temperature = &t
	}
	return s.botProfiles.Set(id, meta)
}

func (s *Server) setupCloneSetBotSampling(id string, sampling *botpreset.Sampling) error {
	if sampling == nil {
		return nil
	}
	meta, _ := s.botProfiles.Get(id)
	meta.Sampling = botpreset.Merge(meta.Sampling, sampling)
	return s.botProfiles.Set(id, meta)
}

func (s *Server) setupCloneImportAgent(me string, it *setupclone.Item, rec *setupCloneImportRecord, notes *[]string) {
	name := clipRunes(it.Title, 80)
	cmd := it.Command
	if cmd == "" {
		cmd = it.AgentKind
	}
	cfg := map[string]any{"id": "imported-" + setupCloneSlug(it.AgentKind+"-"+name), "name": name, "mode": "cli", "command": cmd, "notes": clipRunes("Imported from "+it.App+" by Bring your AI setup.", 500), "instructions": clipRunes(strings.TrimSpace(it.Soul+"\n\n"+it.Text), 2000)}
	code, raw := s.nodeCall(me, "POST", "/v1/dock/custom-agents", cfg)
	if code == 200 || code == 201 {
		var out struct {
			Agent struct {
				ID string `json:"id"`
			} `json:"agent"`
		}
		_ = json.Unmarshal(raw, &out)
		if out.Agent.ID != "" {
			rec.AgentIDs = append(rec.AgentIDs, out.Agent.ID)
			rec.AgentNames = append(rec.AgentNames, name)
		}
	} else {
		*notes = append(*notes, name+": could not add it through Bring your own agent.")
	}
	id, err := s.setupCloneCreateBot(me, clipRunes(name, 40), it.Text, it.Soul, nil, it.AgentKind)
	if err == nil {
		rec.BotIDs = append(rec.BotIDs, id)
		rec.BotNames = append(rec.BotNames, clipRunes(name, 40))
	}
}

func (s *Server) setupCloneImportHistory(me string, it *setupclone.Item, rec *setupCloneImportRecord) error {
	return s.update(me, func(t *tx) error {
		gid := rec.WorkspaceID
		if gid == "" {
			for _, g := range t.db.GuildsOf(me) {
				if g.Name == "Imported" && g.OwnerID == me {
					gid = g.ID
				}
			}
		}
		if gid == "" {
			tpl := "blank"
			if t.db.Seed.WorkspaceTemplate(tpl) == nil {
				tpl = "family"
			}
			g := &model.Guild{ID: t.db.ID("g"), Name: "Imported", IconColor: "#8e44ad", OwnerID: me, Template: &tpl}
			t.db.AddGuild(g)
			t.db.AddMember(&model.Member{GuildID: g.ID, UserID: me, Roles: []string{}, JoinedAt: t.db.NowISO()})
			if wt := t.db.Seed.WorkspaceTemplate(tpl); wt != nil {
				t.db.ApplyTemplate(g.ID, wt)
			}
			t.db.AppendLayout(model.LayoutItem{Kind: "guild", ID: g.ID})
			gid = g.ID
			rec.WorkspaceID = gid
		} else if rec.WorkspaceID == "" {
			// Reuse the existing Imported workspace, but remember that this import did not create it,
			// so undo leaves it (and any earlier imported chats) in place.
			rec.WorkspaceID = gid
			rec.WorkspaceReused = true
		}
		pos := len(t.db.ChannelsOf(gid))
		for _, ch := range it.Chats {
			name := roomNameFor(it.App + " " + ch.Title)
			c := &model.Channel{ID: t.db.ID("c"), GuildID: &gid, Name: name, Kind: "text", Position: pos, Topic: "Imported from " + it.App}
			pos++
			t.db.AddChannel(c)
			for _, m := range ch.Messages {
				text := m.Text
				if m.Role == "system" {
					text = "System prompt: " + text
				} else if m.Role == "assistant" {
					text = "[" + it.App + "] " + text
				}
				t.db.AddMessage(&model.Message{ID: t.db.ID("m"), ChannelID: c.ID, AuthorID: me, Content: clipRunes(text, 8000), CreatedAt: t.db.NowISO()})
			}
		}
		return nil
	})
}

func roomNameFor(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
		case r == ' ' || r == '-' || r == '_' || r == ':' || r == '.':
			if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
				b.WriteByte('-')
			}
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		out = "imported-chat"
	}
	if len(out) > 60 {
		out = strings.Trim(out[:60], "-")
	}
	return out
}

// ---------- undo ----------

func (s *Server) postSetupCloneUndo(r *http.Request, me string) (any, error) {
	if err := s.setupCloneAdult(me); err != nil {
		return nil, err
	}
	var body struct {
		ImportID string `json:"import_id"`
	}
	if r.ContentLength != 0 {
		_ = decode(r, &body)
	}
	recs := s.readSetupCloneImports()
	idx := -1
	for i := len(recs) - 1; i >= 0; i-- {
		if recs[i].Owner == me && !recs[i].Undone && (body.ImportID == "" || recs[i].ID == body.ImportID) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, fail(http.StatusNotFound, "There is no import to undo.")
	}
	rec := &recs[idx]
	var done []string
	for _, id := range rec.BotIDs {
		if err := s.aaArchiveBot(me, id, true); err == nil {
			done = append(done, "bot")
		}
	}
	if len(rec.BotIDs) > 0 {
		done = append(done, fmt.Sprintf("%d imported bot(s) archived", len(rec.BotIDs)))
	}
	if rec.WorkspaceID != "" && !rec.WorkspaceReused {
		if err := s.aaArchiveWorkspace(me, rec.WorkspaceID, true); err == nil {
			done = append(done, "the Imported workspace was removed")
		}
	}
	for _, id := range rec.EngineIDs {
		s.nodeCall(me, "POST", "/v1/models/engines/custom/remove", map[string]any{"id": id})
	}
	if len(rec.EngineIDs) > 0 {
		done = append(done, "imported model servers removed")
	}
	for _, id := range rec.AgentIDs {
		s.nodeCall(me, "DELETE", "/v1/dock/custom-agents/"+id, nil)
	}
	if len(rec.AgentIDs) > 0 {
		done = append(done, "imported agents removed")
	}
	if len(rec.MCPNames) > 0 {
		var keep []setupCloneTool
		for _, t := range s.readSetupCloneTools() {
			if t.ImportID != rec.ID {
				keep = append(keep, t)
			}
		}
		_ = s.writeSetupCloneTools(keep)
		done = append(done, "imported tools removed")
	}
	if len(rec.KeyNames) > 0 {
		keys := s.setupCloneOpen()
		for _, k := range rec.KeyNames {
			delete(keys, k)
		}
		_ = s.setupCloneSeal(keys)
		done = append(done, "imported API keys removed")
	}
	if rec.RoutingBefore != nil {
		b := *rec.RoutingBefore
		s.saveRoutingPrefs(workers.RoutingPrefs{Mode: b["mode"], QuickChatModel: b["quickChatModel"], CodingModel: b["codingModel"], WritingModel: b["writingModel"]})
		done = append(done, "Task Routing put back")
	}
	rec.Undone = true
	_ = s.writeSetupCloneImports(recs)
	msg := "Import undone."
	if len(done) > 0 {
		msg += " " + strings.Join(done, "; ") + "."
	}
	msg += " The original apps and their files were not touched."
	return map[string]any{"ok": true, "message": msg}, nil
}
