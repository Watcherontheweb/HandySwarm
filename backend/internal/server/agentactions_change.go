package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

type aaPlan struct {
	Summary     string
	Problem     string // plain-English reason the change cannot be proposed
	Undo        *agentUndo
	ClientApply map[string]any
	Permission  map[string]any
}

func isChangeAction(a string) bool {
	switch a {
	case "create_workspace", "rename_workspace", "create_room", "rename_room", "set_room_topic", "set_start_hidden", "set_read_aloud",
		"set_intake_mode", "set_image_quality", "set_answer_with", "create_bot", "rename_bot", "set_bot_instructions", "pause_bot",
		"resume_bot", "set_bot_tools", "create_permission", "revoke_permission",
		"use_found_model_server", "setup_model_server", "start_model_server", "stop_model_server", "configure_model_server", "select_model_engine":
		return true
	}
	return false
}

func (s *Server) aaFindWorkspace(me, name, channelID string) (aaWorkspace, string) {
	ws := s.aaWorkspaces(me)
	if strings.TrimSpace(name) == "" {
		gid := s.aaGuildOfChannel(channelID)
		for _, w := range ws {
			if w.ID == gid {
				return w, ""
			}
		}
		if len(ws) == 1 {
			return ws[0], ""
		}
		return aaWorkspace{}, "Which workspace do you mean?"
	}
	w, names, ok := pickByName(ws, name, func(w aaWorkspace) string { return w.Name })
	if !ok {
		return aaWorkspace{}, fmt.Sprintf("I couldn't find a workspace called %q. Your workspaces: %s.", name, strings.Join(names, ", "))
	}
	return w, ""
}

type aaRoom struct {
	model.Channel
	Workspace aaWorkspace
}

func (s *Server) aaFindRoom(me, room, workspace, channelID string) (aaRoom, string) {
	var rooms []aaRoom
	for _, w := range s.aaWorkspaces(me) {
		if workspace != "" && !strings.EqualFold(w.Name, strings.TrimSpace(workspace)) {
			continue
		}
		for _, c := range w.Rooms {
			if c.Kind == "text" {
				rooms = append(rooms, aaRoom{c, w})
			}
		}
	}
	rm, names, ok := pickByName(rooms, room, func(r aaRoom) string { return r.Name })
	if !ok {
		return aaRoom{}, fmt.Sprintf("I couldn't find a room called %q. Rooms: %s.", room, strings.Join(names, ", "))
	}
	return rm, ""
}

func (s *Server) aaFindBot(me, name, botID string) (aaBot, string) {
	bots := s.aaBots(me)
	if strings.TrimSpace(name) == "" {
		for _, b := range bots {
			if b.ID == botID {
				return b, ""
			}
		}
		if len(bots) == 1 {
			return bots[0], ""
		}
		return aaBot{}, "Which bot do you mean?"
	}
	b, names, ok := pickByName(bots, name, func(b aaBot) string { return b.Name })
	if !ok {
		return aaBot{}, fmt.Sprintf("I couldn't find a bot called %q. Bots: %s.", name, strings.Join(names, ", "))
	}
	return b, ""
}

// aaPlanChange resolves names to ids and writes the confirm sentence. It changes nothing.
func (s *Server) aaPlanChange(me, botID, channelID string, c *agentActionCall) aaPlan {
	a := c.Args
	if a == nil {
		a = map[string]any{}
		c.Args = a
	}
	if isModelChange(c.Action) {
		return s.aaPlanModel(me, c)
	}
	switch c.Action {
	case "create_workspace":
		name := argString(a, "name", "workspace", "workspace_name")
		if name == "" {
			return aaPlan{Problem: "What should the new workspace be called?"}
		}
		a["name"] = name
		typ := strings.ToLower(argString(a, "type", "kind", "workspace_type"))
		if typ != "" {
			a["type"] = typ
			return aaPlan{Summary: fmt.Sprintf("create a workspace called %q, type %s", name, strings.ToUpper(typ[:1])+typ[1:])}
		}
		return aaPlan{Summary: fmt.Sprintf("create a workspace called %q", name)}
	case "rename_workspace":
		w, why := s.aaFindWorkspace(me, argString(a, "workspace", "name", "current_name"), channelID)
		if why != "" {
			return aaPlan{Problem: why}
		}
		nn := argString(a, "new_name", "to", "new")
		if nn == "" {
			return aaPlan{Problem: "What should the workspace be renamed to?"}
		}
		a["gid"], a["old_name"], a["new_name"] = w.ID, w.Name, nn
		return aaPlan{Summary: fmt.Sprintf("rename the workspace %q to %q", w.Name, nn),
			Undo: &agentUndo{Action: "rename_workspace", Args: map[string]any{"gid": w.ID, "new_name": w.Name}, Label: "rename it back to " + w.Name}}
	case "create_room":
		w, why := s.aaFindWorkspace(me, argString(a, "workspace"), channelID)
		if why != "" {
			return aaPlan{Problem: why}
		}
		name := argString(a, "name", "room", "room_name")
		if name == "" {
			return aaPlan{Problem: "What should the new room be called?"}
		}
		a["gid"], a["name"] = w.ID, name
		return aaPlan{Summary: fmt.Sprintf("create a room called %q in the workspace %q", name, w.Name)}
	case "rename_room", "set_room_topic":
		rm, why := s.aaFindRoom(me, argString(a, "room", "name", "channel"), argString(a, "workspace"), channelID)
		if why != "" {
			return aaPlan{Problem: why}
		}
		a["cid"] = rm.ID
		if c.Action == "rename_room" {
			nn := argString(a, "new_name", "to", "new")
			if nn == "" {
				return aaPlan{Problem: "What should the room be renamed to?"}
			}
			a["new_name"] = nn
			return aaPlan{Summary: fmt.Sprintf("rename the room %q to %q in %q", rm.Name, nn, rm.Workspace.Name),
				Undo: &agentUndo{Action: "rename_room", Args: map[string]any{"cid": rm.ID, "new_name": rm.Name}, Label: "rename it back to " + rm.Name}}
		}
		topic := argString(a, "topic")
		a["topic"], a["old_topic"] = topic, rm.Topic
		return aaPlan{Summary: fmt.Sprintf("set the topic of the room %q to %q", rm.Name, topic),
			Undo: &agentUndo{Action: "set_room_topic", Args: map[string]any{"cid": rm.ID, "topic": rm.Topic}, Label: "restore the old topic"}}
	case "set_start_hidden":
		on, ok := argBool(a, "enabled", "on", "value")
		if !ok {
			return aaPlan{Problem: "Should Start hidden be turned on or off?"}
		}
		a["enabled"] = on
		return aaPlan{Summary: "turn " + onOff(on) + " \"Start hidden every time\"", ClientApply: map[string]any{"kind": "start_hidden", "enabled": on}}
	case "set_read_aloud":
		on, ok := argBool(a, "enabled", "on", "value")
		if !ok {
			return aaPlan{Problem: "Should reading answers aloud be turned on or off?"}
		}
		a["enabled"] = on
		prev := false
		if out, err := s.callAPI(s.getPrefs, me, "GET", "/api/users/@me/prefs", nil, nil); err == nil {
			if m, ok := out.(map[string]any); ok {
				prev, _ = m["readback"].(bool)
			}
		}
		return aaPlan{Summary: "turn " + onOff(on) + " reading answers aloud",
			Undo: &agentUndo{Action: "set_read_aloud", Args: map[string]any{"enabled": prev}, Label: "turn it " + onOff(prev) + " again"}}
	case "set_intake_mode":
		mode := strings.ToLower(argString(a, "mode", "value"))
		switch mode {
		case "auto", "automatic":
			mode = "auto"
		case "always", "on":
			mode = "always"
		case "off", "never", "disabled":
			mode = "off"
		default:
			return aaPlan{Problem: "Should prompt intake be auto, always or off?"}
		}
		a["mode"] = mode
		prev := "auto"
		if out, err := s.callAPI(s.getIntakeSettings, me, "GET", "/api/intake/settings", nil, nil); err == nil {
			if v, ok := out.(IntakeSettings); ok {
				prev = v.Mode
			}
		}
		return aaPlan{Summary: "set prompt intake to " + mode,
			Undo: &agentUndo{Action: "set_intake_mode", Args: map[string]any{"mode": prev}, Label: "set it back to " + prev}}
	case "set_image_quality":
		q := strings.ToLower(argString(a, "quality", "mode", "value"))
		switch {
		case strings.Contains(q, "ask") || strings.Contains(q, "each"):
			q = "ask"
		case strings.Contains(q, "fast") || strings.Contains(q, "quick"):
			q = "fast"
		case strings.Contains(q, "best") || strings.Contains(q, "quality") || strings.Contains(q, "high"):
			q = "best"
		default:
			return aaPlan{Problem: "Should image quality be ask each time, always fast or always best?"}
		}
		a["quality"] = q
		prev := ""
		if out, err := s.callAPI(s.getImageSettings, me, "GET", "/api/images/settings", nil, nil); err == nil {
			if m, ok := out.(map[string]any); ok {
				prev, _ = m["image_quality"].(string)
			}
		}
		p := aaPlan{Summary: "set image generation to " + q}
		if prev != "" {
			p.Undo = &agentUndo{Action: "set_image_quality", Args: map[string]any{"quality": prev}, Label: "set it back to " + prev}
		}
		return p
	case "set_answer_with":
		bot, why := s.aaFindBot(me, argString(a, "bot", "bot_name"), botID)
		if why != "" {
			return aaPlan{Problem: why}
		}
		choice := argString(a, "choice", "model", "answer_with", "value")
		if choice == "" {
			return aaPlan{Problem: "What should the bot answer with?"}
		}
		opts := s.aaAnswerOptions(me)
		id, label, ok := matchAnswerOption(opts, choice)
		if !ok {
			var labels []string
			for _, o := range opts {
				labels = append(labels, o.Label)
			}
			return aaPlan{Problem: fmt.Sprintf("I couldn't find an Answer with choice called %q. Choices: %s.", choice, strings.Join(labels, ", "))}
		}
		prev := s.aaBotAnswers(me, bot.ID)
		task := strings.ToLower(argString(a, "question_type", "task", "task_class"))
		a["bot_id"], a["choice_id"], a["choice_label"], a["question_type"] = bot.ID, id, label, task
		prevJSON, _ := json.Marshal(prev)
		undo := &agentUndo{Action: "restore_answers", Args: map[string]any{"bot_id": bot.ID, "answers": string(prevJSON)}, Label: "restore the previous Answer with choice"}
		if task != "" {
			return aaPlan{Summary: fmt.Sprintf("make %s questions to %q be answered with %s", task, bot.Name, label), Undo: undo}
		}
		return aaPlan{Summary: fmt.Sprintf("make %q answer with %s", bot.Name, label), Undo: undo}
	case "create_bot":
		name := argString(a, "name", "bot", "bot_name")
		if name == "" {
			return aaPlan{Problem: "What should the new bot be called?"}
		}
		a["name"] = name
		return aaPlan{Summary: fmt.Sprintf("create a bot called %q", name)}
	case "rename_bot", "set_bot_instructions", "pause_bot", "resume_bot", "set_bot_tools":
		bot, why := s.aaFindBot(me, argString(a, "bot", "name", "bot_name"), botID)
		if why != "" {
			return aaPlan{Problem: why}
		}
		a["bot_id"] = bot.ID
		switch c.Action {
		case "rename_bot":
			nn := argString(a, "new_name", "to", "new")
			if nn == "" {
				return aaPlan{Problem: "What should the bot be renamed to?"}
			}
			a["new_name"] = nn
			return aaPlan{Summary: fmt.Sprintf("rename the bot %q to %q", bot.Name, nn),
				Undo: &agentUndo{Action: "rename_bot", Args: map[string]any{"bot_id": bot.ID, "new_name": bot.Name}, Label: "rename it back to " + bot.Name}}
		case "set_bot_instructions":
			ins := argString(a, "instructions", "directives", "text")
			if ins == "" {
				return aaPlan{Problem: "What instructions should the bot get?"}
			}
			a["instructions"] = ins
			return aaPlan{Summary: fmt.Sprintf("change the instructions of the bot %q", bot.Name)}
		case "pause_bot":
			return aaPlan{Summary: fmt.Sprintf("pause the bot %q", bot.Name), Undo: &agentUndo{Action: "resume_bot", Args: map[string]any{"bot_id": bot.ID}, Label: "resume it"}}
		case "resume_bot":
			return aaPlan{Summary: fmt.Sprintf("resume the bot %q", bot.Name), Undo: &agentUndo{Action: "pause_bot", Args: map[string]any{"bot_id": bot.ID}, Label: "pause it again"}}
		case "set_bot_tools":
			on, ok := argBool(a, "enabled", "on", "value")
			if !ok {
				return aaPlan{Problem: "Should the bot's tools be turned on or off?"}
			}
			a["enabled"] = on
			return aaPlan{Summary: fmt.Sprintf("turn %s tools for the bot %q", onOff(on), bot.Name),
				Undo: &agentUndo{Action: "set_bot_tools", Args: map[string]any{"bot_id": bot.ID, "enabled": !on}, Label: "turn them " + onOff(!on) + " again"}}
		}
	case "create_permission":
		tool := strings.ToLower(argString(a, "tool"))
		folder := argString(a, "folder", "path", "file")
		cmd := argString(a, "command")
		if tool == "" {
			tool = "write_file"
			if cmd != "" {
				tool = "run_command"
			}
		}
		what := folder
		if cmd != "" {
			what = cmd
		}
		return aaPlan{Summary: strings.TrimSpace(fmt.Sprintf("create a permission for %s %s", tool, what)) + ". After you confirm, your passkey is needed to sign it",
			Permission: map[string]any{"kind": "create", "tool": tool, "folder": folder, "command": cmd}}
	case "revoke_permission":
		what := argString(a, "permission", "tool", "folder", "name")
		return aaPlan{Summary: strings.TrimSpace("revoke the permission "+what) + ". After you confirm, your passkey is needed to sign it",
			Permission: map[string]any{"kind": "revoke", "permission": what}}
	}
	return aaPlan{Problem: "I don't know how to do that."}
}

func (s *Server) aaAnswerOptions(me string) []AnswerOption {
	out, err := s.callAPI(s.getAnswerOptions, me, "GET", "/api/answer-options", nil, nil)
	if err != nil {
		return nil
	}
	m, ok := out.(map[string]any)
	if !ok {
		return nil
	}
	opts, _ := m["options"].([]AnswerOption)
	return opts
}

func matchAnswerOption(opts []AnswerOption, choice string) (string, string, bool) {
	c := strings.ToLower(strings.TrimSpace(choice))
	if c == "auto" || c == "automatic" || c == "default" {
		for _, o := range opts {
			if o.ID == "" || o.ID == "auto" {
				return o.ID, o.Label, true
			}
		}
		return "", "automatic", true
	}
	for _, o := range opts {
		if strings.EqualFold(o.Label, choice) || strings.EqualFold(o.ID, choice) {
			return o.ID, o.Label, true
		}
	}
	var hits []AnswerOption
	for _, o := range opts {
		l := strings.ToLower(o.Label)
		id := strings.ToLower(o.ID)
		if strings.Contains(l, c) || strings.Contains(id, c) || (len(l) > 2 && strings.Contains(c, l)) {
			hits = append(hits, o)
		}
	}
	if len(hits) >= 1 {
		// Prefer an available choice.
		for _, h := range hits {
			if !h.Unavailable {
				return h.ID, h.Label, true
			}
		}
		return hits[0].ID, hits[0].Label, true
	}
	return "", "", false
}

func (s *Server) aaBotAnswers(me, botID string) BotAnswers {
	out, err := s.callAPI(s.getBotAnswers, me, "GET", "/api/agents/"+botID+"/answers", map[string]string{"id": botID}, nil)
	if err != nil {
		return BotAnswers{Tasks: map[string]string{}}
	}
	if b, ok := out.(BotAnswers); ok {
		return b
	}
	return BotAnswers{Tasks: map[string]string{}}
}

// aaApply performs a confirmed change through the existing handlers, as me.
func (s *Server) aaApply(me string, action string, a map[string]any) (string, map[string]any, error) {
	if isModelChange(action) || action == "undo_model_action" {
		return s.aaApplyModel(me, action, a)
	}
	str := func(k string) string { v, _ := a[k].(string); return v }
	switch action {
	case "create_workspace":
		body := map[string]any{"name": str("name")}
		if t := str("type"); t != "" {
			body["type"] = t
			body["template"] = t
		}
		out, err := s.callAPI(s.createWorkspace, me, "POST", "/api/guilds", nil, body)
		if err != nil {
			return "", nil, err
		}
		name := str("name")
		if g, ok := out.(*model.Guild); ok && g != nil {
			name = g.Name
		}
		var undo map[string]any
		if g, ok := out.(*model.Guild); ok && g != nil {
			undo = map[string]any{"gid": g.ID, "name": g.Name}
		}
		return fmt.Sprintf("Done. The workspace %q was created.", name), undo, nil
	case "rename_workspace":
		_, err := s.callAPI(s.patchWorkspace, me, "PATCH", "/api/guilds/"+str("gid"), map[string]string{"gid": str("gid")}, map[string]any{"name": str("new_name")})
		if err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("Done. The workspace is now called %q.", str("new_name")), nil, nil
	case "create_room":
		out, err := s.callAPI(s.createRoom, me, "POST", "/api/guilds/"+str("gid")+"/channels", map[string]string{"gid": str("gid")}, map[string]any{"name": str("name")})
		if err != nil {
			return "", nil, err
		}
		var undo map[string]any
		b, _ := json.Marshal(out)
		var ch struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(b, &ch) == nil && ch.ID != "" {
			undo = map[string]any{"cid": ch.ID}
		}
		return fmt.Sprintf("Done. The room %q was created.", str("name")), undo, nil
	case "rename_room":
		_, err := s.callAPI(s.patchRoom, me, "PATCH", "/api/channels/"+str("cid"), map[string]string{"cid": str("cid")}, map[string]any{"name": str("new_name")})
		if err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("Done. The room is now called %q.", str("new_name")), nil, nil
	case "set_room_topic":
		_, err := s.callAPI(s.patchRoom, me, "PATCH", "/api/channels/"+str("cid"), map[string]string{"cid": str("cid")}, map[string]any{"topic": str("topic")})
		if err != nil {
			return "", nil, err
		}
		return "Done. The room topic was changed.", nil, nil
	case "set_read_aloud":
		on, _ := a["enabled"].(bool)
		_, err := s.callAPI(s.putPrefs, me, "PUT", "/api/users/@me/prefs", nil, map[string]any{"readback": on})
		if err != nil {
			return "", nil, err
		}
		return "Done. Reading answers aloud is " + onOff(on) + ".", nil, nil
	case "set_intake_mode":
		_, err := s.callAPI(s.putIntakeSettings, me, "PUT", "/api/intake/settings", nil, map[string]any{"mode": str("mode")})
		if err != nil {
			return "", nil, err
		}
		return "Done. Prompt intake is set to " + str("mode") + ".", nil, nil
	case "set_image_quality":
		_, err := s.callAPI(s.putImageSettings, me, "PUT", "/api/images/settings", nil, map[string]any{"image_quality": str("quality")})
		if err != nil {
			return "", nil, err
		}
		return "Done. Image generation is set to " + str("quality") + ".", nil, nil
	case "set_answer_with":
		prev := s.aaBotAnswers(me, str("bot_id"))
		next := BotAnswers{Main: prev.Main, Tasks: map[string]string{}}
		for k, v := range prev.Tasks {
			next.Tasks[k] = v
		}
		if t := str("question_type"); t != "" {
			next.Tasks[t] = str("choice_id")
		} else {
			next.Main = str("choice_id")
		}
		_, err := s.callAPI(s.patchAgent, me, "PATCH", "/api/agents/"+str("bot_id"), map[string]string{"id": str("bot_id")}, map[string]any{"answers": next})
		if err != nil {
			return "", nil, err
		}
		return "Done. The Answer with choice is now " + str("choice_label") + ".", nil, nil
	case "restore_answers":
		var prev BotAnswers
		_ = json.Unmarshal([]byte(str("answers")), &prev)
		_, err := s.callAPI(s.patchAgent, me, "PATCH", "/api/agents/"+str("bot_id"), map[string]string{"id": str("bot_id")}, map[string]any{"answers": prev})
		if err != nil {
			return "", nil, err
		}
		return "Undone. The previous Answer with choice is back.", nil, nil
	case "create_bot":
		out, err := s.callAPI(s.createAgent, me, "POST", "/api/agents", nil, map[string]any{"display_name": str("name")})
		if err != nil {
			return "", nil, err
		}
		var undo map[string]any
		b, _ := json.Marshal(out)
		var bot struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(b, &bot) == nil && bot.ID != "" {
			undo = map[string]any{"bot_id": bot.ID, "name": str("name")}
		}
		return fmt.Sprintf("Done. The bot %q was created.", str("name")), undo, nil
	case "rename_bot":
		_, err := s.callAPI(s.patchAgent, me, "PATCH", "/api/agents/"+str("bot_id"), map[string]string{"id": str("bot_id")}, map[string]any{"display_name": str("new_name")})
		if err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("Done. The bot is now called %q.", str("new_name")), nil, nil
	case "set_bot_instructions":
		_, err := s.callAPI(s.patchAgent, me, "PATCH", "/api/agents/"+str("bot_id"), map[string]string{"id": str("bot_id")}, map[string]any{"directives": str("instructions")})
		if err != nil {
			return "", nil, err
		}
		return "Done. The bot's instructions were changed.", nil, nil
	case "pause_bot":
		_, err := s.callAPI(s.postPause, me, "POST", "/api/agents/"+str("bot_id")+"/pause", map[string]string{"id": str("bot_id")}, nil)
		if err != nil {
			return "", nil, err
		}
		return "Done. The bot is paused.", nil, nil
	case "resume_bot":
		_, err := s.callAPI(s.postUnpause, me, "POST", "/api/agents/"+str("bot_id")+"/unpause", map[string]string{"id": str("bot_id")}, nil)
		if err != nil {
			return "", nil, err
		}
		return "Done. The bot is resumed.", nil, nil
	case "set_bot_tools":
		on, _ := a["enabled"].(bool)
		_, err := s.callAPI(s.putChatTools, me, "PUT", "/api/agents/"+str("bot_id")+"/tools", map[string]string{"id": str("bot_id")}, map[string]any{"tools_enabled": on})
		if err != nil {
			return "", nil, err
		}
		return "Done. The bot's tools are " + onOff(on) + ".", nil, nil
	case "archive_workspace_undo":
		if err := s.aaArchiveWorkspace(me, str("gid"), true); err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("Undone. The workspace %q was removed. Nothing in it was deleted, so it can be restored.", str("name")), map[string]any{"gid": str("gid"), "name": str("name"), "_restore": true}, nil
	case "restore_workspace_undo":
		if err := s.aaArchiveWorkspace(me, str("gid"), false); err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("The workspace %q is back.", str("name")), nil, nil
	case "archive_bot_undo":
		if err := s.aaArchiveBot(me, str("bot_id"), true); err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("Undone. The bot %q was archived. It can be restored from its settings.", str("name")), nil, nil
	case "delete_room_undo":
		if gid, wname := s.aaRoomWorkspace(str("cid")); gid != "" && s.aaLiveRooms(gid) <= 1 {
			return "", map[string]any{"_last_room": true, "gid": gid, "workspace": wname}, fail(http.StatusBadRequest, fmt.Sprintf("This is the only room in the workspace %q, and a workspace needs at least one room. You can remove the whole workspace instead; nothing in it is deleted, so it can be restored.", wname))
		}
		_, err := s.callAPI(s.deleteRoom, me, "DELETE", "/api/channels/"+str("cid"), map[string]string{"cid": str("cid")}, nil)
		if err != nil {
			return "", nil, err
		}
		return "Undone. The room that was created has been removed.", nil, nil
	}
	return "", nil, fail(http.StatusBadRequest, "Unknown action")
}

var _ = store.DB{}
