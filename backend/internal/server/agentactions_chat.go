package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
	"skeinworks/shim/internal/workers"
)

// runAgentActionsJob handles a chat turn that asks about or changes HandySwarm
// itself. It returns false when the turn is ordinary chat, so nothing changes.
func (s *Server) runAgentActionsJob(jobID string, req workers.JobRequest, original string) bool {
	s.agentActions()
	prompt := strings.TrimSpace(original)
	if s.setupCloneChat(jobID, req, original) {
		return true
	}
	if prompt == "" || !(looksLikeAppRequest(prompt) || looksLikeAppFollowUp(prompt, req.History)) {
		return false
	}
	me := req.RequestedBy
	allowed := false
	human := false
	_ = s.view(func(db *store.DB) error {
		u := db.User(me)
		human = u != nil && u.AccountType == model.Human
		allowed = agentActionsAllowed(db, me)
		return nil
	})
	if !human {
		return false
	}
	call, modelID, ok := s.askAgentPlanner(s.ctx, req, prompt, s.aaState(me, req.AgentID))
	if !ok || call.Action == "" || call.Action == "none" {
		return false
	}
	isRead := isAgentReadAction(call.Action)
	change := isChangeAction(call.Action)
	if !isRead && !change {
		return false
	}
	if !allowed {
		why := "Letting AI change settings is turned off for your account. You can turn it on under Permissions & Workflow, on the Permissions page."
		var kid bool
		_ = s.view(func(db *store.DB) error { kid = isMinorUser(db, me); return nil })
		if kid {
			why = "Letting AI change settings is turned off for this child account. A parent or administrator can turn it on under Permissions & Workflow, on the Permissions page."
		}
		s.aaFinish(jobID, modelID, why, nil)
		return true
	}
	if isRead {
		text, _ := s.aaRead(me, call)
		s.aaFinish(jobID, modelID, text, nil)
		return true
	}
	plan := s.aaPlanChange(me, req.AgentID, req.ChannelID, &call)
	if plan.Problem != "" {
		s.aaFinish(jobID, modelID, plan.Problem, nil)
		return true
	}
	rec := &agentActionRecord{Action: call.Action, Args: call.Args, Summary: plan.Summary, RequesterID: me, Model: modelID,
		BotID: req.AgentID, ChannelID: req.ChannelID, Undo: plan.Undo, ClientApply: plan.ClientApply, Permission: plan.Permission}
	card := s.aaOpenCard(jobID, rec)
	if card == nil {
		return false
	}
	s.aaFinish(jobID, modelID, "I'm about to "+plan.Summary+". Confirm?", card)
	return true
}

// aaOpenCard stores the pending change and returns the waiting card.
func (s *Server) aaOpenCard(jobID string, rec *agentActionRecord) *model.ToolCall {
	rt := s.agentActions()
	var tc *model.ToolCall
	_ = s.update(rec.BotID, func(t *tx) error {
		j := t.db.Job(jobID)
		if j == nil {
			return nil
		}
		rec.ID = t.db.ID("aa")
		rec.MessageID = j.MessageID
		rt.mu.Lock()
		rt.records[rec.ID] = rec
		rt.mu.Unlock()
		args, _ := json.Marshal(rec)
		c := model.ToolCall{ID: rec.ID, Name: agentActionCard, Args: string(args), Status: "confirm", RequesterID: rec.RequesterID, JobID: jobID,
			ActionPreview: "I'm about to " + rec.Summary + ". Confirm?"}
		tc = &c
		return nil
	})
	return tc
}

// aaFinish writes the bot reply and ends the job.
func (s *Server) aaFinish(jobID, modelID, text string, card *model.ToolCall) {
	_ = s.update("", func(t *tx) error {
		j := t.db.Job(jobID)
		if j == nil || model.JobTerminal(j.Status) {
			return nil
		}
		c := t.db.Channel(j.ChannelID)
		if c == nil {
			return nil
		}
		m := t.db.Message(j.ChannelID, j.MessageID)
		if m == nil {
			m = &model.Message{ID: t.db.ID("m"), ChannelID: c.ID, AuthorID: j.AgentID, CreatedAt: t.db.NowISO(), JobID: j.ID}
			t.db.AddMessage(m)
			j.MessageID = m.ID
			t.emit("MESSAGE_CREATE", snapshot(m), audChannel(t.db, c))
		}
		if j.Status == model.JobQueued {
			t.transition(j, model.JobRunning, "agent actions")
		}
		j.Adapter = "agent-actions"
		m.Content = text
		if modelID != "" {
			m.Model = modelID
		}
		if card != nil {
			rt := s.agentActions()
			rt.mu.Lock()
			if rec := rt.records[card.ID]; rec != nil {
				rec.MessageID = m.ID
			}
			rt.mu.Unlock()
			card.JobID = jobID
			m.ToolCalls = upsertToolCall(m.ToolCalls, *card)
			j.ToolCalls = upsertToolCall(j.ToolCalls, *card)
		}
		s.applyTerminal(t, j, m, workers.Event{Type: workers.EvDone})
		t.emit("MESSAGE_UPDATE", s.intakeAttachMsg(snapshot(m)), audChannel(t.db, c))
		t.emitJob(j)
		return nil
	})
}

// aaLoad finds a card's record, from memory or from the stored card after a restart.
func (s *Server) aaLoad(t *tx, me, id string) (*agentActionRecord, *model.Message, *model.ToolCall) {
	rt := s.agentActions()
	rt.mu.Lock()
	rec := rt.records[id]
	rt.mu.Unlock()
	if rec == nil {
		rec = s.aaRecover(t, me, id)
	}
	if rec == nil {
		return nil, nil, nil
	}
	m := t.db.Message(rec.ChannelID, rec.MessageID)
	if m == nil {
		// The reply message may have been created after the card was stored.
		return rec, nil, nil
	}
	for k := range m.ToolCalls {
		if m.ToolCalls[k].ID == id {
			return rec, m, &m.ToolCalls[k]
		}
	}
	return rec, m, nil
}

func (s *Server) aaUpdateCard(me, id string, fn func(t *tx, rec *agentActionRecord, m *model.Message, tc *model.ToolCall) error) error {
	return s.update(me, func(t *tx) error {
		rec, m, tc := s.aaLoad(t, me, id)
		if rec == nil {
			return fail(http.StatusNotFound, "This request is no longer available")
		}
		if rec.RequesterID != me {
			return fail(http.StatusForbidden, "Only the person who asked can decide this")
		}
		if m == nil || tc == nil {
			return fail(http.StatusNotFound, "This request is no longer available")
		}
		if err := fn(t, rec, m, tc); err != nil {
			return err
		}
		c := t.db.Channel(m.ChannelID)
		if c != nil {
			t.emit("MESSAGE_UPDATE", s.intakeAttachMsg(snapshot(m)), audChannel(t.db, c))
		}
		return nil
	})
}

func (s *Server) aaAudit(t *tx, rec *agentActionRecord, outcome, detail string) {
	gid := ""
	if c := t.db.Channel(rec.ChannelID); c != nil && c.GuildID != nil {
		gid = *c.GuildID
	}
	args, _ := json.Marshal(rec.Args)
	who := rec.RequesterID
	if u := t.db.User(rec.RequesterID); u != nil {
		who = u.DisplayName
	}
	bot := s.botDisplayName(rec.BotID)
	t.audit(gid, "agent_action."+rec.Action, rec.ID, fmt.Sprintf("%s asked %s (%s): %s. %s %s", who, bot, rec.Model, rec.Summary, detail, string(args)), outcome)
}

func setCardResult(m *model.Message, tc *model.ToolCall, status string, res map[string]any) {
	b, _ := json.Marshal(res)
	tc.Status, tc.Result = status, string(b)
	m.ToolCalls = upsertToolCall(m.ToolCalls, *tc)
}

func (s *Server) confirmAgentAction(r *http.Request, me string) (any, error) {
	id := r.PathValue("id")
	var result map[string]any
	err := s.aaUpdateCard(me, id, func(t *tx, rec *agentActionRecord, m *model.Message, tc *model.ToolCall) error {
		if tc.Status != "confirm" {
			return fail(http.StatusConflict, "This request was already decided")
		}
		if !agentActionsAllowed(t.db, me) {
			setCardResult(m, tc, "blocked", map[string]any{"message": "Letting AI change settings is turned off for your account."})
			result = map[string]any{"ok": false}
			return nil
		}
		setCardResult(m, tc, "applying", map[string]any{"message": "Applying…"})
		return nil
	})
	if err != nil {
		return nil, err
	}
	if result != nil {
		return result, nil
	}
	rt := s.agentActions()
	rt.mu.Lock()
	rec := rt.records[id]
	rt.mu.Unlock()

	if rec.ClientApply != nil {
		// The desktop app applies this one (Start hidden lives in the desktop app).
		_ = s.aaUpdateCard(me, id, func(t *tx, rec *agentActionRecord, m *model.Message, tc *model.ToolCall) error {
			setCardResult(m, tc, "applying", map[string]any{"message": "Applying…", "client_apply": rec.ClientApply})
			return nil
		})
		return map[string]any{"ok": true, "client_apply": rec.ClientApply}, nil
	}
	if rec.Permission != nil {
		_ = s.aaUpdateCard(me, id, func(t *tx, rec *agentActionRecord, m *model.Message, tc *model.ToolCall) error {
			setCardResult(m, tc, "needs_passkey", map[string]any{"message": "Confirmed. Finish this on the Permissions page, where your passkey signs the change.", "permission": rec.Permission})
			s.aaAudit(t, rec, "allowed", "Permission change confirmed; waiting for the passkey on the Permissions page.")
			return nil
		})
		return map[string]any{"ok": true, "permission": rec.Permission}, nil
	}
	if rec.Action == "bring_ai_setup" {
		app, _ := rec.Args["app"].(string)
		s.setupCloneConfirmed(me, app)
		_ = s.aaUpdateCard(me, id, func(t *tx, rec *agentActionRecord, m *model.Message, tc *model.ToolCall) error {
			setCardResult(m, tc, "done", map[string]any{"message": "Confirmed. Review what was found, then choose what to import.", "client_apply": map[string]any{"kind": "setup_clone"}})
			return nil
		})
		return map[string]any{"ok": true, "client_apply": map[string]any{"kind": "setup_clone"}}, nil
	}
	msg, undoInfo, applyErr := s.aaApply(me, rec.Action, rec.Args)
	_ = s.aaUpdateCard(me, id, func(t *tx, rec *agentActionRecord, m *model.Message, tc *model.ToolCall) error {
		if applyErr != nil {
			setCardResult(m, tc, "failed", map[string]any{"message": "Not changed: " + errText(applyErr)})
			s.aaAudit(t, rec, "blocked", "Refused: "+errText(applyErr))
			return nil
		}
		res := map[string]any{"message": msg}
		if rec.Undo != nil {
			res["can_undo"] = true
			res["undo_record"] = rec.Undo
		}
		if isModelChange(rec.Action) && undoInfo != nil {
			if dm, ok := undoInfo["_download_model"].(string); ok {
				res["download_model"] = dm
			} else {
				rec.Undo = &agentUndo{Action: "undo_model_action", Args: undoInfo, Label: "restore the previous model server settings"}
				res["can_undo"] = true
				res["undo_record"] = rec.Undo
			}
		}
		if rec.Action == "create_room" && undoInfo != nil {
			rec.Undo = &agentUndo{Action: "delete_room_undo", Args: undoInfo, Label: "remove the new room"}
			res["can_undo"] = true
			res["undo_record"] = rec.Undo
		}
		if rec.Action == "create_workspace" && undoInfo != nil {
			rec.Undo = &agentUndo{Action: "archive_workspace_undo", Args: undoInfo, Label: "remove the new workspace"}
			res["can_undo"] = true
			res["undo_record"] = rec.Undo
		}
		if rec.Action == "create_bot" && undoInfo != nil {
			rec.Undo = &agentUndo{Action: "archive_bot_undo", Args: undoInfo, Label: "archive the new bot"}
			res["can_undo"] = true
			res["undo_record"] = rec.Undo
		}
		setCardResult(m, tc, "done", res)
		s.aaAudit(t, rec, "allowed", msg)
		return nil
	})
	return map[string]any{"ok": applyErr == nil}, nil
}

func (s *Server) cancelAgentAction(r *http.Request, me string) (any, error) {
	id := r.PathValue("id")
	err := s.aaUpdateCard(me, id, func(t *tx, rec *agentActionRecord, m *model.Message, tc *model.ToolCall) error {
		if tc.Status != "confirm" {
			return fail(http.StatusConflict, "This request was already decided")
		}
		setCardResult(m, tc, "cancelled", map[string]any{"message": "Canceled. Nothing was changed."})
		s.aaAudit(t, rec, "blocked", "The person canceled; nothing changed.")
		return nil
	})
	return map[string]any{"ok": err == nil}, err
}

func (s *Server) undoAgentAction(r *http.Request, me string) (any, error) {
	id := r.PathValue("id")
	var undoBody struct {
		ArchiveWorkspace bool `json:"archive_workspace"`
		RestoreWorkspace bool `json:"restore_workspace"`
	}
	if err := decode(r, &undoBody); err != nil {
		return nil, err
	}
	rt := s.agentActions()
	rt.mu.Lock()
	rec := rt.records[id]
	rt.mu.Unlock()
	if rec == nil {
		_ = s.view(func(db *store.DB) error { return nil })
		_ = s.update(me, func(t *tx) error { rec = s.aaRecover(t, me, id); return nil })
	}
	if rec == nil {
		return nil, fail(http.StatusNotFound, "This request is no longer available")
	}
	if rec.RequesterID != me {
		return nil, fail(http.StatusForbidden, "Only the person who asked can undo this")
	}
	if rec.Undo == nil {
		return nil, fail(http.StatusConflict, "This change can't be undone automatically")
	}
	var status string
	var cardResult map[string]any
	_ = s.view(func(db *store.DB) error {
		if m := db.Message(rec.ChannelID, rec.MessageID); m != nil {
			for _, tc := range m.ToolCalls {
				if tc.ID == id {
					status = tc.Status
					_ = json.Unmarshal([]byte(tc.Result), &cardResult)
				}
			}
		}
		return nil
	})
	if undoBody.RestoreWorkspace {
		return s.aaRestoreWorkspaceCard(me, id, rec, status, cardResult)
	}
	if status != "done" {
		return nil, fail(http.StatusConflict, "Only a change that was made can be undone")
	}
	allowed := false
	_ = s.view(func(db *store.DB) error { allowed = agentActionsAllowed(db, me); return nil })
	if !allowed {
		return nil, fail(http.StatusForbidden, "Letting AI change settings is turned off for your account.")
	}
	claim := s.aaUpdateCard(me, id, func(t *tx, rec *agentActionRecord, m *model.Message, tc *model.ToolCall) error {
		if tc.Status != "done" {
			return fail(http.StatusConflict, "Only a change that was made can be undone")
		}
		setCardResult(m, tc, "applying", map[string]any{"message": "Undoing…", "undo_record": rec.Undo})
		return nil
	})
	if claim != nil {
		return nil, claim
	}
	undoAction, undoArgs := rec.Undo.Action, rec.Undo.Args
	if undoBody.ArchiveWorkspace {
		gid, _ := cardResult["offer_workspace_id"].(string)
		if gid == "" {
			_ = s.aaUpdateCard(me, id, func(t *tx, rec *agentActionRecord, m *model.Message, tc *model.ToolCall) error {
				setCardResult(m, tc, "done", cardResult)
				return nil
			})
			return nil, fail(http.StatusConflict, "There is no workspace offered to remove")
		}
		wname, _ := cardResult["offer_workspace_name"].(string)
		undoAction, undoArgs = "archive_workspace_undo", map[string]any{"gid": gid, "name": wname}
	}
	msg, undoInfo, err := s.aaApply(me, undoAction, undoArgs)
	if err != nil {
		_ = s.aaUpdateCard(me, id, func(t *tx, rec *agentActionRecord, m *model.Message, tc *model.ToolCall) error {
			res := map[string]any{"message": "Could not undo: " + errText(err), "can_undo": true, "undo_record": rec.Undo}
			if last, _ := undoInfo["_last_room"].(bool); last {
				res["message"] = errText(err)
				res["can_undo"] = false
				res["undo_record"] = rec.Undo
				res["offer_archive_workspace"] = true
				res["offer_workspace_id"] = undoInfo["gid"]
				res["offer_workspace_name"] = undoInfo["workspace"]
			}
			setCardResult(m, tc, "done", res)
			return nil
		})
	}
	clientUndo := rec.Undo.Action == "set_start_hidden"
	_ = s.aaUpdateCard(me, id, func(t *tx, rec *agentActionRecord, m *model.Message, tc *model.ToolCall) error {
		if err != nil {
			return err
		}
		res := map[string]any{"message": strings.TrimPrefix("Undone. "+strings.TrimPrefix(msg, "Done. "), "Undone. Undone. ")}
		if restore, _ := undoInfo["_restore"].(bool); restore {
			res["can_restore_workspace"] = true
			res["restore_workspace_id"] = undoInfo["gid"]
			res["restore_workspace_name"] = undoInfo["name"]
		}
		setCardResult(m, tc, "undone", res)
		s.aaAudit(t, rec, "allowed", "Undone by the person.")
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := map[string]any{"ok": true}
	if clientUndo {
		on, _ := rec.Undo.Args["enabled"].(bool)
		out["client_apply"] = map[string]any{"kind": "start_hidden", "enabled": on}
	}
	return out, nil
}

// aaRestoreWorkspaceCard brings back a workspace that an undo archived.
func (s *Server) aaRestoreWorkspaceCard(me, id string, rec *agentActionRecord, status string, cardResult map[string]any) (any, error) {
	gid, _ := cardResult["restore_workspace_id"].(string)
	if status != "undone" || gid == "" {
		return nil, fail(http.StatusConflict, "There is no removed workspace to restore")
	}
	if rec.RequesterID != me {
		return nil, fail(http.StatusForbidden, "Only the person who asked can restore this")
	}
	name, _ := cardResult["restore_workspace_name"].(string)
	if err := s.aaArchiveWorkspace(me, gid, false); err != nil {
		return nil, err
	}
	_ = s.aaUpdateCard(me, id, func(t *tx, rec *agentActionRecord, m *model.Message, tc *model.ToolCall) error {
		setCardResult(m, tc, "done", map[string]any{"message": fmt.Sprintf("The workspace %q is back.", name)})
		s.aaAudit(t, rec, "allowed", "The workspace was restored.")
		return nil
	})
	return map[string]any{"ok": true}, nil
}

// clientResultAgentAction records the desktop app's result for Start hidden.
func (s *Server) clientResultAgentAction(r *http.Request, me string) (any, error) {
	id := r.PathValue("id")
	var body struct {
		OK       bool   `json:"ok"`
		Previous *bool  `json:"previous"`
		Error    string `json:"error"`
		Undo     bool   `json:"undo"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	err := s.aaUpdateCard(me, id, func(t *tx, rec *agentActionRecord, m *model.Message, tc *model.ToolCall) error {
		if body.Undo {
			if body.OK {
				setCardResult(m, tc, "undone", map[string]any{"message": "Undone. Start hidden was set back."})
				s.aaAudit(t, rec, "allowed", "Start hidden set back.")
			}
			return nil
		}
		if tc.Status != "applying" {
			return fail(http.StatusConflict, "This request was already decided")
		}
		if !body.OK {
			why := body.Error
			if why == "" {
				why = "Start hidden is only available in the desktop app."
			}
			setCardResult(m, tc, "failed", map[string]any{"message": "Not changed: " + why})
			s.aaAudit(t, rec, "blocked", why)
			return nil
		}
		res := map[string]any{"message": "Done. Start hidden every time is " + onOff(rec.Args["enabled"] == true) + "."}
		if body.Previous != nil {
			rec.Undo = &agentUndo{Action: "set_start_hidden", Args: map[string]any{"enabled": *body.Previous}, Label: "set it back"}
			res["can_undo"] = true
			res["undo_record"] = rec.Undo
		}
		setCardResult(m, tc, "done", res)
		s.aaAudit(t, rec, "allowed", "Start hidden changed by the desktop app.")
		return nil
	})
	return map[string]any{"ok": err == nil}, err
}

// aaRecover rebuilds a card's record from the stored card after a restart.
func (s *Server) aaRecover(t *tx, me, id string) *agentActionRecord {
	var chans []*model.Channel
	for _, g := range t.db.GuildsOf(me) {
		chans = append(chans, t.db.ChannelsOf(g.ID)...)
	}
	chans = append(chans, t.db.DMsOf(me)...)
	for _, c := range chans {
		for _, m := range t.db.Messages(c.ID) {
			for _, tc := range m.ToolCalls {
				if tc.ID != id || tc.Name != agentActionCard {
					continue
				}
				var rec agentActionRecord
				if json.Unmarshal([]byte(tc.Args), &rec) != nil || rec.ID != id {
					return nil
				}
				rec.MessageID = m.ID
				// Undo details saved after the change are kept in the card result.
				var res struct {
					Undo *agentUndo `json:"undo_record,omitempty"`
				}
				if json.Unmarshal([]byte(tc.Result), &res) == nil && res.Undo != nil {
					rec.Undo = res.Undo
				}
				rt := s.agentActions()
				rt.mu.Lock()
				rt.records[id] = &rec
				rt.mu.Unlock()
				return &rec
			}
		}
	}
	return nil
}

// aaAuditSummary hides the internal arguments stored at the end of an audit entry.
func aaAuditSummary(detail string) string {
	if i := strings.LastIndex(detail, "{"); i >= 0 && strings.HasSuffix(detail, "}") {
		return strings.TrimSpace(detail[:i])
	}
	return detail
}
