
package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

// ---------------------------------------------------------------- conversational custom-plan drafts and approval cards
//
// A parent opens "Design a plan with the agent" for one child. That opens the parent's private chat with the
// HandySwarm bot and remembers which child the chat is designing for. Messages the parent writes there are turned
// into a pending plan draft, either from a governess-plan-v1 block (for example one written by a connected agent)
// or by the built-in plain-English drafting assistant. A draft never changes the child's active plan: only a parent
// approving its approval card (Approve button or a thumbs-up reaction) publishes it as the next signed policy.

func init() {
	prev := companionRoutes
	companionRoutes = func(s *Server) {
		if prev != nil {
			prev(s)
		}
		s.handle("POST /api/guilds/{gid}/kids/{uid}/companion/plan-design", s.api(s.companionPlanDesignStart))
		s.handle("GET /api/guilds/{gid}/kids/{uid}/companion/plan-drafts", s.api(s.companionPlanDraftList))
		s.handle("POST /api/guilds/{gid}/kids/{uid}/companion/plan-drafts", s.api(s.companionPlanDraftCreate))
		s.handle("POST /api/guilds/{gid}/kids/{uid}/companion/plan-drafts/{did}/approve", s.api(s.companionPlanDraftApprove))
		s.handle("POST /api/guilds/{gid}/kids/{uid}/companion/plan-drafts/{did}/reject", s.api(s.companionPlanDraftReject))
	}
}

func planDraftView(d *store.CompanionPlanDraft) map[string]any {
	var plan any
	_ = json.Unmarshal([]byte(d.PlanJSON), &plan)
	return map[string]any{"draft_id": d.ID, "kid_id": d.KidID, "status": d.Status, "source": d.Source, "summary": d.Summary,
		"plan": plan, "approval_id": d.ApprovalID, "message_id": d.MessageID, "channel_id": d.ChannelID, "base_version": d.BaseVersion,
		"published_version": d.PublishedVersion, "created_at": d.CreatedAt, "decided_at": d.DecidedAt, "decided_by": d.DecidedBy}
}

// companionPlanDesignStart is POST .../companion/plan-design. It opens the parent's private HandySwarm chat,
// marks it as the plan-design chat for this child, and posts a short plain-English greeting.
func (s *Server) companionPlanDesignStart(r *http.Request, me string) (any, error) {
	gid, kid := r.PathValue("gid"), r.PathValue("uid")
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, kid, me, "companion.plan_design"); err != nil {
			return err
		}
		bot := companionCardAuthor(t.db, gid, companionGuardianOf(t.db, gid, kid))
		ch := companionBotDM(t, me, bot)
		if ch == nil {
			return fail(http.StatusInternalServerError, "Could not open your private HandySwarm chat")
		}
		t.db.SetCompanionPlanDesignChat(ch.ID, me, gid, kid, t.db.NowISO())
		name := companionKidName(t.db, kid)
		text := "Let's design a plan for " + name + ". Tell me what you want in plain English, for example: " +
			"\"45 minutes on school days, 90 minutes on weekends, bedtime at 8:30 PM, 15 minutes for Dishes before 5 PM, no asking for extra time\". " +
			"I will draft the plan and show you a summary with an approval card. Nothing changes on " + name + "'s computer until you approve it with the Approve button or a thumbs-up. " +
			"You can also ask for changes afterwards, for example \"actually make weekends 2 hours\"."
		m := &model.Message{ID: t.db.ID("m"), ChannelID: ch.ID, AuthorID: bot, Content: text, CreatedAt: t.db.NowISO()}
		t.db.AddMessage(m)
		t.emit("MESSAGE_CREATE", *m, audChannel(t.db, ch))
		t.audit(gid, "companion.plan_design", kid, "Parent opened the plan designer chat", "allowed")
		out = map[string]any{"channel_id": ch.ID, "kid_id": kid, "bot_id": bot}
		return nil
	})
	return out, err
}

func (s *Server) companionPlanDraftList(r *http.Request, me string) (any, error) {
	gid, kid := r.PathValue("gid"), r.PathValue("uid")
	out := []map[string]any{}
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, kid, me, "companion.plan_drafts"); err != nil {
			return err
		}
		for _, d := range t.db.CompanionPlanDraftsForKid(gid, kid) {
			out = append(out, planDraftView(d))
		}
		return nil
	})
	return map[string]any{"drafts": out}, err
}

// companionPlanDraftCreate is POST .../companion/plan-drafts {text}. It drafts from plain English or a
// governess-plan-v1 block and posts the approval card, exactly like a message in the plan-design chat.
func (s *Server) companionPlanDraftCreate(r *http.Request, me string) (any, error) {
	gid, kid := r.PathValue("gid"), r.PathValue("uid")
	var body struct {
		Text string `json:"text"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	body.Text = strings.TrimSpace(body.Text)
	if body.Text == "" {
		return nil, fail(http.StatusBadRequest, "Describe the plan you want")
	}
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, kid, me, "companion.plan_draft"); err != nil {
			return err
		}
		bot := companionCardAuthor(t.db, gid, companionGuardianOf(t.db, gid, kid))
		ch := companionBotDM(t, me, bot)
		d, reply, err := companionMakePlanDraft(t, gid, kid, me, ch, body.Text, "parent")
		if err != nil {
			return err
		}
		companionBotSay(t, ch, bot, reply, "", "")
		if d == nil {
			out = map[string]any{"draft": nil, "reply": reply}
			return nil
		}
		out = map[string]any{"draft": planDraftView(d), "reply": reply}
		return nil
	})
	return out, err
}

func (s *Server) companionPlanDraftApprove(r *http.Request, me string) (any, error) {
	return s.companionPlanDraftDecideByID(r, me, true)
}

func (s *Server) companionPlanDraftReject(r *http.Request, me string) (any, error) {
	return s.companionPlanDraftDecideByID(r, me, false)
}

func (s *Server) companionPlanDraftDecideByID(r *http.Request, me string, approve bool) (any, error) {
	gid, kid, did := r.PathValue("gid"), r.PathValue("uid"), r.PathValue("did")
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, kid, me, "companion.plan_draft_decide"); err != nil {
			return err
		}
		d := t.db.CompanionPlanDraft(did)
		if d == nil || d.WorkspaceID != gid || d.KidID != kid {
			return fail(http.StatusNotFound, "Unknown plan draft")
		}
		var err error
		out, err = companionDecidePlanDraft(t, d, me, approve)
		return err
	})
	return out, err
}

func companionBotSay(t *tx, ch *model.Channel, bot, text, kind, approvalID string) *model.Message {
	if ch == nil {
		return nil
	}
	m := &model.Message{ID: t.db.ID("m"), ChannelID: ch.ID, AuthorID: bot, Content: text, CreatedAt: t.db.NowISO(), Kind: kind, ApprovalID: approvalID}
	t.db.AddMessage(m)
	t.emit("MESSAGE_CREATE", *m, audChannel(t.db, ch))
	return m
}

// companionDraftBase picks the plan a new draft starts from: the newest draft that is still pending or was
// rejected (so "actually make weekends 2 hours" keeps the earlier wishes), otherwise the child's active plan.
func companionDraftBase(db *store.DB, gid, kid string) (map[string]any, string) {
	active := companionPlanMap(db, gid, kid)
	for _, d := range db.CompanionPlanDraftsForKid(gid, kid) {
		if d.Status == "approved" {
			break
		}
		if d.Status == "pending" || d.Status == "rejected" {
			var m map[string]any
			if json.Unmarshal([]byte(d.PlanJSON), &m) == nil && m != nil {
				return m, d.Status
			}
		}
	}
	return active, "active"
}

// companionMakePlanDraft builds and stores a pending draft and posts its approval card. It never publishes.
// It returns the draft (nil when nothing could be drafted) and the plain-English reply.
func companionMakePlanDraft(t *tx, gid, kid, parent string, ch *model.Channel, text, author string) (*store.CompanionPlanDraft, string, error) {
	db := t.db
	db.EnsureCompanionTables()
	active := companionPlanMap(db, gid, kid)
	base, baseKind := companionDraftBase(db, gid, kid)
	name := companionKidName(db, kid)
	source := "plain_english"
	var proposed map[string]any
	var changes, notes []string
	if pdLooksLikePlanJSON(text) {
		source = "agent_json"
		p, err := planDraftFromJSON(base, text)
		if err != nil {
			db.EnsureCompanionTables()
			t.audit(gid, "companion.plan_draft_refused", kid, "Plan draft refused: "+err.Error(), "blocked")
			return nil, err.Error() + " The current plan for " + name + " is unchanged.", nil
		}
		proposed = p
	} else {
		proposed, changes, notes = planDraftFromText(base, text)
	}
	guardian := companionGuardianOf(db, gid, kid)
	proposed["schema"] = "governess-plan-v1"
	proposed["workspace_id"] = gid
	proposed["tier"] = "custom"
	kidObj := pmap(proposed["kid"])
	kidObj["user_id"] = kid
	kidObj["account_profile"] = "kid"
	kidObj["guardian_id"] = guardian
	proposed["kid"] = kidObj
	if err := companionValidatePlan(proposed); err != nil {
		msg := "I could not use that plan draft: " + err.Error() + ". The current plan for " + name + " is unchanged."
		t.audit(gid, "companion.plan_draft_refused", kid, "Plan draft refused by validation", "blocked")
		return nil, msg, nil
	}
	if source == "agent_json" {
		changes = planDraftChanges(active, proposed)
	} else {
		changes = planDraftChanges(active, proposed)
	}
	if len(changes) == 0 {
		reply := "I could not find a plan change in that message. Try something like \"45 minutes on school days, 90 minutes on weekends, bedtime at 8:30 PM, 15 minutes for Dishes before 5 PM, no asking for extra time\". The current plan for " + name + " is unchanged."
		if len(notes) > 0 {
			reply = strings.Join(notes, " ") + " " + reply
		}
		return nil, reply, nil
	}
	raw, _ := json.Marshal(proposed)
	canon, err := companionCanonical(raw)
	if err != nil {
		return nil, "", err
	}
	baseVersion := int64(0)
	if prev := db.LatestCompanionPlan(gid, kid); prev != nil {
		baseVersion = prev.PolicyVersion
	}
	bot := companionCardAuthor(db, gid, guardian)
	if ch == nil {
		ch = companionBotDM(t, parent, bot)
	}
	summary := "Plan draft for " + name + ": " + strings.Join(changes, "; ")
	reason := "Drafted from your message. Nothing changes until a parent approves. React with thumbs-up to approve and publish, or thumbs-down to reject."
	ap := &model.Approval{ID: db.ID("ap"), GuildID: gid, ChannelID: ch.ID, RequesterID: bot, ApproverID: parent,
		Summary: summary, Reason: reason, Status: "pending", CreatedAt: db.NowISO()}
	db.AddApproval(ap)
	var b strings.Builder
	b.WriteString("Here is the plan I drafted for " + name + ". Nothing changes until you approve it.\n")
	if baseKind == "pending" {
		b.WriteString("(This builds on your previous draft, which is still waiting for your decision.)\n")
	} else if baseKind == "rejected" {
		b.WriteString("(This builds on your previous draft, which was rejected.)\n")
	}
	b.WriteString("Changes compared with the current plan:\n")
	for _, c := range changes {
		b.WriteString("- " + c + "\n")
	}
	for _, n := range notes {
		b.WriteString(n + "\n")
	}
	b.WriteString("Approve and publish: press Approve or react with thumbs-up. Reject: press Deny or react with thumbs-down.")
	card := companionBotSay(t, ch, bot, strings.TrimSpace(b.String()), "approval", ap.ID)
	t.emit("APPROVAL_UPDATE", *ap, audGuild(db, gid, 0))
	d := &store.CompanionPlanDraft{ID: db.ID("pdraft"), WorkspaceID: gid, KidID: kid, ParentID: parent, Status: "pending", Source: source,
		RequestText: text, PlanJSON: string(canon), Summary: summary, ApprovalID: ap.ID, ChannelID: ch.ID, BaseVersion: baseVersion, CreatedAt: db.NowISO()}
	if card != nil {
		d.MessageID = card.ID
	}
	db.AddCompanionPlanDraft(d)
	t.audit(gid, "companion.plan_draft", kid, fmt.Sprintf("Plan draft %s created (%s), waiting for parent approval", d.ID, source), "allowed")
	return d, "", nil
}

// companionDecidePlanDraft approves (and publishes) or rejects a pending draft. Only a pending draft changes.
func companionDecidePlanDraft(t *tx, d *store.CompanionPlanDraft, me string, approve bool) (map[string]any, error) {
	db := t.db
	if d.Status != "pending" {
		return nil, fail(http.StatusConflict, "This plan draft was already decided")
	}
	now := db.NowISO()
	name := companionKidName(db, d.KidID)
	bot := companionCardAuthor(db, d.WorkspaceID, companionGuardianOf(db, d.WorkspaceID, d.KidID))
	ch := db.Channel(d.ChannelID)
	if !approve {
		if !db.DecideCompanionPlanDraft(d.ID, "rejected", me, now, 0) {
			return nil, fail(http.StatusConflict, "This plan draft was already decided")
		}
		if ap := db.Approval(d.ApprovalID); ap != nil && ap.Status == "pending" {
			db.DecideApproval(ap.ID, "denied")
			if ap2 := db.Approval(ap.ID); ap2 != nil {
				t.emit("APPROVAL_UPDATE", *ap2, audGuild(db, d.WorkspaceID, 0))
			}
		}
		t.audit(d.WorkspaceID, "companion.plan_draft_rejected", d.KidID, "Plan draft "+d.ID+" rejected; the active plan is unchanged", "allowed")
		companionBotSay(t, ch, bot, "Plan draft rejected. The current plan for "+name+" is unchanged. Tell me what to change and I will draft a new one.", "", "")
		d = db.CompanionPlanDraft(d.ID)
		return planDraftView(d), nil
	}
	var plan map[string]any
	if err := json.Unmarshal([]byte(d.PlanJSON), &plan); err != nil || plan == nil {
		return nil, fail(http.StatusInternalServerError, "The plan draft could not be read")
	}
	guardian := companionGuardianOf(db, d.WorkspaceID, d.KidID)
	version := int64(1)
	if prev := db.LatestCompanionPlan(d.WorkspaceID, d.KidID); prev != nil {
		version = prev.PolicyVersion + 1
	}
	plan["schema"] = "governess-plan-v1"
	plan["workspace_id"] = d.WorkspaceID
	plan["tier"] = "custom"
	kidObj := pmap(plan["kid"])
	kidObj["user_id"] = d.KidID
	kidObj["account_profile"] = "kid"
	kidObj["guardian_id"] = guardian
	plan["kid"] = kidObj
	plan["policy_version"] = version
	companionCarryRetention(db, d.WorkspaceID, d.KidID, plan)
	if err := companionValidatePlan(plan); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		return nil, err
	}
	canon, err := companionCanonical(raw)
	if err != nil {
		return nil, err
	}
	if !db.DecideCompanionPlanDraft(d.ID, "approved", me, now, version) {
		return nil, fail(http.StatusConflict, "This plan draft was already decided")
	}
	db.AddCompanionPlan(&store.CompanionPlan{WorkspaceID: d.WorkspaceID, KidID: d.KidID, PolicyVersion: version, Tier: "custom", PlanJSON: string(canon), AuthorID: d.ParentID, ApprovedBy: me, CreatedAt: now})
	if _, _, err := companionHubKeys(db, true); err != nil {
		return nil, err
	}
	if ap := db.Approval(d.ApprovalID); ap != nil && ap.Status == "pending" {
		db.DecideApproval(ap.ID, "approved")
		if ap2 := db.Approval(ap.ID); ap2 != nil {
			t.emit("APPROVAL_UPDATE", *ap2, audGuild(db, d.WorkspaceID, 0))
		}
	}
	t.audit(d.WorkspaceID, "companion.plan_draft_approved", d.KidID, fmt.Sprintf("Plan draft %s approved and published as signed policy version %d", d.ID, version), "allowed")
	companionBotSay(t, ch, bot, fmt.Sprintf("Plan approved and published for %s as signed plan version %d. The child's computer picks it up on its next check-in.", name, version), "", "")
	return planDraftView(db.CompanionPlanDraft(d.ID)), nil
}

// companionPlanDraftApproval handles an Approve/Deny button or thumbs reaction on a plan-draft card.
// It reports handled=false when the approval is not a plan draft.
func companionPlanDraftForApproval(db *store.DB, approvalID string) *store.CompanionPlanDraft {
	if approvalID == "" {
		return nil
	}
	return db.CompanionPlanDraftByApproval(approvalID)
}

// companionOnChatMessage looks at a message a person posted. In a parent's plan-design chat, a parent's message is
// drafted. A governess-plan-v1 block posted by a parent in their private HandySwarm chat is drafted too.
func (s *Server) companionOnChatMessage(ch model.Channel, me, content string) {
	if ch.Kind != "dm" || strings.TrimSpace(content) == "" {
		return
	}
	_ = s.update(me, func(t *tx) error {
		u := t.db.User(me)
		if u == nil || u.AccountType != model.Human || companionIsKid(t.db, me) {
			return nil
		}
		gid, kid, active := t.db.CompanionPlanDesignChat(ch.ID, me)
		if !active {
			if !pdLooksLikePlanJSON(content) || !companionDMWithSystemBot(t.db, &ch, me) {
				return nil
			}
			gid, kid = companionParentKidFor(t.db, me)
			if kid == "" {
				return nil
			}
		}
		if err := companionParentCheck(t, gid, kid, me, "companion.plan_draft"); err != nil {
			return nil
		}
		c := t.db.Channel(ch.ID)
		bot := companionCardAuthor(t.db, gid, companionGuardianOf(t.db, gid, kid))
		d, reply, err := companionMakePlanDraft(t, gid, kid, me, c, content, "parent")
		if err != nil {
			return nil
		}
		if d == nil && reply != "" {
			companionBotSay(t, c, bot, reply, "", "")
		}
		return nil
	})
}

func companionDMWithSystemBot(db *store.DB, ch *model.Channel, me string) bool {
	for _, r := range ch.Recipients {
		if r == me {
			continue
		}
		if u := db.User(r); u != nil && u.AccountType == model.Agent && u.Username == "handyswarm-companion" {
			return true
		}
	}
	return false
}

// companionParentKidFor returns a workspace and child this adult parent may manage, preferring one child.
func companionParentKidFor(db *store.DB, me string) (string, string) {
	for _, g := range db.GuildsOf(me) {
		for _, uid := range db.MembersOf(g.ID) {
			if companionIsKid(db, uid) && (g.OwnerID == me || companionGuardianOf(db, g.ID, uid) == me) {
				return g.ID, uid
			}
		}
	}
	return "", ""
}

// companionOnAgentMessage turns a governess-plan-v1 block written by an agent in a parent's plan-design chat
// into a pending draft and approval card. The agent never publishes anything.
func (s *Server) companionOnAgentMessage(channelID, agentID, content string) {
	if !pdLooksLikePlanJSON(content) {
		return
	}
	_ = s.update(agentID, func(t *tx) error {
		c := t.db.Channel(channelID)
		if c == nil || c.Kind != "dm" || !t.db.CompanionPlanDesignChatActive(channelID) {
			return nil
		}
		for _, parent := range c.Recipients {
			gid, kid, ok := t.db.CompanionPlanDesignChat(channelID, parent)
			if !ok {
				continue
			}
			companionMakePlanDraft(t, gid, kid, parent, c, content, "agent")
			return nil
		}
		return nil
	})
}

// companionSkipAgentDispatch reports whether a DM is a plan-design chat with the HandySwarm system bot, where the
// built-in drafting assistant answers instead of starting an agent job.
func (s *Server) companionSkipAgentDispatch(ch model.Channel, agentID string) bool {
	skip := false
	_ = s.view(func(db *store.DB) error {
		if ch.Kind != "dm" || !db.CompanionPlanDesignChatActive(ch.ID) {
			return nil
		}
		if a := db.User(agentID); a != nil && a.Username == "handyswarm-companion" {
			skip = true
		}
		return nil
	})
	return skip
}

// companionPlanDesignChatWithSystemBot reports whether ch is a parent's plan-design chat with the HandySwarm system bot.
func (s *Server) companionPlanDesignChatWithSystemBot(ch model.Channel) bool {
	skip := false
	_ = s.view(func(db *store.DB) error {
		if ch.Kind != "dm" || !db.CompanionPlanDesignChatActive(ch.ID) {
			return nil
		}
		for _, r := range ch.Recipients {
			if a := db.User(r); a != nil && a.AccountType == model.Agent && a.Username == "handyswarm-companion" {
				skip = true
			}
		}
		return nil
	})
	return skip
}

// companionCheckAgentPlanDraft runs after an agent job ends. When the agent finished a reply that contains a
// governess-plan-v1 block in a parent's plan-design chat, the block becomes a pending draft with an approval card.
func (s *Server) companionCheckAgentPlanDraft(jobID string) {
	var channelID, agentID, content, status string
	_ = s.view(func(db *store.DB) error {
		j := db.Job(jobID)
		if j == nil {
			return nil
		}
		channelID, agentID, status = j.ChannelID, j.AgentID, j.Status
		if m := db.Message(j.ChannelID, j.MessageID); m != nil {
			content = m.Content
		}
		return nil
	})
	if status != model.JobDone || content == "" {
		return
	}
	s.companionOnAgentMessage(channelID, agentID, content)
}
