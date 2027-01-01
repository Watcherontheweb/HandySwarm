package server

import (
	"net/http"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
	"skeinworks/shim/internal/store"
)

// EngineSpend describes whether the engine that answers bot chats counts as paid, and which engines do.
type EngineSpend struct {
	Paid      bool
	EngineID  string
	PaidList  func() []map[string]any
}

var engineSpend func() EngineSpend

// SetEngineSpend wires the node's view of paid engines into the GUI server.
func SetEngineSpend(fn func() EngineSpend) { engineSpend = fn }

func (s *Server) getPaidEngines(r *http.Request, me string) (any, error) {
	out := map[string]any{"paid_engines": []map[string]any{}, "active_engine_paid": false, "rule": "An engine counts as paid when an administrator marks it paid, or when it is an outside service reached with an API key."}
	if engineSpend != nil {
		e := engineSpend()
		out["active_engine_paid"] = e.Paid
		out["active_engine"] = e.EngineID
		if e.PaidList != nil {
			out["paid_engines"] = e.PaidList()
		}
	}
	return out, nil
}

// maySpendCredits: administrators may; otherwise every workspace the person belongs to must grant Spend Credits
// (most restrictive wins). Kid accounts never spend unless explicitly granted.
func maySpendCredits(db *store.DB, uid string) bool {
	if isAppAdmin(db, uid) {
		return true
	}
	gs := db.GuildsOf(uid)
	if len(gs) == 0 {
		return false
	}
	for _, g := range gs {
		w := db.World(g.ID)
		if w == nil || w.Members[uid] == nil || !perms.Has(effective(w, uid), perms.SpendCredits) {
			return false
		}
	}
	return true
}

// spendRefusal returns a plain refusal when a bot reply for requester would use a paid engine they may not spend on.
func (s *Server) spendRefusal(requester string) string {
	if engineSpend == nil {
		return ""
	}
	e := engineSpend()
	if !e.Paid {
		return ""
	}
	allowed := true
	kid := false
	_ = s.view(func(db *store.DB) error {
		allowed = maySpendCredits(db, requester)
		kid = isMinorUser(db, requester)
		return nil
	})
	if allowed {
		return ""
	}
	if kid {
		return "This reply would use a paid AI service, and this Kid account is not allowed to spend credits. A parent or guardian can allow Spend Credits or switch to a free local model."
	}
	return "This reply would use a paid AI service, and your account does not have Spend Credits. An administrator can grant Spend Credits or switch to a free local model."
}

// ---------------------------------------------------------------- prompt additions

const kidSafetyPrompt = "The person you are talking with is a child. Use simple, friendly, age-appropriate language. Never include sexual, violent, frightening, hateful or otherwise adult content, and never ask for personal information such as their full name, address, school or passwords. If they bring up something serious, upsetting or unsafe, be kind and suggest they talk with a parent, guardian or another trusted adult."

// promptExtras builds the short lines added to a bot's prompt: reaction signals and Kid safety guidance.
func (s *Server) promptExtras(channelID, botID, requester string) (signals string, kid bool) {
	_ = s.update(requester, func(t *tx) error {
		signals = reactionSignalLine(t.db, t.db.TakeReactionSignals(channelID, botID))
		if u := t.db.User(requester); u != nil {
			kid = accountProfile(t.db, u) == "kid"
		}
		return nil
	})
	return signals, kid
}

var _ = model.Human
var _ = http.StatusOK


// postSpendRefusal puts the plain-English Spend Credits refusal in the room when the reply never started.
func (s *Server) postSpendRefusal(jobID, why string) {
	var ch model.Channel
	var row messageRow
	var aud map[string]bool
	_ = s.update("", func(t *tx) error {
		j := t.db.Job(jobID)
		if j == nil {
			return nil
		}
		c := t.db.Channel(j.ChannelID)
		if c == nil {
			return nil
		}
		if j.MessageID != "" {
			if m := t.db.Message(j.ChannelID, j.MessageID); m != nil {
				return nil
			}
		}
		m := &model.Message{ID: t.db.ID("m"), ChannelID: c.ID, AuthorID: j.AgentID, Content: why, CreatedAt: t.db.NowISO(), JobID: j.ID}
		t.db.AddMessage(m)
		j.MessageID = m.ID
		ch = *c
		row = messageRow{ID: m.ID, ChannelID: m.ChannelID, AuthorID: m.AuthorID, Content: m.Content, CreatedAt: m.CreatedAt}
		aud = audChannel(t.db, c)
		return nil
	})
	if row.ID != "" {
		s.emitChannel(ch, "MESSAGE_CREATE", row)
	}
	_ = aud
}
