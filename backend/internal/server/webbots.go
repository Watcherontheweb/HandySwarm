package server

// Web bots: contacts for outside bots and agents reachable at a webhook
// address (for example a Grok Bot routine webhook). A chat message that
// starts with @<name or handle> of a saved web bot goes to that bot instead
// of a local model. Local agents can use the send_to_webbot tool, which asks
// for approval first.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/chatloop"
	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/node/webbots"
	"skeinworks/shim/internal/store"
)

var (
	webBotsMu   sync.Mutex
	webBotsDir  string
	webBotsInst = map[*Server]*webbots.Store{}

	webBotTurnsMu sync.Mutex
	webBotTurns   = map[string]webBotTurn{} // local agent id -> the turn it is running
)

type webBotTurn struct {
	channelID string
	requester string
	agentID   string
}

// SetWebBotsDir sets the folder that holds the web bot contacts.
func SetWebBotsDir(dir string) {
	webBotsMu.Lock()
	defer webBotsMu.Unlock()
	webBotsDir = dir
}

func (s *Server) webBots() *webbots.Store {
	webBotsMu.Lock()
	defer webBotsMu.Unlock()
	if st, ok := webBotsInst[s]; ok {
		return st
	}
	dir := webBotsDir
	if dir == "" && s.opt.BotProfilesPath != "" {
		dir = filepath.Join(filepath.Dir(s.opt.BotProfilesPath), "webbots")
	}
	path := ""
	if dir != "" {
		path = filepath.Join(dir, "webbots.json")
	}
	st := webbots.NewStore(path)
	webBotsInst[s] = st
	return st
}

func init() {
	prev := chatRoutes
	chatRoutes = func(s *Server) {
		if prev != nil {
			prev(s)
		}
		s.handle("GET /api/webbots", s.api(s.listWebBots))
		s.handle("POST /api/webbots", s.api(s.putWebBot))
		s.handle("DELETE /api/webbots/{id}", s.api(s.deleteWebBot))
		s.handle("POST /api/webbots/{id}/test", s.api(s.testWebBot))
		s.handle("GET /api/webbots/audit", s.api(s.webBotAudit))
	}
}

func (s *Server) webBotsAdmin(me string) bool {
	ok := false
	_ = s.view(func(db *store.DB) error { ok = isAppAdmin(db, me); return nil })
	return ok
}

func (s *Server) listWebBots(r *http.Request, me string) (any, error) {
	admin := s.webBotsAdmin(me)
	st := s.webBots()
	if !admin {
		// Everyone who can chat may see the names, for @ autocomplete.
		type name struct {
			ID     string `json:"id"`
			Name   string `json:"name"`
			Handle string `json:"handle,omitempty"`
			Preset string `json:"preset"`
		}
		names := []name{}
		for _, c := range st.List() {
			names = append(names, name{c.ID, c.Name, c.Handle, c.Preset})
		}
		return map[string]any{"contacts": names, "can_manage": false, "presets": []webbots.Preset{}}, nil
	}
	return map[string]any{"contacts": st.List(), "can_manage": true, "presets": webbots.Presets()}, nil
}

func (s *Server) putWebBot(r *http.Request, me string) (any, error) {
	if !s.webBotsAdmin(me) {
		return nil, fail(http.StatusForbidden, "Only an administrator can change web bots")
	}
	var in webbots.Input
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	saved, err := s.webBots().Put(in)
	if err != nil {
		return nil, fail(http.StatusBadRequest, err.Error())
	}
	action := "webbot.add"
	if in.ID != "" {
		action = "webbot.edit"
	}
	_ = s.update(me, func(t *tx) error {
		t.audit("", action, saved.Name, "Web bot saved (preset "+saved.Preset+")", "allowed")
		return nil
	})
	return saved, nil
}

func (s *Server) deleteWebBot(r *http.Request, me string) (any, error) {
	if !s.webBotsAdmin(me) {
		return nil, fail(http.StatusForbidden, "Only an administrator can change web bots")
	}
	if err := s.webBots().Delete(r.PathValue("id")); err != nil {
		return nil, fail(http.StatusNotFound, err.Error())
	}
	return map[string]any{"ok": true}, nil
}

func (s *Server) webBotAudit(r *http.Request, me string) (any, error) {
	if !s.webBotsAdmin(me) {
		return nil, fail(http.StatusForbidden, "Only an administrator can see the web bot log")
	}
	return map[string]any{"entries": s.webBots().Audit(100)}, nil
}

func webBotMachine() string {
	h, err := os.Hostname()
	if err != nil || strings.TrimSpace(h) == "" {
		return "HandySwarm"
	}
	return h
}

func (s *Server) userName(uid string) string {
	name := uid
	_ = s.view(func(db *store.DB) error {
		if u := db.User(uid); u != nil {
			if u.Username != "" {
				name = u.Username
			} else {
				name = u.DisplayName
			}
		}
		return nil
	})
	return name
}

func (s *Server) testWebBot(r *http.Request, me string) (any, error) {
	if !s.webBotsAdmin(me) {
		return nil, fail(http.StatusForbidden, "Only an administrator can test web bots")
	}
	id := r.PathValue("id")
	c, ok := s.webBots().FindByName(id)
	if !ok {
		return nil, fail(http.StatusNotFound, "Unknown web bot")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	out := s.webBots().Send(ctx, c.ID, webbots.Message{Machine: webBotMachine(), User: s.userName(me), Text: "Test message from HandySwarm.", Source: "test"})
	return webBotOutcome{OK: out.OK, Status: out.Status, HTTPStatus: out.HTTPStatus, Attempts: out.Attempts, Reply: out.Reply, Detail: out.Detail, Bot: out.Bot}, nil
}

type webBotOutcome struct {
	OK         bool   `json:"ok"`
	Status     string `json:"status"`
	HTTPStatus int    `json:"http_status,omitempty"`
	Attempts   int    `json:"attempts"`
	Reply      string `json:"reply,omitempty"`
	Detail     string `json:"detail,omitempty"`
	Bot        string `json:"bot"`
}

// webBotNote turns a send outcome into the note shown in chat.
func webBotNote(c webbots.Contact, out webbots.Outcome) string {
	switch out.Status {
	case "replied":
		return c.Name + ": " + out.Reply
	case "sent":
		if c.Preset == webbots.PresetGrokBot {
			return "Sent to " + c.Name + "; the reply will show in your Grok Bot app."
		}
		return "Sent to " + c.Name + "."
	default:
		return "Not sent to " + c.Name + ": " + out.Detail
	}
}

// maybeWebBotMention handles a chat message that starts with @<web bot>.
// It returns true when the message was for a web bot, so no local model answers it.
func (s *Server) maybeWebBotMention(ch model.Channel, me, content string) bool {
	if !strings.HasPrefix(strings.TrimSpace(content), "@") {
		return false
	}
	human := false
	_ = s.view(func(db *store.DB) error {
		u := db.User(me)
		human = u != nil && u.AccountType == model.Human
		return nil
	})
	if !human {
		return false
	}
	c, text, ok := s.webBots().Match(content)
	if !ok {
		return false
	}
	if text == "" {
		s.postWebBotNote(ch.ID, me, "Write a message after @"+c.Name+" to send it.")
		return true
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		out := s.webBots().Send(ctx, c.ID, webbots.Message{Machine: webBotMachine(), User: s.userName(me), Text: text, ConversationID: ch.ID, Source: "mention"})
		s.postWebBotNote(ch.ID, me, webBotNote(c, out))
	}()
	return true
}

// postWebBotNote adds a note to the chat, written as a local bot so it stays
// visible after a reload (chat history shows local rows written by bots).
func (s *Server) postWebBotNote(channelID, me, content string) {
	_ = s.update(me, func(t *tx) error {
		c := t.db.Channel(channelID)
		if c == nil {
			return nil
		}
		author := ""
		if c.Kind == "dm" {
			for _, u := range c.Recipients {
				if x := t.db.User(u); x != nil && x.AccountType == model.Agent {
					author = u
				}
			}
		}
		if author == "" {
			for id, x := range t.db.AllUsers() {
				if x.AccountType == model.Agent && (author == "" || id < author) {
					author = id
				}
			}
		}
		if author == "" {
			author = me
		}
		m := &model.Message{ID: t.db.ID("m"), ChannelID: c.ID, AuthorID: author, Content: content, CreatedAt: t.db.NowISO()}
		t.db.AddMessage(m)
		t.emit("MESSAGE_CREATE", *m, audChannel(t.db, c))
		return nil
	})
}

// ---- agent tool ----

const toolSendToWebBot = "send_to_webbot"
const toolSendToGrokBot = "send_to_grokbot"

func isWebBotTool(name string) bool {
	return name == toolSendToWebBot || name == toolSendToGrokBot
}

func webBotToolDefs() []engines.ToolDef {
	schema := json.RawMessage(`{"type":"object","properties":{"bot":{"type":"string","description":"The name or @handle of the saved web bot"},"message":{"type":"string","description":"The message to send"}},"required":["bot","message"]}`)
	return []engines.ToolDef{
		engines.NewToolDef(toolSendToWebBot, "Send a message to a saved web bot, such as a Grok Bot, at its web address. Needs approval. Use it when the person asks you to contact or pass something to one of their outside bots.", schema),
	}
}

// wrapWebBotExec makes the chat tools loop able to run send_to_webbot.
func (s *Server) wrapWebBotExec(rt *chatToolsRuntime) {
	if rt == nil || rt.loop == nil || rt.loop.Exec == nil {
		return
	}
	if _, ok := rt.loop.Exec.(*webBotExec); ok {
		return
	}
	rt.loop.Exec = &webBotExec{inner: rt.loop.Exec, s: s}
}

type webBotExec struct {
	inner chatloop.Executor
	s     *Server
}

func (e *webBotExec) Capabilities() chatloop.Capabilities { return e.inner.Capabilities() }

func (e *webBotExec) Run(ctx context.Context, call chatloop.Call, auth chatloop.Authorization) (chatloop.Result, error) {
	if !isWebBotTool(call.Tool) {
		return e.inner.Run(ctx, call, auth)
	}
	if !auth.Matches(call.BotID, call.Tool, chatloop.CanonicalDigest(call.BotID, call.Tool, call.Arguments)) {
		return chatloop.Result{}, errors.New("chatwire: call is not authorized")
	}
	var a struct {
		Bot     string `json:"bot"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal([]byte(call.Arguments), &a); err != nil {
		return chatloop.Result{Content: "ERROR: invalid_arguments"}, nil
	}
	if strings.TrimSpace(a.Message) == "" {
		return chatloop.Result{Content: "ERROR: the message is empty"}, nil
	}
	c, ok := e.s.webBots().FindByName(a.Bot)
	if !ok {
		names := e.s.webBots().Names()
		if len(names) == 0 {
			return chatloop.Result{Content: "ERROR: no web bots are saved in settings"}, nil
		}
		return chatloop.Result{Content: "ERROR: no saved web bot is called " + a.Bot + ". Saved web bots: " + strings.Join(names, ", ")}, nil
	}
	webBotTurnsMu.Lock()
	turn := webBotTurns[call.BotID]
	webBotTurnsMu.Unlock()
	user := ""
	if turn.requester != "" {
		user = e.s.userName(turn.requester)
	}
	out := e.s.webBots().Send(ctx, c.ID, webbots.Message{Machine: webBotMachine(), User: user, Text: a.Message, ConversationID: turn.channelID, Source: "agent"})
	if turn.channelID != "" {
		e.s.postWebBotNote(turn.channelID, turn.requester, webBotNote(c, out))
	}
	if !out.OK {
		return chatloop.Result{Content: "ERROR: " + webBotNote(c, out)}, nil
	}
	msg := webBotNote(c, out)
	if out.Reply != "" {
		msg = c.Name + " answered: " + out.Reply
	}
	return chatloop.Result{Content: msg, Bytes: len(msg)}, nil
}

// noteWebBotTurn remembers which chat and person a local agent's turn belongs to.
func noteWebBotTurn(agentID, channelID, requester string) {
	webBotTurnsMu.Lock()
	webBotTurns[agentID] = webBotTurn{channelID: channelID, requester: requester, agentID: agentID}
	webBotTurnsMu.Unlock()
}
