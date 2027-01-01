package server

import (
	"net/http"
	"regexp"
	"strings"
	"time"

	"skeinworks/shim/internal/setupclone"
	"skeinworks/shim/internal/store"
	"skeinworks/shim/internal/workers"
)

var setupCloneChatRe = regexp.MustCompile("(?i)\\b(import|bring|clone|copy)\\b.{0,40}\\b(ai setup|setup|lm studio|lmstudio|ollama|jan|gpt4all|sillytavern|anythingllm|open webui|hermes|openclaw|opencode|continue|cline|aider|characters|personas)\\b|\\bbring my ai\\b")

var setupCloneAppWords = []struct{ word, app string }{
	{"lm studio", "LM Studio"}, {"lmstudio", "LM Studio"}, {"ollama", "Ollama"}, {"sillytavern", "SillyTavern"},
	{"anythingllm", "AnythingLLM"}, {"open webui", "Open WebUI"}, {"gpt4all", "GPT4All"}, {"openclaw", "OpenClaw"},
	{"opencode", "OpenCode"}, {"hermes", "Hermes"}, {"continue", "Continue"}, {"cline", "Cline"}, {"aider", "Aider"}, {"jan", "Jan"},
}

func setupCloneChatApp(prompt string) string {
	p := strings.ToLower(prompt)
	for _, w := range setupCloneAppWords {
		if strings.Contains(p, w.word) {
			return w.app
		}
	}
	return ""
}

// setupCloneChat offers a confirm card for "import my LM Studio setup".
// Confirming only scans (read-only); the person then reviews and picks.
func (s *Server) setupCloneChat(jobID string, req workers.JobRequest, original string) bool {
	prompt := strings.TrimSpace(original)
	if prompt == "" || !setupCloneChatRe.MatchString(prompt) {
		return false
	}
	me := req.RequestedBy
	if err := s.setupCloneAdult(me); err != nil {
		return false
	}
	if !s.agentActionsEnabledFor(me) {
		return false
	}
	app := setupCloneChatApp(prompt)
	summary := "look through this computer for your AI setup and show you what can be brought into HandySwarm"
	if app != "" {
		summary = "look through this computer for your " + app + " setup and show you what can be brought into HandySwarm"
	}
	rec := &agentActionRecord{Action: "bring_ai_setup", Args: map[string]any{"app": app}, Summary: summary, RequesterID: me,
		BotID: req.AgentID, ChannelID: req.ChannelID}
	card := s.aaOpenCard(jobID, rec)
	if card == nil {
		return false
	}
	s.aaFinish(jobID, "", "I'm about to "+summary+". Nothing is copied until you review it and choose Import. Confirm?", card)
	return true
}

func (s *Server) agentActionsEnabledFor(me string) bool {
	ok := false
	_ = s.view(func(db *store.DB) error { ok = agentActionsAllowed(db, me); return nil })
	return ok
}

// setupCloneConfirmed runs after the person confirms the chat card.
func (s *Server) setupCloneConfirmed(me, app string) {
	st := s.setupClone()
	st.mu.Lock()
	st.chatApp[me] = app
	st.mu.Unlock()
}

func (s *Server) getSetupClonePendingReview(r *http.Request, me string) (any, error) {
	st := s.setupClone()
	st.mu.Lock()
	app, ok := st.chatApp[me]
	if ok {
		delete(st.chatApp, me)
	}
	st.mu.Unlock()
	if !ok {
		return map[string]any{"pending": false}, nil
	}
	res := setupclone.Scan(setupclone.DefaultRoots())
	id := "scan-" + randID()
	st.mu.Lock()
	st.scans[id] = &setupCloneScan{id: id, owner: me, created: time.Now(), res: res}
	st.mu.Unlock()
	v := setupCloneScanView(id, res, app)
	v["pending"] = true
	return v, nil
}
