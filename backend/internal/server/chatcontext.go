package server

import (
	"context"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/swarmdecomp"
	"skeinworks/shim/internal/store"
	"skeinworks/shim/internal/workers"
)

// legacyDefaultContextWindow and legacyDefaultOutputReservation are the fixed
// values every bot used to be given. A stored value equal to them means nobody
// chose it, so the real model context is used instead.
const (
	legacyDefaultContextWindow     = 32768
	legacyDefaultOutputReservation = 4096
)

// chatBudgetFor returns the context budget of the model server that answers a
// bot set to model ("auto" included). It is the same budget the job splitter
// gives that worker.
func (s *Server) chatBudgetFor(modelName string) workers.ContextBudget {
	llm := s.localLLM()
	if llm == nil {
		return workers.ChatContextBudget(context.Background(), workers.EngineEndpoint{})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return llm.ChatBudgetForModel(ctx, modelName)
}

// effectiveChatBudget applies a stored per-bot override, if one exists, on top
// of the model's real budget.
func effectiveChatBudget(a *model.AgentInfo, b workers.ContextBudget) workers.ContextBudget {
	if a == nil {
		return b
	}
	if a.ContextWindow > 0 && a.ContextWindow != legacyDefaultContextWindow {
		b.Window = a.ContextWindow
		b.OutputReservation = workers.SplitterOutputReservation(b.Window)
	}
	if a.OutputReservation > 0 && a.OutputReservation != legacyDefaultOutputReservation && a.OutputReservation < b.Window {
		b.OutputReservation = a.OutputReservation
	}
	return b
}

// applyChatContext fills a bot's shown context window and output reservation
// with the real numbers of the model that answers it.
func (s *Server) applyChatContext(u *model.User) {
	if u == nil || u.Agent == nil || u.AccountType != model.Agent {
		return
	}
	b := effectiveChatBudget(u.Agent, s.chatBudgetFor(u.Agent.Model))
	u.Agent.ContextWindow = b.Window
	u.Agent.OutputReservation = b.OutputReservation
}

func estimateChatTokens(text string) int {
	return swarmdecomp.EstimateTokens(text, "")
}

// fitHistory drops the oldest turns until the conversation fits the model's
// window with room left for the answer. fixed is the token cost of everything
// that is always sent (system prompt, current message).
func fitHistory[T any](items []T, text func(T) string, fixed int, b workers.ContextBudget) ([]T, int) {
	avail := b.Window - b.OutputReservation
	used := fixed
	costs := make([]int, len(items))
	for i, it := range items {
		costs[i] = estimateChatTokens(text(it)) + 4 // per-message overhead
		used += costs[i]
	}
	start := 0
	for start < len(items) && used > avail {
		used -= costs[start]
		start++
	}
	return items[start:], used
}

// trimJobHistory shortens a bot's chat history so it fits the real context
// window of the model that answers it, keeping room for the answer.
func (s *Server) trimJobHistory(req *workers.JobRequest) {
	var stored *model.AgentInfo
	_ = s.view(func(db *store.DB) error {
		if a := db.User(req.AgentID); a != nil && a.Agent != nil {
			cp := *a.Agent
			stored = &cp
		}
		return nil
	})
	b := effectiveChatBudget(stored, s.chatBudgetFor(req.PinnedModel))
	fixed := estimateChatTokens(req.Prompt) + estimateChatTokens(req.Directives) + estimateChatTokens(req.SoulFile) + estimateChatTokens(req.ReactionSignals) + 512
	for _, sn := range req.HistorySnippets {
		fixed += estimateChatTokens(sn.Content) + 8
	}
	h, used := fitHistory(req.History, func(m workers.ChatMessage) string { return m.Content }, fixed, b)
	req.History = h
	for len(req.HistorySnippets) > 0 && used > b.Window-b.OutputReservation {
		last := req.HistorySnippets[len(req.HistorySnippets)-1]
		used -= estimateChatTokens(last.Content) + 8
		req.HistorySnippets = req.HistorySnippets[:len(req.HistorySnippets)-1]
	}
	s.recordContextUsed(req.AgentID, used, b)
}

// recordContextUsed stores how much of the window the next answer's prompt
// takes, so the bot's context meter shows a real figure.
func (s *Server) recordContextUsed(agentID string, used int, b workers.ContextBudget) {
	if used < 0 {
		used = 0
	}
	_ = s.update(agentID, func(t *tx) error {
		u := t.db.User(agentID)
		if u == nil || u.Agent == nil {
			return nil
		}
		u.Agent.ContextUsed = used
		t.db.AddUser(u)
		return nil
	})
}

// fitToolRows drops the oldest messages of a tool-enabled bot's conversation
// until it fits the real context window of the model that answers it.
func (s *Server) fitToolRows(req workers.JobRequest, rows []messageRow) []messageRow {
	var stored *model.AgentInfo
	_ = s.view(func(db *store.DB) error {
		if a := db.User(req.AgentID); a != nil && a.Agent != nil {
			cp := *a.Agent
			stored = &cp
		}
		return nil
	})
	b := effectiveChatBudget(stored, s.chatBudgetFor(req.PinnedModel))
	fixed := estimateChatTokens(req.Prompt) + estimateChatTokens(req.Directives) + estimateChatTokens(req.SoulFile) + estimateChatTokens(req.ReactionSignals) + 1024
	for _, sn := range req.HistorySnippets {
		fixed += estimateChatTokens(sn.Content) + 8
	}
	out, _ := fitHistory(rows, func(r messageRow) string {
		n := r.Content
		for _, tc := range r.ToolCalls {
			n += tc.Result
		}
		return n
	}, fixed, b)
	return out
}
