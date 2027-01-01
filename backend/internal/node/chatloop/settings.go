package chatloop

import (
	"errors"
	"sync"

	"skeinworks/shim/internal/guardrails"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
)

// ToolSettings is the per-bot "Allow workspace tools" switch. It is off
// for every bot until an adult administrator or the bot's adult owner
// turns it on.
type ToolSettings struct {
	mu      sync.Mutex
	enabled map[string]bool
	paused  map[string]bool
}

// NewToolSettings returns settings with tools off for every bot.
func NewToolSettings() *ToolSettings {
	return &ToolSettings{enabled: map[string]bool{}, paused: map[string]bool{}}
}

func (s *ToolSettings) ToolsEnabled(botID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enabled[botID]
}

func (s *ToolSettings) Paused(botID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.paused[botID]
}

// Pause stops tool use for a bot until an owner unpauses it.
func (s *ToolSettings) Pause(botID string) {
	s.mu.Lock()
	s.paused[botID] = true
	s.mu.Unlock()
}

// Unpause clears a pause. The caller must check the actor is the agent
// owner or workspace owner.
func (s *ToolSettings) Unpause(botID string) {
	s.mu.Lock()
	delete(s.paused, botID)
	s.mu.Unlock()
}

// CanChangeTools reports whether actor may turn tools on or off for bot.
// Only an adult human who is the workspace owner, an administrator, or the
// bot's owner (holding UseTools) may.
func CanChangeTools(w guardrails.World, actorID, botID string) bool {
	a := w.Users[actorID]
	if a == nil || a.AccountType != model.Human || a.IsMinor {
		return false
	}
	bot := w.Users[botID]
	if bot == nil || bot.AccountType != model.Agent {
		return false
	}
	eff := guardrails.EffectivePerms(w, actorID).Effective
	if w.Guild != nil && w.Guild.OwnerID == actorID {
		return true
	}
	if perms.Has(eff, perms.Administrator) {
		return true
	}
	if bot.OwnerID != nil && *bot.OwnerID == actorID && perms.Has(eff, perms.UseTools) {
		return true
	}
	return false
}

// SetToolsEnabled changes the switch after checking who is asking.
func (s *ToolSettings) SetToolsEnabled(w guardrails.World, actorID, botID string, on bool) error {
	if !CanChangeTools(w, actorID, botID) {
		return errors.New("chatloop: only an adult administrator or the bot's adult owner may change workspace tools")
	}
	s.mu.Lock()
	s.enabled[botID] = on
	s.mu.Unlock()
	return nil
}
