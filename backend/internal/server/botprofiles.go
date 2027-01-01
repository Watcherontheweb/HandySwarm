package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"skeinworks/shim/internal/botpreset"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/workers"
)

// BotProfileMeta holds per-bot personality, directives, soul file, voice,
// avatar icon, approval level, and archive/delete flags persisted alongside
// the GUI database without altering the hashed SQLite schema.
type BotProfileMeta struct {
	Directives    string `json:"directives,omitempty"`
	SoulFile      string `json:"soul_file,omitempty"`
	Voice         string `json:"voice,omitempty"`
	AvatarIcon    string `json:"avatar_icon,omitempty"`
	ApprovalLevel string `json:"approval_level,omitempty"`
	Archived      bool   `json:"archived,omitempty"`
	Deleted       bool   `json:"deleted,omitempty"`
	// AgentSoftware is the agent program that answers this bot ("" = the local model directly).
	AgentSoftware string `json:"agent_software,omitempty"`
	// OwnLine reserves a model-server line for this bot.
	OwnLine bool `json:"own_line,omitempty"`
	// ToolsEnabled is the "Allow workspace tools" switch. Off by default.
	ToolsEnabled bool `json:"tools_enabled,omitempty"`
	// AnswerWith is a specific model, paired computer, API agent or web bot.
	AnswerWith string `json:"answer_with,omitempty"`
	// TaskAnswers maps a task class to the choice that answers it.
	TaskAnswers map[string]string `json:"task_answers,omitempty"`
	// Temperature is a sampling temperature imported from another app preset.
	Temperature *float64 `json:"temperature,omitempty"`
	// Sampling holds other generation settings imported from another app preset.
	Sampling *botpreset.Sampling `json:"sampling,omitempty"`
}

type botProfileStore struct {
	mu   sync.Mutex
	path string
	data map[string]BotProfileMeta
}

func newBotProfileStore(path string) *botProfileStore {
	s := &botProfileStore{path: path, data: map[string]BotProfileMeta{}}
	if path != "" {
		if b, err := os.ReadFile(path); err == nil {
			_ = json.Unmarshal(b, &s.data)
		}
	}
	if s.data == nil {
		s.data = map[string]BotProfileMeta{}
	}
	return s
}

func (b *botProfileStore) Get(id string) (BotProfileMeta, bool) {
	if b == nil {
		return BotProfileMeta{}, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	m, ok := b.data[id]
	return m, ok
}

// Set stores a bot's profile and saves it. If saving fails, the in-memory profile is put back as it was and the
// error is returned, so callers can tell the person the change was not saved.
func (b *botProfileStore) Set(id string, m BotProfileMeta) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	prev, had := b.data[id]
	b.data[id] = m
	if err := b.saveLocked(); err != nil {
		if had {
			b.data[id] = prev
		} else {
			delete(b.data, id)
		}
		return err
	}
	return nil
}

func (b *botProfileStore) saveLocked() error {
	if b.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(b.path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(b.data, "", "  ")
	if err != nil {
		return err
	}
	tmp := b.path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, 10), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, b.path)
}

// botProfileSaveFailed is the answer when bot settings could not be written to disk.
func botProfileSaveFailed() error {
	return fail(http.StatusInternalServerError, "Could not save the bot settings. Please try again.")
}

func (b *botProfileStore) applyToUser(u *model.User) {
	if b == nil || u == nil || u.Agent == nil {
		return
	}
	m, ok := b.Get(u.ID)
	if !ok {
		return
	}
	u.Agent.Directives = m.Directives
	u.Agent.SoulFile = m.SoulFile
	u.Agent.Voice = m.Voice
	u.Agent.AvatarIcon = m.AvatarIcon
	u.Agent.ApprovalLevel = m.ApprovalLevel
	u.Agent.Archived = m.Archived
	u.Agent.AgentSoftware = m.AgentSoftware
	u.Agent.OwnLine = m.OwnLine
	u.Agent.ToolsEnabled = m.ToolsEnabled
}

// ownLineBots lists, in a fixed order, the live bots that asked for their own
// model-server line. Bots answered by an agent that talks to the model on its
// own (Hermes, OpenClaw) cannot use a reserved line and are left out.
func (b *botProfileStore) ownLineBots() []string {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var ids []string
	for id, m := range b.data {
		if m.OwnLine && !m.Deleted && !m.Archived && m.AgentSoftware != workers.AgentHermes && m.AgentSoftware != workers.AgentOpenClaw {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

// lineRank is a bot's place in ownLineBots, or -1.
func lineRank(ids []string, id string) int {
	for i, x := range ids {
		if x == id {
			return i
		}
	}
	return -1
}

func (b *botProfileStore) isDeleted(id string) bool {
	if b == nil {
		return false
	}
	m, ok := b.Get(id)
	return ok && m.Deleted
}

func (b *botProfileStore) filterReady(r *model.ReadyPayload) {
	if b == nil || r == nil {
		return
	}
	outUsers := make([]model.User, 0, len(r.Users))
	for _, u := range r.Users {
		if u.AccountType == model.Agent && b.isDeleted(u.ID) {
			continue
		}
		uCopy := u
		if uCopy.Agent != nil {
			ag := *uCopy.Agent
			uCopy.Agent = &ag
			b.applyToUser(&uCopy)
		}
		outUsers = append(outUsers, uCopy)
	}
	r.Users = outUsers
	outCh := make([]model.Channel, 0, len(r.Channels))
	for _, c := range r.Channels {
		if c.Kind == "dm" {
			skip := false
			for _, rec := range c.Recipients {
				if b.isDeleted(rec) {
					skip = true
					break
				}
			}
			if skip {
				continue
			}
		}
		outCh = append(outCh, c)
	}
	r.Channels = outCh
}
