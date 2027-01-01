// Package frontman holds SkeinWorks' default v1 Frontman (Ringleader) role
// configuration and prompt routing logic.
//
// In v1, Frontman is the default interaction architecture: a fast,
// command-friendly Frontman model talks directly with the user, handles
// everyday/quick prompts and commands itself, and delegates heavy research,
// coding, or deep-reasoning tasks to smarter specialist models so heavy-model
// compute is used only where needed. Making Frontman a switchable option for
// alternate interaction styles is reserved for a future v2 release.
package frontman

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	// RoleFrontman is the default v1 interaction role.
	RoleFrontman = "frontman"

	// LeadModelLabel is the customer-facing name for the coordinating model.
	LeadModelLabel = "Lead model"

	// Task categories used by the Frontman router.
	CategoryQuick     = "quick"
	CategoryCommand   = "command"
	CategoryResearch  = "research"
	CategoryCoding    = "coding"
	CategoryReasoning = "reasoning"

	DefaultMinHeavyChars = 220
	minHeavyCharsFloor   = 40
	minHeavyCharsCeil    = 4000

	DefaultSystemPrompt = "You are the lead model, a fast and helpful command-friendly assistant. Answer everyday questions directly and concisely; heavy research, coding, and deep reasoning tasks are delegated to specialist models."

	configFileName = "config.json"
)

// ErrBadConfig is returned when a Frontman config patch contains invalid values.
var ErrBadConfig = errors.New("frontman: invalid config")

// FrontmanBinding identifies the fast, command-friendly default model/engine.
type FrontmanBinding struct {
	// EngineID selects the inference engine (empty means use the node's selected engine).
	EngineID string `json:"engine_id,omitempty"`
	// Model selects the model name on that engine (empty means engine default).
	Model string `json:"model,omitempty"`
	// SystemPrompt is an optional short persona/command prompt for Frontman.
	SystemPrompt string `json:"system_prompt,omitempty"`
}

// SpecialistConfig defines one specialist/heavy model binding for delegated tasks.
type SpecialistConfig struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	Category string `json:"category"`
	EngineID string `json:"engine_id,omitempty"`
	Model    string `json:"model,omitempty"`
	Enabled  bool   `json:"enabled"`
}

// RoutingPolicy controls how Frontman classifies and delegates prompts.
type RoutingPolicy struct {
	AutoDelegate          bool     `json:"auto_delegate"`
	MinHeavyChars         int      `json:"min_heavy_chars"`
	AllowExplicitOverride bool     `json:"allow_explicit_override"`
	FallbackToFrontman    bool     `json:"fallback_to_frontman"`
	Categories            []string `json:"categories"`
}

// Config is the persisted Frontman configuration.
type Config struct {
	// Role is always "frontman" in v1 (alternate interaction modes are a future v2 option).
	Role        string             `json:"role"`
	Frontman    FrontmanBinding    `json:"frontman"`
	Specialists []SpecialistConfig `json:"specialists"`
	Routing     RoutingPolicy      `json:"routing"`
	// BackgroundChat is the "Quick chat while big jobs run in the background" switch.
	// Nil means automatic: on when a fast model and at least one heavier model or
	// the swarm are available.
	BackgroundChat *bool `json:"background_chat,omitempty"`
}

// FrontmanBindingPatch updates fields of FrontmanBinding.
type FrontmanBindingPatch struct {
	EngineID     *string `json:"engine_id,omitempty"`
	Model        *string `json:"model,omitempty"`
	SystemPrompt *string `json:"system_prompt,omitempty"`
}

// RoutingPolicyPatch updates fields of RoutingPolicy.
type RoutingPolicyPatch struct {
	AutoDelegate          *bool     `json:"auto_delegate,omitempty"`
	MinHeavyChars         *int      `json:"min_heavy_chars,omitempty"`
	AllowExplicitOverride *bool     `json:"allow_explicit_override,omitempty"`
	FallbackToFrontman    *bool     `json:"fallback_to_frontman,omitempty"`
	Categories            *[]string `json:"categories,omitempty"`
}

// Patch applies a partial update to Config.
type Patch struct {
	Frontman    *FrontmanBindingPatch `json:"frontman,omitempty"`
	Specialists *[]SpecialistConfig   `json:"specialists,omitempty"`
	Routing     *RoutingPolicyPatch   `json:"routing,omitempty"`
	// BackgroundChat sets the switch; BackgroundChatAuto (true) returns it to automatic.
	BackgroundChat     *bool `json:"background_chat,omitempty"`
	BackgroundChatAuto *bool `json:"background_chat_auto,omitempty"`
}

// DefaultConfig returns the v1 default Frontman configuration.
func DefaultConfig() Config {
	return Config{
		Role: RoleFrontman,
		Frontman: FrontmanBinding{
			SystemPrompt: DefaultSystemPrompt,
		},
		Specialists: []SpecialistConfig{
			{
				ID:       CategoryResearch,
				Label:    "Research Specialist",
				Category: CategoryResearch,
				Enabled:  true,
			},
			{
				ID:       CategoryCoding,
				Label:    "Coding Specialist",
				Category: CategoryCoding,
				Enabled:  true,
			},
			{
				ID:       CategoryReasoning,
				Label:    "Deep Reasoning Specialist",
				Category: CategoryReasoning,
				Enabled:  true,
			},
		},
		Routing: RoutingPolicy{
			AutoDelegate:          true,
			MinHeavyChars:         DefaultMinHeavyChars,
			AllowExplicitOverride: true,
			FallbackToFrontman:    true,
			Categories:            []string{CategoryResearch, CategoryCoding, CategoryReasoning},
		},
	}
}

func validSpecialistCategory(cat string) bool {
	switch cat {
	case CategoryResearch, CategoryCoding, CategoryReasoning:
		return true
	default:
		return false
	}
}

func defaultSpecialistLabel(cat string) string {
	switch cat {
	case CategoryResearch:
		return "Research Specialist"
	case CategoryCoding:
		return "Coding Specialist"
	case CategoryReasoning:
		return "Deep Reasoning Specialist"
	default:
		return "Specialist"
	}
}

func normalize(c Config) (Config, error) {
	// v1 always runs Frontman as the default role.
	c.Role = RoleFrontman
	c.Frontman.EngineID = strings.TrimSpace(c.Frontman.EngineID)
	c.Frontman.Model = strings.TrimSpace(c.Frontman.Model)
	c.Frontman.SystemPrompt = strings.TrimSpace(c.Frontman.SystemPrompt)
	if c.Frontman.SystemPrompt == "" {
		c.Frontman.SystemPrompt = DefaultSystemPrompt
	}

	if c.Routing.MinHeavyChars <= 0 {
		c.Routing.MinHeavyChars = DefaultMinHeavyChars
	}
	if c.Routing.MinHeavyChars < minHeavyCharsFloor {
		c.Routing.MinHeavyChars = minHeavyCharsFloor
	}
	if c.Routing.MinHeavyChars > minHeavyCharsCeil {
		c.Routing.MinHeavyChars = minHeavyCharsCeil
	}

	seenCats := map[string]bool{}
	cleanCats := make([]string, 0, len(c.Routing.Categories))
	for _, raw := range c.Routing.Categories {
		cat := strings.ToLower(strings.TrimSpace(raw))
		if !validSpecialistCategory(cat) {
			return Config{}, fmt.Errorf("%w: unknown routing category %q", ErrBadConfig, raw)
		}
		if !seenCats[cat] {
			seenCats[cat] = true
			cleanCats = append(cleanCats, cat)
		}
	}
	c.Routing.Categories = cleanCats

	if len(c.Specialists) == 0 {
		c.Specialists = DefaultConfig().Specialists
	} else {
		seenIDs := map[string]bool{}
		cleanSpecs := make([]SpecialistConfig, 0, len(c.Specialists))
		for _, s := range c.Specialists {
			cat := strings.ToLower(strings.TrimSpace(s.Category))
			if !validSpecialistCategory(cat) {
				return Config{}, fmt.Errorf("%w: invalid specialist category %q", ErrBadConfig, s.Category)
			}
			id := strings.ToLower(strings.TrimSpace(s.ID))
			if id == "" {
				id = cat
			}
			if seenIDs[id] {
				return Config{}, fmt.Errorf("%w: duplicate specialist id %q", ErrBadConfig, id)
			}
			seenIDs[id] = true
			label := strings.TrimSpace(s.Label)
			if label == "" {
				label = defaultSpecialistLabel(cat)
			}
			cleanSpecs = append(cleanSpecs, SpecialistConfig{
				ID:       id,
				Label:    label,
				Category: cat,
				EngineID: strings.TrimSpace(s.EngineID),
				Model:    strings.TrimSpace(s.Model),
				Enabled:  s.Enabled,
			})
		}
		c.Specialists = cleanSpecs
	}
	return c, nil
}

func cloneConfig(c Config) Config {
	out := c
	if c.BackgroundChat != nil {
		v := *c.BackgroundChat
		out.BackgroundChat = &v
	}
	if c.Specialists != nil {
		out.Specialists = make([]SpecialistConfig, len(c.Specialists))
		copy(out.Specialists, c.Specialists)
	}
	if c.Routing.Categories != nil {
		out.Routing.Categories = make([]string, len(c.Routing.Categories))
		copy(out.Routing.Categories, c.Routing.Categories)
	}
	return out
}

// Store persists Frontman configuration atomically under dir/config.json with
// 0600 permissions. An empty dir keeps settings in memory only.
type Store struct {
	mu  sync.Mutex
	dir string
	cfg Config
}

// OpenStore opens or initializes a Frontman config store in dir.
func OpenStore(dir string) (*Store, error) {
	s := &Store{
		dir: strings.TrimSpace(dir),
		cfg: DefaultConfig(),
	}
	if s.dir == "" {
		return s, nil
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, configFileName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, fmt.Errorf("frontman: read config: %w", err)
	}
	var loaded Config
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return nil, fmt.Errorf("frontman: decode config: %w", err)
	}
	norm, err := normalize(loaded)
	if err != nil {
		return nil, err
	}
	s.cfg = norm
	return s, nil
}

// Get returns a copy of the current Frontman configuration.
func (s *Store) Get() Config {
	if s == nil {
		return DefaultConfig()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneConfig(s.cfg)
}

// Update validates, persists, and returns the updated Frontman configuration.
func (s *Store) Update(p Patch) (Config, error) {
	if s == nil {
		return Config{}, errors.New("frontman: nil store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	next := cloneConfig(s.cfg)
	if p.BackgroundChatAuto != nil && *p.BackgroundChatAuto {
		next.BackgroundChat = nil
	} else if p.BackgroundChat != nil {
		v := *p.BackgroundChat
		next.BackgroundChat = &v
	}
	if p.Frontman != nil {
		if p.Frontman.EngineID != nil {
			next.Frontman.EngineID = *p.Frontman.EngineID
		}
		if p.Frontman.Model != nil {
			next.Frontman.Model = *p.Frontman.Model
		}
		if p.Frontman.SystemPrompt != nil {
			next.Frontman.SystemPrompt = *p.Frontman.SystemPrompt
		}
	}
	if p.Specialists != nil {
		next.Specialists = make([]SpecialistConfig, len(*p.Specialists))
		copy(next.Specialists, *p.Specialists)
	}
	if p.Routing != nil {
		if p.Routing.AutoDelegate != nil {
			next.Routing.AutoDelegate = *p.Routing.AutoDelegate
		}
		if p.Routing.MinHeavyChars != nil {
			next.Routing.MinHeavyChars = *p.Routing.MinHeavyChars
		}
		if p.Routing.AllowExplicitOverride != nil {
			next.Routing.AllowExplicitOverride = *p.Routing.AllowExplicitOverride
		}
		if p.Routing.FallbackToFrontman != nil {
			next.Routing.FallbackToFrontman = *p.Routing.FallbackToFrontman
		}
		if p.Routing.Categories != nil {
			next.Routing.Categories = make([]string, len(*p.Routing.Categories))
			copy(next.Routing.Categories, *p.Routing.Categories)
		}
	}

	norm, err := normalize(next)
	if err != nil {
		return Config{}, err
	}
	if s.dir != "" {
		data, err := json.MarshalIndent(norm, "", "  ")
		if err != nil {
			return Config{}, fmt.Errorf("frontman: encode config: %w", err)
		}
		data = append(data, '\n')
		if err := writeAtomic(s.dir, configFileName, data); err != nil {
			return Config{}, err
		}
	}
	s.cfg = norm
	return cloneConfig(norm), nil
}

func writeAtomic(dir, name string, data []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("frontman: create state dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, name+".tmp-*")
	if err != nil {
		return fmt.Errorf("frontman: create temp config: %w", err)
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("frontman: chmod temp config: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("frontman: write temp config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("frontman: sync temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("frontman: close temp config: %w", err)
	}
	if err := os.Rename(tmpPath, filepath.Join(dir, name)); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("frontman: replace config: %w", err)
	}
	return nil
}
