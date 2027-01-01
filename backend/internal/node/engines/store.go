package engines

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const maxEndpointLen = 512

// shellChars are rejected anywhere in an endpoint or API path prefix.
const shellChars = ";&|$`<>(){}\\'\"\t\r\n *?!"

// ErrUnknownEngine is returned when a selection names an engine not in the catalog.
var ErrUnknownEngine = errors.New("engines: unknown engine")

// CustomEngine is a user-defined OpenAI-compatible local engine, added in the
// app (saved in config.json) or dropped in as <state>/engines/custom/<id>.json.
type CustomEngine struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Endpoint      string `json:"endpoint"`
	APIPathPrefix string `json:"api_path_prefix,omitempty"`
	APIKey        string `json:"api_key,omitempty"`
	Notes         string `json:"notes,omitempty"`
	// Paid marks an engine an administrator says costs money (Spend Credits permission).
	Paid bool `json:"paid,omitempty"`
}

// Config is the persisted engine choice. Endpoints holds per-engine overrides
// (custom host/port); an engine without an override uses its catalog default.
// CustomEngines holds user-defined engines added in the app.
type Config struct {
	Selected      string            `json:"selected"`
	Endpoints     map[string]string `json:"endpoints,omitempty"`
	APIKeys       map[string]string `json:"api_keys,omitempty"`
	CustomEngines []CustomEngine    `json:"custom_engines,omitempty"`
	PaidEngines map[string]bool `json:"paid_engines,omitempty"`
	OpenRouter OpenRouterRouting `json:"openrouter,omitempty"`
}

// DefaultConfig selects llama.cpp with every engine on its default endpoint.
func DefaultConfig() Config {
	return Config{Selected: IDLlamaCpp, Endpoints: map[string]string{}, APIKeys: map[string]string{}, CustomEngines: []CustomEngine{}}
}

func (c Config) clone() Config {
	out := Config{Selected: c.Selected, Endpoints: map[string]string{}, APIKeys: map[string]string{}}
	for k, v := range c.Endpoints {
		out.Endpoints[k] = v
	}
	for k, v := range c.APIKeys {
		out.APIKeys[k] = v
	}
	out.CustomEngines = append([]CustomEngine{}, c.CustomEngines...)
	out.PaidEngines = map[string]bool{}
	for k, v := range c.PaidEngines {
		out.PaidEngines[k] = v
	}
	out.OpenRouter = c.OpenRouter
	if c.OpenRouter.Only != nil {
		out.OpenRouter.Only = append([]string{}, c.OpenRouter.Only...)
	}
	if c.OpenRouter.Order != nil {
		out.OpenRouter.Order = append([]string{}, c.OpenRouter.Order...)
	}
	return out
}

// Redacted returns a copy safe for HTTP responses and logs with all API keys stripped.
func (c Config) Redacted() Config {
	out := c.clone()
	out.APIKeys = nil
	for i := range out.CustomEngines {
		out.CustomEngines[i].APIKey = ""
	}
	return out
}

// APIKeyFor returns the optional bearer API key configured for engine id.
func (c Config) APIKeyFor(id string) string {
	n := NormalizeID(id)
	if k := strings.TrimSpace(c.APIKeys[n]); k != "" {
		return k
	}
	for _, ce := range c.CustomEngines {
		if NormalizeID(ce.ID) == n && strings.TrimSpace(ce.APIKey) != "" {
			return strings.TrimSpace(ce.APIKey)
		}
	}
	return ""
}

// ValidateLoopbackEndpoint accepts an empty string (meaning "use default") or
// an http:// URL on a loopback host (localhost, 127.0.0.0/8, ::1) without
// userinfo, query, or fragment.
func ValidateLoopbackEndpoint(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	if IsOpenRouterEndpoint(s) {
		return nil
	}
	if len(s) > maxEndpointLen {
		return errors.New("engines: endpoint URL too long")
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("engines: malformed endpoint URL")
	}
	if strings.ContainsAny(s, shellChars) {
		return errors.New("engines: endpoint contains disallowed characters")
	}
	if u.Scheme != "http" {
		return errors.New("engines: endpoint must use http on loopback")
	}
	if u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return errors.New("engines: endpoint must not carry userinfo, query, or fragment")
	}
	if u.Host == "" || u.Hostname() == "" {
		return errors.New("engines: endpoint URL missing host")
	}
	h := strings.ToLower(strings.Trim(u.Hostname(), "[]"))
	if h == "localhost" {
		return nil
	}
	if ip := net.ParseIP(h); ip != nil && (ip.IsLoopback() || isPrivateLANIP(ip)) {
		return nil
	}
	return errors.New("engines: endpoint must be loopback or private LAN (127.0.0.1, localhost, or RFC1918 LAN)")
}

// isPrivateLANIP returns true for RFC1918 private LAN IPv4 addresses (10/8, 172.16/12, 192.168/16).
func isPrivateLANIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return v4[0] == 10 ||
		(v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31) ||
		(v4[0] == 192 && v4[1] == 168)
}

// Normalize validates cfg and returns a cleaned copy.
func Normalize(cfg Config) (Config, error) {
	out := cfg.clone()
	if strings.TrimSpace(out.Selected) == "" {
		out.Selected = IDLlamaCpp
	}
	out.Selected = NormalizeID(out.Selected)
	customs, err := normalizeCustomList(out.CustomEngines)
	if err != nil {
		return Config{}, err
	}
	out.CustomEngines = customs
	known := func(id string) bool {
		if _, ok := Lookup(id); ok {
			return true
		}
		for _, c := range customs {
			if c.ID == id {
				return true
			}
		}
		// A drop-in engine id is checked against the files by the Store.
		return customIDRe.MatchString(id)
	}
	if !known(out.Selected) {
		return Config{}, fmt.Errorf("%w: %q", ErrUnknownEngine, cfg.Selected)
	}
	clean := map[string]string{}
	for id, ep := range out.Endpoints {
		n := NormalizeID(id)
		if !known(n) {
			return Config{}, fmt.Errorf("%w: %q", ErrUnknownEngine, id)
		}
		ep = strings.TrimRight(strings.TrimSpace(ep), "/")
		if n == IDOpenRouter && IsOpenRouterEndpoint(ep) {
			// keep the official OpenRouter address
		} else if err := ValidateLoopbackEndpoint(ep); err != nil {
			if n == IDOpenRouter {
				return Config{}, errors.New("engines: OpenRouter address must be the official OpenRouter API address")
			}
			return Config{}, err
		}
		if ep != "" {
			clean[n] = ep
		}
	}
	out.Endpoints = clean
	cleanKeys := map[string]string{}
	for id, key := range out.APIKeys {
		n := NormalizeID(id)
		key = strings.TrimSpace(key)
		if key != "" && known(n) {
			cleanKeys[n] = key
		}
	}
	out.APIKeys = cleanKeys
	route, err := ValidateOpenRouterRouting(out.OpenRouter)
	if err != nil {
		return Config{}, err
	}
	out.OpenRouter = route
	return out, nil
}

// EndpointFor returns the effective endpoint of engine id under cfg.
func (c Config) EndpointFor(id string) string {
	n := NormalizeID(id)
	if ep := strings.TrimSpace(c.Endpoints[n]); ep != "" {
		return strings.TrimRight(ep, "/")
	}
	if e, ok := Lookup(n); ok {
		return e.DefaultEndpoint
	}
	return ""
}

// Store persists Config at <dir>/config.json (memory only when dir is empty).
type Store struct {
	mu  sync.RWMutex
	dir string
	cfg Config
}

// OpenStore loads <dir>/config.json when present.
func OpenStore(dir string) (*Store, error) {
	s := &Store{dir: strings.TrimSpace(dir), cfg: DefaultConfig()}
	if s.dir == "" {
		return s, nil
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, fmt.Errorf("engines: create state dir: %w", err)
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, "config.json"))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("engines: read config.json: %w", err)
	}
	var loaded Config
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return nil, fmt.Errorf("engines: parse config.json: %w", err)
	}
	norm, err := Normalize(loaded)
	if err != nil {
		// A damaged or unknown saved choice falls back to the default rather
		// than stopping the node from starting.
		return s, nil
	}
	s.cfg = norm
	return s, nil
}

// Get returns a copy of the current config.
func (s *Store) Get() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.clone()
}

// Patch is a partial config update. A nil field is left unchanged. An empty
// endpoint string clears that engine's override back to its default.
type Patch struct {
	Selected  *string           `json:"selected,omitempty"`
	Endpoints map[string]string `json:"endpoints,omitempty"`
	APIKeys   map[string]string `json:"api_keys,omitempty"`
	OpenRouter *OpenRouterRouting `json:"openrouter,omitempty"`
}

// APIKeyFor returns the optional bearer API key for engine id (from config or drop-in).
func (s *Store) APIKeyFor(id string) string {
	if s == nil {
		return ""
	}
	cfg := s.Get()
	if k := cfg.APIKeyFor(id); k != "" {
		return k
	}
	n := NormalizeID(id)
	drop, _ := loadDropins(s.dir)
	for _, c := range drop {
		if NormalizeID(c.ID) == n && strings.TrimSpace(c.APIKey) != "" {
			return strings.TrimSpace(c.APIKey)
		}
	}
	return ""
}

// Update validates and atomically persists a patch.
func (s *Store) Update(p Patch) (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.cfg.clone()
	if p.Selected != nil {
		next.Selected = *p.Selected
	}
	for id, ep := range p.Endpoints {
		next.Endpoints[NormalizeID(id)] = ep
	}
	if p.OpenRouter != nil {
		route, err := ValidateOpenRouterRouting(*p.OpenRouter)
		if err != nil {
			return Config{}, err
		}
		next.OpenRouter = route
	}
	for id, k := range p.APIKeys {
		n := NormalizeID(id)
		if strings.TrimSpace(k) == "" {
			delete(next.APIKeys, n)
		} else {
			next.APIKeys[n] = strings.TrimSpace(k)
		}
	}
	norm, err := Normalize(next)
	if err != nil {
		return Config{}, err
	}
	if p.Selected != nil && !IsBuiltin(norm.Selected) {
		found := false
		for _, c := range norm.CustomEngines {
			if c.ID == norm.Selected {
				found = true
			}
		}
		drop, _ := loadDropins(s.dir)
		for _, c := range drop {
			if c.ID == norm.Selected {
				found = true
			}
		}
		if !found {
			return Config{}, fmt.Errorf("%w: %q", ErrUnknownEngine, norm.Selected)
		}
	}
	if s.dir != "" {
		if err := writeAtomic(s.dir, norm); err != nil {
			return Config{}, err
		}
	}
	s.cfg = norm
	return norm.clone(), nil
}

func writeAtomic(dir string, cfg Config) error {
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("engines: encode config: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "config-*.tmp")
	if err != nil {
		return fmt.Errorf("engines: create temp config: %w", err)
	}
	name := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(raw); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, filepath.Join(dir, "config.json")); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

func normalizeCustomList(in []CustomEngine) ([]CustomEngine, error) {
	out := []CustomEngine{}
	seen := map[string]bool{}
	if len(in) > maxCustomEngines {
		return nil, fmt.Errorf("%w: too many custom engines", ErrBadCustomEngine)
	}
	for _, c := range in {
		v, err := ValidateCustomEngine(c)
		if err != nil {
			return nil, err
		}
		if seen[v.ID] {
			return nil, fmt.Errorf("%w: duplicate id %q", ErrBadCustomEngine, v.ID)
		}
		seen[v.ID] = true
		out = append(out, v)
	}
	return out, nil
}

// Engines returns the built-in catalog followed by user-defined engines
// (added in the app first, then drop-in files). A drop-in whose id matches an
// app-added engine is ignored.
func (s *Store) Engines() []Engine {
	cfg := s.Get()
	drop, _ := loadDropins(s.dir)
	out := Catalog()
	seen := map[string]bool{}
	for _, c := range cfg.CustomEngines {
		out = append(out, c.engine("config"))
		seen[c.ID] = true
	}
	for _, c := range drop {
		if !seen[c.ID] {
			out = append(out, c.engine("dropin"))
		}
	}
	return out
}

// DropinProblems lists drop-in files that were skipped, in plain words.
func (s *Store) DropinProblems() []string {
	_, p := loadDropins(s.dir)
	return p
}

// Find returns the engine (built-in or user-defined) for id.
func (s *Store) Find(id string) (Engine, bool) {
	n := NormalizeID(id)
	for _, e := range s.Engines() {
		if e.ID == n {
			return e, true
		}
	}
	return Engine{}, false
}

// EffectiveEndpoint returns the endpoint to use for engine id: its override,
// else its default (empty for the custom slot until the user sets one).
func (s *Store) EffectiveEndpoint(id string) string {
	cfg := s.Get()
	n := NormalizeID(id)
	if ep := strings.TrimSpace(cfg.Endpoints[n]); ep != "" {
		return strings.TrimRight(ep, "/")
	}
	if e, ok := s.Find(n); ok {
		return e.DefaultEndpoint
	}
	return ""
}

// Selected returns the selected engine id, falling back to llama.cpp if the
// saved selection names a custom engine that no longer exists.
func (s *Store) Selected() string {
	sel := s.Get().Selected
	if _, ok := s.Find(sel); ok {
		return sel
	}
	return IDLlamaCpp
}

func (s *Store) save(next Config) error {
	if s.dir != "" {
		return writeAtomic(s.dir, next)
	}
	return nil
}

// PutCustom adds or edits an app-defined custom engine.
func (s *Store) PutCustom(c CustomEngine) (CustomEngine, error) {
	v, err := ValidateCustomEngine(c)
	if err != nil {
		return CustomEngine{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.cfg.clone()
	replaced := false
	for i := range next.CustomEngines {
		if next.CustomEngines[i].ID == v.ID {
			next.CustomEngines[i] = v
			replaced = true
		}
	}
	if !replaced {
		next.CustomEngines = append(next.CustomEngines, v)
	}
	norm, err := Normalize(next)
	if err != nil {
		return CustomEngine{}, err
	}
	if err := s.save(norm); err != nil {
		return CustomEngine{}, err
	}
	s.cfg = norm
	return v, nil
}

// RemoveCustom deletes an app-defined custom engine. If it was selected, the
// selection returns to llama.cpp.
func (s *Store) RemoveCustom(id string) error {
	n := strings.ToLower(strings.TrimSpace(id))
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.cfg.clone()
	kept := []CustomEngine{}
	found := false
	for _, c := range next.CustomEngines {
		if c.ID == n {
			found = true
			continue
		}
		kept = append(kept, c)
	}
	if !found {
		return fmt.Errorf("%w: %q", ErrUnknownEngine, id)
	}
	next.CustomEngines = kept
	if next.Selected == n {
		next.Selected = IDLlamaCpp
	}
	norm, err := Normalize(next)
	if err != nil {
		return err
	}
	if err := s.save(norm); err != nil {
		return err
	}
	s.cfg = norm
	return nil
}

// ExternalEndpoint reports whether an engine endpoint is outside this computer and the local network.
func ExternalEndpoint(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return false
	}
	host := u.Hostname()
	if host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".lan") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return !(ip.IsLoopback() || isPrivateLANIP(ip) || ip.IsLinkLocalUnicast())
	}
	return strings.Contains(host, ".")
}
