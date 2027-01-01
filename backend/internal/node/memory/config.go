// Package memory holds SkeinWorks' memory-backend choice and an optional,
// cleanly decoupled client for a user-run external Honcho memory server.
//
// SkeinWorks bundles no Honcho code and no Honcho dependencies: the external
// server is reached only over plain HTTP on loopback or the household LAN,
// using Honcho's documented REST routes. The built-in memory (native Go +
// SQLite) stays the default.
package memory

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

const (
	// BackendBuiltin is the default: SkeinWorks' own lean native memory.
	BackendBuiltin = "builtin"
	// BackendHoncho is the optional external Honcho server.
	BackendHoncho = "honcho_external"

	DefaultEndpoint  = "http://127.0.0.1:8000"
	DefaultWorkspace = "skeinworks"
	DefaultTimeoutMS = 1500
	minTimeoutMS     = 100
	maxTimeoutMS     = 10000

	maxEndpointLen = 512
	maxAPIKeyLen   = 4096

	configFile = "config.json"
	keyFile    = "honcho.key"
)

// shellChars are rejected anywhere in an endpoint or identifier.
const shellChars = ";&|$`<>(){}\\'\"\t\r\n *?!"

var (
	ErrBadEndpoint = errors.New("memory: endpoint must be http on this computer or a private home-network address")
	ErrBadConfig   = errors.New("memory: invalid configuration")
)

var idRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$`)

// HonchoConfig is the external Honcho connection. The API key is never part
// of this struct; only APIKeySet reports whether one is stored.
type HonchoConfig struct {
	Endpoint          string `json:"endpoint"`
	WorkspaceID       string `json:"workspace_id"`
	APIKeySet         bool   `json:"api_key_set"`
	FallbackToBuiltin bool   `json:"fallback_to_builtin"`
	TimeoutMS         int    `json:"timeout_ms"`
}

// Config is the persisted memory choice.
type Config struct {
	Backend string       `json:"backend"`
	Honcho  HonchoConfig `json:"honcho"`
}

// diskConfig is what config.json stores (no key, no derived flags).
type diskConfig struct {
	Backend string `json:"backend"`
	Honcho  struct {
		Endpoint          string `json:"endpoint"`
		WorkspaceID       string `json:"workspace_id"`
		FallbackToBuiltin bool   `json:"fallback_to_builtin"`
		TimeoutMS         int    `json:"timeout_ms"`
	} `json:"honcho"`
}

// DefaultConfig uses built-in memory with the standard external defaults.
func DefaultConfig() Config {
	return Config{Backend: BackendBuiltin, Honcho: HonchoConfig{
		Endpoint: DefaultEndpoint, WorkspaceID: DefaultWorkspace, FallbackToBuiltin: true, TimeoutMS: DefaultTimeoutMS,
	}}
}

// isLocalOrPrivate reports whether host is loopback or a private LAN address.
func isLocalOrPrivate(host string) bool {
	h := strings.ToLower(strings.Trim(host, "[]"))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

// ValidateEndpoint accepts an http:// URL on loopback (localhost,
// 127.0.0.0/8, ::1) or an RFC 1918 / unique-local private address, without
// userinfo, query, fragment, or shell characters. Host names other than
// localhost and public internet addresses are refused.
func ValidateEndpoint(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fmt.Errorf("%w: empty", ErrBadEndpoint)
	}
	if len(s) > maxEndpointLen {
		return fmt.Errorf("%w: too long", ErrBadEndpoint)
	}
	if strings.ContainsAny(s, shellChars) {
		return fmt.Errorf("%w: disallowed characters", ErrBadEndpoint)
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("%w: malformed", ErrBadEndpoint)
	}
	if u.Scheme != "http" {
		return fmt.Errorf("%w: must start with http://", ErrBadEndpoint)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%w: no userinfo, query, or fragment", ErrBadEndpoint)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("%w: missing host", ErrBadEndpoint)
	}
	if p := u.Port(); p != "" {
		for _, c := range p {
			if c < '0' || c > '9' {
				return fmt.Errorf("%w: bad port", ErrBadEndpoint)
			}
		}
	}
	if !isLocalOrPrivate(u.Hostname()) {
		return ErrBadEndpoint
	}
	return nil
}

// ValidateID checks a workspace, peer, or session identifier.
func ValidateID(kind, id string) error {
	if !idRe.MatchString(id) || strings.ContainsAny(id, shellChars) {
		return fmt.Errorf("%w: %s must be 1-100 letters, digits, '.', '_', ':' or '-'", ErrBadConfig, kind)
	}
	return nil
}

func normalize(c Config) (Config, error) {
	out := c
	out.Backend = strings.ToLower(strings.TrimSpace(out.Backend))
	if out.Backend == "" {
		out.Backend = BackendBuiltin
	}
	if out.Backend != BackendBuiltin && out.Backend != BackendHoncho {
		return Config{}, fmt.Errorf("%w: backend must be builtin or honcho_external", ErrBadConfig)
	}
	out.Honcho.Endpoint = strings.TrimRight(strings.TrimSpace(out.Honcho.Endpoint), "/")
	if out.Honcho.Endpoint == "" {
		out.Honcho.Endpoint = DefaultEndpoint
	}
	if err := ValidateEndpoint(out.Honcho.Endpoint); err != nil {
		return Config{}, err
	}
	out.Honcho.WorkspaceID = strings.TrimSpace(out.Honcho.WorkspaceID)
	if out.Honcho.WorkspaceID == "" {
		out.Honcho.WorkspaceID = DefaultWorkspace
	}
	if err := ValidateID("workspace_id", out.Honcho.WorkspaceID); err != nil {
		return Config{}, err
	}
	if out.Honcho.TimeoutMS == 0 {
		out.Honcho.TimeoutMS = DefaultTimeoutMS
	}
	if out.Honcho.TimeoutMS < minTimeoutMS || out.Honcho.TimeoutMS > maxTimeoutMS {
		return Config{}, fmt.Errorf("%w: timeout_ms must be %d-%d", ErrBadConfig, minTimeoutMS, maxTimeoutMS)
	}
	return out, nil
}

// Patch is a partial update. Nil fields are left unchanged.
type Patch struct {
	Backend *string      `json:"backend,omitempty"`
	Honcho  *HonchoPatch `json:"honcho,omitempty"`
}

// HonchoPatch updates the external connection. APIKey, when non-empty,
// replaces the stored key; ClearAPIKey removes it.
type HonchoPatch struct {
	Endpoint          *string `json:"endpoint,omitempty"`
	WorkspaceID       *string `json:"workspace_id,omitempty"`
	FallbackToBuiltin *bool   `json:"fallback_to_builtin,omitempty"`
	TimeoutMS         *int    `json:"timeout_ms,omitempty"`
	APIKey            *string `json:"api_key,omitempty"`
	ClearAPIKey       bool    `json:"clear_api_key,omitempty"`
}

// Store persists Config at <dir>/config.json and the API key separately at
// <dir>/honcho.key, both 0600. An empty dir keeps everything in memory.
type Store struct {
	mu  sync.RWMutex
	dir string
	cfg Config
	key string
}

// OpenStore loads saved settings; damaged files fall back to defaults.
func OpenStore(dir string) (*Store, error) {
	s := &Store{dir: strings.TrimSpace(dir), cfg: DefaultConfig()}
	if s.dir == "" {
		return s, nil
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, fmt.Errorf("memory: state directory: %w", err)
	}
	if raw, err := os.ReadFile(filepath.Join(s.dir, configFile)); err == nil {
		var d diskConfig
		if json.Unmarshal(raw, &d) == nil {
			c := DefaultConfig()
			c.Backend = d.Backend
			if d.Honcho.Endpoint != "" {
				c.Honcho.Endpoint = d.Honcho.Endpoint
			}
			if d.Honcho.WorkspaceID != "" {
				c.Honcho.WorkspaceID = d.Honcho.WorkspaceID
			}
			c.Honcho.FallbackToBuiltin = d.Honcho.FallbackToBuiltin
			if d.Honcho.TimeoutMS != 0 {
				c.Honcho.TimeoutMS = d.Honcho.TimeoutMS
			}
			// fallback default true cannot be told apart from a saved false
			// by zero value; diskConfig keeps the saved value explicitly below.
			var probe struct {
				Honcho map[string]json.RawMessage `json:"honcho"`
			}
			_ = json.Unmarshal(raw, &probe)
			if _, ok := probe.Honcho["fallback_to_builtin"]; !ok {
				c.Honcho.FallbackToBuiltin = true
			}
			if n, err := normalize(c); err == nil {
				s.cfg = n
			}
		}
	}
	if raw, err := os.ReadFile(filepath.Join(s.dir, keyFile)); err == nil {
		s.key = strings.TrimSpace(string(raw))
	}
	return s, nil
}

// Get returns the current config with APIKeySet filled in (never the key).
func (s *Store) Get() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c := s.cfg
	c.Honcho.APIKeySet = s.key != ""
	return c
}

// apiKey returns the stored key for outbound calls only.
func (s *Store) apiKey() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.key
}

// Update validates and atomically persists a patch.
func (s *Store) Update(p Patch) (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.cfg
	key := s.key
	if p.Backend != nil {
		next.Backend = *p.Backend
	}
	if h := p.Honcho; h != nil {
		if h.Endpoint != nil {
			next.Honcho.Endpoint = *h.Endpoint
			if strings.TrimSpace(*h.Endpoint) == "" {
				next.Honcho.Endpoint = DefaultEndpoint
			}
		}
		if h.WorkspaceID != nil {
			next.Honcho.WorkspaceID = *h.WorkspaceID
		}
		if h.FallbackToBuiltin != nil {
			next.Honcho.FallbackToBuiltin = *h.FallbackToBuiltin
		}
		if h.TimeoutMS != nil {
			next.Honcho.TimeoutMS = *h.TimeoutMS
			if *h.TimeoutMS == 0 {
				next.Honcho.TimeoutMS = DefaultTimeoutMS
			}
		}
		if h.ClearAPIKey {
			key = ""
		}
		if h.APIKey != nil && strings.TrimSpace(*h.APIKey) != "" {
			k := strings.TrimSpace(*h.APIKey)
			if len(k) > maxAPIKeyLen || strings.ContainsAny(k, "\r\n\t ") {
				return Config{}, fmt.Errorf("%w: bad api_key", ErrBadConfig)
			}
			key = k
		}
	}
	norm, err := normalize(next)
	if err != nil {
		return Config{}, err
	}
	if s.dir != "" {
		if key != s.key {
			if key == "" {
				if err := os.Remove(filepath.Join(s.dir, keyFile)); err != nil && !os.IsNotExist(err) {
					return Config{}, fmt.Errorf("memory: clear key: %w", err)
				}
			} else if err := writeAtomic(s.dir, keyFile, []byte(key+"\n")); err != nil {
				return Config{}, err
			}
		}
		d := diskConfig{Backend: norm.Backend}
		d.Honcho.Endpoint = norm.Honcho.Endpoint
		d.Honcho.WorkspaceID = norm.Honcho.WorkspaceID
		d.Honcho.FallbackToBuiltin = norm.Honcho.FallbackToBuiltin
		d.Honcho.TimeoutMS = norm.Honcho.TimeoutMS
		raw, err := json.MarshalIndent(d, "", "  ")
		if err != nil {
			return Config{}, err
		}
		if err := writeAtomic(s.dir, configFile, append(raw, '\n')); err != nil {
			return Config{}, err
		}
	}
	s.cfg = norm
	s.key = key
	out := norm
	out.Honcho.APIKeySet = key != ""
	return out, nil
}

func writeAtomic(dir, name string, data []byte) error {
	tmp, err := os.CreateTemp(dir, name+"-*.tmp")
	if err != nil {
		return fmt.Errorf("memory: create temp: %w", err)
	}
	tn := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(tn)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tn)
		return err
	}
	if err := os.Rename(tn, filepath.Join(dir, name)); err != nil {
		_ = os.Remove(tn)
		return fmt.Errorf("memory: save: %w", err)
	}
	return nil
}
