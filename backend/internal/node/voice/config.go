package voice

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// ListenMode selects how speech-in capture is triggered.
type ListenMode string

const (
	// ListenModePTT is Push-to-Talk (proposed default).
	ListenModePTT ListenMode = "ptt"
	// ListenModeAlwaysOn is hands-free continuous local VAD capture.
	ListenModeAlwaysOn ListenMode = "always_on"
	// ListenModeWakeWord gates submission until a local wake phrase is heard.
	ListenModeWakeWord ListenMode = "wake_word"
)

const (
	DefaultVoiceID  = "browser-default"
	DefaultSTTModel = "whisper-1"
	DefaultTTSModel = "tts-1"
	DefaultWakeWord = "hey swarm" // proposed default when wake_word mode is chosen

	maxWakeWordLen   = 64
	maxVoiceIDLen    = 128
	maxModelNameLen  = 128
	maxEndpointLen   = 512
	maxBYOHeaders    = 16
	maxHeaderKeyLen  = 64
	maxHeaderValLen  = 1024
	maxAllowlistSize = 32
)

// Config holds persisted user voice settings.
// BYOHeaders is persisted on disk (0600) and used internally for forwarding,
// but is NEVER serialized to API clients; PublicView strips it and populates
// BYOHeadersRedacted with sorted header names only.
type Config struct {
	ListenMode         ListenMode        `json:"listen_mode"`
	WakeWord           string            `json:"wake_word"`
	Muted              bool              `json:"muted"`
	SelectedVoiceID    string            `json:"selected_voice_id"`
	TTSEndpoint        string            `json:"tts_endpoint"`
	STTEndpoint        string            `json:"stt_endpoint"`
	STTModel           string            `json:"stt_model,omitempty"`
	STTEngine          string            `json:"stt_engine"`
	STTLanguage        string            `json:"stt_language,omitempty"`
	TTSModel           string            `json:"tts_model,omitempty"`
	BYOVoiceID         string            `json:"byo_voice_id"`
	BYOHeaders         map[string]string `json:"byo_headers,omitempty"`
	BYOHeadersRedacted []string          `json:"byo_headers_redacted"`
	AllowedEndpoints   []string          `json:"allowed_endpoints,omitempty"`
	UpdatedAt          time.Time         `json:"updated_at,omitempty"`
}

// ConfigPatch applies partial updates to Config via POST /v1/voice/config.
type ConfigPatch struct {
	ListenMode       *ListenMode        `json:"listen_mode,omitempty"`
	WakeWord         *string            `json:"wake_word,omitempty"`
	Muted            *bool              `json:"muted,omitempty"`
	SelectedVoiceID  *string            `json:"selected_voice_id,omitempty"`
	TTSEndpoint      *string            `json:"tts_endpoint,omitempty"`
	STTEndpoint      *string            `json:"stt_endpoint,omitempty"`
	STTModel         *string            `json:"stt_model,omitempty"`
	STTEngine        *string            `json:"stt_engine,omitempty"`
	STTLanguage      *string            `json:"stt_language,omitempty"`
	TTSModel         *string            `json:"tts_model,omitempty"`
	BYOVoiceID       *string            `json:"byo_voice_id,omitempty"`
	BYOHeaders       *map[string]string `json:"byo_headers,omitempty"`
	AllowedEndpoints *[]string          `json:"allowed_endpoints,omitempty"`
}

// DefaultConfig returns the safe, zero-external-call proposed default settings.
func DefaultConfig() Config {
	return Config{
		ListenMode:         ListenModePTT,
		WakeWord:           DefaultWakeWord,
		Muted:              false,
		SelectedVoiceID:    DefaultVoiceID,
		STTModel:           DefaultSTTModel,
		STTEngine:          STTEngineWhisper,
		STTLanguage:        "en",
		TTSModel:           DefaultTTSModel,
		BYOHeadersRedacted: []string{},
		AllowedEndpoints:   []string{},
	}
}

// PublicView returns a copy of Config safe for API responses: BYOHeaders is
// cleared and BYOHeadersRedacted lists only the configured header names.
func (c Config) PublicView() Config {
	out := c
	out.BYOHeaders = nil
	out.BYOHeadersRedacted = redactedHeaderNames(c.BYOHeaders)
	if len(c.AllowedEndpoints) > 0 {
		out.AllowedEndpoints = append([]string(nil), c.AllowedEndpoints...)
	} else {
		out.AllowedEndpoints = []string{}
	}
	return out
}

func (c Config) cloneInternal() Config {
	out := c
	if len(c.BYOHeaders) > 0 {
		out.BYOHeaders = make(map[string]string, len(c.BYOHeaders))
		for k, v := range c.BYOHeaders {
			out.BYOHeaders[k] = v
		}
	}
	out.BYOHeadersRedacted = redactedHeaderNames(c.BYOHeaders)
	if len(c.AllowedEndpoints) > 0 {
		out.AllowedEndpoints = append([]string(nil), c.AllowedEndpoints...)
	} else {
		out.AllowedEndpoints = []string{}
	}
	return out
}

func redactedHeaderNames(h map[string]string) []string {
	if len(h) == 0 {
		return []string{}
	}
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// IsValidListenMode reports whether m is a supported listening mode.
func IsValidListenMode(m ListenMode) bool {
	switch m {
	case ListenModePTT, ListenModeAlwaysOn, ListenModeWakeWord:
		return true
	default:
		return false
	}
}

// Validate checks all config fields fail-closed, including loopback-first
// endpoint validation.
func (c Config) Validate() error {
	if !IsValidListenMode(c.ListenMode) {
		return fmt.Errorf("voice: invalid listen_mode %q", c.ListenMode)
	}
	if len(strings.TrimSpace(c.WakeWord)) > maxWakeWordLen {
		return fmt.Errorf("voice: wake_word exceeds %d chars", maxWakeWordLen)
	}
	if len(c.SelectedVoiceID) == 0 || len(c.SelectedVoiceID) > maxVoiceIDLen {
		return errors.New("voice: invalid selected_voice_id")
	}
	if len(c.BYOVoiceID) > maxVoiceIDLen {
		return errors.New("voice: byo_voice_id too long")
	}
	if c.STTEngine != "" && c.STTEngine != STTEngineWhisper && c.STTEngine != STTEngineTinyASR {
		return fmt.Errorf("voice: invalid stt_engine %q (want whisper or tinyasr)", c.STTEngine)
	}
	if len(c.STTLanguage) > 16 {
		return errors.New("voice: stt_language too long")
	}
	if len(c.STTModel) > maxModelNameLen || len(c.TTSModel) > maxModelNameLen {
		return errors.New("voice: model name too long")
	}
	if len(c.AllowedEndpoints) > maxAllowlistSize {
		return fmt.Errorf("voice: allowed_endpoints exceeds %d entries", maxAllowlistSize)
	}
	for _, entry := range c.AllowedEndpoints {
		if err := validateAllowlistEntry(entry); err != nil {
			return err
		}
	}
	if _, err := ValidateEndpointURL(c.STTEndpoint, c.AllowedEndpoints); err != nil {
		return fmt.Errorf("voice: invalid stt_endpoint: %w", err)
	}
	if _, err := ValidateEndpointURL(c.TTSEndpoint, c.AllowedEndpoints); err != nil {
		return fmt.Errorf("voice: invalid tts_endpoint: %w", err)
	}
	if len(c.BYOHeaders) > maxBYOHeaders {
		return fmt.Errorf("voice: byo_headers exceeds %d entries", maxBYOHeaders)
	}
	for k, v := range c.BYOHeaders {
		k = strings.TrimSpace(k)
		if k == "" || len(k) > maxHeaderKeyLen || strings.ContainsAny(k, "\r\n:") {
			return fmt.Errorf("voice: invalid header name %q", k)
		}
		if len(v) > maxHeaderValLen || strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("voice: invalid header value for %q", k)
		}
	}
	return nil
}

func validateAllowlistEntry(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > maxEndpointLen {
		return fmt.Errorf("voice: invalid allowlist entry %q", raw)
	}
	host := s
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("voice: invalid allowlist url %q", raw)
		}
		host = u.Hostname()
	} else if h, _, err := net.SplitHostPort(s); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		if isBlockedIP(ip) {
			return fmt.Errorf("voice: allowlist entry %q targets a blocked address", raw)
		}
	}
	return nil
}

// isBlockedIP returns true for link-local (including cloud metadata 169.254.169.254),
// unspecified (0.0.0.0 / ::), and multicast addresses.
func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast()
}

// isLoopbackHost reports whether a URL hostname refers to loopback.
func isLoopbackHost(hostname string) bool {
	h := strings.ToLower(strings.TrimSpace(strings.Trim(hostname, "[]")))
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// isAllowedHost checks whether u matches an explicit allowlist entry.
func isAllowedHost(u *url.URL, allowed []string) bool {
	hostOnly := strings.ToLower(u.Hostname())
	hostPort := strings.ToLower(u.Host)
	origin := strings.ToLower(u.Scheme + "://" + u.Host)
	for _, entry := range allowed {
		e := strings.ToLower(strings.TrimSpace(entry))
		if e == "" {
			continue
		}
		if e == hostOnly || e == hostPort || e == origin {
			return true
		}
	}
	return false
}

// ValidateEndpointURL enforces loopback-first SSRF protection:
//   - Empty string is permitted (meaning the endpoint is not configured).
//   - Only http:// or https:// URLs without userinfo or fragments are accepted.
//   - Loopback hosts (localhost, 127.0.0.0/8, ::1) are allowed by default.
//   - Non-loopback hosts are rejected fail-closed unless explicitly listed in allowed.
//   - Link-local / metadata / unspecified / multicast IPs are always rejected.
func ValidateEndpointURL(raw string, allowed []string) (*url.URL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if len(s) > maxEndpointLen {
		return nil, errors.New("endpoint URL too long")
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("malformed URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported scheme %q (must be http or https)", u.Scheme)
	}
	if u.User != nil {
		return nil, errors.New("userinfo is not permitted in endpoint URL")
	}
	if u.Fragment != "" {
		return nil, errors.New("fragment is not permitted in endpoint URL")
	}
	hostname := u.Hostname()
	if hostname == "" {
		return nil, errors.New("endpoint URL missing host")
	}
	if ip := net.ParseIP(hostname); ip != nil && isBlockedIP(ip) {
		return nil, fmt.Errorf("blocked IP address %q", hostname)
	}
	if isLoopbackHost(hostname) {
		return u, nil
	}
	if isAllowedHost(u, allowed) {
		return u, nil
	}
	return nil, fmt.Errorf("non-loopback endpoint %q is not in allowed_endpoints", u.Host)
}

// Store persists Config under <dir>/config.json (or in memory when dir == "").
type Store struct {
	mu  sync.RWMutex
	dir string
	cfg Config
	now func() time.Time
}

// OpenStore initializes a voice config store. When dir is non-empty, existing
// config.json is loaded if present; otherwise DefaultConfig is used.
func OpenStore(dir string) (*Store, error) {
	s := &Store{
		dir: strings.TrimSpace(dir),
		cfg: DefaultConfig(),
		now: time.Now,
	}
	if s.dir != "" {
		if err := os.MkdirAll(s.dir, 0o700); err != nil {
			return nil, fmt.Errorf("voice: create state dir: %w", err)
		}
		path := filepath.Join(s.dir, "config.json")
		raw, err := os.ReadFile(path)
		if err == nil {
			var loaded Config
			if err := json.Unmarshal(raw, &loaded); err != nil {
				return nil, fmt.Errorf("voice: parse config.json: %w", err)
			}
			if loaded.ListenMode == "" {
				loaded.ListenMode = ListenModePTT
			}
			if loaded.SelectedVoiceID == "" {
				loaded.SelectedVoiceID = DefaultVoiceID
			}
			if loaded.STTModel == "" {
				loaded.STTModel = DefaultSTTModel
			}
			if loaded.STTEngine == "" {
				loaded.STTEngine = STTEngineWhisper
			}
			if loaded.STTLanguage == "" {
				loaded.STTLanguage = "en"
			}
			if loaded.TTSModel == "" {
				loaded.TTSModel = DefaultTTSModel
			}
			if err := loaded.Validate(); err != nil {
				return nil, fmt.Errorf("voice: invalid persisted config: %w", err)
			}
			s.cfg = loaded.cloneInternal()
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("voice: read config.json: %w", err)
		}
	}
	return s, nil
}

// Dir returns the voice state directory (empty for an in-memory store).
func (s *Store) Dir() string { return s.dir }

// Get returns the redacted public config view.
func (s *Store) Get() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.PublicView()
}

// GetInternal returns a copy of the full config including BYOHeaders for
// outbound request forwarding.
func (s *Store) GetInternal() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.cloneInternal()
}

// Update validates and persists a ConfigPatch, returning the redacted public view.
func (s *Store) Update(patch ConfigPatch) (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	next := s.cfg.cloneInternal()
	if patch.ListenMode != nil {
		next.ListenMode = *patch.ListenMode
	}
	if patch.WakeWord != nil {
		next.WakeWord = strings.TrimSpace(*patch.WakeWord)
	}
	if patch.Muted != nil {
		next.Muted = *patch.Muted
	}
	if patch.SelectedVoiceID != nil {
		next.SelectedVoiceID = strings.TrimSpace(*patch.SelectedVoiceID)
	}
	if patch.AllowedEndpoints != nil {
		clean := make([]string, 0, len(*patch.AllowedEndpoints))
		for _, e := range *patch.AllowedEndpoints {
			if t := strings.TrimSpace(e); t != "" {
				clean = append(clean, t)
			}
		}
		next.AllowedEndpoints = clean
	}
	if patch.TTSEndpoint != nil {
		next.TTSEndpoint = strings.TrimSpace(*patch.TTSEndpoint)
	}
	if patch.STTEndpoint != nil {
		next.STTEndpoint = strings.TrimSpace(*patch.STTEndpoint)
	}
	if patch.STTModel != nil {
		m := strings.TrimSpace(*patch.STTModel)
		if m == "" {
			m = DefaultSTTModel
		}
		next.STTModel = m
	}
	if patch.STTEngine != nil {
		e := strings.ToLower(strings.TrimSpace(*patch.STTEngine))
		if e == "" {
			e = STTEngineWhisper
		}
		next.STTEngine = e
	}
	if patch.STTLanguage != nil {
		l := strings.ToLower(strings.TrimSpace(*patch.STTLanguage))
		if l == "" {
			l = "en"
		}
		next.STTLanguage = l
	}
	if patch.TTSModel != nil {
		m := strings.TrimSpace(*patch.TTSModel)
		if m == "" {
			m = DefaultTTSModel
		}
		next.TTSModel = m
	}
	if patch.BYOVoiceID != nil {
		next.BYOVoiceID = strings.TrimSpace(*patch.BYOVoiceID)
	}
	if patch.BYOHeaders != nil {
		if len(*patch.BYOHeaders) == 0 {
			next.BYOHeaders = nil
		} else {
			m := make(map[string]string, len(*patch.BYOHeaders))
			for k, v := range *patch.BYOHeaders {
				m[strings.TrimSpace(k)] = v
			}
			next.BYOHeaders = m
		}
	}
	if err := next.Validate(); err != nil {
		return Config{}, err
	}
	next.UpdatedAt = s.now().UTC()
	next.BYOHeadersRedacted = redactedHeaderNames(next.BYOHeaders)

	if s.dir != "" {
		if err := s.writeAtomic(next); err != nil {
			return Config{}, err
		}
	}
	s.cfg = next
	return next.PublicView(), nil
}

func (s *Store) writeAtomic(cfg Config) error {
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("voice: encode config: %w", err)
	}
	tmp, err := os.CreateTemp(s.dir, "config-*.tmp")
	if err != nil {
		return fmt.Errorf("voice: create temp config: %w", err)
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("voice: chmod temp config: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("voice: write temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("voice: close temp config: %w", err)
	}
	if err := os.Rename(tmpName, filepath.Join(s.dir, "config.json")); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("voice: rename config.json: %w", err)
	}
	return nil
}
