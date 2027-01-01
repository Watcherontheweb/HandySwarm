package dock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"skeinworks/shim/internal/node/fsperm"
)

// CustomAgentMode selects how a user-authored Bring Your Own Agent (BYOA)
// connects to SkeinWorks.
type CustomAgentMode string

const (
	CustomAgentModeHTTP CustomAgentMode = "http"
	CustomAgentModeCLI  CustomAgentMode = "cli"

	maxCustomAgents        = 64
	maxCustomAgentNameLen  = 80
	maxCustomAgentNotesLen = 500
	maxCustomAgentInstLen  = 2000
	maxCustomAgentCmdLen   = 256
	maxCustomAgentArgs     = 32
	maxCustomAgentArgLen   = 256
	defaultHealthPath      = "/health"
)

// Refusals returned by CustomAgentStore.
var (
	ErrBadCustomAgent      = errors.New("dock: invalid custom agent configuration")
	ErrCustomAgentExists   = errors.New("dock: custom agent id already exists")
	ErrCustomAgentNotFound = errors.New("dock: custom agent not found")
	ErrCustomAgentLimit    = errors.New("dock: custom agent limit reached")
	ErrInsecureStoreFile   = errors.New("dock: custom agent state file has insecure permissions")
)

var customAgentIDRe = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,39}$")

// reservedCustomAgentIDs cannot be shadowed by a user-defined custom agent.
var reservedCustomAgentIDs = map[string]bool{
	"default":  true,
	"hermes":   true,
	"openclaw": true,
}

// disallowedShellInterpreters are refused so local CLI agents never tunnel
// arbitrary shell commands through sh -c / cmd /c.
var disallowedShellInterpreters = map[string]bool{
	"sh":             true,
	"bash":           true,
	"zsh":            true,
	"dash":           true,
	"ksh":            true,
	"fish":           true,
	"cmd":            true,
	"cmd.exe":        true,
	"powershell":     true,
	"powershell.exe": true,
	"pwsh":           true,
	"pwsh.exe":       true,
}

// CustomAgentConfig is the user-supplied configuration for registering or
// updating a Bring Your Own Agent entry.
type CustomAgentConfig struct {
	ID            string          `json:"id,omitempty"`
	Name          string          `json:"name"`
	Mode          CustomAgentMode `json:"mode"`
	Endpoint      string          `json:"endpoint,omitempty"`
	HealthPath    string          `json:"health_path,omitempty"`
	APIPathPrefix string          `json:"api_path_prefix,omitempty"`
	Command       string          `json:"command,omitempty"`
	Args          []string        `json:"args,omitempty"`
	WorkDir       string          `json:"work_dir,omitempty"`
	Notes         string          `json:"notes,omitempty"`
	Instructions  string          `json:"instructions,omitempty"`
}

// CustomAgent is a persisted Bring Your Own Agent record bound to an immutable
// HarnessSetup with DefaultEnforcedHooks.
type CustomAgent struct {
	ID                  string             `json:"id"`
	Name                string             `json:"name"`
	Mode                CustomAgentMode    `json:"mode"`
	Endpoint            string             `json:"endpoint,omitempty"`
	HealthPath          string             `json:"health_path,omitempty"`
	APIPathPrefix       string             `json:"api_path_prefix,omitempty"`
	Command             string             `json:"command,omitempty"`
	Args                []string           `json:"args,omitempty"`
	WorkDir             string             `json:"work_dir,omitempty"`
	Notes               string             `json:"notes,omitempty"`
	Instructions        string             `json:"instructions,omitempty"`
	PolicyEnforced      bool               `json:"policy_enforced"`
	EnforcedHooks       []EnforcedHookSpec `json:"enforced_hooks"`
	HarnessProfileLabel string             `json:"harness_profile_label"`
	HarnessProfileHash  string             `json:"harness_profile_hash"`
	ModelEndpointURL    string             `json:"model_endpoint_url,omitempty"`
	MCPGatewayURL       string             `json:"mcp_gateway_url,omitempty"`
	CreatedAt           string             `json:"created_at"`
	UpdatedAt           string             `json:"updated_at"`
}

// CustomAgentHealth reports the result of checking a loopback HTTP agent or
// dry-run validating a local CLI/script agent.
type CustomAgentHealth struct {
	ID               string          `json:"id"`
	Mode             CustomAgentMode `json:"mode"`
	Healthy          bool            `json:"healthy"`
	Status           string          `json:"status"`
	Detail           string          `json:"detail"`
	CheckedURL       string          `json:"checked_url,omitempty"`
	ResolvedBinary   string          `json:"resolved_binary,omitempty"`
	StatusCode       int             `json:"status_code,omitempty"`
	LatencyMS        int64           `json:"latency_ms"`
	ModelEndpointURL string          `json:"model_endpoint_url,omitempty"`
	PolicyEnforced   bool            `json:"policy_enforced"`
	CheckedAt        string          `json:"checked_at"`
}

// CustomAgentStoreConfig configures a CustomAgentStore.
type CustomAgentStoreConfig struct {
	StatePath             string
	ModelEndpointProvider func() string
	MCPGatewayProvider    func() string
	HTTPClient            *http.Client
	LookPath              func(string) (string, error)
	Now                   func() time.Time
}

type persistedCustomAgents struct {
	Agents []CustomAgent `json:"agents"`
}

// CustomAgentStore persists user-authored Bring Your Own Agents on disk with
// private file permissions and binds every entry to an immutable HarnessSetup.
type CustomAgentStore struct {
	cfg CustomAgentStoreConfig

	mu        sync.RWMutex
	agents    map[string]CustomAgent
	harnesses map[string]*HarnessSetup
}

// NewCustomAgentStore constructs a CustomAgentStore and loads any persisted
// custom agents from StatePath (when configured and present).
func NewCustomAgentStore(cfg CustomAgentStoreConfig) (*CustomAgentStore, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.LookPath == nil {
		cfg.LookPath = exec.LookPath
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{
			Timeout: 3 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("dock: redirects are not followed for custom agent health checks")
			},
		}
	}
	s := &CustomAgentStore{
		cfg:       cfg,
		agents:    make(map[string]CustomAgent),
		harnesses: make(map[string]*HarnessSetup),
	}
	if strings.TrimSpace(cfg.StatePath) != "" {
		if err := s.loadLocked(); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return s, nil
}

// SlugCustomAgentID turns a display name into a valid custom agent ID.
func SlugCustomAgentID(name string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 40 {
		out = strings.Trim(out[:40], "-")
	}
	return out
}

func cleanCustomText(s string, max int, allowNewlines bool) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) > max {
		return "", fmt.Errorf("%w: text exceeds maximum length %d", ErrBadCustomAgent, max)
	}
	for _, r := range s {
		if allowNewlines && (r == '\n' || r == '\t') {
			continue
		}
		if unicode.IsControl(r) || r == '<' || r == '>' {
			return "", fmt.Errorf("%w: text contains disallowed control or angle-bracket characters", ErrBadCustomAgent)
		}
	}
	return s, nil
}

func validateCleanPath(p, field string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", nil
	}
	if len(p) > 120 || !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("%w: %s must start with /", ErrBadCustomAgent, field)
	}
	for _, r := range p {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '/' || r == '-' || r == '_' || r == '.'
		if !ok {
			return "", fmt.Errorf("%w: %s contains disallowed characters", ErrBadCustomAgent, field)
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: %s must not contain ..", ErrBadCustomAgent, field)
		}
	}
	return p, nil
}

// ValidateLoopbackHTTPURL ensures endpoint is an explicit loopback HTTP URL
// (http://127.0.0.1:<port>, http://localhost:<port>, or http://[::1]:<port>).
func ValidateLoopbackHTTPURL(raw string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		return "", fmt.Errorf("%w: endpoint is required for http mode", ErrBadCustomAgent)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%w: invalid endpoint URL", ErrBadCustomAgent)
	}
	if u.Scheme != "http" {
		return "", fmt.Errorf("%w: only loopback http:// endpoints are allowed", ErrBadCustomAgent)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%w: endpoint must not contain credentials, query, or fragment", ErrBadCustomAgent)
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("%w: put path prefixes in api_path_prefix or health_path, not endpoint", ErrBadCustomAgent)
	}
	host := u.Hostname()
	port := u.Port()
	if host == "" || port == "" {
		return "", fmt.Errorf("%w: endpoint must include loopback host and port", ErrBadCustomAgent)
	}
	if !strings.EqualFold(host, "localhost") {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return "", fmt.Errorf("%w: %w: endpoint host must be loopback", ErrBadCustomAgent, ErrNonLoopback)
		}
	}
	return "http://" + net.JoinHostPort(host, port), nil
}

func validateCLICommand(cmd string, args []string, workDir string) (string, []string, string, error) {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return "", nil, "", fmt.Errorf("%w: command is required for cli mode", ErrBadCustomAgent)
	}
	if len(cmd) > maxCustomAgentCmdLen {
		return "", nil, "", fmt.Errorf("%w: command is too long", ErrBadCustomAgent)
	}
	for _, r := range cmd {
		if unicode.IsControl(r) || strings.ContainsRune(";|&$<>\"'`", r) {
			return "", nil, "", fmt.Errorf("%w: command contains disallowed shell characters", ErrBadCustomAgent)
		}
	}
	if strings.ContainsAny(cmd, " \t") {
		return "", nil, "", fmt.Errorf("%w: put arguments in args rather than command", ErrBadCustomAgent)
	}
	base := strings.ToLower(filepath.Base(cmd))
	if disallowedShellInterpreters[base] {
		return "", nil, "", fmt.Errorf("%w: shell interpreters (%s) are not permitted; specify the agent executable directly", ErrBadCustomAgent, base)
	}

	if len(args) > maxCustomAgentArgs {
		return "", nil, "", fmt.Errorf("%w: too many arguments (max %d)", ErrBadCustomAgent, maxCustomAgentArgs)
	}
	cleanArgs := make([]string, 0, len(args))
	for _, a := range args {
		if len(a) > maxCustomAgentArgLen {
			return "", nil, "", fmt.Errorf("%w: argument exceeds max length", ErrBadCustomAgent)
		}
		for _, r := range a {
			if unicode.IsControl(r) {
				return "", nil, "", fmt.Errorf("%w: argument contains control characters", ErrBadCustomAgent)
			}
		}
		cleanArgs = append(cleanArgs, a)
	}

	workDir = strings.TrimSpace(workDir)
	if workDir != "" {
		if len(workDir) > maxCustomAgentCmdLen {
			return "", nil, "", fmt.Errorf("%w: work_dir is too long", ErrBadCustomAgent)
		}
		for _, r := range workDir {
			if unicode.IsControl(r) {
				return "", nil, "", fmt.Errorf("%w: work_dir contains control characters", ErrBadCustomAgent)
			}
		}
		workDir = filepath.Clean(workDir)
	}

	return cmd, cleanArgs, workDir, nil
}

// ValidateCustomAgentConfig cleans and validates one Bring Your Own Agent
// configuration, rejecting non-loopback HTTP endpoints and unsafe CLI commands.
func ValidateCustomAgentConfig(cfg CustomAgentConfig) (CustomAgentConfig, error) {
	out := CustomAgentConfig{
		Mode: CustomAgentMode(strings.ToLower(strings.TrimSpace(string(cfg.Mode)))),
	}
	var err error
	out.Name, err = cleanCustomText(cfg.Name, maxCustomAgentNameLen, false)
	if err != nil {
		return CustomAgentConfig{}, err
	}
	out.ID = strings.ToLower(strings.TrimSpace(cfg.ID))
	if out.ID == "" {
		out.ID = SlugCustomAgentID(out.Name)
	}
	if !customAgentIDRe.MatchString(out.ID) {
		return CustomAgentConfig{}, fmt.Errorf("%w: id must be 1-40 lowercase letters, digits, hyphens or underscores", ErrBadCustomAgent)
	}
	if reservedCustomAgentIDs[out.ID] {
		return CustomAgentConfig{}, fmt.Errorf("%w: id %q is reserved for a built-in adapter", ErrBadCustomAgent, out.ID)
	}
	if out.Name == "" {
		out.Name = out.ID
	}

	out.Notes, err = cleanCustomText(cfg.Notes, maxCustomAgentNotesLen, false)
	if err != nil {
		return CustomAgentConfig{}, err
	}
	out.Instructions, err = cleanCustomText(cfg.Instructions, maxCustomAgentInstLen, true)
	if err != nil {
		return CustomAgentConfig{}, err
	}

	switch out.Mode {
	case CustomAgentModeHTTP:
		out.Endpoint, err = ValidateLoopbackHTTPURL(cfg.Endpoint)
		if err != nil {
			return CustomAgentConfig{}, err
		}
		hp := strings.TrimSpace(cfg.HealthPath)
		if hp == "" {
			hp = defaultHealthPath
		}
		out.HealthPath, err = validateCleanPath(hp, "health_path")
		if err != nil {
			return CustomAgentConfig{}, err
		}
		out.APIPathPrefix, err = validateCleanPath(cfg.APIPathPrefix, "api_path_prefix")
		if err != nil {
			return CustomAgentConfig{}, err
		}
	case CustomAgentModeCLI:
		out.Command, out.Args, out.WorkDir, err = validateCLICommand(cfg.Command, cfg.Args, cfg.WorkDir)
		if err != nil {
			return CustomAgentConfig{}, err
		}
	default:
		return CustomAgentConfig{}, fmt.Errorf("%w: mode must be \"http\" or \"cli\"", ErrBadCustomAgent)
	}

	return out, nil
}

func buildCustomHarness(cfg CustomAgentConfig) (*HarnessSetup, error) {
	instructions := strings.TrimSpace(cfg.Instructions)
	if instructions == "" {
		instructions = "User-authored Bring Your Own Agent operating under immutable node-enforced runtime hooks."
	}
	toolNotes := map[string]string{
		"mode":   string(cfg.Mode),
		"policy": "all tool calls pass through node policy proxy",
	}
	if cfg.Mode == CustomAgentModeHTTP {
		toolNotes["transport"] = "loopback_http"
	} else {
		toolNotes["transport"] = "local_cli"
	}
	return NewHarnessSetup("custom-"+cfg.ID+"-v1", DefaultEnforcedHooks(), PromptSuggestions{
		Instructions: instructions,
		ToolNotes:    toolNotes,
	})
}

func (s *CustomAgentStore) decorateLocked(a CustomAgent) CustomAgent {
	out := cloneCustomAgent(a)
	out.PolicyEnforced = true
	if s.cfg.ModelEndpointProvider != nil {
		out.ModelEndpointURL = strings.TrimSpace(s.cfg.ModelEndpointProvider())
	}
	if s.cfg.MCPGatewayProvider != nil {
		out.MCPGatewayURL = strings.TrimSpace(s.cfg.MCPGatewayProvider())
	}
	return out
}

// Register creates and persists a new Bring Your Own Agent bound to an
// immutable HarnessSetup.
func (s *CustomAgentStore) Register(cfg CustomAgentConfig) (CustomAgent, error) {
	clean, err := ValidateCustomAgentConfig(cfg)
	if err != nil {
		return CustomAgent{}, err
	}
	hs, err := buildCustomHarness(clean)
	if err != nil {
		return CustomAgent{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.agents[clean.ID]; exists {
		return CustomAgent{}, ErrCustomAgentExists
	}
	if len(s.agents) >= maxCustomAgents {
		return CustomAgent{}, ErrCustomAgentLimit
	}
	now := s.cfg.Now().UTC().Format(time.RFC3339)
	rec := CustomAgent{
		ID:                  clean.ID,
		Name:                clean.Name,
		Mode:                clean.Mode,
		Endpoint:            clean.Endpoint,
		HealthPath:          clean.HealthPath,
		APIPathPrefix:       clean.APIPathPrefix,
		Command:             clean.Command,
		Args:                append([]string(nil), clean.Args...),
		WorkDir:             clean.WorkDir,
		Notes:               clean.Notes,
		Instructions:        clean.Instructions,
		PolicyEnforced:      true,
		EnforcedHooks:       hs.EnforcedHookSpecs(),
		HarnessProfileLabel: hs.ProfileLabel(),
		HarnessProfileHash:  hs.ProfileHash(),
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	s.agents[rec.ID] = rec
	s.harnesses[rec.ID] = hs
	if err := s.saveLocked(); err != nil {
		delete(s.agents, rec.ID)
		delete(s.harnesses, rec.ID)
		return CustomAgent{}, err
	}
	return s.decorateLocked(rec), nil
}

// Update replaces an existing Bring Your Own Agent's configuration while
// preserving its ID, CreatedAt timestamp, and immutable EnforcedHooks.
func (s *CustomAgentStore) Update(id string, cfg CustomAgentConfig) (CustomAgent, error) {
	id = strings.ToLower(strings.TrimSpace(id))
	cfg.ID = id
	clean, err := ValidateCustomAgentConfig(cfg)
	if err != nil {
		return CustomAgent{}, err
	}
	hs, err := buildCustomHarness(clean)
	if err != nil {
		return CustomAgent{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	prev, ok := s.agents[id]
	if !ok {
		return CustomAgent{}, ErrCustomAgentNotFound
	}
	prevHS := s.harnesses[id]
	now := s.cfg.Now().UTC().Format(time.RFC3339)
	rec := CustomAgent{
		ID:                  id,
		Name:                clean.Name,
		Mode:                clean.Mode,
		Endpoint:            clean.Endpoint,
		HealthPath:          clean.HealthPath,
		APIPathPrefix:       clean.APIPathPrefix,
		Command:             clean.Command,
		Args:                append([]string(nil), clean.Args...),
		WorkDir:             clean.WorkDir,
		Notes:               clean.Notes,
		Instructions:        clean.Instructions,
		PolicyEnforced:      true,
		EnforcedHooks:       hs.EnforcedHookSpecs(),
		HarnessProfileLabel: hs.ProfileLabel(),
		HarnessProfileHash:  hs.ProfileHash(),
		CreatedAt:           prev.CreatedAt,
		UpdatedAt:           now,
	}
	s.agents[id] = rec
	s.harnesses[id] = hs
	if err := s.saveLocked(); err != nil {
		s.agents[id] = prev
		s.harnesses[id] = prevHS
		return CustomAgent{}, err
	}
	return s.decorateLocked(rec), nil
}

// Remove deletes a registered Bring Your Own Agent and persists the change.
func (s *CustomAgentStore) Remove(id string) error {
	id = strings.ToLower(strings.TrimSpace(id))
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, ok := s.agents[id]
	if !ok {
		return ErrCustomAgentNotFound
	}
	prevHS := s.harnesses[id]
	delete(s.agents, id)
	delete(s.harnesses, id)
	if err := s.saveLocked(); err != nil {
		s.agents[id] = prev
		s.harnesses[id] = prevHS
		return err
	}
	return nil
}

// Get returns one custom agent by ID.
func (s *CustomAgentStore) Get(id string) (CustomAgent, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.agents[id]
	if !ok {
		return CustomAgent{}, false
	}
	return s.decorateLocked(rec), true
}

// List returns all registered custom agents sorted by ID.
func (s *CustomAgentStore) List() []CustomAgent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := make([]string, 0, len(s.agents))
	for id := range s.agents {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]CustomAgent, 0, len(ids))
	for _, id := range ids {
		out = append(out, s.decorateLocked(s.agents[id]))
	}
	return out
}

// Harness returns the immutable HarnessSetup bound to custom agent id.
func (s *CustomAgentStore) Harness(id string) (*HarnessSetup, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	s.mu.RLock()
	defer s.mu.RUnlock()
	hs, ok := s.harnesses[id]
	return hs, ok
}

// Harnesses returns a copy of all custom agent HarnessSetup bindings keyed by ID.
func (s *CustomAgentStore) Harnesses() map[string]*HarnessSetup {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]*HarnessSetup, len(s.harnesses))
	for k, v := range s.harnesses {
		out[k] = v
	}
	return out
}

// HealthCheck probes a loopback HTTP custom agent's health path, or performs a
// safe non-executing dry-run validation of a local CLI custom agent.
func (s *CustomAgentStore) HealthCheck(ctx context.Context, id string) (CustomAgentHealth, error) {
	agent, ok := s.Get(id)
	if !ok {
		return CustomAgentHealth{}, ErrCustomAgentNotFound
	}
	start := s.cfg.Now()
	res := CustomAgentHealth{
		ID:               agent.ID,
		Mode:             agent.Mode,
		ModelEndpointURL: agent.ModelEndpointURL,
		PolicyEnforced:   true,
		CheckedAt:        start.UTC().Format(time.RFC3339),
	}

	switch agent.Mode {
	case CustomAgentModeHTTP:
		hp := agent.HealthPath
		if hp == "" {
			hp = defaultHealthPath
		}
		target := agent.Endpoint + hp
		res.CheckedURL = target
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			res.Status = "invalid"
			res.Detail = "could not build loopback health request"
			res.LatencyMS = s.cfg.Now().Sub(start).Milliseconds()
			return res, nil
		}
		resp, err := s.cfg.HTTPClient.Do(req)
		res.LatencyMS = s.cfg.Now().Sub(start).Milliseconds()
		if err != nil {
			res.Status = "unreachable"
			res.Detail = "local agent did not respond on " + target
			return res, nil
		}
		_ = resp.Body.Close()
		res.StatusCode = resp.StatusCode
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			res.Healthy = true
			res.Status = "ok"
			res.Detail = fmt.Sprintf("agent responded HTTP %d", resp.StatusCode)
		} else {
			res.Status = "unhealthy"
			res.Detail = fmt.Sprintf("agent responded HTTP %d", resp.StatusCode)
		}
		return res, nil

	case CustomAgentModeCLI:
		resolved, err := s.cfg.LookPath(agent.Command)
		res.LatencyMS = s.cfg.Now().Sub(start).Milliseconds()
		if err != nil {
			res.Status = "missing_binary"
			res.Detail = "command not found in PATH or filesystem: " + agent.Command
			return res, nil
		}
		fi, err := os.Stat(resolved)
		if err != nil || fi.IsDir() {
			res.Status = "invalid_binary"
			res.Detail = "resolved command path is not a regular file: " + resolved
			return res, nil
		}
		if agent.WorkDir != "" {
			wfi, werr := os.Stat(agent.WorkDir)
			if werr != nil || !wfi.IsDir() {
				res.Status = "missing_work_dir"
				res.Detail = "working directory does not exist: " + agent.WorkDir
				return res, nil
			}
		}
		res.Healthy = true
		res.Status = "ready_dry_run"
		res.ResolvedBinary = resolved
		res.Detail = "validated local command and working directory (dry-run; not executed)"
		return res, nil
	}

	res.Status = "invalid"
	res.Detail = "unsupported custom agent mode"
	return res, nil
}

func (s *CustomAgentStore) saveLocked() error {
	if strings.TrimSpace(s.cfg.StatePath) == "" {
		return nil
	}
	ids := make([]string, 0, len(s.agents))
	for id := range s.agents {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	list := make([]CustomAgent, 0, len(ids))
	for _, id := range ids {
		list = append(list, cloneCustomAgent(s.agents[id]))
	}
	raw, err := json.MarshalIndent(persistedCustomAgents{Agents: list}, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.cfg.StatePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := s.cfg.StatePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.cfg.StatePath); err != nil {
		return err
	}
	return fsperm.SyncDir(dir)
}

func (s *CustomAgentStore) loadLocked() error {
	path := s.cfg.StatePath
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || !fsperm.ModeIs(path, info, 0o600) {
		return ErrInsecureStoreFile
	}
	owned, err := fsperm.OwnerIsCurrentUser(path)
	if err != nil || !owned {
		return ErrInsecureStoreFile
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var st persistedCustomAgents
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	for _, a := range st.Agents {
		clean, err := ValidateCustomAgentConfig(CustomAgentConfig{
			ID:            a.ID,
			Name:          a.Name,
			Mode:          a.Mode,
			Endpoint:      a.Endpoint,
			HealthPath:    a.HealthPath,
			APIPathPrefix: a.APIPathPrefix,
			Command:       a.Command,
			Args:          a.Args,
			WorkDir:       a.WorkDir,
			Notes:         a.Notes,
			Instructions:  a.Instructions,
		})
		if err != nil {
			continue
		}
		hs, err := buildCustomHarness(clean)
		if err != nil {
			continue
		}
		rec := CustomAgent{
			ID:                  clean.ID,
			Name:                clean.Name,
			Mode:                clean.Mode,
			Endpoint:            clean.Endpoint,
			HealthPath:          clean.HealthPath,
			APIPathPrefix:       clean.APIPathPrefix,
			Command:             clean.Command,
			Args:                append([]string(nil), clean.Args...),
			WorkDir:             clean.WorkDir,
			Notes:               clean.Notes,
			Instructions:        clean.Instructions,
			PolicyEnforced:      true,
			EnforcedHooks:       hs.EnforcedHookSpecs(),
			HarnessProfileLabel: hs.ProfileLabel(),
			HarnessProfileHash:  hs.ProfileHash(),
			CreatedAt:           a.CreatedAt,
			UpdatedAt:           a.UpdatedAt,
		}
		s.agents[rec.ID] = rec
		s.harnesses[rec.ID] = hs
	}
	return nil
}

func cloneCustomAgent(a CustomAgent) CustomAgent {
	out := a
	if len(a.Args) > 0 {
		out.Args = append([]string(nil), a.Args...)
	}
	if len(a.EnforcedHooks) > 0 {
		out.EnforcedHooks = append([]EnforcedHookSpec(nil), a.EnforcedHooks...)
	}
	return out
}
