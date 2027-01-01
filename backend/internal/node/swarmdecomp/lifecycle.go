// Live local model lifecycle & swap runner for The Switchboard.
//
// Executes Switchboard CallUpSchedules on a single-admin, single-machine (or
// multi-host) setup by spawning only admin-configured ModelLaunchProfile
// binaries directly via exec.Command (zero shell execution), polling loopback
// health endpoints until ready, gracefully stopping outgoing models with
// SIGTERM and a hard SIGKILL fallback so GPU VRAM clears cleanly, and
// preventing orphan processes on error, cancellation, or node shutdown.
package swarmdecomp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"skeinworks/shim/pkg/bugreport"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultStartupTimeoutSec is the proposed default maximum wait for a local
	// model server to pass its loopback health check.
	DefaultStartupTimeoutSec = 60
	// DefaultShutdownGraceSec is the proposed default SIGTERM grace window
	// before escalating to SIGKILL on a stubborn model process.
	DefaultShutdownGraceSec = 10
	// MaxStartupTimeoutSec caps admin-configured startup timeouts.
	MaxStartupTimeoutSec = 600
	// MaxShutdownGraceSec caps admin-configured shutdown grace windows.
	MaxShutdownGraceSec = 120
	// DefaultHealthPollInterval is the proposed default interval between
	// loopback health probes during model startup.
	DefaultHealthPollInterval = 100 * time.Millisecond
	// DefaultHealthRequestTimeout is the proposed default timeout per health
	// probe request.
	DefaultHealthRequestTimeout = 2 * time.Second
	// DefaultPortReleaseTimeout is the proposed default wait for a stopped
	// model's loopback port to stop accepting connections before reuse.
	DefaultPortReleaseTimeout = 3 * time.Second
	// DefaultMaxSwapAuditEntries bounds the in-memory swap audit ring buffer.
	DefaultMaxSwapAuditEntries = 256
	// maxStderrCaptureBytes bounds diagnostic stderr retained per child process.
	maxStderrCaptureBytes = 4096
)

var (
	ErrLifecycleProfileNotFound = errors.New("lifecycle_profile_not_found")
	ErrLifecycleProfileInvalid  = errors.New("lifecycle_profile_invalid")
	ErrLifecycleAlreadyRunning  = errors.New("lifecycle_model_already_running")
	ErrLifecycleNotRunning      = errors.New("lifecycle_model_not_running")
	ErrLifecycleStartupTimeout  = errors.New("lifecycle_startup_timeout")
	ErrLifecycleProcessExited   = errors.New("lifecycle_process_exited_early")
	ErrLifecycleClosed          = errors.New("lifecycle_manager_closed")
)

// forbiddenShellBasenames blocks indirect shell execution even if an admin
// accidentally points a profile at a shell interpreter.
var forbiddenShellBasenames = map[string]struct{}{
	"sh":             {},
	"bash":           {},
	"dash":           {},
	"zsh":            {},
	"ksh":            {},
	"csh":            {},
	"tcsh":           {},
	"fish":           {},
	"ash":            {},
	"cmd":            {},
	"cmd.exe":        {},
	"powershell":     {},
	"powershell.exe": {},
	"pwsh":           {},
	"pwsh.exe":       {},
}

// ModelLaunchProfile is an admin-configured, fail-closed launch specification
// for one local model server managed by The Switchboard.
type ModelLaunchProfile struct {
	WorkerID          string              `json:"worker_id"`
	HostID            string              `json:"host_id,omitempty"`
	BinaryPath        string              `json:"binary_path"`
	BaseArgs          []string            `json:"base_args,omitempty"`
	HealthURL         string              `json:"health_url"`
	Port              int                 `json:"port,omitempty"`
	StartupTimeoutSec int                 `json:"startup_timeout_sec,omitempty"`
	ShutdownGraceSec  int                 `json:"shutdown_grace_sec,omitempty"`
	CtxFlag           string              `json:"ctx_flag,omitempty"`
	ParallelFlag      string              `json:"parallel_flag,omitempty"`
	TrickFlags        map[string][]string `json:"trick_flags,omitempty"`

	// Optional millisecond overrides (primarily for fast local daemons and tests).
	StartupTimeoutMs int `json:"startup_timeout_ms,omitempty"`
	ShutdownGraceMs  int `json:"shutdown_grace_ms,omitempty"`

	// Optional metadata used by cross-machine orchestration and memory-fit checks.
	ModelID            string `json:"model_id,omitempty"`
	ModelFamily        string `json:"model_family,omitempty"`
	EstimatedVRAMBytes int64  `json:"estimated_vram_bytes,omitempty"`
	EstimatedRAMBytes  int64  `json:"estimated_ram_bytes,omitempty"`
	EstimatedLoadSec   int    `json:"estimated_load_sec,omitempty"`
	// WrapLaunch prepares an isolated command at every start. It cannot be
	// supplied or removed through JSON.
	WrapLaunch ModelLaunchWrapper `json:"-"`
}

func (p ModelLaunchProfile) startupTimeout() time.Duration {
	if p.StartupTimeoutMs > 0 {
		return time.Duration(p.StartupTimeoutMs) * time.Millisecond
	}
	if p.StartupTimeoutSec > 0 {
		return time.Duration(p.StartupTimeoutSec) * time.Second
	}
	return time.Duration(DefaultStartupTimeoutSec) * time.Second
}

func (p ModelLaunchProfile) shutdownGrace() time.Duration {
	if p.ShutdownGraceMs > 0 {
		return time.Duration(p.ShutdownGraceMs) * time.Millisecond
	}
	if p.ShutdownGraceSec > 0 {
		return time.Duration(p.ShutdownGraceSec) * time.Second
	}
	return time.Duration(DefaultShutdownGraceSec) * time.Second
}

func (p ModelLaunchProfile) clone() ModelLaunchProfile {
	cp := p
	if len(p.BaseArgs) > 0 {
		cp.BaseArgs = append([]string(nil), p.BaseArgs...)
	} else {
		cp.BaseArgs = nil
	}
	if len(p.TrickFlags) > 0 {
		cp.TrickFlags = make(map[string][]string, len(p.TrickFlags))
		for k, v := range p.TrickFlags {
			cp.TrickFlags[k] = append([]string(nil), v...)
		}
	} else {
		cp.TrickFlags = nil
	}
	return cp
}

// ModelRuntimeSettings carries Switchboard-computed runtime parameters applied
// only through allowlisted profile flags when starting a local model.
type ModelRuntimeSettings struct {
	NCtx          int      `json:"n_ctx,omitempty"`
	ParallelSlots int      `json:"parallel_slots,omitempty"`
	AppliedTricks []string `json:"applied_tricks,omitempty"`
}

// ModelProcessState reports the lifecycle state of a managed model process.
type ModelProcessState string

const (
	ModelStateStarting ModelProcessState = "starting"
	ModelStateRunning  ModelProcessState = "running"
	ModelStateStopping ModelProcessState = "stopping"
	ModelStateStopped  ModelProcessState = "stopped"
	ModelStateFailed   ModelProcessState = "failed"
)

// RunningModelInfo is a thread-safe snapshot of one active local model process.
type RunningModelInfo struct {
	WorkerID      string            `json:"worker_id"`
	HostID        string            `json:"host_id,omitempty"`
	PID           int               `json:"pid"`
	State         ModelProcessState `json:"state"`
	HealthURL     string            `json:"health_url"`
	Port          int               `json:"port,omitempty"`
	StartedAt     time.Time         `json:"started_at"`
	ReadyAt       time.Time         `json:"ready_at,omitempty"`
	NCtx          int               `json:"n_ctx,omitempty"`
	ParallelSlots int               `json:"parallel_slots,omitempty"`
	AppliedTricks []string          `json:"applied_tricks,omitempty"`
}

// SwapAuditEvent records one timestamped lifecycle transition in the manager's
// bounded in-memory audit log.
type SwapAuditEvent struct {
	Timestamp     time.Time `json:"timestamp"`
	Action        string    `json:"action"`
	WorkerID      string    `json:"worker_id"`
	HostID        string    `json:"host_id,omitempty"`
	PID           int       `json:"pid,omitempty"`
	DurationMs    int64     `json:"duration_ms,omitempty"`
	Signal        string    `json:"signal,omitempty"`
	AppliedTricks []string  `json:"applied_tricks,omitempty"`
	Error         string    `json:"error,omitempty"`
}

// LifecycleStatus is the read-only status snapshot exposed over HTTP and Go.
type LifecycleStatus struct {
	Profiles      []ModelLaunchProfile `json:"profiles"`
	RunningModels []RunningModelInfo   `json:"running_models"`
	AuditLog      []SwapAuditEvent     `json:"audit_log"`
}

// LifecycleConfig tunes polling, timeouts, and audit retention. Zero values
// select the proposed defaults.
type LifecycleConfig struct {
	HealthPollInterval   time.Duration
	HealthRequestTimeout time.Duration
	PortReleaseTimeout   time.Duration
	MaxAuditEntries      int
	// ExtraEnv appends internal environment variables (e.g. test helper flags).
	// Never exposed over HTTP.
	ExtraEnv []string
}

// PhaseRunnerFunc executes one schedule wave or batched verification pass
// against the currently active worker_id -> loopback endpoint map.
type PhaseRunnerFunc func(ctx context.Context, wave int, activeEndpoints map[string]string) error

// ValidateLaunchProfile enforces strict fail-closed validation on an
// admin-configured ModelLaunchProfile before registration or launch.
func ValidateLaunchProfile(p ModelLaunchProfile) (ModelLaunchProfile, error) {
	out := p.clone()
	out.WorkerID = strings.TrimSpace(out.WorkerID)
	out.HostID = strings.TrimSpace(out.HostID)
	out.BinaryPath = strings.TrimSpace(out.BinaryPath)
	out.HealthURL = strings.TrimSpace(out.HealthURL)
	out.CtxFlag = strings.TrimSpace(out.CtxFlag)
	out.ParallelFlag = strings.TrimSpace(out.ParallelFlag)

	if !isValidLifecycleID(out.WorkerID) {
		return ModelLaunchProfile{}, fmt.Errorf("%w: invalid worker_id", ErrLifecycleProfileInvalid)
	}
	if out.HostID != "" && !isValidLifecycleID(out.HostID) {
		return ModelLaunchProfile{}, fmt.Errorf("%w: invalid host_id", ErrLifecycleProfileInvalid)
	}
	if err := validateBinaryPath(out.BinaryPath); err != nil {
		return ModelLaunchProfile{}, fmt.Errorf("%w: %v", ErrLifecycleProfileInvalid, err)
	}
	for i, arg := range out.BaseArgs {
		if err := validateSafeArg(arg); err != nil {
			return ModelLaunchProfile{}, fmt.Errorf("%w: base_args[%d]: %v", ErrLifecycleProfileInvalid, i, err)
		}
	}
	urlPort, err := validateLoopbackHealthURL(out.HealthURL)
	if err != nil {
		return ModelLaunchProfile{}, fmt.Errorf("%w: %v", ErrLifecycleProfileInvalid, err)
	}
	if out.Port < 0 || out.Port > 65535 {
		return ModelLaunchProfile{}, fmt.Errorf("%w: port out of range", ErrLifecycleProfileInvalid)
	}
	if out.Port == 0 {
		out.Port = urlPort
	} else if urlPort > 0 && out.Port != urlPort {
		return ModelLaunchProfile{}, fmt.Errorf("%w: port %d does not match health_url port %d", ErrLifecycleProfileInvalid, out.Port, urlPort)
	}

	if out.StartupTimeoutSec < 0 || out.StartupTimeoutSec > MaxStartupTimeoutSec {
		return ModelLaunchProfile{}, fmt.Errorf("%w: startup_timeout_sec out of range (0..%d)", ErrLifecycleProfileInvalid, MaxStartupTimeoutSec)
	}
	if out.ShutdownGraceSec < 0 || out.ShutdownGraceSec > MaxShutdownGraceSec {
		return ModelLaunchProfile{}, fmt.Errorf("%w: shutdown_grace_sec out of range (0..%d)", ErrLifecycleProfileInvalid, MaxShutdownGraceSec)
	}
	if out.StartupTimeoutMs < 0 || out.StartupTimeoutMs > MaxStartupTimeoutSec*1000 {
		return ModelLaunchProfile{}, fmt.Errorf("%w: startup_timeout_ms out of range", ErrLifecycleProfileInvalid)
	}
	if out.ShutdownGraceMs < 0 || out.ShutdownGraceMs > MaxShutdownGraceSec*1000 {
		return ModelLaunchProfile{}, fmt.Errorf("%w: shutdown_grace_ms out of range", ErrLifecycleProfileInvalid)
	}

	if out.CtxFlag != "" {
		if err := validateFlagName(out.CtxFlag); err != nil {
			return ModelLaunchProfile{}, fmt.Errorf("%w: ctx_flag: %v", ErrLifecycleProfileInvalid, err)
		}
	}
	if out.ParallelFlag != "" {
		if err := validateFlagName(out.ParallelFlag); err != nil {
			return ModelLaunchProfile{}, fmt.Errorf("%w: parallel_flag: %v", ErrLifecycleProfileInvalid, err)
		}
	}

	if len(out.TrickFlags) > 0 {
		norm := make(map[string][]string, len(out.TrickFlags))
		for rawSlug, flags := range out.TrickFlags {
			slug := strings.ToLower(strings.TrimSpace(rawSlug))
			if !isKnownEfficiencyTrick(slug) {
				return ModelLaunchProfile{}, fmt.Errorf("%w: unallowlisted trick slug %q", ErrLifecycleProfileInvalid, rawSlug)
			}
			if len(flags) == 0 {
				return ModelLaunchProfile{}, fmt.Errorf("%w: trick_flags[%q] must be non-empty", ErrLifecycleProfileInvalid, slug)
			}
			cp := make([]string, len(flags))
			for i, f := range flags {
				if strings.TrimSpace(f) == "" {
					return ModelLaunchProfile{}, fmt.Errorf("%w: trick_flags[%q][%d] is empty", ErrLifecycleProfileInvalid, slug, i)
				}
				if err := validateSafeArg(f); err != nil {
					return ModelLaunchProfile{}, fmt.Errorf("%w: trick_flags[%q][%d]: %v", ErrLifecycleProfileInvalid, slug, i, err)
				}
				cp[i] = f
			}
			norm[slug] = cp
		}
		out.TrickFlags = norm
	}

	return out, nil
}

func isValidLifecycleID(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':'
		if !ok {
			return false
		}
	}
	return true
}

func validateBinaryPath(p string) error {
	if p == "" {
		return errors.New("binary_path is required")
	}
	if strings.ContainsAny(p, "\x00\r\n") {
		return errors.New("binary_path contains control or null byte")
	}
	if !filepath.IsAbs(p) {
		return errors.New("binary_path must be absolute")
	}
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return errors.New("binary_path must not contain traversal segments")
		}
	}
	if filepath.Clean(p) != p {
		return errors.New("binary_path must be clean (no redundant or traversal segments)")
	}
	base := strings.ToLower(filepath.Base(p))
	if _, forbidden := forbiddenShellBasenames[base]; forbidden {
		return fmt.Errorf("shell binary %q is forbidden", base)
	}
	info, err := os.Stat(p)
	if err != nil {
		return fmt.Errorf("binary_path not accessible: %v", err)
	}
	if !isExecutableFileInfo(info) {
		return errors.New("binary_path must be a regular executable file")
	}
	return nil
}

func validateSafeArg(arg string) error {
	if strings.ContainsAny(arg, "\x00\r\n`;|&$><") {
		return errors.New("contains forbidden control or shell metacharacter")
	}
	return nil
}

func validateFlagName(flag string) error {
	if len(flag) < 2 || len(flag) > 64 {
		return errors.New("flag length out of range")
	}
	if flag[0] != '-' {
		return errors.New("flag must start with '-'")
	}
	body := strings.TrimPrefix(flag, "--")
	if body == flag {
		body = strings.TrimPrefix(flag, "-")
	}
	if len(body) == 0 {
		return errors.New("empty flag name")
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return errors.New("flag contains invalid character")
		}
	}
	return nil
}

func validateLoopbackHealthURL(raw string) (int, error) {
	if raw == "" {
		return 0, errors.New("health_url is required")
	}
	if strings.ContainsAny(raw, "\x00\r\n") {
		return 0, errors.New("health_url contains control characters")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid health_url: %v", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return 0, errors.New("health_url scheme must be http or https")
	}
	if u.User != nil {
		return 0, errors.New("health_url must not contain userinfo")
	}
	host := u.Hostname()
	if host == "" {
		return 0, errors.New("health_url missing host")
	}
	if !isLoopbackHostname(host) {
		return 0, fmt.Errorf("health_url host %q must be loopback", host)
	}
	portStr := u.Port()
	if portStr == "" {
		return 0, errors.New("health_url must specify an explicit port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0, errors.New("health_url has invalid port")
	}
	return port, nil
}

func isLoopbackHostname(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	if strings.EqualFold(host, "localhost") {
		ips, err := net.LookupIP(host)
		if err != nil || len(ips) == 0 {
			return false
		}
		for _, ip := range ips {
			if !ip.IsLoopback() {
				return false
			}
		}
		return true
	}
	return false
}

func isKnownEfficiencyTrick(slug string) bool {
	switch slug {
	case TrickFlashAttention, TrickKVQuantQ8, TrickKVQuantQ4,
		TrickBasinKV, TrickMoEExpertOffload, TrickSharedPrefixKV, TrickMTPSpeculative:
		return true
	default:
		return false
	}
}

type boundedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.max <= 0 {
		return len(p), nil
	}
	if len(p) >= b.max {
		b.buf.Reset()
		b.buf.Write(p[len(p)-b.max:])
		return len(p), nil
	}
	if b.buf.Len()+len(p) > b.max {
		drop := b.buf.Len() + len(p) - b.max
		b.buf.Next(drop)
	}
	b.buf.Write(p)
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}

type managedProcess struct {
	profile       ModelLaunchProfile
	cmd           *exec.Cmd
	pid           int
	state         ModelProcessState
	startedAt     time.Time
	readyAt       time.Time
	nCtx          int
	parallelSlots int
	appliedTricks []string
	done          chan struct{}
	waitErr       error
	stderr        *boundedBuffer
	cleanup       func()
}

func (mp *managedProcess) info() RunningModelInfo {
	return RunningModelInfo{
		WorkerID:      mp.profile.WorkerID,
		HostID:        mp.profile.HostID,
		PID:           mp.pid,
		State:         mp.state,
		HealthURL:     mp.profile.HealthURL,
		Port:          mp.profile.Port,
		StartedAt:     mp.startedAt,
		ReadyAt:       mp.readyAt,
		NCtx:          mp.nCtx,
		ParallelSlots: mp.parallelSlots,
		AppliedTricks: append([]string(nil), mp.appliedTricks...),
	}
}

// ModelLifecycleManager manages the real OS process lifecycle and ordered wave
// swapping of admin-configured local model servers.
type ModelLifecycleManager struct {
	mu                   sync.Mutex
	closed               bool
	profiles             map[string]ModelLaunchProfile
	running              map[string]*managedProcess
	audit                []SwapAuditEvent
	maxAudit             int
	healthPollInterval   time.Duration
	healthRequestTimeout time.Duration
	portReleaseTimeout   time.Duration
	extraEnv             []string
	httpClient           *http.Client
}

// SwapRunner is an alias for ModelLifecycleManager for callers referring to
// the schedule swap executor role.
type SwapRunner = ModelLifecycleManager

// NewModelLifecycleManager constructs a lifecycle manager with loopback-only
// health checking and bounded audit history.
func NewModelLifecycleManager(cfg LifecycleConfig) *ModelLifecycleManager {
	poll := cfg.HealthPollInterval
	if poll <= 0 {
		poll = DefaultHealthPollInterval
	}
	reqTimeout := cfg.HealthRequestTimeout
	if reqTimeout <= 0 {
		reqTimeout = DefaultHealthRequestTimeout
	}
	portTimeout := cfg.PortReleaseTimeout
	if portTimeout <= 0 {
		portTimeout = DefaultPortReleaseTimeout
	}
	maxAudit := cfg.MaxAuditEntries
	if maxAudit <= 0 {
		maxAudit = DefaultMaxSwapAuditEntries
	}

	dialer := &net.Dialer{Timeout: reqTimeout}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, errors.New("no IP resolved for loopback health endpoint")
			}
			for _, ip := range ips {
				if !ip.IP.IsLoopback() {
					return nil, fmt.Errorf("refused non-loopback health dial to %s", ip.IP.String())
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
	}

	return &ModelLifecycleManager{
		profiles:             make(map[string]ModelLaunchProfile),
		running:              make(map[string]*managedProcess),
		maxAudit:             maxAudit,
		healthPollInterval:   poll,
		healthRequestTimeout: reqTimeout,
		portReleaseTimeout:   portTimeout,
		extraEnv:             append([]string(nil), cfg.ExtraEnv...),
		httpClient: &http.Client{
			Timeout:   reqTimeout,
			Transport: transport,
		},
	}
}

// RegisterProfile validates and registers (or updates) an admin-configured
// ModelLaunchProfile.
func (m *ModelLifecycleManager) RegisterProfile(profile ModelLaunchProfile) error {
	clean, err := ValidateLaunchProfile(profile)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrLifecycleClosed
	}
	if old, ok := m.profiles[clean.WorkerID]; ok && old.WrapLaunch != nil {
		if clean.WrapLaunch == nil {
			return fmt.Errorf("%w: a sandboxed model profile can only be changed in model and server setup", ErrLifecycleProfileInvalid)
		}
		if _, active := m.running[clean.WorkerID]; active {
			return ErrLifecycleAlreadyRunning
		}
	} else if ok && clean.WrapLaunch != nil {
		return fmt.Errorf("%w: worker_id is already used by another profile", ErrLifecycleProfileInvalid)
	}
	m.profiles[clean.WorkerID] = clean
	return nil
}

// UnregisterProfile removes a profile when its model is not running.
func (m *ModelLifecycleManager) UnregisterProfile(workerID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, active := m.running[workerID]; active {
		return ErrLifecycleAlreadyRunning
	}
	if p, ok := m.profiles[workerID]; !ok {
		return ErrLifecycleProfileNotFound
	} else if p.WrapLaunch != nil {
		return fmt.Errorf("%w: sandboxed model profiles are persistent", ErrLifecycleProfileInvalid)
	}
	delete(m.profiles, workerID)
	return nil
}

// Profile looks up a registered profile by worker ID.
func (m *ModelLifecycleManager) Profile(workerID string) (ModelLaunchProfile, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.profiles[workerID]
	if !ok {
		return ModelLaunchProfile{}, false
	}
	return p.clone(), true
}

// IsRunning reports whether workerID currently has an active process.
func (m *ModelLifecycleManager) IsRunning(workerID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	mp, ok := m.running[workerID]
	return ok && mp.state == ModelStateRunning
}

// RunningEndpoint returns the loopback health URL of a running worker.
func (m *ModelLifecycleManager) RunningEndpoint(workerID string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mp, ok := m.running[workerID]
	if !ok || mp.state != ModelStateRunning {
		return "", false
	}
	return mp.profile.HealthURL, true
}

// Status returns a deterministic, thread-safe snapshot of profiles, running
// models, and bounded swap audit history.
func (m *ModelLifecycleManager) Status() LifecycleStatus {
	m.mu.Lock()
	defer m.mu.Unlock()

	profiles := make([]ModelLaunchProfile, 0, len(m.profiles))
	for _, p := range m.profiles {
		profiles = append(profiles, p.clone())
	}
	sort.Slice(profiles, func(i, j int) bool { return profiles[i].WorkerID < profiles[j].WorkerID })

	running := make([]RunningModelInfo, 0, len(m.running))
	for _, mp := range m.running {
		running = append(running, mp.info())
	}
	sort.Slice(running, func(i, j int) bool { return running[i].WorkerID < running[j].WorkerID })

	audit := make([]SwapAuditEvent, len(m.audit))
	copy(audit, m.audit)

	return LifecycleStatus{
		Profiles:      profiles,
		RunningModels: running,
		AuditLog:      audit,
	}
}

func (m *ModelLifecycleManager) appendAuditLocked(ev SwapAuditEvent) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	m.audit = append(m.audit, ev)
	if len(m.audit) > m.maxAudit {
		excess := len(m.audit) - m.maxAudit
		copy(m.audit, m.audit[excess:])
		m.audit = m.audit[:m.maxAudit]
	}
}

func buildLaunchArgs(profile ModelLaunchProfile, settings ModelRuntimeSettings) ([]string, []string) {
	args := make([]string, 0, len(profile.BaseArgs)+8)
	args = append(args, profile.BaseArgs...)

	if settings.NCtx > 0 && profile.CtxFlag != "" {
		args = append(args, profile.CtxFlag, strconv.Itoa(settings.NCtx))
	}
	if settings.ParallelSlots > 0 && profile.ParallelFlag != "" {
		args = append(args, profile.ParallelFlag, strconv.Itoa(settings.ParallelSlots))
	}

	var applied []string
	if len(settings.AppliedTricks) > 0 && len(profile.TrickFlags) > 0 {
		seen := make(map[string]struct{}, len(settings.AppliedTricks))
		sorted := make([]string, 0, len(settings.AppliedTricks))
		for _, t := range settings.AppliedTricks {
			slug := strings.ToLower(strings.TrimSpace(t))
			if _, dup := seen[slug]; dup {
				continue
			}
			if _, allowed := profile.TrickFlags[slug]; allowed {
				seen[slug] = struct{}{}
				sorted = append(sorted, slug)
			}
		}
		sort.Strings(sorted)
		for _, slug := range sorted {
			args = append(args, profile.TrickFlags[slug]...)
			applied = append(applied, slug)
		}
	}
	return args, applied
}

// StartModel spawns the admin-configured model server for workerID, injects
// allowlisted runtime settings, and polls its loopback HealthURL until HTTP 200
// or startup timeout (terminating and cleaning up immediately on failure).
func (m *ModelLifecycleManager) StartModel(ctx context.Context, workerID string, settings ModelRuntimeSettings) (RunningModelInfo, error) {
	startTime := time.Now().UTC()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return RunningModelInfo{}, ErrLifecycleClosed
	}
	profile, ok := m.profiles[workerID]
	if !ok {
		m.mu.Unlock()
		return RunningModelInfo{}, fmt.Errorf("%w: %s", ErrLifecycleProfileNotFound, workerID)
	}
	if _, active := m.running[workerID]; active {
		m.mu.Unlock()
		return RunningModelInfo{}, fmt.Errorf("%w: %s", ErrLifecycleAlreadyRunning, workerID)
	}

	// Re-validate binary right before exec (fail-closed if file changed/removed).
	if err := validateBinaryPath(profile.BinaryPath); err != nil {
		m.appendAuditLocked(SwapAuditEvent{
			Action:   "startup_failed",
			WorkerID: workerID,
			HostID:   profile.HostID,
			Error:    err.Error(),
		})
		m.mu.Unlock()
		return RunningModelInfo{}, fmt.Errorf("%w: %v", ErrLifecycleProfileInvalid, err)
	}

	args, appliedTricks := buildLaunchArgs(profile, settings)
	cmd := exec.Command(profile.BinaryPath, args...)
	stderrBuf := &boundedBuffer{max: maxStderrCaptureBytes}
	var cleanup func()
	if profile.WrapLaunch != nil {
		wrapped, done, err := profile.WrapLaunch(args, settings, stderrBuf.String)
		if err == nil && len(wrapped) == 0 {
			err = errors.New("the sandbox did not provide a command")
		}
		if err != nil {
			if done != nil {
				done()
			}
			m.appendAuditLocked(SwapAuditEvent{Action: "startup_failed", WorkerID: workerID, HostID: profile.HostID, Error: err.Error()})
			m.mu.Unlock()
			return RunningModelInfo{}, err
		}
		cleanup = done
		cmd = exec.Command(wrapped[0], wrapped[1:]...)
		cmd.Env = []string{}
	}
	setProcessGroup(cmd)
	if profile.WrapLaunch == nil && len(m.extraEnv) > 0 {
		cmd.Env = append(os.Environ(), m.extraEnv...)
	}
	cmd.Stdout = io.Discard
	cmd.Stderr = io.MultiWriter(stderrBuf, &bugreport.EngineWriter{})
	bugreport.Debug("engine", "starting model server %s", workerID)

	if err := cmd.Start(); err != nil {
		if cleanup != nil {
			cleanup()
		}
		m.appendAuditLocked(SwapAuditEvent{
			Action:   "startup_failed",
			WorkerID: workerID,
			HostID:   profile.HostID,
			Error:    err.Error(),
		})
		m.mu.Unlock()
		return RunningModelInfo{}, fmt.Errorf("start model %s: %w", workerID, err)
	}

	mp := &managedProcess{
		profile:       profile,
		cmd:           cmd,
		pid:           cmd.Process.Pid,
		state:         ModelStateStarting,
		startedAt:     startTime,
		nCtx:          settings.NCtx,
		parallelSlots: settings.ParallelSlots,
		appliedTricks: appliedTricks,
		done:          make(chan struct{}),
		stderr:        stderrBuf,
		cleanup:       cleanup,
	}
	m.running[workerID] = mp
	m.mu.Unlock()

	go func() {
		mp.waitErr = cmd.Wait()
		if mp.waitErr != nil {
			bugreport.Problem("engine", "model server %s exited: %v", workerID, mp.waitErr)
		} else {
			bugreport.Debug("engine", "model server %s stopped", workerID)
		}
		if mp.cleanup != nil {
			mp.cleanup()
			m.mu.Lock()
			if cur := m.running[workerID]; cur == mp && mp.state == ModelStateRunning {
				delete(m.running, workerID)
			}
			m.mu.Unlock()
		}
		close(mp.done)
	}()

	err := m.waitForHealthy(ctx, mp)
	if err != nil {
		// Kill and wait for full cleanup before returning error.
		m.terminateProcess(mp)
		m.mu.Lock()
		if cur, exists := m.running[workerID]; exists && cur == mp {
			delete(m.running, workerID)
		}
		m.appendAuditLocked(SwapAuditEvent{
			Action:        "startup_failed",
			WorkerID:      workerID,
			HostID:        profile.HostID,
			PID:           mp.pid,
			DurationMs:    time.Since(startTime).Milliseconds(),
			AppliedTricks: appliedTricks,
			Error:         err.Error(),
		})
		m.mu.Unlock()
		return RunningModelInfo{}, err
	}

	readyAt := time.Now().UTC()
	m.mu.Lock()
	if m.closed {
		delete(m.running, workerID)
		m.mu.Unlock()
		m.terminateProcess(mp)
		return RunningModelInfo{}, ErrLifecycleClosed
	}
	mp.state = ModelStateRunning
	mp.readyAt = readyAt
	info := mp.info()
	m.appendAuditLocked(SwapAuditEvent{
		Action:        "start",
		WorkerID:      workerID,
		HostID:        profile.HostID,
		PID:           mp.pid,
		DurationMs:    readyAt.Sub(startTime).Milliseconds(),
		AppliedTricks: appliedTricks,
	})
	m.mu.Unlock()
	return info, nil
}

func (m *ModelLifecycleManager) waitForHealthy(ctx context.Context, mp *managedProcess) error {
	deadline := time.NewTimer(mp.profile.startupTimeout())
	defer deadline.Stop()

	// Probe immediately once, then wait healthPollInterval via a bounded one-shot timer.
	for {
		select {
		case <-mp.done:
			detail := mp.stderr.String()
			if detail != "" {
				return fmt.Errorf("%w: %s (pid %d): %s", ErrLifecycleProcessExited, mp.profile.WorkerID, mp.pid, detail)
			}
			return fmt.Errorf("%w: %s (pid %d)", ErrLifecycleProcessExited, mp.profile.WorkerID, mp.pid)
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("%w: %s did not become healthy within %s", ErrLifecycleStartupTimeout, mp.profile.WorkerID, mp.profile.startupTimeout())
		default:
		}

		if m.probeHealth(ctx, mp.profile.HealthURL) {
			return nil
		}

		pollTimer := time.NewTimer(m.healthPollInterval)
		select {
		case <-mp.done:
			pollTimer.Stop()
			detail := mp.stderr.String()
			if detail != "" {
				return fmt.Errorf("%w: %s (pid %d): %s", ErrLifecycleProcessExited, mp.profile.WorkerID, mp.pid, detail)
			}
			return fmt.Errorf("%w: %s (pid %d)", ErrLifecycleProcessExited, mp.profile.WorkerID, mp.pid)
		case <-ctx.Done():
			pollTimer.Stop()
			return ctx.Err()
		case <-deadline.C:
			pollTimer.Stop()
			return fmt.Errorf("%w: %s did not become healthy within %s", ErrLifecycleStartupTimeout, mp.profile.WorkerID, mp.profile.startupTimeout())
		case <-pollTimer.C:
		}
	}
}

func (m *ModelLifecycleManager) probeHealth(ctx context.Context, healthURL string) bool {
	reqCtx, cancel := context.WithTimeout(ctx, m.healthRequestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, healthURL, nil)
	if err != nil {
		return false
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// terminateProcess sends SIGTERM to the process group, waits up to the
// profile's shutdown grace period, and escalates to SIGKILL if stubborn.
// Returns the final signal that terminated the process ("SIGTERM" or "SIGKILL").
func (m *ModelLifecycleManager) terminateProcess(mp *managedProcess) string {
	select {
	case <-mp.done:
		return "EXITED"
	default:
	}

	_ = signalProcessGroup(mp.pid, false)
	grace := mp.profile.shutdownGrace()
	timer := time.NewTimer(grace)
	defer timer.Stop()

	select {
	case <-mp.done:
		return "SIGTERM"
	case <-timer.C:
		_ = signalProcessGroup(mp.pid, true)
		killWait := time.NewTimer(5 * time.Second)
		defer killWait.Stop()
		select {
		case <-mp.done:
		case <-killWait.C:
		}
		return "SIGKILL"
	}
}

func (m *ModelLifecycleManager) waitForPortRelease(ctx context.Context, port int) {
	if port <= 0 || m.portReleaseTimeout <= 0 {
		return
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(m.portReleaseTimeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			return
		}
		_ = conn.Close()
		select {
		case <-ctx.Done():
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// StopModel gracefully stops workerID with SIGTERM, falls back to SIGKILL
// after the profile's shutdown grace period, waits for process exit and port
// release, and records an audit event.
func (m *ModelLifecycleManager) StopModel(ctx context.Context, workerID string) error {
	stopStart := time.Now().UTC()

	m.mu.Lock()
	mp, ok := m.running[workerID]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrLifecycleNotRunning, workerID)
	}
	mp.state = ModelStateStopping
	m.mu.Unlock()

	sig := m.terminateProcess(mp)
	m.waitForPortRelease(ctx, mp.profile.Port)

	m.mu.Lock()
	if cur, exists := m.running[workerID]; exists && cur == mp {
		delete(m.running, workerID)
	}
	action := "stop"
	if sig == "SIGKILL" {
		action = "force_kill"
	}
	m.appendAuditLocked(SwapAuditEvent{
		Action:     action,
		WorkerID:   workerID,
		HostID:     mp.profile.HostID,
		PID:        mp.pid,
		DurationMs: time.Since(stopStart).Milliseconds(),
		Signal:     sig,
	})
	m.mu.Unlock()
	return nil
}

// SwapModels stops any currently running workers in stopWorkerIDs first so GPU
// VRAM clears cleanly, then starts startWorkerID with settings.
func (m *ModelLifecycleManager) SwapModels(ctx context.Context, stopWorkerIDs []string, startWorkerID string, settings ModelRuntimeSettings) (RunningModelInfo, []string, error) {
	swapStart := time.Now().UTC()
	var stopped []string
	for _, id := range stopWorkerIDs {
		id = strings.TrimSpace(id)
		if id == "" || id == startWorkerID {
			continue
		}
		if err := m.StopModel(ctx, id); err != nil {
			if errors.Is(err, ErrLifecycleNotRunning) {
				continue
			}
			return RunningModelInfo{}, stopped, err
		}
		stopped = append(stopped, id)
	}

	info, err := m.StartModel(ctx, startWorkerID, settings)
	if err != nil {
		return RunningModelInfo{}, stopped, err
	}

	m.mu.Lock()
	m.appendAuditLocked(SwapAuditEvent{
		Action:        "swap",
		WorkerID:      startWorkerID,
		HostID:        info.HostID,
		PID:           info.PID,
		DurationMs:    time.Since(swapStart).Milliseconds(),
		AppliedTricks: info.AppliedTricks,
	})
	m.mu.Unlock()
	return info, stopped, nil
}

// Profiles returns a sorted copy of all registered launch profiles.
func (m *ModelLifecycleManager) Profiles() []ModelLaunchProfile {
	m.mu.Lock()
	defer m.mu.Unlock()
	ids := make([]string, 0, len(m.profiles))
	for id := range m.profiles {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]ModelLaunchProfile, 0, len(ids))
	for _, id := range ids {
		prof := m.profiles[id]
		prof.BaseArgs = append([]string(nil), prof.BaseArgs...)
		out = append(out, prof)
	}
	return out
}

// RunningSettings returns the runtime settings of a currently running worker.
func (m *ModelLifecycleManager) RunningSettings(workerID string) (ModelRuntimeSettings, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.running[strings.TrimSpace(workerID)]
	if !ok {
		return ModelRuntimeSettings{}, false
	}
	info := r.info()
	return ModelRuntimeSettings{
		NCtx:          info.NCtx,
		AppliedTricks: append([]string(nil), info.AppliedTricks...),
	}, true
}

// SwapRollbackResult reports the outcome of SwapModelsWithRollback.
type SwapRollbackResult struct {
	Started     RunningModelInfo
	Stopped     []string
	RolledBack  []string
	RollbackErr error
}

// SwapModelsWithRollback stops stopWorkerIDs and starts startWorkerID. If
// StartModel fails (including failing its health check), any models stopped
// during this swap are automatically restarted with their prior settings.
func (m *ModelLifecycleManager) SwapModelsWithRollback(ctx context.Context, stopWorkerIDs []string, startWorkerID string, settings ModelRuntimeSettings) (SwapRollbackResult, error) {
	prevSettings := make(map[string]ModelRuntimeSettings)
	for _, id := range stopWorkerIDs {
		id = strings.TrimSpace(id)
		if id == "" || id == startWorkerID {
			continue
		}
		if rs, ok := m.RunningSettings(id); ok {
			prevSettings[id] = rs
		}
	}

	info, stopped, err := m.SwapModels(ctx, stopWorkerIDs, startWorkerID, settings)
	if err == nil {
		return SwapRollbackResult{Started: info, Stopped: stopped}, nil
	}

	res := SwapRollbackResult{Stopped: stopped}
	if len(stopped) == 0 {
		return res, err
	}

	// Roll back previously running models with a fresh background timeout so an
	// expired start context does not prevent restoring the prior model.
	rollbackCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var rbErrs []string
	for _, id := range stopped {
		prev := prevSettings[id]
		if _, rbErr := m.StartModel(rollbackCtx, id, prev); rbErr != nil {
			rbErrs = append(rbErrs, fmt.Sprintf("%s: %v", id, rbErr))
		} else {
			res.RolledBack = append(res.RolledBack, id)
		}
	}
	if len(rbErrs) > 0 {
		res.RollbackErr = errors.New(strings.Join(rbErrs, "; "))
	}
	m.mu.Lock()
	m.appendAuditLocked(SwapAuditEvent{
		Action:   "swap_rollback",
		WorkerID: startWorkerID,
		Error:    err.Error(),
	})
	m.mu.Unlock()
	return res, err
}

// RuntimeSettingsFromFleet extracts per-worker runtime settings (NCtx and
// AppliedTricks) from a Switchboard FleetProfile.
func RuntimeSettingsFromFleet(fleet FleetProfile) map[string]ModelRuntimeSettings {
	out := make(map[string]ModelRuntimeSettings, len(fleet.Instances))
	for _, inst := range fleet.Instances {
		wid := inst.WorkerID
		if wid == "" {
			wid = inst.InstanceID
		}
		if wid == "" {
			continue
		}
		cur := out[wid]
		if inst.NCtx > cur.NCtx {
			cur.NCtx = inst.NCtx
		}
		cur.ParallelSlots++
		if len(inst.AppliedTricks) > 0 {
			cur.AppliedTricks = sortedUniqueStrings(append(cur.AppliedTricks, inst.AppliedTricks...))
		}
		out[wid] = cur
	}
	return out
}

// RunBatchedSwapIn pauses active workers in pauseWorkerIDs, starts the batched
// companion model, executes verifyFn, stops the companion model, and restarts
// the paused workers (leaving zero orphans if any step fails).
func (m *ModelLifecycleManager) RunBatchedSwapIn(
	ctx context.Context,
	pauseWorkerIDs []string,
	companionWorkerID string,
	companionSettings ModelRuntimeSettings,
	resumeSettings map[string]ModelRuntimeSettings,
	verifyFn func(ctx context.Context, companionEndpoint string) error,
) error {
	var paused []string
	for _, id := range pauseWorkerIDs {
		if id == "" || id == companionWorkerID {
			continue
		}
		if m.IsRunning(id) {
			if err := m.StopModel(ctx, id); err != nil && !errors.Is(err, ErrLifecycleNotRunning) {
				return err
			}
			paused = append(paused, id)
		}
	}

	info, err := m.StartModel(ctx, companionWorkerID, companionSettings)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.appendAuditLocked(SwapAuditEvent{
		Action:        "batched_swap_in",
		WorkerID:      companionWorkerID,
		HostID:        info.HostID,
		PID:           info.PID,
		AppliedTricks: info.AppliedTricks,
	})
	m.mu.Unlock()

	var runErr error
	if verifyFn != nil {
		runErr = verifyFn(ctx, info.HealthURL)
	}

	stopErr := m.StopModel(context.Background(), companionWorkerID)
	if runErr != nil {
		return runErr
	}
	if stopErr != nil && !errors.Is(stopErr, ErrLifecycleNotRunning) {
		return stopErr
	}

	for _, id := range paused {
		var rs ModelRuntimeSettings
		if resumeSettings != nil {
			rs = resumeSettings[id]
		}
		if _, err := m.StartModel(ctx, id, rs); err != nil {
			return err
		}
	}
	return nil
}

// ExecuteSchedule executes a Switchboard CallUpSchedule wave by wave, stopping
// outgoing/standby models on shared hosts before starting incoming models,
// handling batched_swap_in steps, and cleaning up all started processes on
// completion, error, or context cancellation.
func (m *ModelLifecycleManager) ExecuteSchedule(ctx context.Context, schedule CallUpSchedule, phaseRunner PhaseRunnerFunc) error {
	return m.ExecuteScheduleWithSettings(ctx, schedule, nil, phaseRunner)
}

// ExecuteScheduleWithSettings is ExecuteSchedule with optional per-worker
// runtime settings (NCtx, parallel slots, applied tricks).
func (m *ModelLifecycleManager) ExecuteScheduleWithSettings(
	ctx context.Context,
	schedule CallUpSchedule,
	settingsByWorker map[string]ModelRuntimeSettings,
	phaseRunner PhaseRunnerFunc,
) error {
	if len(schedule.Steps) == 0 {
		return nil
	}

	byWave := make(map[int][]CallUpStep)
	waveNums := make([]int, 0)
	for _, st := range schedule.Steps {
		if _, exists := byWave[st.Wave]; !exists {
			waveNums = append(waveNums, st.Wave)
		}
		byWave[st.Wave] = append(byWave[st.Wave], st)
	}
	sort.Ints(waveNums)

	startedBySchedule := make(map[string]struct{})
	cleanupAll := func() {
		ids := make([]string, 0, len(startedBySchedule))
		for id := range startedBySchedule {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			_ = m.StopModel(context.Background(), id)
		}
	}

	var runErr error
	defer func() {
		// Always tear down schedule-managed models on exit (clean completion,
		// error, or cancellation) so zero orphan processes hog VRAM.
		cleanupAll()
	}()

	for waveIdx, wave := range waveNums {
		if err := ctx.Err(); err != nil {
			runErr = err
			return runErr
		}
		steps := byWave[wave]
		sort.SliceStable(steps, func(i, j int) bool { return steps[i].Order < steps[j].Order })
		hasMoreWaves := waveIdx < len(waveNums)-1

		// Check whether this wave consists of batched_swap_in steps.
		hasBatched := false
		for _, st := range steps {
			if st.Action == CallUpBatchedSwapIn {
				hasBatched = true
				break
			}
		}

		if hasBatched {
			for _, st := range steps {
				if st.Action != CallUpBatchedSwapIn {
					continue
				}
				pauseIDs := m.collectOutgoingForStep(st, nil)
				resumeAfter := !st.FlushAtWaveEnd || hasMoreWaves
				if resumeAfter {
					err := m.RunBatchedSwapIn(ctx, pauseIDs, st.WorkerID, settingsByWorker[st.WorkerID], settingsByWorker, func(c context.Context, ep string) error {
						if phaseRunner == nil {
							return nil
						}
						return phaseRunner(c, wave, map[string]string{st.WorkerID: ep})
					})
					if err != nil {
						runErr = err
						return runErr
					}
					for _, id := range pauseIDs {
						startedBySchedule[id] = struct{}{}
					}
				} else {
					for _, id := range pauseIDs {
						if err := m.StopModel(ctx, id); err != nil && !errors.Is(err, ErrLifecycleNotRunning) {
							runErr = err
							return runErr
						}
					}
					info, err := m.StartModel(ctx, st.WorkerID, settingsByWorker[st.WorkerID])
					if err != nil {
						runErr = err
						return runErr
					}
					startedBySchedule[st.WorkerID] = struct{}{}
					if phaseRunner != nil {
						if err := phaseRunner(ctx, wave, map[string]string{st.WorkerID: info.HealthURL}); err != nil {
							runErr = err
							return runErr
						}
					}
					if err := m.StopModel(ctx, st.WorkerID); err != nil && !errors.Is(err, ErrLifecycleNotRunning) {
						runErr = err
						return runErr
					}
				}
			}
			continue
		}

		// Normal wave:
		// 1. Identify workers required by this wave.
		required := make(map[string]struct{}, len(steps))
		for _, st := range steps {
			if st.Action == CallUpWakeModel || st.Action == CallUpUseAwake {
				required[st.WorkerID] = struct{}{}
			}
		}

		// 2. Stop outgoing / standby models on shared hosts FIRST so VRAM clears.
		toStop := make(map[string]struct{})
		for _, st := range steps {
			if st.Action == CallUpStandby {
				toStop[st.WorkerID] = struct{}{}
			}
			for _, id := range m.collectOutgoingForStep(st, required) {
				toStop[id] = struct{}{}
			}
		}
		stopList := make([]string, 0, len(toStop))
		for id := range toStop {
			stopList = append(stopList, id)
		}
		sort.Strings(stopList)
		for _, id := range stopList {
			if err := m.StopModel(ctx, id); err != nil && !errors.Is(err, ErrLifecycleNotRunning) {
				runErr = err
				return runErr
			}
		}

		// 3. Start required models for this wave.
		activeEndpoints := make(map[string]string, len(required))
		for _, st := range steps {
			if st.Action != CallUpWakeModel && st.Action != CallUpUseAwake {
				continue
			}
			if ep, ok := m.RunningEndpoint(st.WorkerID); ok {
				activeEndpoints[st.WorkerID] = ep
				continue
			}
			info, err := m.StartModel(ctx, st.WorkerID, settingsByWorker[st.WorkerID])
			if err != nil {
				runErr = err
				return runErr
			}
			startedBySchedule[st.WorkerID] = struct{}{}
			activeEndpoints[st.WorkerID] = info.HealthURL
		}

		// 4. Run phase callback.
		if phaseRunner != nil && len(activeEndpoints) > 0 {
			if err := phaseRunner(ctx, wave, activeEndpoints); err != nil {
				runErr = err
				return runErr
			}
		}
	}

	return nil
}

// collectOutgoingForStep returns worker IDs that must stop before st starts:
// explicit StandbyWorkerIDs plus any currently running worker occupying the
// same HostID (unless required by the same wave).
func (m *ModelLifecycleManager) collectOutgoingForStep(st CallUpStep, required map[string]struct{}) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(id string) {
		if id == "" || id == st.WorkerID {
			return
		}
		if required != nil {
			if _, keep := required[id]; keep {
				return
			}
		}
		if _, dup := seen[id]; dup {
			return
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	for _, id := range st.StandbyWorkerIDs {
		add(id)
	}

	hostID := st.HostID
	m.mu.Lock()
	if hostID == "" {
		if p, ok := m.profiles[st.WorkerID]; ok {
			hostID = p.HostID
		}
	}
	if hostID != "" {
		for wid, mp := range m.running {
			if mp.profile.HostID == hostID {
				add(wid)
			}
		}
	}
	m.mu.Unlock()
	sort.Strings(out)
	return out
}

// Close marks the manager closed and cleanly stops all currently running local
// model processes so zero children leak on node shutdown.
func (m *ModelLifecycleManager) Close() error {
	m.mu.Lock()
	m.closed = true
	ids := make([]string, 0, len(m.running))
	for id := range m.running {
		ids = append(ids, id)
	}
	m.mu.Unlock()

	sort.Strings(ids)
	var firstErr error
	for _, id := range ids {
		if err := m.StopModel(context.Background(), id); err != nil && !errors.Is(err, ErrLifecycleNotRunning) {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}
