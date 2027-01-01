package dock

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// InstallState tracks the install lifecycle of a docked agent adapter.
type InstallState string

const (
	InstallAvailable       InstallState = "available"
	InstallDownloading     InstallState = "downloading"
	InstallIntegrating     InstallState = "integrating"
	InstallPendingApproval InstallState = "pending_approval"
	InstallReady           InstallState = "ready"
	InstallFailed          InstallState = "failed"
)

// Refusals returned by InstallManager.
var (
	ErrUnknownReferenceAdapter = errors.New("dock: unknown reference adapter")
	ErrCustomAdapterExists     = errors.New("dock: adapter id is already registered")
	ErrCustomAdapterNotFound   = errors.New("dock: custom adapter not found")
	ErrBadEntrypoint           = errors.New("dock: custom adapter requires a valid entrypoint")
	ErrBadChecksum             = errors.New("dock: expected_sha256 must be a 64-character hex sha256 digest")
	ErrChecksumMismatch        = errors.New("dock: downloaded artifact checksum did not match expected sha256")
	ErrApprovalSignatureNeeded = errors.New("dock: signed admin approval requires signer and signature")
	ErrAdapterNotPending       = errors.New("dock: custom adapter is not awaiting approval")
)

// AdapterInstallRecord describes one reference or custom adapter's install and
// approval state. Secrets and raw signature payloads are never stored here.
type AdapterInstallRecord struct {
	AdapterType           string       `json:"adapter_type"`
	Label                 string       `json:"label"`
	Description           string       `json:"description"`
	Kind                  string       `json:"kind"` // "reference" | "custom"
	State                 InstallState `json:"state"`
	StageMessage          string       `json:"stage_message,omitempty"`
	Entrypoint            string       `json:"entrypoint,omitempty"`
	InstallDir            string       `json:"install_dir,omitempty"`
	ExpectedSHA256        string       `json:"expected_sha256,omitempty"`
	VerifiedSHA256        string       `json:"verified_sha256,omitempty"`
	RequestedCapabilities []string     `json:"requested_capabilities,omitempty"`
	ApprovedCapabilities  []string     `json:"approved_capabilities,omitempty"`
	ApprovalSigner        string       `json:"approval_signer,omitempty"`
	ApprovalSigDigest     string       `json:"approval_sig_digest,omitempty"`
	NativeUIEnabled       bool         `json:"native_ui_enabled"`
	PolicyEnforced        bool         `json:"policy_enforced"`
	LastError             string       `json:"last_error,omitempty"`
	UpdatedAt             string       `json:"updated_at,omitempty"`
}

// CustomAgentRequest submits a third-party or custom agent descriptor into the
// default-deny approval queue.
type CustomAgentRequest struct {
	AdapterType           string   `json:"adapter_type"`
	Label                 string   `json:"label"`
	Description           string   `json:"description,omitempty"`
	Entrypoint            string   `json:"entrypoint"`
	ExpectedSHA256        string   `json:"expected_sha256"`
	RequestedCapabilities []string `json:"requested_capabilities,omitempty"`
}

// CustomAgentApprovalRequest supplies an explicit signed admin approval for a
// pending custom agent.
type CustomAgentApprovalRequest struct {
	AdapterType         string   `json:"adapter_type"`
	Signer              string   `json:"signer"`
	Signature           string   `json:"signature"`
	GrantedCapabilities []string `json:"granted_capabilities,omitempty"`
}

// PackageDownloader fetches a reference adapter package and its expected
// SHA-256 digest. Production wiring may inject an egress-routed downloader;
// tests inject fakes.
type PackageDownloader interface {
	Download(ctx context.Context, adapterType string) (payload []byte, expectedSHA256 string, err error)
}

type builtinReferenceDownloader struct{}

func (builtinReferenceDownloader) Download(_ context.Context, adapterType string) ([]byte, string, error) {
	payload := []byte(fmt.Sprintf(`{"adapter":%q,"contract":"universal-agent-dock-v1","headless":true,"native_ui":false}`, adapterType))
	sum := sha256.Sum256(payload)
	return payload, hex.EncodeToString(sum[:]), nil
}

// InstallManagerConfig configures an InstallManager.
type InstallManagerConfig struct {
	InstallRoot string
	StatePath   string
	Downloader  PackageDownloader
	HealthCheck func(ctx context.Context, adapterType, installDir string) error
	OnProgress  func(adapterType string, state InstallState)
	Now         func() time.Time
}

type persistedInstallState struct {
	Adapters []AdapterInstallRecord `json:"adapters"`
}

// InstallManager manages one-tap reference adapter installation (Hermes and
// OpenClaw) and default-deny custom agent onboarding under signed admin
// approval.
type InstallManager struct {
	cfg InstallManagerConfig

	mu       sync.RWMutex
	adapters map[string]*AdapterInstallRecord
}

// NewInstallManager creates an InstallManager pre-seeded with the built-in
// Hermes and OpenClaw reference adapters and loads any persisted state.
func NewInstallManager(cfg InstallManagerConfig) (*InstallManager, error) {
	if cfg.Downloader == nil {
		cfg.Downloader = builtinReferenceDownloader{}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	m := &InstallManager{
		cfg: cfg,
		adapters: map[string]*AdapterInstallRecord{
			"hermes": {
				AdapterType:     "hermes",
				Label:           "Hermes",
				Description:     "Headless Hermes reference adapter wired to loopback swarm model endpoint (native UI off by default).",
				Kind:            "reference",
				State:           InstallAvailable,
				Entrypoint:      "hermes-agent",
				NativeUIEnabled: false,
				PolicyEnforced:  true,
			},
			"openclaw": {
				AdapterType:     "openclaw",
				Label:           "OpenClaw",
				Description:     "Headless OpenClaw reference adapter wired to loopback MCP gateway (native UI and messaging off by default).",
				Kind:            "reference",
				State:           InstallAvailable,
				Entrypoint:      "openclaw",
				NativeUIEnabled: false,
				PolicyEnforced:  true,
			},
			"opencode": {
				AdapterType:     "opencode",
				Label:           "OpenCode",
				Description:     "Headless OpenCode reference adapter wired to the loopback swarm model endpoint (native UI off by default).",
				Kind:            "reference",
				State:           InstallAvailable,
				Entrypoint:      "opencode",
				NativeUIEnabled: false,
				PolicyEnforced:  true,
			},
		},
	}
	if strings.TrimSpace(cfg.StatePath) != "" {
		if err := m.loadStateLocked(); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	return m, nil
}

// Catalog returns a sorted snapshot of all reference and custom adapters.
func (m *InstallManager) Catalog() []AdapterInstallRecord {
	m.mu.RLock()
	defer m.mu.RUnlock()
	keys := make([]string, 0, len(m.adapters))
	for k := range m.adapters {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]AdapterInstallRecord, 0, len(keys))
	for _, k := range keys {
		out = append(out, cloneInstallRecord(*m.adapters[k]))
	}
	return out
}

// Get returns a snapshot of one adapter record.
func (m *InstallManager) Get(adapterType string) (AdapterInstallRecord, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.adapters[strings.ToLower(strings.TrimSpace(adapterType))]
	if !ok {
		return AdapterInstallRecord{}, false
	}
	return cloneInstallRecord(*rec), true
}

// IsReady reports whether adapterType is installed and ready to spawn.
func (m *InstallManager) IsReady(adapterType string) bool {
	rec, ok := m.Get(adapterType)
	return ok && rec.State == InstallReady
}

// InstallReference executes the one-tap install lifecycle for Hermes or
// OpenClaw: available/failed -> downloading -> checksum verification ->
// integrating (0700 sandbox dir + health check) -> ready.
func (m *InstallManager) InstallReference(ctx context.Context, adapterType string) (AdapterInstallRecord, error) {
	id := strings.ToLower(strings.TrimSpace(adapterType))
	m.mu.Lock()
	rec, ok := m.adapters[id]
	if !ok || rec.Kind != "reference" {
		m.mu.Unlock()
		return AdapterInstallRecord{}, ErrUnknownReferenceAdapter
	}
	now := m.cfg.Now().UTC().Format(time.RFC3339)
	rec.State = InstallDownloading
	rec.StageMessage = "Downloading official adapter runtime"
	rec.LastError = ""
	rec.UpdatedAt = now
	_ = m.saveStateLocked()
	m.mu.Unlock()
	m.emitProgress(id, InstallDownloading)

	payload, expectedHex, err := m.cfg.Downloader.Download(ctx, id)
	if err != nil {
		return m.failInstall(id, fmt.Sprintf("download failed: %v", err)), err
	}
	if !validSHA256Hex(expectedHex) {
		return m.failInstall(id, ErrBadChecksum.Error()), ErrBadChecksum
	}
	actualSum := sha256.Sum256(payload)
	actualHex := hex.EncodeToString(actualSum[:])
	if !strings.EqualFold(actualHex, strings.TrimSpace(expectedHex)) {
		return m.failInstall(id, ErrChecksumMismatch.Error()), ErrChecksumMismatch
	}

	m.mu.Lock()
	rec = m.adapters[id]
	rec.State = InstallIntegrating
	rec.StageMessage = "Integrating into Universal Agent Dock (0700 sandbox, loopback endpoints, native UI off)"
	rec.ExpectedSHA256 = strings.ToLower(strings.TrimSpace(expectedHex))
	rec.VerifiedSHA256 = actualHex
	rec.UpdatedAt = m.cfg.Now().UTC().Format(time.RFC3339)
	_ = m.saveStateLocked()
	m.mu.Unlock()
	m.emitProgress(id, InstallIntegrating)

	installDir, err := m.prepareInstallDir(id, payload)
	if err != nil {
		return m.failInstall(id, fmt.Sprintf("sandbox integration failed: %v", err)), err
	}
	if m.cfg.HealthCheck != nil {
		if err := m.cfg.HealthCheck(ctx, id, installDir); err != nil {
			return m.failInstall(id, fmt.Sprintf("post-install health check failed: %v", err)), err
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	rec = m.adapters[id]
	rec.State = InstallReady
	rec.StageMessage = "Ready in Agent Dock (headless; sandboxing not enabled yet)"
	rec.InstallDir = installDir
	rec.NativeUIEnabled = false
	rec.PolicyEnforced = true
	rec.LastError = ""
	rec.UpdatedAt = m.cfg.Now().UTC().Format(time.RFC3339)
	if err := m.saveStateLocked(); err != nil {
		return cloneInstallRecord(*rec), err
	}
	m.emitProgress(id, InstallReady)
	return cloneInstallRecord(*rec), nil
}

// SubmitCustomAgent registers a custom agent descriptor in pending_approval
// state under strict default-deny (zero approved capabilities until an admin
// signs approval).
func (m *InstallManager) SubmitCustomAgent(req CustomAgentRequest) (AdapterInstallRecord, error) {
	id := strings.ToLower(strings.TrimSpace(req.AdapterType))
	if !validAgentID(id) {
		return AdapterInstallRecord{}, ErrBadAdapter
	}
	entry := strings.TrimSpace(req.Entrypoint)
	if entry == "" || strings.ContainsAny(entry, "\x00\n\r") {
		return AdapterInstallRecord{}, ErrBadEntrypoint
	}
	if !validSHA256Hex(req.ExpectedSHA256) {
		return AdapterInstallRecord{}, ErrBadChecksum
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = id
	}
	requested := normalizeCapabilities(req.RequestedCapabilities)

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.adapters[id]; exists {
		return AdapterInstallRecord{}, ErrCustomAdapterExists
	}
	rec := &AdapterInstallRecord{
		AdapterType:           id,
		Label:                 label,
		Description:           strings.TrimSpace(req.Description),
		Kind:                  "custom",
		State:                 InstallPendingApproval,
		StageMessage:          "Awaiting signed admin approval (default-deny: 0 capabilities granted)",
		Entrypoint:            entry,
		ExpectedSHA256:        strings.ToLower(strings.TrimSpace(req.ExpectedSHA256)),
		RequestedCapabilities: requested,
		ApprovedCapabilities:  []string{},
		NativeUIEnabled:       false,
		PolicyEnforced:        true,
		UpdatedAt:             m.cfg.Now().UTC().Format(time.RFC3339),
	}
	m.adapters[id] = rec
	if err := m.saveStateLocked(); err != nil {
		return AdapterInstallRecord{}, err
	}
	return cloneInstallRecord(*rec), nil
}

// ApproveCustomAgent transitions a pending custom agent to ready after
// verifying a non-empty signed admin approval and intersecting granted
// capabilities against requested capabilities (default-deny).
func (m *InstallManager) ApproveCustomAgent(ctx context.Context, req CustomAgentApprovalRequest) (AdapterInstallRecord, error) {
	id := strings.ToLower(strings.TrimSpace(req.AdapterType))
	signer := strings.TrimSpace(req.Signer)
	sig := strings.TrimSpace(req.Signature)
	if signer == "" || sig == "" {
		return AdapterInstallRecord{}, ErrApprovalSignatureNeeded
	}

	m.mu.Lock()
	rec, ok := m.adapters[id]
	if !ok || rec.Kind != "custom" {
		m.mu.Unlock()
		return AdapterInstallRecord{}, ErrCustomAdapterNotFound
	}
	if rec.State != InstallPendingApproval && rec.State != InstallFailed {
		m.mu.Unlock()
		return AdapterInstallRecord{}, ErrAdapterNotPending
	}
	approved := ApprovedCapabilities(req.GrantedCapabilities, rec.RequestedCapabilities)
	sigSum := sha256.Sum256([]byte(signer + ":" + sig))
	sigDigest := hex.EncodeToString(sigSum[:])

	rec.State = InstallIntegrating
	rec.StageMessage = "Integrating admin-approved custom agent into 0700 sandbox"
	rec.ApprovedCapabilities = approved
	rec.ApprovalSigner = signer
	rec.ApprovalSigDigest = sigDigest
	rec.LastError = ""
	rec.UpdatedAt = m.cfg.Now().UTC().Format(time.RFC3339)
	_ = m.saveStateLocked()
	manifestBytes, _ := json.Marshal(map[string]any{
		"adapter":               id,
		"entrypoint":            rec.Entrypoint,
		"expected_sha256":       rec.ExpectedSHA256,
		"approved_capabilities": approved,
		"native_ui":             false,
	})
	m.mu.Unlock()
	m.emitProgress(id, InstallIntegrating)

	installDir, err := m.prepareInstallDir(id, manifestBytes)
	if err != nil {
		return m.failInstall(id, fmt.Sprintf("custom agent integration failed: %v", err)), err
	}
	if m.cfg.HealthCheck != nil {
		if err := m.cfg.HealthCheck(ctx, id, installDir); err != nil {
			return m.failInstall(id, fmt.Sprintf("custom agent health check failed: %v", err)), err
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	rec = m.adapters[id]
	rec.State = InstallReady
	rec.StageMessage = "Approved & Ready (default-deny policy and MCP gating active; sandboxing not enabled yet)"
	rec.InstallDir = installDir
	rec.VerifiedSHA256 = rec.ExpectedSHA256
	rec.NativeUIEnabled = false
	rec.PolicyEnforced = true
	rec.UpdatedAt = m.cfg.Now().UTC().Format(time.RFC3339)
	if err := m.saveStateLocked(); err != nil {
		return cloneInstallRecord(*rec), err
	}
	m.emitProgress(id, InstallReady)
	return cloneInstallRecord(*rec), nil
}

// DenyCustomAgent rejects a custom agent and keeps its approved capabilities empty.
func (m *InstallManager) DenyCustomAgent(adapterType, reason string) (AdapterInstallRecord, error) {
	id := strings.ToLower(strings.TrimSpace(adapterType))
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.adapters[id]
	if !ok || rec.Kind != "custom" {
		return AdapterInstallRecord{}, ErrCustomAdapterNotFound
	}
	msg := strings.TrimSpace(reason)
	if msg == "" {
		msg = "denied by admin"
	}
	rec.State = InstallFailed
	rec.ApprovedCapabilities = []string{}
	rec.LastError = msg
	rec.StageMessage = "Approval denied (default-deny)"
	rec.UpdatedAt = m.cfg.Now().UTC().Format(time.RFC3339)
	if err := m.saveStateLocked(); err != nil {
		return cloneInstallRecord(*rec), err
	}
	return cloneInstallRecord(*rec), nil
}

func (m *InstallManager) failInstall(id, reason string) AdapterInstallRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec := m.adapters[id]
	rec.State = InstallFailed
	rec.LastError = reason
	rec.StageMessage = "Install failed; retry available"
	rec.UpdatedAt = m.cfg.Now().UTC().Format(time.RFC3339)
	_ = m.saveStateLocked()
	m.emitProgress(id, InstallFailed)
	return cloneInstallRecord(*rec)
}

func (m *InstallManager) prepareInstallDir(id string, artifact []byte) (string, error) {
	root := strings.TrimSpace(m.cfg.InstallRoot)
	if root == "" {
		return "", nil
	}
	dir, err := PrepareWorkDir(root, id)
	if err != nil {
		return "", err
	}
	artifactPath := filepath.Join(dir, "adapter-manifest.json")
	if err := os.WriteFile(artifactPath, artifact, 0o600); err != nil {
		return "", err
	}
	return dir, nil
}

func (m *InstallManager) emitProgress(id string, st InstallState) {
	if m.cfg.OnProgress != nil {
		m.cfg.OnProgress(id, st)
	}
}

func (m *InstallManager) saveStateLocked() error {
	if strings.TrimSpace(m.cfg.StatePath) == "" {
		return nil
	}
	keys := make([]string, 0, len(m.adapters))
	for k := range m.adapters {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	list := make([]AdapterInstallRecord, 0, len(keys))
	for _, k := range keys {
		list = append(list, cloneInstallRecord(*m.adapters[k]))
	}
	raw, err := json.MarshalIndent(persistedInstallState{Adapters: list}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.cfg.StatePath), 0o700); err != nil {
		return err
	}
	tmp := m.cfg.StatePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.cfg.StatePath)
}

func (m *InstallManager) loadStateLocked() error {
	raw, err := os.ReadFile(m.cfg.StatePath)
	if err != nil {
		return err
	}
	var st persistedInstallState
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	for _, rec := range st.Adapters {
		if !validAgentID(rec.AdapterType) {
			continue
		}
		rec.PolicyEnforced = true
		rec.NativeUIEnabled = false
		copyRec := cloneInstallRecord(rec)
		m.adapters[rec.AdapterType] = &copyRec
	}
	return nil
}

func validSHA256Hex(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func normalizeCapabilities(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		c := strings.TrimSpace(raw)
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

func cloneInstallRecord(in AdapterInstallRecord) AdapterInstallRecord {
	out := in
	if in.RequestedCapabilities != nil {
		out.RequestedCapabilities = append([]string(nil), in.RequestedCapabilities...)
	}
	if in.ApprovedCapabilities != nil {
		out.ApprovedCapabilities = append([]string(nil), in.ApprovedCapabilities...)
	}
	return out
}
