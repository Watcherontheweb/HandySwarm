package protocol

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/canon"
)

// ShareVersion is the version of the signed protocol share format.
const ShareVersion = 1

// MaxShareBytes bounds the size of an imported protocol file.
const MaxShareBytes = 1 << 20

// TrustLevel represents the authority level of an actor.
type TrustLevel int

const (
	TrustMember TrustLevel = iota
	TrustAdmin
)

// Actor is the principal performing a share action.
type Actor struct {
	ID    string
	Trust TrustLevel
}

// IsAdmin reports whether this actor has admin authority.
func (a Actor) IsAdmin() bool { return a.Trust >= TrustAdmin }

// Protocol is the shared, signed protocol content.
type Protocol struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Version int      `json:"version"`
	Steps   []string `json:"steps"`

	untrusted bool
}

// Untrusted reports whether this protocol's text fields came from an
// import and must be treated as untrusted inter-agent content by the
// injection guard. Exports and locally authored protocols are not marked.
func (p Protocol) Untrusted() bool { return p.untrusted }

// markUntrusted returns a copy flagged as untrusted inter-agent content.
func (p Protocol) markUntrusted() Protocol {
	p.untrusted = true
	return p
}

// ImportState describes what happened to an imported protocol.
type ImportState int

const (
	// ImportAccepted means the protocol was signed, verified, and accepted.
	ImportAccepted ImportState = iota
	// ImportDraft means the protocol is unsigned or badly signed and stored
	// as a disabled draft until an admin signs it (P4).
	ImportDraft
	// ImportPending means a non-admin's import for shared use, change or
	// deletion becomes a pending proposal until an equal-or-higher admin
	// signs (P5).
	ImportPending
	// ImportRefused means the import was refused (downgrade, override field,
	// schema or limit failure).
	ImportRefused
)

// ImportResult is the outcome of importing a protocol file.
type ImportResult struct {
	State   ImportState
	Reason  string
	Draft   *Draft
	Pending *Proposal
}

// Draft is a stored import that is not yet trusted.
type Draft struct {
	ID       string
	Protocol Protocol
	Enabled  bool
	Signed   bool
	Reason   string
}

// Proposal is a pending shared action awaiting an equal-or-higher admin
// signature.
type Proposal struct {
	ID        string
	Protocol  Protocol
	Requester Actor
	Signed    bool
}

// Service manages imported drafts and pending proposals.
type Service struct {
	mu      sync.Mutex
	drafts  map[string]*Draft
	pending map[string]*Proposal
	seen    map[string]int // protocol ID -> highest version seen
	keys    func(id string) (ed25519.PublicKey, bool)
}

// NewService creates a new share service with the given key resolver.
func NewService(keys func(id string) (ed25519.PublicKey, bool)) *Service {
	return &Service{
		drafts:  make(map[string]*Draft),
		pending: make(map[string]*Proposal),
		seen:    make(map[string]int),
		keys:    keys,
	}
}

// Export writes the canonical signed bytes of a protocol.
func Export(p Protocol, exporter Actor, priv ed25519.PrivateKey) ([]byte, error) {
	if err := validateProtocol(p); err != nil {
		return nil, err
	}
	body, err := canon.Marshal(struct {
		Version  int      `json:"version"`
		Protocol Protocol `json:"protocol"`
		Exporter string   `json:"exporter"`
	}{
		Version:  ShareVersion,
		Protocol: p,
		Exporter: exporter.ID,
	})
	if err != nil {
		return nil, fmt.Errorf("protocol: marshal body: %w", err)
	}
	sig := ed25519.Sign(priv, body)
	wire, err := canon.Marshal(struct {
		Version   int      `json:"version"`
		Protocol  Protocol `json:"protocol"`
		Exporter  string   `json:"exporter"`
		Signature string   `json:"signature"`
	}{
		Version:   ShareVersion,
		Protocol:  p,
		Exporter:  exporter.ID,
		Signature: hex.EncodeToString(sig),
	})
	if err != nil {
		return nil, fmt.Errorf("protocol: marshal wire: %w", err)
	}
	return wire, nil
}

// Import verifies signature, version, schema and limits, then applies the
// appropriate rule (accept, draft, pending, or refuse).
func (s *Service) Import(raw []byte, actor Actor) (ImportResult, error) {
	if len(raw) > MaxShareBytes {
		return ImportResult{State: ImportRefused, Reason: "file exceeds size limit"}, nil
	}

	var wire struct {
		Version   int      `json:"version"`
		Protocol  Protocol `json:"protocol"`
		Exporter  string   `json:"exporter"`
		Signature string   `json:"signature"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return ImportResult{State: ImportRefused, Reason: "malformed JSON"}, nil
	}

	if wire.Version != ShareVersion {
		return ImportResult{State: ImportRefused, Reason: "unsupported version"}, nil
	}

	if name, found := findForbiddenKey(raw); found {
		return ImportResult{State: ImportRefused, Reason: fmt.Sprintf("forbidden field %q", name)}, nil
	}

	if err := validateProtocol(wire.Protocol); err != nil {
		return ImportResult{State: ImportRefused, Reason: err.Error()}, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	currentVersion, exists := s.seen[wire.Protocol.ID]
	if exists && wire.Protocol.Version < currentVersion {
		return ImportResult{State: ImportRefused, Reason: "downgrade refused"}, nil
	}

	signed := wire.Signature != ""
	if signed {
		body, err := canon.Marshal(struct {
			Version  int      `json:"version"`
			Protocol Protocol `json:"protocol"`
			Exporter string   `json:"exporter"`
		}{
			Version:  wire.Version,
			Protocol: wire.Protocol,
			Exporter: wire.Exporter,
		})
		if err != nil {
			return ImportResult{State: ImportRefused, Reason: "cannot re-marshal body"}, nil
		}
		sig, err := hex.DecodeString(wire.Signature)
		if err != nil {
			return ImportResult{State: ImportDraft, Draft: &Draft{
				ID:       wire.Protocol.ID,
				Protocol: wire.Protocol.markUntrusted(),
				Enabled:  false,
				Signed:   false,
				Reason:   "malformed signature",
			}}, nil
		}
		pub, ok := s.keys(wire.Exporter)
		if !ok {
			return ImportResult{State: ImportDraft, Draft: &Draft{
				ID:       wire.Protocol.ID,
				Protocol: wire.Protocol.markUntrusted(),
				Enabled:  false,
				Signed:   false,
				Reason:   "unknown exporter",
			}}, nil
		}
		if !ed25519.Verify(pub, body, sig) {
			return ImportResult{State: ImportDraft, Draft: &Draft{
				ID:       wire.Protocol.ID,
				Protocol: wire.Protocol.markUntrusted(),
				Enabled:  false,
				Signed:   false,
				Reason:   "bad signature",
			}}, nil
		}
	}

	if !signed {
		draft := &Draft{
			ID:       wire.Protocol.ID,
			Protocol: wire.Protocol.markUntrusted(),
			Enabled:  false,
			Signed:   false,
			Reason:   "unsigned",
		}
		s.drafts[draft.ID] = draft
		return ImportResult{State: ImportDraft, Draft: draft}, nil
	}

	if !actor.IsAdmin() {
		proposal := &Proposal{
			ID:        wire.Protocol.ID,
			Protocol:  wire.Protocol.markUntrusted(),
			Requester: actor,
			Signed:    false,
		}
		s.pending[proposal.ID] = proposal
		return ImportResult{State: ImportPending, Pending: proposal}, nil
	}

	s.seen[wire.Protocol.ID] = wire.Protocol.Version
	return ImportResult{State: ImportAccepted}, nil
}

// Approve signs a pending proposal (P5) or enables a draft (P4).
func (s *Service) Approve(id string, admin Actor) error {
	if !admin.IsAdmin() {
		return errors.New("protocol: only admins can approve")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if proposal, ok := s.pending[id]; ok {
		proposal.Signed = true
		s.seen[proposal.Protocol.ID] = proposal.Protocol.Version
		delete(s.pending, id)
		return nil
	}

	if draft, ok := s.drafts[id]; ok {
		draft.Enabled = true
		draft.Signed = true
		s.seen[draft.Protocol.ID] = draft.Protocol.Version
		delete(s.drafts, id)
		return nil
	}

	return errors.New("protocol: no pending proposal or draft with that ID")
}

// Draft returns a stored draft by ID.
func (s *Service) Draft(id string) (Draft, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.drafts[id]
	if !ok {
		return Draft{}, false
	}
	return *d, true
}

// Pending returns a pending proposal by ID.
func (s *Service) Pending(id string) (Proposal, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pending[id]
	if !ok {
		return Proposal{}, false
	}
	return *p, true
}

var forbiddenKeys = []string{
	"guard_override",
	"guardOverride",
	"guard_off",
	"guardOff",
	"guard",
	"override",
	"per_task_override",
	"perTaskOverride",
	"injection_guard_off",
	"injectionGuardOff",
	"disable_guard",
	"disableGuard",
}

func findForbiddenKey(raw []byte) (string, bool) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", false
	}
	return searchForbidden(v)
}

func searchForbidden(v any) (string, bool) {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			for _, f := range forbiddenKeys {
				if k == f {
					return k, true
				}
			}
			if name, ok := searchForbidden(val); ok {
				return name, ok
			}
		}
	case []any:
		for _, item := range t {
			if name, ok := searchForbidden(item); ok {
				return name, ok
			}
		}
	}
	return "", false
}

func validateProtocol(p Protocol) error {
	if strings.TrimSpace(p.ID) == "" {
		return errors.New("protocol: ID is required")
	}
	if strings.TrimSpace(p.Name) == "" {
		return errors.New("protocol: Name is required")
	}
	if p.Version < 1 {
		return errors.New("protocol: Version must be at least 1")
	}
	if len(p.Steps) == 0 {
		return errors.New("protocol: Steps must not be empty")
	}
	if len(p.Steps) > 100 {
		return errors.New("protocol: too many steps")
	}
	for i, step := range p.Steps {
		if len(step) > 10000 {
			return fmt.Errorf("protocol: step %d exceeds length limit", i)
		}
	}
	return nil
}
