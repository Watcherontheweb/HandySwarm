package protocol

// Editor model for the native UI (G8-20, P3).
//
// The editor is off by default. An admin turns it on with a signed setting;
// nothing else may enable it, and no timer, agent or server can. Build turns
// structured form fields (roles and counts, family constraints, rounds,
// winner, stop counts, stricter limits) into a protocol document and
// validates it. Free text fields are stored as plain text and are never
// executed.
//
// The editor offers no control for the injection guard and cannot store an
// override: the only way to turn the guard off is the per-task admin
// override of G8-27 (owner ruling Dec 16, P7). Form and Document below have
// no guard field and no override field, and Build refuses any form that
// carries one, because none can be expressed.
//
// The node wiring (mounting the editor behind the admin setting) lands in
// the next slice; this package is the model only.

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/canon"
)

// Default limits. The editor may only impose stricter limits than these.
const (
	DefaultMaxRounds    = 8
	DefaultMaxRoles     = 6
	DefaultMaxStops     = 4
	DefaultMaxTextBytes = 512
)

// ErrLimitsLooser is declared once, in format.go, and is reused here: the
// editor may only ever make limits stricter, never looser.
var (
	ErrEditorDisabled = errors.New("protocol: the editor is off; an admin must turn it on with a signed setting")
	ErrNotAdmin       = errors.New("protocol: only an admin may change the editor setting")
	ErrUnsigned       = errors.New("protocol: the editor setting needs a signed change")
	ErrNoRoles        = errors.New("protocol: the form has no roles")
	ErrNoRounds       = errors.New("protocol: the form has no rounds")
	ErrEmptyName      = errors.New("protocol: every role, round and stop needs a name")
	ErrDuplicateRole  = errors.New("protocol: role names must be unique")
	ErrBadCount       = errors.New("protocol: counts must be positive")
	ErrUnknownWinner  = errors.New("protocol: the winner must be a role in the form")
	ErrLimitExceeded  = errors.New("protocol: the form exceeds its limits")
	ErrTextTooLong    = errors.New("protocol: a free text field is too long")
	ErrBadVersion     = errors.New("protocol: unsupported document version")
)

// RoleForm is one structured role field of the editor form.
type RoleForm struct {
	Name   string `json:"name"`
	Count  int    `json:"count"`
	Family string `json:"family,omitempty"`
	// Text is free text. It is stored as plain data and never executed.
	Text string `json:"text,omitempty"`
}

// RoundForm is one structured round field of the editor form.
type RoundForm struct {
	Name  string `json:"name"`
	Roles int    `json:"roles"`
	// Text is free text. It is stored as plain data and never executed.
	Text string `json:"text,omitempty"`
}

// StopForm is one structured stop-count field of the editor form.
type StopForm struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// LimitsForm holds the stricter limits the form may impose. Every value is
// optional; zero means the default. A nonzero value may only be stricter
// (smaller) than the default, never looser.
type LimitsForm struct {
	MaxRounds    int `json:"max_rounds,omitempty"`
	MaxRoles     int `json:"max_roles,omitempty"`
	MaxStops     int `json:"max_stops,omitempty"`
	MaxTextBytes int `json:"max_text_bytes,omitempty"`
}

// Form is the structured editor form. It deliberately has no field for the
// injection guard and no field for any override: the guard is not editable
// here, by anyone, through any path.
type Form struct {
	// Title and Notes are free text. They are stored as plain data and
	// never executed.
	Title  string      `json:"title,omitempty"`
	Notes  string      `json:"notes,omitempty"`
	Roles  []RoleForm  `json:"roles"`
	Rounds []RoundForm `json:"rounds"`
	Winner string      `json:"winner"`
	Stops  []StopForm  `json:"stops,omitempty"`
	Limits LimitsForm  `json:"limits"`
}

// RoleText returns the free text stored on a role, exactly as typed. The
// text is data: nothing in this package interprets or executes it.
func (f Form) RoleText(name string) (string, bool) {
	for _, r := range f.Roles {
		if r.Name == name {
			return r.Text, true
		}
	}
	return "", false
}

// EditorSettings is the signed setting that turns the editor on or off.
type EditorSettings struct {
	Enabled   bool   `json:"enabled"`
	EnabledBy string `json:"enabled_by,omitempty"`
}

// DefaultEditorSettings is the off-by-default setting (R3: single-user is
// the default; the editor is an opt-in admin feature).
func DefaultEditorSettings() EditorSettings {
	return EditorSettings{Enabled: false}
}

// Editor holds the editor setting and builds protocol documents from forms.
type Editor struct {
	mu       sync.Mutex
	settings EditorSettings
}

// NewEditor returns an editor that is off by default.
func NewEditor() *Editor {
	return &Editor{settings: DefaultEditorSettings()}
}

// Settings returns the current editor setting.
func (e *Editor) Settings() EditorSettings {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.settings
}

// Enabled reports whether an admin has turned the editor on.
func (e *Editor) Enabled() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.settings.Enabled
}

// Enable turns the editor on. Only an admin may do so, and only through a
// signed change. A non-admin or an unsigned change is refused and leaves
// the setting untouched.
func (e *Editor) Enable(actor string, admin, signed bool) error {
	if !admin || strings.TrimSpace(actor) == "" {
		return ErrNotAdmin
	}
	if !signed {
		return ErrUnsigned
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.settings = EditorSettings{Enabled: true, EnabledBy: actor}
	return nil
}

// Disable turns the editor off. Only an admin may do so, and only through a
// signed change.
func (e *Editor) Disable(actor string, admin, signed bool) error {
	if !admin || strings.TrimSpace(actor) == "" {
		return ErrNotAdmin
	}
	if !signed {
		return ErrUnsigned
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.settings = DefaultEditorSettings()
	return nil
}

// Document is the protocol file the editor produces. It carries the version
// and the validated form; free text fields stay plain text inside it.
type Document struct {
	Version int  `json:"version"`
	Form    Form `json:"form"`
}

// Bytes returns the canonical encoding of the document.
func (d Document) Bytes() ([]byte, error) {
	return canon.Marshal(d)
}

// ParseDocument decodes a document and validates it (G8-16 validation: the
// form must be well formed and the version must be current).
func ParseDocument(raw []byte) (Document, error) {
	var d Document
	if err := json.Unmarshal(raw, &d); err != nil {
		return Document{}, fmt.Errorf("protocol: document does not parse: %w", err)
	}
	if d.Version != FormatVersion {
		return Document{}, ErrBadVersion
	}
	if err := ValidateForm(d.Form); err != nil {
		return Document{}, err
	}
	return d, nil
}

// Build validates the form and produces a protocol document. It refuses
// while the editor is off, and refuses any form that fails validation.
func (e *Editor) Build(form Form) (Document, error) {
	if !e.Enabled() {
		return Document{}, ErrEditorDisabled
	}
	if err := ValidateForm(form); err != nil {
		return Document{}, err
	}
	doc := Document{Version: FormatVersion, Form: form}
	if _, err := doc.Bytes(); err != nil {
		return Document{}, err
	}
	return doc, nil
}

// ValidateLimits refuses any limit that is looser than the default. The
// editor may only ever make things stricter.
func ValidateLimits(l LimitsForm) error {
	checks := []struct {
		value, def int
	}{
		{l.MaxRounds, DefaultMaxRounds},
		{l.MaxRoles, DefaultMaxRoles},
		{l.MaxStops, DefaultMaxStops},
		{l.MaxTextBytes, DefaultMaxTextBytes},
	}
	for _, c := range checks {
		if c.value < 0 || c.value > c.def {
			return ErrLimitsLooser
		}
	}
	return nil
}

// ValidateForm checks a structured form. Every refusal rule here has its
// own negative test in editor_test.go.
func ValidateForm(f Form) error {
	if err := ValidateLimits(f.Limits); err != nil {
		return err
	}
	limits := effectiveLimits(f.Limits)
	if len(f.Roles) == 0 {
		return ErrNoRoles
	}
	if len(f.Rounds) == 0 {
		return ErrNoRounds
	}
	if len(f.Roles) > limits.MaxRoles {
		return ErrLimitExceeded
	}
	if len(f.Rounds) > limits.MaxRounds {
		return ErrLimitExceeded
	}
	if len(f.Stops) > limits.MaxStops {
		return ErrLimitExceeded
	}
	seen := make(map[string]bool, len(f.Roles))
	for _, r := range f.Roles {
		name := strings.TrimSpace(r.Name)
		if name == "" {
			return ErrEmptyName
		}
		if seen[name] {
			return ErrDuplicateRole
		}
		seen[name] = true
		if r.Count <= 0 {
			return ErrBadCount
		}
		if len(r.Text) > limits.MaxTextBytes {
			return ErrTextTooLong
		}
	}
	for _, rd := range f.Rounds {
		if strings.TrimSpace(rd.Name) == "" {
			return ErrEmptyName
		}
		if rd.Roles <= 0 {
			return ErrBadCount
		}
		if rd.Roles > len(f.Roles) {
			return ErrLimitExceeded
		}
		if len(rd.Text) > limits.MaxTextBytes {
			return ErrTextTooLong
		}
	}
	if !seen[strings.TrimSpace(f.Winner)] {
		return ErrUnknownWinner
	}
	for _, s := range f.Stops {
		if strings.TrimSpace(s.Name) == "" {
			return ErrEmptyName
		}
		if s.Count <= 0 {
			return ErrBadCount
		}
	}
	if len(f.Title) > limits.MaxTextBytes {
		return ErrTextTooLong
	}
	if len(f.Notes) > limits.MaxTextBytes {
		return ErrTextTooLong
	}
	return nil
}

func effectiveLimits(l LimitsForm) LimitsForm {
	out := LimitsForm{
		MaxRounds:    DefaultMaxRounds,
		MaxRoles:     DefaultMaxRoles,
		MaxStops:     DefaultMaxStops,
		MaxTextBytes: DefaultMaxTextBytes,
	}
	if l.MaxRounds > 0 {
		out.MaxRounds = l.MaxRounds
	}
	if l.MaxRoles > 0 {
		out.MaxRoles = l.MaxRoles
	}
	if l.MaxStops > 0 {
		out.MaxStops = l.MaxStops
	}
	if l.MaxTextBytes > 0 {
		out.MaxTextBytes = l.MaxTextBytes
	}
	return out
}
