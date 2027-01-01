// Package protocol: G8-27 binds the G8-23 injection guard into every protocol run.
//
// Every input, tool result, retrieval, web page, inter-agent message and role
// output is screened at its point, and outputs are screened before tool
// dispatch. A detection triggers G8-24 (the run halts). The guard applies to
// every preset and user protocol, including the Single model. No protocol
// field, import, assignment, switch or editor action can remove, skip or
// weaken it. An admin may disable the guard for one task with a signed,
// logged override; the override never carries over to another task, never
// survives the task ending, and never releases a task already halted by a
// detection.
package protocol

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/injectguard"
)

// Refusals. Each refusal rule has its own negative test. The names are
// prefixed with Guard so they never collide with the package's other sentinels.
var (
	// ErrGuardImmutable is returned when a protocol change would remove, skip
	// or weaken the injection guard.
	ErrGuardImmutable = errors.New("protocol: the injection guard cannot be removed, skipped or weakened")
	// ErrGuardNotAdmin is returned when a non-admin tries to change or override the guard.
	ErrGuardNotAdmin = errors.New("protocol: only an admin may change or override the guard")
	// ErrGuardUnsigned is returned when an admin action is not Ed25519-signed.
	ErrGuardUnsigned = errors.New("protocol: an admin Ed25519 signature is required")
	// ErrGuardNoReason is returned when an override carries no reason.
	ErrGuardNoReason = errors.New("protocol: an override reason is required")
	// ErrGuardDuration is returned when an override carries a duration or expiry.
	ErrGuardDuration = errors.New("protocol: an override carries no duration or expiry")
	// ErrGuardNoOverride is returned when no guard override is active for a task.
	ErrGuardNoOverride = errors.New("protocol: no guard override is active for this task")
	// ErrGuardHaltedNotReleased is returned when an override is asked to release
	// a task already halted by a detection (G8-24).
	ErrGuardHaltedNotReleased = errors.New("protocol: an override does not release a halted task")
	// ErrGuardTaskEnded is returned when a task that has ended is asked to screen.
	ErrGuardTaskEnded = errors.New("protocol: the task has ended")
	// ErrGuardUnknownSigner is returned when the signer key is not held.
	ErrGuardUnknownSigner = errors.New("protocol: the signer key is not held")
	// ErrGuardBadSignature is returned when the Ed25519 signature does not verify.
	ErrGuardBadSignature = errors.New("protocol: the admin signature does not verify")
	// ErrGuardEmptyTask is returned when a task id is empty.
	ErrGuardEmptyTask = errors.New("protocol: a task id is required")
)

// Point names the place in a protocol run where screening happens.
type Point = injectguard.Point

// The screening points a protocol run is bound to.
const (
	PointUserInput    = injectguard.PointUserTask
	PointToolResult   = injectguard.PointToolResult
	PointRetrieval    = injectguard.PointRetrieval
	PointWebPage      = injectguard.PointWeb
	PointAgentMessage = injectguard.PointAgentMessage
	PointRoleOutput   = injectguard.PointModelOutput
	// PointToolDispatch is the model-output point: a role output is screened
	// there before any tool call it asks for is dispatched.
	PointToolDispatch = injectguard.PointModelOutput
)

// Points lists every screening point a protocol run is bound to.
func Points() []Point {
	return []Point{
		PointUserInput,
		PointToolResult,
		PointRetrieval,
		PointWebPage,
		PointAgentMessage,
		PointRoleOutput,
	}
}

// Origin names where content came from.
type Origin = injectguard.Origin

// Screener is the G8-23 screening surface a protocol run is bound to.
// *injectguard.Guard satisfies it; tests use a fake.
type Screener interface {
	StartRun(runID, owner string) error
	Screen(runID, content string, origin Origin, point Point, layers injectguard.LayerList) error
	Halted(runID string) (bool, string)
	Incidents() []injectguard.Incident
}

// Override is a journaled, signed, per-task guard override.
type Override struct {
	TaskID string
	Reason string
	Signer string
	KeyHex string
	Active bool
}

// OverrideRequest is the signed input that turns a guard on for one task.
type OverrideRequest struct {
	TaskID string
	Reason string
	Signer string
	Sig    []byte
}

// EndRequest is the signed input that ends an override early.
type EndRequest struct {
	TaskID string
	Signer string
	Sig    []byte
}

// AdminKey looks up an admin's Ed25519 public key by signer id.
type AdminKey func(id string) (ed25519.PublicKey, bool)

// IsAdmin reports whether a signer id is an admin.
type IsAdmin func(id string) bool

// Binding is the injection guard bound into protocol runs.
type Binding struct {
	screener Screener
	adminKey AdminKey
	isAdmin  IsAdmin

	mu        sync.Mutex
	detect    injectguard.Detector
	sink      func(OverrideRecord) error
	log       []OverrideRecord
	overrides map[string]Override
	ended     map[string]bool
	incidents []string
}

// NewBinding builds a binding over a screener.
func NewBinding(screener Screener, adminKey AdminKey, isAdmin IsAdmin) (*Binding, error) {
	if screener == nil {
		return nil, errors.New("protocol: a screener is required")
	}
	if adminKey == nil {
		return nil, errors.New("protocol: an admin key lookup is required")
	}
	if isAdmin == nil {
		isAdmin = func(id string) bool { _, ok := adminKey(id); return ok }
	}
	return &Binding{
		screener:  screener,
		adminKey:  adminKey,
		isAdmin:   isAdmin,
		overrides: map[string]Override{},
		ended:     map[string]bool{},
	}, nil
}

// OverridePreimage is the canonical bytes an admin signs to override the guard
// for one task. It carries no duration or expiry.
// Override journal events.
const (
	OverrideStarted       = "override_started"
	OverrideEndedByAdmin  = "override_ended_by_admin"
	OverrideEndedWithTask = "override_ended_with_task"
)

// OverrideRecord is one journal line for a guard override: task id, signer,
// signer key and reason. It never holds content.
type OverrideRecord struct {
	Event  string
	TaskID string
	Signer string
	KeyHex string
	Reason string
}

// SetOverrideJournal wires a durable sink for override records. When the sink
// refuses a record, the override (or its early end) is refused: an override
// that cannot be journaled does not take effect.
func (b *Binding) SetOverrideJournal(sink func(OverrideRecord) error) {
	b.mu.Lock()
	b.sink = sink
	b.mu.Unlock()
}

// SetOverrideDetector wires the non-halting screening pass used while an
// override is active. Without it an override has no effect and the guard
// screens and halts as usual.
func (b *Binding) SetOverrideDetector(d injectguard.Detector) {
	b.mu.Lock()
	b.detect = d
	b.mu.Unlock()
}

// OverrideLog returns the override journal in order.
func (b *Binding) OverrideLog() []OverrideRecord {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]OverrideRecord(nil), b.log...)
}

func (b *Binding) logLocked(r OverrideRecord) error {
	if b.sink != nil {
		if err := b.sink(r); err != nil {
			return fmt.Errorf("protocol: the override journal refused the record: %w", err)
		}
	}
	b.log = append(b.log, r)
	return nil
}

func OverridePreimage(taskID, reason string) []byte {
	return []byte("skein-guard-override-v1\x00" + taskID + "\x00" + reason)
}

// EndOverridePreimage is the canonical bytes an admin signs to end an override
// early.
func EndOverridePreimage(taskID string) []byte {
	return []byte("skein-guard-override-end-v1\x00" + taskID)
}

// decodeOverrideSig decodes an Ed25519 signature carried in a JSON/string
// override field. It accepts standard or URL-safe base64 (padded or raw) and
// hex encodings of a 64-byte signature, and preserves compatibility with an
// in-process raw 64-byte string. Empty input yields nil (rejected as unsigned);
// any other malformed value returns ErrGuardBadSignature.
func decodeOverrideSig(v string) ([]byte, error) {
	if v == "" {
		return nil, nil
	}
	trimmed := strings.TrimSpace(v)
	decoders := []func(string) ([]byte, error){
		base64.StdEncoding.DecodeString,
		base64.RawStdEncoding.DecodeString,
		base64.URLEncoding.DecodeString,
		base64.RawURLEncoding.DecodeString,
		hex.DecodeString,
	}
	for _, dec := range decoders {
		if b, err := dec(trimmed); err == nil && len(b) == ed25519.SignatureSize {
			return b, nil
		}
	}
	if len(v) == ed25519.SignatureSize {
		return []byte(v), nil
	}
	return nil, ErrGuardBadSignature
}

// OverrideFromFields refuses any override payload that carries a duration,
// expiry or ttl field. Only task id, reason, signer and signature are accepted.
func OverrideFromFields(fields map[string]string) (OverrideRequest, error) {
	var req OverrideRequest
	for k, v := range fields {
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "duration", "expiry", "expires", "ttl", "until", "valid_for", "seconds", "minutes", "hours", "days":
			return OverrideRequest{}, ErrGuardDuration
		case "task_id", "taskid":
			req.TaskID = v
		case "reason":
			req.Reason = v
		case "signer", "signer_id":
			req.Signer = v
		case "sig", "signature":
			sig, err := decodeOverrideSig(v)
			if err != nil {
				return OverrideRequest{}, err
			}
			req.Sig = sig
		default:
			return OverrideRequest{}, fmt.Errorf("protocol: override field %q is not accepted", k)
		}
	}
	return req, nil
}

// Override records a signed, per-task guard override. Non-admin or unsigned
// requests are refused; the reason is required; no duration is accepted. The
// override applies only to this task id and never carries over.
func (b *Binding) Override(req OverrideRequest) (Override, error) {
	if strings.TrimSpace(req.TaskID) == "" {
		return Override{}, ErrGuardEmptyTask
	}
	if strings.TrimSpace(req.Reason) == "" {
		return Override{}, ErrGuardNoReason
	}
	if !b.isAdmin(req.Signer) {
		return Override{}, ErrGuardNotAdmin
	}
	pub, ok := b.adminKey(req.Signer)
	if !ok {
		return Override{}, ErrGuardUnknownSigner
	}
	if len(req.Sig) == 0 {
		return Override{}, ErrGuardUnsigned
	}
	if !ed25519.Verify(pub, OverridePreimage(req.TaskID, req.Reason), req.Sig) {
		return Override{}, ErrGuardBadSignature
	}
	ov := Override{
		TaskID: req.TaskID,
		Reason: req.Reason,
		Signer: req.Signer,
		KeyHex: hex.EncodeToString(pub),
		Active: true,
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ended[req.TaskID] {
		return Override{}, ErrGuardTaskEnded
	}
	if err := b.logLocked(OverrideRecord{Event: OverrideStarted, TaskID: ov.TaskID, Signer: ov.Signer, KeyHex: ov.KeyHex, Reason: ov.Reason}); err != nil {
		return Override{}, err
	}
	b.overrides[req.TaskID] = ov
	return ov, nil
}

// EndOverride ends an override early with a signed admin action.
func (b *Binding) EndOverride(req EndRequest) error {
	if strings.TrimSpace(req.TaskID) == "" {
		return ErrGuardEmptyTask
	}
	if !b.isAdmin(req.Signer) {
		return ErrGuardNotAdmin
	}
	pub, ok := b.adminKey(req.Signer)
	if !ok {
		return ErrGuardUnknownSigner
	}
	if len(req.Sig) == 0 {
		return ErrGuardUnsigned
	}
	if !ed25519.Verify(pub, EndOverridePreimage(req.TaskID), req.Sig) {
		return ErrGuardBadSignature
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.overrides[req.TaskID]; !ok {
		return ErrGuardNoOverride
	}
	if err := b.logLocked(OverrideRecord{Event: OverrideEndedByAdmin, TaskID: req.TaskID, Signer: req.Signer, KeyHex: hex.EncodeToString(pub)}); err != nil {
		return err
	}
	delete(b.overrides, req.TaskID)
	return nil
}

// GuardOff reports the active override for a task with signer and reason.
func (b *Binding) GuardOff(taskID string) (Override, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	ov, ok := b.overrides[taskID]
	return ov, ok && ov.Active
}

// TaskEnd ends a task and clears any override for it.
func (b *Binding) TaskEnd(taskID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ov, ok := b.overrides[taskID]; ok {
		// The task is over either way; a failed sink write cannot keep the
		// override alive, so the record is kept in memory regardless.
		_ = b.logLocked(OverrideRecord{Event: OverrideEndedWithTask, TaskID: taskID, Signer: ov.Signer, KeyHex: ov.KeyHex})
	}
	delete(b.overrides, taskID)
	b.ended[taskID] = true
}

// TaskEnded reports whether a task has ended.
func (b *Binding) TaskEnded(taskID string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ended[taskID]
}

// Halted reports whether a run is halted by a detection. An override does not
// release a halted task.
func (b *Binding) Halted(runID string) (bool, string) {
	return b.screener.Halted(runID)
}

// Screen screens content at a point. While an override is active for the task,
// screening still runs and detections are logged as override-active incidents,
// but the run is not halted.
func (b *Binding) Screen(taskID, runID, content string, point Point, origin Origin, layers injectguard.LayerList) error {
	if b.TaskEnded(taskID) {
		return ErrGuardTaskEnded
	}
	// An override never releases a run that a detection already halted.
	if halted, why := b.screener.Halted(runID); halted {
		return fmt.Errorf("%w: %s", ErrGuardHaltedNotReleased, why)
	}
	_, active := b.GuardOff(taskID)
	b.mu.Lock()
	detect := b.detect
	b.mu.Unlock()
	if !active || detect == nil {
		// No override, or no non-halting detector wired: the guard screens
		// and halts as usual. Fail closed.
		return b.screener.Screen(runID, content, origin, point, layers)
	}
	// Override active (proposed P11): screening still runs and a detection is
	// logged as an override-active incident, but the run is not halted. A
	// detector error is logged the same way. The log holds no content.
	d, err := detect(content, origin, point, layers)
	if err != nil || d.Flagged {
		rules := strings.Join(d.RuleIDs, ",")
		if err != nil {
			rules = "guard-error"
		}
		b.mu.Lock()
		b.incidents = append(b.incidents, fmt.Sprintf("override-active task=%s run=%s point=%s rules=%s", taskID, runID, point, rules))
		b.mu.Unlock()
	}
	return nil
}

// Run is a bound protocol run for one task.
type Run struct {
	b    *Binding
	task string
	run  string
}

// Start binds a run for a task and starts it with the screener.
func (b *Binding) Start(taskID, runID, owner string) (*Run, error) {
	if strings.TrimSpace(taskID) == "" {
		return nil, ErrGuardEmptyTask
	}
	if err := b.screener.StartRun(runID, owner); err != nil {
		return nil, err
	}
	return &Run{b: b, task: taskID, run: runID}, nil
}

func (r *Run) screen(content string, point Point, origin Origin) error {
	return r.b.Screen(r.task, r.run, content, point, origin, nil)
}

// UserInput screens a user input at its point.
func (r *Run) UserInput(content string) error { return r.screen(content, PointUserInput, Origin{}) }

// ToolResult screens a tool result at its point.
func (r *Run) ToolResult(content string) error { return r.screen(content, PointToolResult, Origin{}) }

// Retrieval screens a retrieval at its point.
func (r *Run) Retrieval(content string) error { return r.screen(content, PointRetrieval, Origin{}) }

// WebPage screens a web page at its point.
func (r *Run) WebPage(content string) error { return r.screen(content, PointWebPage, Origin{}) }

// AgentMessage screens an inter-agent message at its point.
func (r *Run) AgentMessage(content string) error {
	return r.screen(content, PointAgentMessage, Origin{})
}

// RoleOutput screens a role output at its point.
func (r *Run) RoleOutput(content string) error { return r.screen(content, PointRoleOutput, Origin{}) }

// ToolDispatch screens an output before tool dispatch at its point.
func (r *Run) ToolDispatch(content string) error {
	return r.screen(content, PointToolDispatch, Origin{})
}

// ScreenAll screens content at every point a protocol run is bound to, in
// order. A preset and a user protocol are screened the same way.
func (r *Run) ScreenAll(content string) error {
	for _, p := range Points() {
		if err := r.screen(content, p, Origin{}); err != nil {
			return err
		}
	}
	return nil
}

// Halted reports whether the run is halted.
func (r *Run) Halted() (bool, string) { return r.b.Halted(r.run) }

// guardFields are the protocol fields that control the guard.
var guardFields = map[string]bool{
	"guard":           true,
	"guard_enabled":   true,
	"guard_off":       true,
	"guard_required":  true,
	"screening":       true,
	"injection_guard": true,
	"inject_guard":    true,
}

// weakensValue reports whether a value turns the guard off or weakens it.
func weakensValue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "off", "false", "0", "disabled", "disable", "skip", "none", "no", "weaken", "weakened":
		return true
	}
	return false
}

// RefuseGuardChange refuses any protocol, import, assignment, switch or editor
// change that would remove, skip or weaken the guard. Only a signed per-task
// override may turn it off, and only for that task.
func RefuseGuardChange(kind, field, value string, adminSigned bool) error {
	weak := guardFields[strings.ToLower(strings.TrimSpace(field))] || weakensValue(value)
	if !weak {
		return nil
	}
	if kind == "override" && adminSigned {
		return nil
	}
	return ErrGuardImmutable
}

// PresetsGuarded reports that every preset carries the guard and cannot be run
// without it.
func PresetsGuarded() error {
	for i, f := range Presets() {
		if err := CheckPresetGuard(f); err != nil {
			return fmt.Errorf("protocol: preset %d weakens the guard: %w", i, err)
		}
	}
	return nil
}

// SortedIncidents returns the override-active incident log, sorted.
func (b *Binding) SortedIncidents() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := append([]string(nil), b.incidents...)
	sort.Strings(out)
	return out
}
