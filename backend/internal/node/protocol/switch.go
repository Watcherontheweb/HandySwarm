package protocol

import (
	"crypto/ed25519"
	"errors"
	"sync"
)

// SwitchDomain binds a switch signature to this action only.
const SwitchDomain = "skein-protocol-switch-v1"

// Refusal reasons for a switch. ErrUnknownProtocol and ErrBadSignature
// are the package-wide errors already declared elsewhere.
var (
	ErrSwitchNoSigner        = errors.New("protocol: a switch needs a signer")
	ErrSwitchInvalidProtocol = errors.New("protocol: invalid protocol")
	ErrSwitchUnknownCategory = errors.New("protocol: unknown category")
)

// Why a task is halted. A switch never resumes a halted task.
const (
	HaltedByPolicy = "policy"
	HaltedByGuard  = "guard"
)

// SwitchSigner is the identity that authorises a protocol switch.
// IsAdmin reports whether the signer holds an admin signature; a
// makeDefault switch needs one. Sign must produce an Ed25519
// signature over the preimage from SwitchPreimage.
type SwitchSigner interface {
	Principal() string
	IsAdmin() bool
	PublicKey() ed25519.PublicKey
	Sign(preimage []byte) ([]byte, error)
}

// CurrentTask is the task a switch acts on. Halted marks a task
// stopped by policy or by the injection guard; a switch never resumes
// it.
type CurrentTask struct {
	ID       string
	Category string
	Protocol string
	Halted   bool
	HaltedBy string
}

// PendingSwitch records a makeDefault request that lacks an admin
// signature. The current task still switches; the category assignment
// waits for an admin.
type PendingSwitch struct {
	TaskID     string
	Category   string
	ProtocolID string
	Requester  string
}

// SwitchResult reports what a switch did. Guard is always on: the
// injection guard is mandatory in every protocol and no switch may
// weaken it.
type SwitchResult struct {
	TaskID         string
	Protocol       string
	DefaultChanged bool
	Pending        bool
	Halted         bool
	HaltedBy       string
	Guard          Guard
}

// SwitchPreimage is the canonical bytes a signer signs for a switch.
func SwitchPreimage(taskID, protocolID string, makeDefault bool) []byte {
	b := make([]byte, 0, len(SwitchDomain)+len(taskID)+len(protocolID)+3)
	b = append(b, SwitchDomain...)
	b = append(b, 0)
	b = append(b, taskID...)
	b = append(b, 0)
	b = append(b, protocolID...)
	b = append(b, 0)
	if makeDefault {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	return b
}

// Switcher holds the current task and the category assignments a
// makeDefault switch may change. The next slice mounts it in the node
// task runner; nothing here adds a way to disable the injection guard.
type Switcher struct {
	mu          sync.Mutex
	task        *CurrentTask
	assignments map[string]string
	pending     []PendingSwitch
}

// NewSwitcher builds a Switcher from a category-to-protocol map.
func NewSwitcher(assign map[string]string) (*Switcher, error) {
	m, err := NewMap(assign)
	if err != nil {
		return nil, err
	}
	s := &Switcher{assignments: map[string]string{}}
	for _, c := range m.Categories() {
		p, ok := m.Protocol(c)
		if !ok {
			continue
		}
		s.assignments[c] = p
	}
	return s, nil
}

// SetTask makes t the current task.
func (s *Switcher) SetTask(t CurrentTask) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := t
	s.task = &cp
}

// Task returns the current task.
func (s *Switcher) Task() (CurrentTask, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.task == nil {
		return CurrentTask{}, false
	}
	return *s.task, true
}

// Pending returns the pending makeDefault proposals.
func (s *Switcher) Pending() []PendingSwitch {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]PendingSwitch(nil), s.pending...)
}

// Map returns the current category assignments.
func (s *Switcher) Map() Map {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]string, len(s.assignments))
	for k, v := range s.assignments {
		out[k] = v
	}
	m, err := NewMap(out)
	if err != nil {
		return Map{}
	}
	return m
}

// Switch changes the protocol of the current task only. makeDefault
// also changes the category assignment and needs an admin signature;
// without one the request becomes a pending proposal and the current
// task still switches. A task halted by policy or by the injection
// guard stays halted: switching never resumes it. Unknown or invalid
// protocols are refused.
func (s *Switcher) Switch(task CurrentTask, protocolID string, makeDefault bool, signer SwitchSigner) (SwitchResult, error) {
	if signer == nil {
		return SwitchResult{}, ErrSwitchNoSigner
	}
	if protocolID == "" {
		return SwitchResult{}, ErrSwitchInvalidProtocol
	}
	if !KnownProtocol(protocolID) {
		return SwitchResult{}, ErrUnknownProtocol
	}
	if !KnownCategory(task.Category) {
		return SwitchResult{}, ErrSwitchUnknownCategory
	}
	preimage := SwitchPreimage(task.ID, protocolID, makeDefault)
	sig, err := signer.Sign(preimage)
	if err != nil {
		return SwitchResult{}, ErrBadSignature
	}
	if !ed25519.Verify(signer.PublicKey(), preimage, sig) {
		return SwitchResult{}, ErrBadSignature
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	res := SwitchResult{TaskID: task.ID, Protocol: protocolID, Guard: GuardOn()}
	if task.Halted {
		res.Halted = true
		res.HaltedBy = task.HaltedBy
	}
	if makeDefault {
		if signer.IsAdmin() {
			s.assignments[task.Category] = protocolID
			res.DefaultChanged = true
		} else {
			s.pending = append(s.pending, PendingSwitch{
				TaskID:     task.ID,
				Category:   task.Category,
				ProtocolID: protocolID,
				Requester:  signer.Principal(),
			})
			res.Pending = true
		}
	}
	s.task = &CurrentTask{
		ID:       task.ID,
		Category: task.Category,
		Protocol: protocolID,
		Halted:   task.Halted,
		HaltedBy: task.HaltedBy,
	}
	return res, nil
}
