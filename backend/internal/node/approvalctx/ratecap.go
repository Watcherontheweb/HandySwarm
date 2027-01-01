// Package approvalctx: approval ask count cap per task (G12-07).
//
// Counts only. No timers, no sleeps, no wall clock. Reaching the cap never
// auto-allows: an ask past the cap is Held and shown as one batch the next
// time the person looks. Repeated denial of the same action in a task stops
// re-asking for it in that task. A change of the cap is a signed action and
// is logged; an unsigned change is refused.
//
// Mount point: the next slice (approval card wiring) calls NewCounter() and
// Counter.Ask from the approval card builder; nothing in this file is wired
// into the node yet.
package approvalctx

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// DefaultAskCap is the proposed default number of approval cards shown per
// task before further asks are held. It matches the tool call cap default.
const DefaultAskCap = 20

// CapChangeDomain is the signing domain for a cap change.
const CapChangeDomain = "skein-approval-ask-cap-v1"

var ErrUnsignedCapChange = errors.New("approvalctx: a cap change needs a signature")

var ErrBadCapSignature = errors.New("approvalctx: the cap change signature does not verify")

var ErrUnknownCapPrincipal = errors.New("approvalctx: no key is held for the principal")

var ErrBadCapValue = errors.New("approvalctx: the ask cap must be a positive number")

var ErrEmptyTask = errors.New("approvalctx: an ask names no task")

var ErrEmptyAskAction = errors.New("approvalctx: an ask names no action")

var ErrEmptyPrincipal = errors.New("approvalctx: a cap change names no principal")

var ErrNoHeld = errors.New("approvalctx: no ask is held for this task")

// AskStatus says what happened to an ask. There is no status that allows:
// the cap only ever shows, holds or suppresses.
type AskStatus int

const (
	// StatusShown is a card shown to the person.
	StatusShown AskStatus = iota
	// StatusHeld is an ask kept in the held list and shown as one batch later.
	StatusHeld
	// StatusSuppressed is an ask for an action already denied in this task.
	StatusSuppressed
)

func (s AskStatus) String() string {
	switch s {
	case StatusShown:
		return "shown"
	case StatusHeld:
		return "held"
	case StatusSuppressed:
		return "suppressed"
	default:
		return "unknown"
	}
}

// Permits reports whether the status lets anything through. It is always
// false: nothing is approved by the cap.
func (s AskStatus) Permits() bool { return false }

// HeldAsk is one ask, with the task it belongs to.
type HeldAsk struct {
	ID     string
	TaskID string
	Action string
	Status AskStatus
}

// CapRecord is the log line for an accepted cap change. It carries no secret.
type CapRecord struct {
	Seq       uint64
	Principal string
	Cap       int
}

// CapChange is a requested change of the ask cap. It is only accepted when
// Signature verifies over CapChangePreimage for the principal.
type CapChange struct {
	Principal string
	Cap       int
	Signature []byte
}

// CapChangePreimage is the signed payload for a cap change.
func CapChangePreimage(principal string, cap int) []byte {
	return []byte(fmt.Sprintf("%s\x00%s\x00%d", CapChangeDomain, principal, cap))
}

// SignCapChange signs a cap change with an ed25519 key.
func SignCapChange(priv ed25519.PrivateKey, principal string, cap int) (CapChange, error) {
	if priv == nil {
		return CapChange{}, ErrUnsignedCapChange
	}
	return CapChange{
		Principal: principal,
		Cap:       cap,
		Signature: ed25519.Sign(priv, CapChangePreimage(principal, cap)),
	}, nil
}

// Counter counts approval asks per task against the cap.
type Counter struct {
	mu     sync.Mutex
	keys   func(principal string) (ed25519.PublicKey, bool)
	cap    int
	shown  map[string]int
	next   map[string]int
	held   map[string][]HeldAsk
	denied map[string]map[string]bool
	log    []CapRecord
}

// NewCounter returns a counter with the default cap.
func NewCounter() *Counter { return newCounter(DefaultAskCap) }

// NewCounterWithCap returns a counter with a starting cap. The starting cap
// is not a change: it needs no signature, but it must be positive.
func NewCounterWithCap(cap int) (*Counter, error) {
	if cap <= 0 {
		return nil, ErrBadCapValue
	}
	return newCounter(cap), nil
}

func newCounter(cap int) *Counter {
	return &Counter{
		cap:    cap,
		shown:  map[string]int{},
		next:   map[string]int{},
		held:   map[string][]HeldAsk{},
		denied: map[string]map[string]bool{},
	}
}

// SetAdminKeys installs the key lookup used to verify cap changes.
func (c *Counter) SetAdminKeys(fn func(principal string) (ed25519.PublicKey, bool)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keys = fn
}

// limit is the cap in force. A counter that was never given a cap falls back
// to the default, so the zero value is safe to use.
func (c *Counter) limit() int {
	if c.cap <= 0 {
		return DefaultAskCap
	}
	return c.cap
}

// Cap is the cap in force.
func (c *Counter) Cap() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.limit()
}

// Change applies a signed cap change and logs it. An unsigned or badly
// signed change is refused and the cap is left alone.
func (c *Counter) Change(cc CapChange) error {
	if strings.TrimSpace(cc.Principal) == "" {
		return ErrEmptyPrincipal
	}
	if cc.Cap <= 0 {
		return ErrBadCapValue
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(cc.Signature) == 0 {
		return ErrUnsignedCapChange
	}
	if c.keys == nil {
		return ErrUnknownCapPrincipal
	}
	pub, ok := c.keys(cc.Principal)
	if !ok {
		return ErrUnknownCapPrincipal
	}
	if !ed25519.Verify(pub, CapChangePreimage(cc.Principal, cc.Cap), cc.Signature) {
		return ErrBadCapSignature
	}
	c.cap = cc.Cap
	c.log = append(c.log, CapRecord{
		Seq:       uint64(len(c.log) + 1),
		Principal: cc.Principal,
		Cap:       cc.Cap,
	})
	return nil
}

// Changes is the log of accepted cap changes, oldest first.
func (c *Counter) Changes() []CapRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]CapRecord(nil), c.log...)
}

// Ask places one ask. It shows the card while the task is under the cap,
// holds it once the cap is reached, and suppresses it when the same action
// was already denied in this task. It never allows anything.
func (c *Counter) Ask(taskID, action string) (HeldAsk, error) {
	if strings.TrimSpace(taskID) == "" {
		return HeldAsk{}, ErrEmptyTask
	}
	if strings.TrimSpace(action) == "" {
		return HeldAsk{}, ErrEmptyAskAction
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.shown == nil {
		c.shown = map[string]int{}
	}
	if c.next == nil {
		c.next = map[string]int{}
	}
	if c.held == nil {
		c.held = map[string][]HeldAsk{}
	}
	if c.denied == nil {
		c.denied = map[string]map[string]bool{}
	}
	h := HeldAsk{TaskID: taskID, Action: action}
	if c.denied[taskID][action] {
		h.Status = StatusSuppressed
		return h, nil
	}
	h.ID = fmt.Sprintf("ask-%s-%d", taskID, c.next[taskID])
	c.next[taskID]++
	if c.shown[taskID] >= c.limit() {
		h.Status = StatusHeld
		c.held[taskID] = append(c.held[taskID], h)
		return h, nil
	}
	h.Status = StatusShown
	c.shown[taskID]++
	return h, nil
}

// Shown is how many cards this task has been shown.
func (c *Counter) Shown(taskID string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.shown[taskID]
}

// Held is the held list for a task, in arrival order.
func (c *Counter) Held(taskID string) []HeldAsk {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]HeldAsk(nil), c.held[taskID]...)
}

// Take returns the held list for a task as one batch and clears it. Taking a
// batch shows the asks; it does not decide them.
func (c *Counter) Take(taskID string) ([]HeldAsk, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	batch := c.held[taskID]
	if len(batch) == 0 {
		return nil, ErrNoHeld
	}
	delete(c.held, taskID)
	return append([]HeldAsk(nil), batch...), nil
}

// Deny records that the person denied an action in a task. Further asks for
// the same action in that task are suppressed.
func (c *Counter) Deny(taskID, action string) error {
	if strings.TrimSpace(taskID) == "" {
		return ErrEmptyTask
	}
	if strings.TrimSpace(action) == "" {
		return ErrEmptyAskAction
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.denied == nil {
		c.denied = map[string]map[string]bool{}
	}
	if c.denied[taskID] == nil {
		c.denied[taskID] = map[string]bool{}
	}
	c.denied[taskID][action] = true
	return nil
}

// Denied reports whether an action was denied in a task.
func (c *Counter) Denied(taskID, action string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.denied[taskID][action]
}
