// Package recassist is the node's recommendations inbox. It merges settings
// tweaks, new model suggestions, local insights and hardware advice into one
// list the user reads and picks from.
//
// Nothing here downloads, changes a setting or approves anything on its own.
// A recommendation takes effect only when the user picks it, except a verified
// tweak while Maximum optimization is on (D138). A model recommendation only
// ever hands back its download request for passkey approval; it never fetches
// anything. Buy items are advice. When contributing stops, Maximum
// optimization falls back at once and applied tweaks stay in place until an
// admin reverts them (O24).
package recassist

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/modeldl"
)

// Kind says what a recommendation is.
type Kind string

const (
	// KindTweak is a suggested change to a local setting.
	KindTweak Kind = "tweak"
	// KindModel is a suggested model to download.
	KindModel Kind = "model"
	// KindInsight is something the node noticed locally.
	KindInsight Kind = "insight"
	// KindBuy is advice about hardware. It is never applied here.
	KindBuy Kind = "buy"
)

// Kinds lists the known kinds in display order.
func Kinds() []Kind { return []Kind{KindTweak, KindModel, KindInsight, KindBuy} }

// KnownKind reports whether k is a kind this package understands.
func KnownKind(k Kind) bool {
	for _, have := range Kinds() {
		if have == k {
			return true
		}
	}
	return false
}

// Refusals. None of them carries the text of a recommendation.
var (
	ErrKind           = errors.New("recassist: unknown recommendation kind")
	ErrTitle          = errors.New("recassist: a recommendation needs a title")
	ErrEvidence       = errors.New("recassist: a recommendation needs evidence")
	ErrSource         = errors.New("recassist: a recommendation needs a source")
	ErrConfidence     = errors.New("recassist: confidence must be between 0 and 1")
	ErrSampleSize     = errors.New("recassist: sample size must not be negative")
	ErrModelRequest   = errors.New("recassist: a model recommendation must carry a download request")
	ErrDuplicate      = errors.New("recassist: the recommendation is already in the inbox")
	ErrNotPicked      = errors.New("recassist: nothing applies until the user picks it")
	ErrAlreadyApplied = errors.New("recassist: the recommendation is already applied")
	ErrNotApplied     = errors.New("recassist: the recommendation is not applied")
)

// Item is one recommendation.
type Item struct {
	Kind       Kind
	Title      string
	Evidence   string
	Source     string
	SampleSize int
	Versions   string
	Confidence float64
	Verified   bool
	// Request is the G8-08c download request a model item carries. It is nil
	// for every other kind.
	Request *modeldl.Request
}

// Validate checks the evidence, the source and the confidence of an item, and
// that a model item carries a download request.
func Validate(it Item) error {
	if !KnownKind(it.Kind) {
		return ErrKind
	}
	if strings.TrimSpace(it.Title) == "" {
		return ErrTitle
	}
	if strings.TrimSpace(it.Evidence) == "" {
		return ErrEvidence
	}
	if strings.TrimSpace(it.Source) == "" {
		return ErrSource
	}
	if math.IsNaN(it.Confidence) || it.Confidence < 0 || it.Confidence > 1 {
		return ErrConfidence
	}
	if it.SampleSize < 0 {
		return ErrSampleSize
	}
	if it.Kind == KindModel && it.Request == nil {
		return ErrModelRequest
	}
	return nil
}

// Key is a stable identity for an item, used to notice duplicates and to
// revert an applied tweak.
func (it Item) Key() (string, error) {
	parts := []string{
		string(it.Kind),
		it.Title,
		it.Evidence,
		it.Source,
		it.Versions,
		strconv.Itoa(it.SampleSize),
		strconv.FormatFloat(it.Confidence, 'g', -1, 64),
		strconv.FormatBool(it.Verified),
	}
	if it.Request != nil {
		// The request is only ever keyed, never logged. If it cannot be
		// marshalled the item still gets a stable key.
		if raw, err := json.Marshal(it.Request); err == nil {
			parts = append(parts, string(raw))
		} else {
			parts = append(parts, "request")
		}
	}
	raw, err := json.Marshal(parts)
	if err != nil {
		return "", fmt.Errorf("recassist: the recommendation cannot be keyed")
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Outcome says what applying a recommendation did.
type Outcome string

const (
	// OutcomeApplied means a tweak is now in force on this node.
	OutcomeApplied Outcome = "applied"
	// OutcomeApproval means the download request is handed back for passkey
	// approval. Nothing was downloaded.
	OutcomeApproval Outcome = "approval"
	// OutcomeAdvice means the item is advice only and stays advice.
	OutcomeAdvice Outcome = "advice"
)

// Result is what Apply returned.
type Result struct {
	Outcome Outcome
	Item    Item
	// Request is set only for a model item, and only for passkey approval.
	Request *modeldl.Request
}

// Applied reports whether the item is now in force.
func (r Result) Applied() bool { return r.Outcome == OutcomeApplied }

// Applied is a tweak that is in force on this node.
type Applied struct {
	Key  string
	Item Item
	// Auto is true when the tweak went in without a pick because it was
	// verified and Maximum optimization was on (D138).
	Auto bool
}

// Inbox is the merged recommendations list.
type Inbox struct {
	mu           sync.Mutex
	items        []Item
	keys         map[string]bool
	applied      []Applied
	appliedKeys  map[string]bool
	maxOpt       bool
	contributing bool
}

// New returns an empty inbox. Contributing is on and Maximum optimization is
// off until the user turns it on.
func New() *Inbox {
	return &Inbox{
		keys:         map[string]bool{},
		appliedKeys:  map[string]bool{},
		contributing: true,
	}
}

// Add puts a recommendation in the inbox after validating it.
func (b *Inbox) Add(it Item) error {
	if err := Validate(it); err != nil {
		return err
	}
	key, err := it.Key()
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.keys[key] {
		return ErrDuplicate
	}
	b.keys[key] = true
	b.items = append(b.items, it)
	return nil
}

// Items returns a copy of the inbox.
func (b *Inbox) Items() []Item {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]Item(nil), b.items...)
}

// Applied returns a copy of the tweaks that are in force.
func (b *Inbox) Applied() []Applied {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]Applied(nil), b.applied...)
}

// MaxOptimization reports whether Maximum optimization is on.
func (b *Inbox) MaxOptimization() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.maxOpt
}

// SetMaxOptimization turns Maximum optimization on or off.
func (b *Inbox) SetMaxOptimization(on bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.maxOpt = on
}

// Contributing reports whether this node is contributing.
func (b *Inbox) Contributing() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.contributing
}

// StopContributing is O24: Maximum optimization falls back at once and the
// tweaks already applied stay until an admin reverts them.
func (b *Inbox) StopContributing() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.contributing = false
	b.maxOpt = false
}

// Revert removes an applied tweak. Only an admin path calls this.
func (b *Inbox) Revert(key string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.appliedKeys[key] {
		return ErrNotApplied
	}
	kept := b.applied[:0]
	for _, a := range b.applied {
		if a.Key == key {
			continue
		}
		kept = append(kept, a)
	}
	b.applied = kept
	delete(b.appliedKeys, key)
	return nil
}

// AutoApplies reports whether a verified tweak would go in without a pick
// while Maximum optimization is on and this node is still contributing.
func (b *Inbox) AutoApplies(it Item, maxOptimization bool) bool {
	if it.Kind != KindTweak || !it.Verified || !maxOptimization {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.contributing
}

// Apply decides what happens to a recommendation. It applies a tweak only on
// the user's pick, except a verified tweak while Maximum optimization is on
// (D138). A model item only ever returns its download request for passkey
// approval; nothing is fetched here. Buy and insight items are advice only.
func (b *Inbox) Apply(it Item, userPicked bool, maxOptimization bool) (Result, error) {
	if err := Validate(it); err != nil {
		return Result{}, err
	}
	key, err := it.Key()
	if err != nil {
		return Result{}, err
	}
	switch it.Kind {
	case KindBuy, KindInsight:
		return Result{Outcome: OutcomeAdvice, Item: it}, nil
	case KindModel:
		if !userPicked {
			return Result{}, ErrNotPicked
		}
		return Result{Outcome: OutcomeApproval, Item: it, Request: it.Request}, nil
	}

	auto := b.AutoApplies(it, maxOptimization)
	if !userPicked && !auto {
		return Result{}, ErrNotPicked
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.appliedKeys[key] {
		return Result{}, ErrAlreadyApplied
	}
	b.appliedKeys[key] = true
	b.applied = append(b.applied, Applied{Key: key, Item: it, Auto: auto})
	return Result{Outcome: OutcomeApplied, Item: it}, nil
}
