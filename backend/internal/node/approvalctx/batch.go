package approvalctx

// Batch groups pending approval asks of the same kind, tool and scope inside
// one task into a single listing that offers approve-all, approve-selected and
// deny. Every item is still recorded on its own.
//
// Hard rules kept here:
//
//   - asks from different tasks are never batched;
//   - a hard gate is never batched and is always shown alone;
//   - a batch shows the highest risk it holds;
//   - nothing is approved by a timer, an agent, a model or the server: a
//     decision names the principal who made it, and a sensitive batch also
//     needs a signature;
//   - default deny: an ask that is not complete is refused, never guessed at.
//
// This package holds no clock and no I/O. The next slice mounts BatchBoard on
// the node's approval surface; nothing here is wired in yet.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strconv"
	"strings"
)

var (
	ErrBatchIncomplete        = errors.New("approvalctx: an ask is missing a field")
	ErrBatchDuplicate         = errors.New("approvalctx: two asks share an id")
	ErrBatchEmpty             = errors.New("approvalctx: the batch is empty")
	ErrBatchNotBatchable      = errors.New("approvalctx: this batch cannot be approved as a whole")
	ErrBatchCrossTask         = errors.New("approvalctx: asks from different tasks are never batched")
	ErrBatchHardGate          = errors.New("approvalctx: a hard gate is never batched")
	ErrBatchMismatch          = errors.New("approvalctx: the batches are not of the same kind, tool and scope")
	ErrBatchUnknownSelection  = errors.New("approvalctx: the selection names an ask that is not in the batch")
	ErrBatchEmptySelection    = errors.New("approvalctx: nothing was selected")
	ErrBatchNoPrincipal       = errors.New("approvalctx: a decision names no principal")
	ErrBatchSignatureRequired = errors.New("approvalctx: this decision needs a signature")
	ErrBatchUnknownDecision   = errors.New("approvalctx: the decision is not known")
	ErrBatchUnknownID         = errors.New("approvalctx: no such batch")
)

// BatchRisk ranks an ask. A batch shows the highest risk it holds.
type BatchRisk int

const (
	BatchRiskLow BatchRisk = iota
	BatchRiskMedium
	BatchRiskHigh
	BatchRiskSensitive
)

func (r BatchRisk) String() string {
	switch r {
	case BatchRiskLow:
		return "low"
	case BatchRiskMedium:
		return "medium"
	case BatchRiskHigh:
		return "high"
	case BatchRiskSensitive:
		return "sensitive"
	}
	return "unknown"
}

// AtLeast reports whether r is as risky as other.
func (r BatchRisk) AtLeast(other BatchRisk) bool { return r >= other }

// BatchAsk is one pending approval request.
type BatchAsk struct {
	ID    string
	Task  string
	Kind  string
	Tool  string
	Scope string
	Tier  Tier
	Risk  BatchRisk
}

// HardGate reports whether this ask sits on a hard gate. A hard gate is never
// batched and is never approved by anything but its own signed decision.
func (a BatchAsk) HardGate() bool { return a.Tier.Hard() }

// Valid reports whether the ask is complete enough to be shown at all.
func (a BatchAsk) Valid() bool {
	return strings.TrimSpace(a.ID) != "" &&
		strings.TrimSpace(a.Task) != "" &&
		strings.TrimSpace(a.Kind) != "" &&
		strings.TrimSpace(a.Tool) != "" &&
		strings.TrimSpace(a.Scope) != "" &&
		a.Risk >= BatchRiskLow && a.Risk <= BatchRiskSensitive
}

func batchGroupKey(parts ...string) string {
	var sb strings.Builder
	for _, p := range parts {
		sb.WriteString(strconv.Itoa(len(p)))
		sb.WriteByte(':')
		sb.WriteString(p)
	}
	return sb.String()
}

func batchGroupID(key string) string {
	sum := sha256.Sum256([]byte(key))
	return "batch-" + hex.EncodeToString(sum[:])[:24]
}

func (a BatchAsk) groupKey() string {
	k := batchGroupKey(a.Task, a.Kind, a.Tool, a.Scope)
	if a.HardGate() {
		// A hard gate never joins a batch: it gets a key of its own.
		return batchGroupKey(k, a.ID)
	}
	return k
}

// BatchSame reports whether two asks may share one batch. Asks from different
// tasks never share one, and a hard gate never shares one.
func BatchSame(a, b BatchAsk) bool {
	if !a.Valid() || !b.Valid() {
		return false
	}
	if a.HardGate() || b.HardGate() {
		return false
	}
	return a.groupKey() == b.groupKey()
}

// BatchListing is one listing shown to the user.
type BatchListing struct {
	ID    string
	Task  string
	Kind  string
	Tool  string
	Scope string
	Risk  BatchRisk
	Items []BatchAsk
}

// Solo reports whether the listing holds a single item.
func (b BatchListing) Solo() bool { return len(b.Items) == 1 }

// Batchable reports whether the listing may be approved as a whole. A listing
// that holds a hard gate is never batchable.
func (b BatchListing) Batchable() bool {
	if len(b.Items) == 0 {
		return false
	}
	for _, it := range b.Items {
		if it.HardGate() {
			return false
		}
	}
	return true
}

// Highest returns the highest risk item, which is the first item shown.
func (b BatchListing) Highest() (BatchAsk, bool) {
	if len(b.Items) == 0 {
		return BatchAsk{}, false
	}
	return b.Items[0], true
}

// IDs lists the ask ids in the order they are shown.
func (b BatchListing) IDs() []string {
	out := make([]string, 0, len(b.Items))
	for _, it := range b.Items {
		out = append(out, it.ID)
	}
	return out
}

// Has reports whether id is an item of this listing.
func (b BatchListing) Has(id string) bool {
	for _, it := range b.Items {
		if it.ID == id {
			return true
		}
	}
	return false
}

func sortBatchItems(items []BatchAsk) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Risk != items[j].Risk {
			return items[i].Risk > items[j].Risk
		}
		return items[i].ID < items[j].ID
	})
}

func newBatchListing(items []BatchAsk) BatchListing {
	sorted := append([]BatchAsk(nil), items...)
	sortBatchItems(sorted)
	head := sorted[0]
	risk := head.Risk
	for _, it := range sorted[1:] {
		if it.Risk > risk {
			risk = it.Risk
		}
	}
	return BatchListing{
		ID:    batchGroupID(head.groupKey()),
		Task:  head.Task,
		Kind:  head.Kind,
		Tool:  head.Tool,
		Scope: head.Scope,
		Risk:  risk,
		Items: sorted,
	}
}

// BatchGroup groups pending asks into batches. Asks of the same kind, tool and
// scope inside one task share a batch; a hard gate is always alone. The order
// of the batches follows the order the asks were first seen.
func BatchGroup(asks []BatchAsk) ([]BatchListing, error) {
	if len(asks) == 0 {
		return nil, nil
	}
	seen := map[string]bool{}
	order := []string{}
	byKey := map[string][]BatchAsk{}
	for _, a := range asks {
		if !a.Valid() {
			return nil, ErrBatchIncomplete
		}
		if seen[a.ID] {
			return nil, ErrBatchDuplicate
		}
		seen[a.ID] = true
		k := a.groupKey()
		if _, ok := byKey[k]; !ok {
			order = append(order, k)
		}
		byKey[k] = append(byKey[k], a)
	}
	out := make([]BatchListing, 0, len(order))
	for _, k := range order {
		out = append(out, newBatchListing(byKey[k]))
	}
	return out, nil
}

// BatchMerge joins two batches of the same kind, tool and scope in one task. It
// refuses across tasks, refuses mismatched batches and refuses any batch that
// holds a hard gate.
func BatchMerge(a, b BatchListing) (BatchListing, error) {
	if len(a.Items) == 0 || len(b.Items) == 0 {
		return BatchListing{}, ErrBatchEmpty
	}
	for _, it := range a.Items {
		if it.HardGate() {
			return BatchListing{}, ErrBatchHardGate
		}
	}
	for _, it := range b.Items {
		if it.HardGate() {
			return BatchListing{}, ErrBatchHardGate
		}
	}
	if a.Task != b.Task {
		return BatchListing{}, ErrBatchCrossTask
	}
	if a.Kind != b.Kind || a.Tool != b.Tool || a.Scope != b.Scope {
		return BatchListing{}, ErrBatchMismatch
	}
	joined := append(append([]BatchAsk(nil), a.Items...), b.Items...)
	return newBatchListing(joined), nil
}

// BatchDecision is what the user chose for a batch.
type BatchDecision string

const (
	BatchDecisionApproveAll    BatchDecision = "approve_all"
	BatchDecisionApproveSelect BatchDecision = "approve_selected"
	BatchDecisionDeny          BatchDecision = "deny"
)

func (d BatchDecision) String() string { return string(d) }

// BatchKnownDecision reports whether d is one of the three decisions.
func BatchKnownDecision(d BatchDecision) bool {
	switch d {
	case BatchDecisionApproveAll, BatchDecisionApproveSelect, BatchDecisionDeny:
		return true
	}
	return false
}

// BatchChoice carries the user's decision. Principal is who decided; Signed
// says the decision carries an Ed25519 signature.
type BatchChoice struct {
	Decision  BatchDecision
	Selected  []string
	Principal string
	Signed    bool
}

// BatchRecord is one item's outcome. Items are never recorded as a group.
type BatchRecord struct {
	BatchID   string
	AskID     string
	Task      string
	Decision  BatchDecision
	Principal string
	Signed    bool
}

// BatchDecide turns one decision on one batch into a record per item.
// Approve-all needs a batchable batch; approve-selected needs a non-empty
// selection of items of this batch; deny is always allowed. A decision that is
// not a deny on a sensitive batch needs a signature.
func BatchDecide(b BatchListing, c BatchChoice) ([]BatchRecord, error) {
	if len(b.Items) == 0 {
		return nil, ErrBatchEmpty
	}
	if strings.TrimSpace(c.Principal) == "" {
		return nil, ErrBatchNoPrincipal
	}
	if !BatchKnownDecision(c.Decision) {
		return nil, ErrBatchUnknownDecision
	}
	switch c.Decision {
	case BatchDecisionApproveAll:
		if !b.Batchable() {
			return nil, ErrBatchNotBatchable
		}
	case BatchDecisionApproveSelect:
		if len(c.Selected) == 0 {
			return nil, ErrBatchEmptySelection
		}
		for _, id := range c.Selected {
			if !b.Has(id) {
				return nil, ErrBatchUnknownSelection
			}
		}
	}
	if c.Decision != BatchDecisionDeny && b.Risk == BatchRiskSensitive && !c.Signed {
		return nil, ErrBatchSignatureRequired
	}
	chosen := map[string]bool{}
	for _, id := range c.Selected {
		chosen[id] = true
	}
	out := []BatchRecord{}
	for _, it := range b.Items {
		if c.Decision == BatchDecisionApproveSelect && !chosen[it.ID] {
			continue
		}
		out = append(out, BatchRecord{
			BatchID:   b.ID,
			AskID:     it.ID,
			Task:      it.Task,
			Decision:  c.Decision,
			Principal: c.Principal,
			Signed:    c.Signed,
		})
	}
	if len(out) == 0 {
		return nil, ErrBatchEmptySelection
	}
	return out, nil
}

// BatchBoard holds the pending asks of the node and the records already made.
type BatchBoard struct {
	asks    []BatchAsk
	records []BatchRecord
}

// NewBatchBoard returns an empty board.
func NewBatchBoard() *BatchBoard { return &BatchBoard{} }

// Add queues one pending ask.
func (b *BatchBoard) Add(a BatchAsk) error {
	if !a.Valid() {
		return ErrBatchIncomplete
	}
	for _, x := range b.asks {
		if x.ID == a.ID {
			return ErrBatchDuplicate
		}
	}
	b.asks = append(b.asks, a)
	return nil
}

// Pending returns a copy of the asks still waiting.
func (b *BatchBoard) Pending() []BatchAsk {
	return append([]BatchAsk(nil), b.asks...)
}

// Batches groups the pending asks.
func (b *BatchBoard) Batches() ([]BatchListing, error) { return BatchGroup(b.asks) }

// Batch returns one pending batch by id.
func (b *BatchBoard) Batch(id string) (BatchListing, bool) {
	batches, err := b.Batches()
	if err != nil {
		return BatchListing{}, false
	}
	for _, batch := range batches {
		if batch.ID == id {
			return batch, true
		}
	}
	return BatchListing{}, false
}

// Decide applies one decision to one batch, records every item separately and
// drops the decided asks from the pending list.
func (b *BatchBoard) Decide(batchID string, c BatchChoice) ([]BatchRecord, error) {
	batch, ok := b.Batch(batchID)
	if !ok {
		return nil, ErrBatchUnknownID
	}
	recs, err := BatchDecide(batch, c)
	if err != nil {
		return nil, err
	}
	done := map[string]bool{}
	for _, r := range recs {
		done[r.AskID] = true
	}
	kept := []BatchAsk{}
	for _, a := range b.asks {
		if !done[a.ID] {
			kept = append(kept, a)
		}
	}
	b.asks = kept
	b.records = append(b.records, recs...)
	return append([]BatchRecord(nil), recs...), nil
}

// Records returns a copy of everything decided so far.
func (b *BatchBoard) Records() []BatchRecord { return append([]BatchRecord(nil), b.records...) }

// Restore replaces the board's pending asks and decided records from persisted state.
func (b *BatchBoard) Restore(asks []BatchAsk, records []BatchRecord) {
	b.asks = append([]BatchAsk(nil), asks...)
	b.records = append([]BatchRecord(nil), records...)
}
