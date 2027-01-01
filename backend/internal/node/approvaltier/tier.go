// Package approvaltier maps an approval point and an action to the tier the
// node must use for that decision: AutoAllow, Ask or HardGate.
//
// The table is fixed. Nothing in this package edits it, no input lowers a hard
// gate, and nothing is approved by a timer, an agent, a model or the server.
// Unknown points and unknown actions are Ask (default deny).
//
// An admin may widen the auto-allow list for routine, reversible, in-scope
// actions. Every widening is an Ed25519-signed admin action and is journaled
// with the signer and the entry. Unsigned, non-admin, agent-made, model-made
// and server-made changes are refused, and an entry that names a hard gate is
// refused whatever the action says. The node never signs for the user.
package approvaltier

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Level is the approval tier of a point and action pair.
type Level int

const (
	// LevelAutoAllow means the node may run the action without asking.
	LevelAutoAllow Level = iota + 1
	// LevelAsk means the node must show an approval card and wait for a person.
	LevelAsk
	// LevelHardGate means a person must approve with a passkey and an
	// equal-or-higher admin. No signature, flag or setting lowers it.
	LevelHardGate
	// LevelRefuse means the action is refused outright. It is not an approval
	// tier: no signed action lifts it and it is never widened.
	LevelRefuse
)

// String names the level. The zero Level is not a level.
func (l Level) String() string {
	switch l {
	case LevelAutoAllow:
		return "auto_allow"
	case LevelAsk:
		return "ask"
	case LevelHardGate:
		return "hard_gate"
	case LevelRefuse:
		return "refuse"
	default:
		return "unset"
	}
}

// Approval points. The first three are the points that can ever be AutoAllow;
// the rest are hard gates.
const (
	PointToolCall      = "tool.call"
	PointEgressDomain  = "egress.domain"
	PointDockAction    = "dock.action"
	PointModelDownload = "model.download"
	PointLocalImport   = "model.local_import"
	PointCatalogAdd    = "catalog.add"
	PointCatalogSet    = "catalog.settings"
	PointCatalogRetire = "catalog.retire"
	PointCheatClear    = "cheatflag.clear"
	PointCheatConfirm  = "cheatflag.confirm"
	PointAgentModel    = "agent.model_change"
	PointGuardRelease  = "guard.release"
	PointGuardOverride = "guard.task_override"
	PointAppInstall    = "app.install"
	PointAppEnable     = "app.enable"
	PointAppGrantWiden = "app.grant_widen"
	PointSharingOptIn  = "sharing.opt_in"
	PointPolicySet     = "policy.settings"
	PointCloudSet      = "cloud.settings"
	PointProductUpdate = "product.update"
	PointProductRoll   = "product.rollback"
	PointSpending      = "spending"
	PointDeleting      = "deleting"
	PointGoingPublic   = "going_public"
	PointOutbound      = "outbound"
)

// Actions for the tool call point. They carry the toolpolicy risk class and,
// for the low class, whether the call is in scope and reversible.
const (
	ActionToolLowReversible = "tool.low.reversible"
	ActionToolLowIrrevers   = "tool.low.irreversible"
	ActionToolLowOutScope   = "tool.low.out_of_scope"
	ActionToolLow           = "tool.low"
	ActionToolMedium        = "tool.medium"
	ActionToolHigh          = "tool.high"
	ActionToolRefuse        = "tool.refuse"
)

// Actions for the egress domain point.
const (
	ActionEgressNewDomain = "egress.new_domain"
	ActionEgressAllow     = "egress.allow"
	ActionEgressOutbound  = "egress.outbound"
)

// Actions for the docked agent action point.
const (
	ActionDockTool        = "dock.tool"
	ActionDockSend        = "dock.send"
	ActionDockNativeUI    = "dock.native_ui"
	ActionDockInstall     = "dock.install"
	ActionDockModelChange = "dock.model_change"
	ActionDockSpend       = "dock.spend"
	ActionDockDelete      = "dock.delete"
)

// hardGatePoints are the points that are always a hard gate, whatever the
// action says. Every action under one of them is HardGate.
var hardGatePoints = []string{
	PointModelDownload,
	PointLocalImport,
	PointCatalogAdd,
	PointCatalogSet,
	PointCatalogRetire,
	PointCheatClear,
	PointCheatConfirm,
	PointAgentModel,
	PointGuardRelease,
	PointGuardOverride,
	PointAppInstall,
	PointAppEnable,
	PointAppGrantWiden,
	PointSharingOptIn,
	PointPolicySet,
	PointCloudSet,
	PointProductUpdate,
	PointProductRoll,
	PointSpending,
	PointDeleting,
	PointGoingPublic,
	PointOutbound,
}

var hardGateSet = func() map[string]bool {
	m := make(map[string]bool, len(hardGatePoints))
	for _, p := range hardGatePoints {
		m[p] = true
	}
	return m
}()

// fixedTable is the fixed table. It is never edited at run time.
var fixedTable = map[string]map[string]Level{
	PointToolCall: {
		ActionToolLowReversible: LevelAutoAllow,
		ActionToolLowIrrevers:   LevelAsk,
		ActionToolLowOutScope:   LevelAsk,
		ActionToolLow:           LevelAsk,
		ActionToolMedium:        LevelAsk,
		ActionToolHigh:          LevelAsk,
		ActionToolRefuse:        LevelRefuse,
	},
	PointEgressDomain: {
		ActionEgressNewDomain: LevelAsk,
		ActionEgressAllow:     LevelAsk,
		ActionEgressOutbound:  LevelHardGate,
	},
	PointDockAction: {
		ActionDockTool:        LevelAsk,
		ActionDockSend:        LevelAsk,
		ActionDockNativeUI:    LevelAsk,
		ActionDockInstall:     LevelHardGate,
		ActionDockModelChange: LevelHardGate,
		ActionDockSpend:       LevelHardGate,
		ActionDockDelete:      LevelHardGate,
	},
}

// HardGatePoints lists the hard gate points in the fixed table.
func HardGatePoints() []string { return append([]string(nil), hardGatePoints...) }

// Points lists every point named by the fixed table.
func Points() []string {
	out := make([]string, 0, len(fixedTable)+len(hardGatePoints))
	for p := range fixedTable {
		out = append(out, p)
	}
	out = append(out, hardGatePoints...)
	sort.Strings(out)
	return out
}

// Actions lists the actions the fixed table knows for a point.
func Actions(point string) []string {
	row := fixedTable[point]
	out := make([]string, 0, len(row))
	for a := range row {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// KnownPoint reports whether the fixed table names the point.
func KnownPoint(point string) bool {
	if hardGateSet[point] {
		return true
	}
	_, ok := fixedTable[point]
	return ok
}

// KnownAction reports whether the fixed table names the action for the point.
func KnownAction(point, action string) bool {
	_, ok := fixedTable[point][action]
	return ok
}

// HardGate reports whether the point is a hard gate point.
func HardGate(point string) bool { return hardGateSet[point] }

// Origin says who made a change. Only OriginAdmin may change the list.
type Origin string

const (
	OriginAdmin  Origin = "admin"
	OriginAgent  Origin = "agent"
	OriginModel  Origin = "model"
	OriginServer Origin = "server"
)

// AutoAllowEntry names one point and action on the widened auto-allow list.
type AutoAllowEntry struct {
	Point  string
	Action string
}

// String renders the entry for a journal line. It never carries a secret.
func (e AutoAllowEntry) String() string { return e.Point + " " + e.Action }

// SignedAdmin is an Ed25519-signed admin action. Body must be the preimage of
// the change and Sig the admin's signature over Body.
type SignedAdmin struct {
	Principal string
	Origin    Origin
	Body      []byte
	Sig       []byte
}

// Journal operations.
const (
	OpAdd    = "auto_allow.add"
	OpRemove = "auto_allow.remove"
)

// PreimageDomain binds a signature to this change and nothing else.
const PreimageDomain = "skein-approval-tier-v1"

// Preimage is the signed body of an auto-allow change.
func Preimage(op, principal string, e AutoAllowEntry) []byte {
	return []byte(strings.Join([]string{PreimageDomain, op, principal, e.Point, e.Action}, "\x00"))
}

// JournalRecord is one journaled change, with the signer and the entry.
type JournalRecord struct {
	Seq       uint64
	Op        string
	Entry     AutoAllowEntry
	Principal string
}

// Refusals.
var (
	ErrBadEntry       = errors.New("approvaltier: the entry is incomplete")
	ErrUnknownPoint   = errors.New("approvaltier: the entry names an unknown point")
	ErrUnknownAction  = errors.New("approvaltier: the entry names an unknown action")
	ErrHardGate       = errors.New("approvaltier: a hard gate is never auto-allowed")
	ErrRefuse         = errors.New("approvaltier: a refused action is never auto-allowed")
	ErrNotWidenable   = errors.New("approvaltier: the entry is not an ask and cannot be widened")
	ErrUnsigned       = errors.New("approvaltier: the change is not signed")
	ErrNotAdmin       = errors.New("approvaltier: the change was not made by an admin")
	ErrAgentMade      = errors.New("approvaltier: an agent, a model or the server may not change the list")
	ErrNoAdminKey     = errors.New("approvaltier: no admin key is held")
	ErrBadSignature   = errors.New("approvaltier: the admin signature does not verify")
	ErrNotWidened     = errors.New("approvaltier: the entry is not on the widened list")
	ErrAlreadyWidened = errors.New("approvaltier: the entry is already on the widened list")
)

// AdminKeyFunc looks up an admin's ed25519 public key.
type AdminKeyFunc func(principal string) (ed25519.PublicKey, bool)

// Table holds a widened auto-allow list and its journal. The fixed table is
// shared and never edited; only the widened list changes.
type Table struct {
	mu       sync.RWMutex
	adminKey AdminKeyFunc
	widened  map[string]bool
	journal  []JournalRecord
	seq      uint64
}

// New returns a table with an empty widened list. With no admin key installed
// every change is refused.
func New(adminKey AdminKeyFunc) *Table {
	return &Table{adminKey: adminKey, widened: map[string]bool{}}
}

// SetAdminKeys installs or clears the admin key lookup.
func (t *Table) SetAdminKeys(fn AdminKeyFunc) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.adminKey = fn
}

// Tier returns the tier for a point and action. A hard gate point is always
// HardGate, whatever the action says. A widened entry lifts an Ask to an
// AutoAllow and never lifts a HardGate or a Refuse. Unknown points and unknown
// actions are Ask.
func (t *Table) Tier(point, action string) Level {
	if hardGateSet[point] {
		return LevelHardGate
	}
	fixed, ok := fixedTable[point][action]
	if !ok {
		return LevelAsk
	}
	if fixed != LevelAsk {
		return fixed
	}
	t.mu.RLock()
	widened := t.widened[widenKey(point, action)]
	t.mu.RUnlock()
	if widened {
		return LevelAutoAllow
	}
	return LevelAsk
}

// Widened reports whether the entry is on the widened list.
func (t *Table) Widened(point, action string) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.widened[widenKey(point, action)]
}

// AutoAllowList returns the widened list, sorted.
func (t *Table) AutoAllowList() []AutoAllowEntry {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]AutoAllowEntry, 0, len(t.widened))
	for k := range t.widened {
		point, action, _ := strings.Cut(k, "\x00")
		out = append(out, AutoAllowEntry{Point: point, Action: action})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Point != out[j].Point {
			return out[i].Point < out[j].Point
		}
		return out[i].Action < out[j].Action
	})
	return out
}

// Journal returns the journaled changes in order.
func (t *Table) Journal() []JournalRecord {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return append([]JournalRecord(nil), t.journal...)
}

// AddAutoAllow widens the list by one entry. The change must be an
// Ed25519-signed admin action naming an admin the node holds a key for. An
// entry that names a hard gate point is refused whatever action it carries,
// and so is an entry that names a refused action, an unknown point or an
// unknown action. The fixed table is never edited.
func (t *Table) AddAutoAllow(e AutoAllowEntry, a SignedAdmin) error {
	// A hard gate is refused before anything else is looked at: no action,
	// known or unknown, empty or signed, may name a hard gate point.
	if hardGateSet[e.Point] {
		return ErrHardGate
	}
	if err := checkEntry(e); err != nil {
		return err
	}
	fixed, ok := fixedTable[e.Point][e.Action]
	if !ok {
		return ErrUnknownAction
	}
	switch fixed {
	case LevelHardGate:
		return ErrHardGate
	case LevelRefuse:
		return ErrRefuse
	case LevelAutoAllow:
		return ErrNotWidenable
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.verify(a, OpAdd, e); err != nil {
		return err
	}
	k := widenKey(e.Point, e.Action)
	if t.widened[k] {
		return ErrAlreadyWidened
	}
	t.widened[k] = true
	t.seq++
	t.journal = append(t.journal, JournalRecord{Seq: t.seq, Op: OpAdd, Entry: e, Principal: a.Principal})
	return nil
}

// RemoveAutoAllow takes one entry off the widened list. The change must be an
// Ed25519-signed admin action and is journaled with the signer and the entry.
func (t *Table) RemoveAutoAllow(e AutoAllowEntry, a SignedAdmin) error {
	if err := checkEntry(e); err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.verify(a, OpRemove, e); err != nil {
		return err
	}
	k := widenKey(e.Point, e.Action)
	if !t.widened[k] {
		return ErrNotWidened
	}
	delete(t.widened, k)
	t.seq++
	t.journal = append(t.journal, JournalRecord{Seq: t.seq, Op: OpRemove, Entry: e, Principal: a.Principal})
	return nil
}

func (t *Table) verify(a SignedAdmin, op string, e AutoAllowEntry) error {
	if a.Origin != OriginAdmin {
		return ErrAgentMade
	}
	if strings.TrimSpace(a.Principal) == "" {
		return ErrNotAdmin
	}
	if len(a.Sig) == 0 {
		return ErrUnsigned
	}
	if len(a.Sig) != ed25519.SignatureSize {
		return ErrBadSignature
	}
	if t.adminKey == nil {
		return ErrNoAdminKey
	}
	pub, ok := t.adminKey(a.Principal)
	if !ok {
		return ErrNotAdmin
	}
	if len(pub) != ed25519.PublicKeySize {
		return ErrNoAdminKey
	}
	want := Preimage(op, a.Principal, e)
	if string(a.Body) != string(want) {
		return ErrBadSignature
	}
	if !ed25519.Verify(pub, want, a.Sig) {
		return ErrBadSignature
	}
	return nil
}

func checkEntry(e AutoAllowEntry) error {
	if strings.TrimSpace(e.Point) == "" || strings.TrimSpace(e.Action) == "" {
		return ErrBadEntry
	}
	if fieldHasNUL(e.Point) || fieldHasNUL(e.Action) {
		return ErrBadEntry
	}
	if !KnownPoint(e.Point) {
		return ErrUnknownPoint
	}
	return nil
}

func fieldHasNUL(s string) bool { return strings.ContainsRune(s, 0) }

func widenKey(point, action string) string { return point + "\x00" + action }

var defaultTable = New(nil)

// Tier returns the tier for a point and action from the default table.
func Tier(point, action string) Level { return defaultTable.Tier(point, action) }

// SetAdminKeys installs the admin key lookup on the default table.
func SetAdminKeys(fn AdminKeyFunc) { defaultTable.SetAdminKeys(fn) }

// AddAutoAllow widens the default table's list by one signed admin entry.
func AddAutoAllow(e AutoAllowEntry, a SignedAdmin) error { return defaultTable.AddAutoAllow(e, a) }

// RemoveAutoAllow takes one signed admin entry off the default table's list.
func RemoveAutoAllow(e AutoAllowEntry, a SignedAdmin) error {
	return defaultTable.RemoveAutoAllow(e, a)
}

// AutoAllowList returns the default table's widened list.
func AutoAllowList() []AutoAllowEntry { return defaultTable.AutoAllowList() }

// Journal returns the default table's journaled changes.
func Journal() []JournalRecord { return defaultTable.Journal() }

var _ fmt.Stringer = Level(0)
