package update

// This file holds the staged install and rollback state machine.
//
// The machine moves through idle, staged, installed, probing, committed and
// rolled_back. Every transition is driven by a call, never by a timer: no
// clock is read here and nothing is approved by a timer, an agent or the
// server. Only a verified release and an owner signature lift a restriction.
//
//   - Stage verifies the release with Verify (two of three keys, payload
//     binding app id, version, OS, arch, artifact SHA-256 and the floor) and
//     only then writes the staged binary. A refused artifact leaves the state
//     untouched.
//   - Install snapshots the projection and GUI databases, keeps the previous
//     binary, swaps in the staged binary and records the state. The authority
//     and conversation logs are append-only: they are never copied into or
//     restored from a snapshot, and a snapshot path that names a log file is
//     refused.
//   - Probe asks FloorReady. When the floor is ready the state becomes
//     committed and the floor is persisted; otherwise the install stays in
//     probing.
//   - Rollback, automatic after a failed probe round or on a signed rollback
//     order, restores the previous binary and the database snapshots, marks
//     the projection for rebuild and moves to rolled_back.
//
// All file access goes through the FS interface so tests use an in-memory
// fake and no real disk path is assumed.

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"skeinworks/shim/internal/node/canon"
)

// Errors reported by the staged install machine. Compare with errors.Is.
var (
	// ErrNoFS reports a machine built without a filesystem.
	ErrNoFS = errors.New("update: no filesystem was given")
	// ErrState reports an action the current state does not allow.
	ErrState = errors.New("update: the current state does not allow this action")
	// ErrNotStaged reports an install with no verified artifact staged.
	ErrNotStaged = errors.New("update: no verified artifact is staged")
	// ErrLogSnapshot reports a snapshot path that names a log file.
	ErrLogSnapshot = errors.New("update: a snapshot may not name a log file")
	// ErrBadOrder reports an incomplete rollback order.
	ErrBadOrder = errors.New("update: rollback order is incomplete")
	// ErrBadOrderSignature reports a rollback order that is not signed by the
	// owner passkey over its canonical bytes.
	ErrBadOrderSignature = errors.New("update: rollback order is not signed by the owner")
	// ErrPeerApprovalRequired reports a multi-user rollback order without the
	// peer approval the pending flow records.
	ErrPeerApprovalRequired = errors.New("update: a multi-user rollback needs the peer approval")
)

// rollbackDomain is the domain separation prefix for rollback orders.
const rollbackDomain = "handyswarm-rollback-order-v1"

// logNameMarkers are the substrings that mark a path as an append-only log.
// A snapshot may never name one of them.
var logNameMarkers = []string{"authlog", "convlog", "authority", "conversation"}

// State is where the staged install machine is.
type State string

// The states of the staged install machine.
const (
	// StateIdle is the start: nothing is staged and nothing is in flight.
	StateIdle State = "idle"
	// StateStaged holds a verified artifact that is not installed yet.
	StateStaged State = "staged"
	// StateInstalled has the new binary in place and the snapshots taken.
	StateInstalled State = "installed"
	// StateProbing is an install whose probe round has not finished.
	StateProbing State = "probing"
	// StateCommitted is an install whose floor is persisted.
	StateCommitted State = "committed"
	// StateRolledBack is an install that was undone.
	StateRolledBack State = "rolled_back"
)

// valid reports whether s is one of the machine's states.
func (s State) valid() bool {
	switch s {
	case StateIdle, StateStaged, StateInstalled, StateProbing, StateCommitted, StateRolledBack:
		return true
	}
	return false
}

// FS is the file access the machine needs. Tests supply an in-memory fake; no
// real disk path is assumed.
type FS interface {
	ReadFile(p string) ([]byte, error)
	WriteFile(p string, data []byte) error
	Rename(oldpath, newpath string) error
	Remove(p string) error
	Exists(p string) (bool, error)
}

// Paths are the opaque locations the machine works with. They are strings
// handed to the FS implementation, never resolved against a real directory.
type Paths struct {
	// Binary is the running binary the machine swaps.
	Binary string
	// Staged is where a verified artifact is written before the swap.
	Staged string
	// Previous keeps the binary that was running before the swap.
	Previous string
	// SnapshotDir holds the database snapshots.
	SnapshotDir string
	// ProjectionDB is the projection database that is snapshotted.
	ProjectionDB string
	// GuiDB is the GUI database that is snapshotted.
	GuiDB string
	// Floor holds the persisted version floor.
	Floor string
	// State holds the recorded machine state.
	State string
	// Rebuild is the marker that asks for a projection rebuild.
	Rebuild string
}

// Config builds a Machine.
type Config struct {
	// FS is the filesystem the machine works on. Required.
	FS FS
	// Keys is the three-key release set.
	Keys KeySet
	// Platform is the platform this node wants an update for.
	Platform Platform
	// Multi reports a multi-user household. A rollback order in multi mode
	// also needs the peer approval the pending flow records.
	Multi bool
	// OwnerPub is the owner passkey that signs rollback orders. Required.
	OwnerPub ed25519.PublicKey
	// Paths are the locations the machine works with.
	Paths Paths
}

// RollbackOrder is a request to roll the node back from one version to
// another. It is accepted only with an owner passkey signature over its
// canonical bytes, and in multi mode only with the peer approval the pending
// flow records.
type RollbackOrder struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Reason string `json:"reason"`
}

// Machine is the staged install and rollback state machine. It holds no clock
// and starts no timer.
type Machine struct {
	fs       FS
	keys     KeySet
	platform Platform
	multi    bool
	owner    ed25519.PublicKey
	paths    Paths

	state  State
	floor  string
	staged Payload
}

// NewMachine builds a machine and loads the persisted floor and state. An
// unreadable or unknown state falls back to idle: default deny.
func NewMachine(cfg Config) (*Machine, error) {
	if cfg.FS == nil {
		return nil, ErrNoFS
	}
	if len(cfg.OwnerPub) != ed25519.PublicKeySize {
		return nil, ErrBadKey
	}
	m := &Machine{
		fs:       cfg.FS,
		keys:     cfg.Keys,
		platform: cfg.Platform,
		multi:    cfg.Multi,
		owner:    cfg.OwnerPub,
		paths:    cfg.Paths,
		state:    StateIdle,
	}
	if err := m.load(); err != nil {
		return nil, err
	}
	return m, nil
}

// State returns the current state of the machine.
func (m *Machine) State() State { return m.state }

// Floor returns the persisted version floor, empty when none is persisted.
func (m *Machine) Floor() string { return m.floor }

// Staged returns the payload of the artifact that is staged or installed.
func (m *Machine) Staged() (Payload, bool) {
	if m.staged.AppID == "" && m.staged.Version == "" {
		return Payload{}, false
	}
	return m.staged, true
}

// RebuildMarked reports whether a rollback asked for a projection rebuild.
func (m *Machine) RebuildMarked() (bool, error) {
	if m.paths.Rebuild == "" {
		return false, nil
	}
	return m.fs.Exists(m.paths.Rebuild)
}

// Stage verifies a release and, only when it is accepted, writes the staged
// binary. A refused artifact leaves the state untouched.
func (m *Machine) Stage(artifact []byte, p Payload, sigs []Signature) error {
	switch m.state {
	case StateIdle, StateStaged, StateRolledBack:
	default:
		return fmt.Errorf("%w: stage from %s", ErrState, m.state)
	}
	if err := Verify(m.keys, p, sigs, bytes.NewReader(artifact), m.platform, m.floor); err != nil {
		return err
	}
	if m.paths.Staged == "" {
		return ErrState
	}
	if err := m.fs.WriteFile(m.paths.Staged, artifact); err != nil {
		return err
	}
	m.staged = p
	m.state = StateStaged
	return m.persist()
}

// Install snapshots the projection and GUI databases, keeps the previous
// binary, swaps in the staged binary and records the state. It refuses a
// snapshot path that names a log file and never touches the append-only
// authority or conversation logs.
func (m *Machine) Install() error {
	if m.state != StateStaged {
		return fmt.Errorf("%w: install from %s", ErrState, m.state)
	}
	if m.paths.Staged == "" || m.paths.Binary == "" {
		return ErrState
	}
	projSnap := m.snapshotPath(m.paths.ProjectionDB)
	guiSnap := m.snapshotPath(m.paths.GuiDB)
	if namesLog(projSnap) || namesLog(guiSnap) {
		return ErrLogSnapshot
	}
	stagedOK, err := m.fs.Exists(m.paths.Staged)
	if err != nil {
		return err
	}
	if !stagedOK {
		return ErrNotStaged
	}
	if err := m.snapshot(m.paths.ProjectionDB, projSnap); err != nil {
		return err
	}
	if err := m.snapshot(m.paths.GuiDB, guiSnap); err != nil {
		return err
	}
	binaryOK, err := m.fs.Exists(m.paths.Binary)
	if err != nil {
		return err
	}
	if binaryOK && m.paths.Previous != "" {
		if err := m.fs.Rename(m.paths.Binary, m.paths.Previous); err != nil {
			return err
		}
	}
	if err := m.fs.Rename(m.paths.Staged, m.paths.Binary); err != nil {
		return err
	}
	if err := m.clearRebuild(); err != nil {
		return err
	}
	m.state = StateInstalled
	return m.persist()
}

// Probe asks FloorReady for the given probe evidence and roles. When the floor
// is ready the state becomes committed and the floor is persisted; otherwise
// the install stays in probing. It returns the fixed reason codes when the
// floor is not ready.
func (m *Machine) Probe(events []ProbeEvent, roles Roles) ([]string, error) {
	if m.state != StateInstalled && m.state != StateProbing {
		return nil, fmt.Errorf("%w: probe from %s", ErrState, m.state)
	}
	ready, reasons := FloorReady(events, roles)
	if !ready {
		m.state = StateProbing
		if err := m.persist(); err != nil {
			return reasons, err
		}
		return reasons, nil
	}
	if m.paths.Floor != "" {
		if err := m.fs.WriteFile(m.paths.Floor, []byte(m.staged.Version)); err != nil {
			return nil, err
		}
	}
	m.floor = m.staged.Version
	m.state = StateCommitted
	return nil, m.persist()
}

// Rollback undoes an install: it restores the previous binary and the database
// snapshots, marks the projection for rebuild and moves to rolled_back. It is
// the automatic path taken after a failed probe round.
func (m *Machine) Rollback() error {
	if m.state != StateInstalled && m.state != StateProbing {
		return fmt.Errorf("%w: rollback from %s", ErrState, m.state)
	}
	return m.restore()
}

// RollbackTo undoes an install on a signed rollback order. The order is
// accepted only with an owner passkey signature over its canonical bytes. In
// multi mode it also needs the peer approval the pending flow records; the
// caller sets peerApproved from that record.
func (m *Machine) RollbackTo(order RollbackOrder, sig []byte, peerApproved bool) error {
	if err := VerifyRollbackOrder(m.owner, order, sig); err != nil {
		return err
	}
	if order.From == "" || order.To == "" {
		return ErrBadOrder
	}
	if m.multi && !peerApproved {
		return ErrPeerApprovalRequired
	}
	if m.state != StateInstalled && m.state != StateProbing {
		return fmt.Errorf("%w: rollback from %s", ErrState, m.state)
	}
	return m.restore()
}

// RollbackOrderBytes returns the bytes an owner passkey signs for an order:
// the domain prefix, one 0x00 byte, then the canonical order.
func RollbackOrderBytes(o RollbackOrder) ([]byte, error) {
	raw, err := canon.Marshal(o)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(rollbackDomain)+1+len(raw))
	out = append(out, rollbackDomain...)
	out = append(out, 0)
	out = append(out, raw...)
	return out, nil
}

// VerifyRollbackOrder checks an owner passkey signature over the canonical
// bytes of the order. Ed25519 only.
func VerifyRollbackOrder(pub ed25519.PublicKey, o RollbackOrder, sig []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return ErrBadKey
	}
	pre, err := RollbackOrderBytes(o)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, pre, sig) {
		return ErrBadOrderSignature
	}
	return nil
}

// snapshot copies one database into the snapshot directory when it exists.
func (m *Machine) snapshot(db, snap string) error {
	if db == "" || snap == "" {
		return nil
	}
	ok, err := m.fs.Exists(db)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	b, err := m.fs.ReadFile(db)
	if err != nil {
		return err
	}
	return m.fs.WriteFile(snap, b)
}

// restore puts the previous binary and the database snapshots back and marks
// the projection for rebuild.
func (m *Machine) restore() error {
	if m.paths.Previous != "" {
		ok, err := m.fs.Exists(m.paths.Previous)
		if err != nil {
			return err
		}
		if ok && m.paths.Binary != "" {
			if err := m.fs.Rename(m.paths.Previous, m.paths.Binary); err != nil {
				return err
			}
		}
	}
	if err := m.restoreDB(m.paths.ProjectionDB); err != nil {
		return err
	}
	if err := m.restoreDB(m.paths.GuiDB); err != nil {
		return err
	}
	if m.paths.Rebuild != "" {
		if err := m.fs.WriteFile(m.paths.Rebuild, []byte("rebuild")); err != nil {
			return err
		}
	}
	m.state = StateRolledBack
	return m.persist()
}

// restoreDB copies one database snapshot back over its database.
func (m *Machine) restoreDB(db string) error {
	if db == "" {
		return nil
	}
	snap := m.snapshotPath(db)
	if namesLog(snap) {
		return ErrLogSnapshot
	}
	ok, err := m.fs.Exists(snap)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	b, err := m.fs.ReadFile(snap)
	if err != nil {
		return err
	}
	return m.fs.WriteFile(db, b)
}

// clearRebuild removes a rebuild marker left by an earlier rollback.
func (m *Machine) clearRebuild() error {
	if m.paths.Rebuild == "" {
		return nil
	}
	ok, err := m.fs.Exists(m.paths.Rebuild)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	return m.fs.Remove(m.paths.Rebuild)
}

// snapshotPath is the snapshot location for a database.
func (m *Machine) snapshotPath(db string) string {
	if db == "" {
		return ""
	}
	if m.paths.SnapshotDir == "" {
		return path.Base(db)
	}
	return path.Join(m.paths.SnapshotDir, path.Base(db))
}

// load reads the persisted floor and state.
func (m *Machine) load() error {
	if m.paths.Floor != "" {
		b, err := m.fs.ReadFile(m.paths.Floor)
		switch {
		case err == nil:
			m.floor = strings.TrimSpace(string(b))
		case errors.Is(err, fs.ErrNotExist):
		default:
			return err
		}
	}
	if m.paths.State != "" {
		b, err := m.fs.ReadFile(m.paths.State)
		switch {
		case err == nil:
			s := State(strings.TrimSpace(string(b)))
			if s.valid() {
				m.state = s
			} else {
				m.state = StateIdle
			}
		case errors.Is(err, fs.ErrNotExist):
		default:
			return err
		}
	}
	return nil
}

// persist records the state.
func (m *Machine) persist() error {
	if m.paths.State == "" {
		return nil
	}
	return m.fs.WriteFile(m.paths.State, []byte(m.state))
}

// namesLog reports whether a path names an append-only log file.
func namesLog(p string) bool {
	if p == "" {
		return false
	}
	base := strings.ToLower(path.Base(p))
	for _, marker := range logNameMarkers {
		if strings.Contains(base, marker) {
			return true
		}
	}
	return false
}
