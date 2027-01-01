// Package restore restores a node's authority log (G3-27, plan 4.6, 4.7,
// 4.3). Every path re-verifies the log from genesis through fold.Fold before
// it is used. Export and backup sources are interfaces with no production
// implementation in Gate 3 (ruled; Gate 6). Nothing here reads a clock.
//
// G3-60 note: a solo install that lost its only node and has no reachable
// peer has no history source in Gate 3; it can only start a fresh log from
// the sheet's genesis with the typed confirmation, which loses history and
// revocations not in any copy.
package restore

import (
	"errors"
	"fmt"

	"crypto/ed25519"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
)

// TypedConfirmation is the value a fresh log from genesis needs.
const TypedConfirmation = "history and revocations not in any copy are lost"

var (
	// ErrNeedsConfirmation refuses a fresh log without the typed confirmation.
	ErrNeedsConfirmation = errors.New("restore: a fresh log from genesis needs the typed confirmation")
	// ErrNotReverified refuses a copy whose genesis does not re-verify.
	ErrNotReverified = errors.New("restore: the copy does not re-verify from genesis")
	// ErrCheckpointsGated refuses a checkpoint before the restored heads
	// dominate the latest checkpoint peers hold.
	ErrCheckpointsGated = errors.New("restore: no checkpoints until the restored heads dominate the latest one peers hold")
	// ErrNoHistory reports a source that returned no entries.
	ErrNoHistory = errors.New("restore: the source holds no log")
)

// PeerSource pulls the whole authority log from a reachable peer (authsync).
type PeerSource interface {
	PullLog() ([]entry.Entry, error)
}

// ExportSource reads the latest signed export (stub interface, Gate 6).
type ExportSource interface {
	LatestExport() ([]entry.Entry, error)
}

// BackupSource reads an off-host backup decrypted with the sheet (stub
// interface, Gate 6).
type BackupSource interface {
	Backup() ([]entry.Entry, error)
}

// Reverify folds the log from genesis; the caller uses only the result.
func Reverify(es []entry.Entry, v fold.Verifier) (*fold.State, error) {
	if len(es) == 0 {
		return nil, ErrNoHistory
	}
	st, err := fold.Fold(es, v)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotReverified, err)
	}
	if st.Genesis == "" {
		return nil, ErrNotReverified
	}
	return st, nil
}

// FromPeer restores from a peer copy.
func FromPeer(src PeerSource, v fold.Verifier) (*fold.State, error) {
	es, err := src.PullLog()
	if err != nil {
		return nil, err
	}
	return Reverify(es, v)
}

// FromExport restores from the latest signed export.
func FromExport(src ExportSource, v fold.Verifier) (*fold.State, error) {
	es, err := src.LatestExport()
	if err != nil {
		return nil, err
	}
	return Reverify(es, v)
}

// FromBackup restores from an off-host backup.
func FromBackup(src BackupSource, v fold.Verifier) (*fold.State, error) {
	es, err := src.Backup()
	if err != nil {
		return nil, err
	}
	return Reverify(es, v)
}

// FreshLog starts a new log from the sheet's genesis.
func FreshLog(genesis entry.Entry, confirm string, v fold.Verifier) (*fold.State, error) {
	if confirm != TypedConfirmation {
		return nil, ErrNeedsConfirmation
	}
	return Reverify([]entry.Entry{genesis}, v)
}

// Gate holds a restored node's gates (plan 4.7).
type Gate struct {
	st        *fold.State
	own       []string
	peerHeld  []string
	solo      bool
	witnessed bool
	// testRechecked is set only by the test hook in export_test.go.
	testRechecked bool
}

// NewGate: own are the restored heads, peerHeld the heads of the node's own
// latest checkpoint as held by peers (the old key's, ruled flag 1).
func NewGate(st *fold.State, own, peerHeld []string, solo bool) *Gate {
	return &Gate{st: st, own: append([]string(nil), own...), peerHeld: append([]string(nil), peerHeld...), solo: solo}
}

// CheckpointsAllowed: no checkpoint until the restored log holds every head
// of the latest checkpoint peers hold.
func (g *Gate) CheckpointsAllowed() bool {
	for _, h := range g.peerHeld {
		if _, ok := g.st.PosOf(h); !ok {
			return false
		}
	}
	return true
}

// Witness records heads from a sign-in, export or snapshot; they dominate
// when they include every restored head.
func (g *Gate) Witness(heads []string) {
	set := map[string]bool{}
	for _, h := range heads {
		set[h] = true
	}
	for _, h := range g.own {
		if !set[h] {
			return
		}
	}
	g.witnessed = true
}

// HighRiskAllowed: a restored solo node refuses high-risk actions until a
// witness dominates its heads or a signed owner.recheck covers them.
func (g *Gate) HighRiskAllowed() bool { return !g.solo || g.witnessed || g.recheckedBySignedEntry() }

// Observe gives the gate the node's current fold state. A signed
// owner.recheck (G3-27b) covering every restored head lifts the banner and
// the high-risk refusal; nothing unsigned lifts them.
func (g *Gate) Observe(st *fold.State) { g.st = st }

// recheckedBySignedEntry reports whether an applied owner.recheck covers
// every restored head.
func (g *Gate) recheckedBySignedEntry() bool {
	if g.testRechecked {
		return true
	}
	for _, r := range g.st.OwnerRechecks() {
		covered := map[string]bool{}
		for _, h := range r.Heads {
			covered[h] = true
		}
		all := true
		for _, h := range g.own {
			if !covered[h] {
				all = false
			}
		}
		if all {
			return true
		}
	}
	return false
}

// BannerMayHaveLostRevocations: with no witness, the red banner shows until
// the owner re-checks credentials.
func (g *Gate) BannerMayHaveLostRevocations() bool {
	return g.solo && !g.witnessed && !g.recheckedBySignedEntry()
}

// CheckpointNexter is the checkpoint-issuing half of authlog.Writer.
type CheckpointNexter interface {
	Next(nonce string) (authlog.Checkpoint, error)
}

// GatedWriter is the Writer a node uses after a restore: it never calls the
// underlying writer while the gate refuses checkpoints.
type GatedWriter struct {
	W CheckpointNexter
	G *Gate
}

// Next issues a checkpoint only when the gate allows it.
func (g GatedWriter) Next(nonce string) (authlog.Checkpoint, error) {
	if g.G == nil || !g.G.CheckpointsAllowed() {
		return authlog.Checkpoint{}, ErrCheckpointsGated
	}
	return g.W.Next(nonce)
}

// ReenrolOlderBackup re-enrols a node restored from an older backup with a
// new node key (Gate 2's authlog.Reenrol; this slice only calls it).
func ReenrolOlderBackup(dir string, sheetSigner func(entry.Entry) (entry.Signature, error)) (ed25519.PublicKey, entry.Entry, error) {
	return authlog.Reenrol(dir, sheetSigner)
}
