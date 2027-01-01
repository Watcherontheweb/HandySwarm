// Coverage tests for internal/node/restore (G7-48). Every test drives
// production code in this package and asserts the documented result or the
// documented refusal. Synthetic data only; no clock, no sleeps, no skips.
// Test names carry the Coverage area so they cannot collide with the names
// already used by the package's other test files.
package restore

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
)

// errG748Refuse is the sentinel the refusing verifier below returns.
var errG748Refuse = errors.New("g748: the verifier refuses this entry")

// g748Verifier is a fold.Verifier that refuses everything, so the restore
// paths can be driven down their refusal branches without depending on any
// fold rule.
type g748Verifier struct{}

func (g748Verifier) Authorize(_ *fold.State, _ entry.Entry) error { return errG748Refuse }

// g748Peer is a PeerSource that answers with a fixed result.
type g748Peer struct {
	es  []entry.Entry
	err error
}

func (p g748Peer) PullLog() ([]entry.Entry, error) { return p.es, p.err }

// g748Export is an ExportSource that answers with a fixed result.
type g748Export struct {
	es  []entry.Entry
	err error
}

func (e g748Export) LatestExport() ([]entry.Entry, error) { return e.es, e.err }

// g748Backup is a BackupSource that answers with a fixed result.
type g748Backup struct {
	es  []entry.Entry
	err error
}

func (b g748Backup) Backup() ([]entry.Entry, error) { return b.es, b.err }

// g748Nexter records every checkpoint request the gated writer lets through.
type g748Nexter struct {
	calls int
	seen  []string
	cp    authlog.Checkpoint
	err   error
}

func (n *g748Nexter) Next(nonce string) (authlog.Checkpoint, error) {
	n.calls++
	n.seen = append(n.seen, nonce)
	return n.cp, n.err
}

func TestG3RestoreCoverage_ReverifyEmptySource(t *testing.T) {
	v := g748Verifier{}
	for _, es := range [][]entry.Entry{nil, {}} {
		st, err := Reverify(es, v)
		if !errors.Is(err, ErrNoHistory) {
			t.Fatalf("Reverify(%d entries): want ErrNoHistory, got %v", len(es), err)
		}
		if st != nil {
			t.Fatalf("Reverify(%d entries): a refused restore must return no state", len(es))
		}
	}
}

// TestG3RestoreCoverage_ReverifyCopyWithoutGenesis covers the second refusal
// branch of Reverify: a copy that folds without an error but carries no
// genesis is still refused, and the refusal text is exactly the documented
// one (there is no fold reason to append in this branch).
func TestG3RestoreCoverage_ReverifyCopyWithoutGenesis(t *testing.T) {
	es := []entry.Entry{{}}

	folded, foldErr := fold.Fold(es, g748Verifier{})
	if foldErr != nil {
		t.Fatalf("Reverify: the fold refused the copy outright, so this test no longer covers the no-genesis branch: %v", foldErr)
	}
	if folded != nil && folded.Genesis != "" {
		t.Fatal("Reverify: the fold must not report a genesis for a copy with no genesis entry")
	}

	st, err := Reverify(es, g748Verifier{})
	if !errors.Is(err, ErrNotReverified) {
		t.Fatalf("Reverify: want ErrNotReverified, got %v", err)
	}
	if st != nil {
		t.Fatal("Reverify: a copy that does not re-verify from genesis must return no state")
	}
	if err.Error() != ErrNotReverified.Error() {
		t.Fatalf("Reverify: a copy with no genesis must be refused with the documented text alone, got %q", err.Error())
	}
	if strings.Contains(err.Error(), errG748Refuse.Error()) {
		t.Fatalf("Reverify: the fold accepted this copy, so the refusal text must not carry a fold reason, got %q", err.Error())
	}
}

func TestG3RestoreCoverage_FreshLogNeedsTypedConfirmation(t *testing.T) {
	genesis := entry.Entry{}
	for _, confirm := range []string{"", " ", TypedConfirmation + " ", strings.ToUpper(TypedConfirmation), "history is lost"} {
		st, err := FreshLog(genesis, confirm, g748Verifier{})
		if !errors.Is(err, ErrNeedsConfirmation) {
			t.Fatalf("FreshLog(%q): want ErrNeedsConfirmation, got %v", confirm, err)
		}
		if st != nil {
			t.Fatalf("FreshLog(%q): a refused fresh log must return no state", confirm)
		}
	}
}

func TestG3RestoreCoverage_FreshLogWithConfirmationStillReverifies(t *testing.T) {
	st, err := FreshLog(entry.Entry{}, TypedConfirmation, g748Verifier{})
	if !errors.Is(err, ErrNotReverified) {
		t.Fatalf("FreshLog: the typed confirmation must not bypass re-verification, got %v", err)
	}
	if st != nil {
		t.Fatal("FreshLog: a genesis that does not re-verify must return no state")
	}
}

func TestG3RestoreCoverage_FromPeerSourceError(t *testing.T) {
	sentinel := errors.New("g748: the peer is unreachable")
	st, err := FromPeer(g748Peer{err: sentinel}, g748Verifier{})
	if !errors.Is(err, sentinel) {
		t.Fatalf("FromPeer: want the source error unchanged, got %v", err)
	}
	if st != nil {
		t.Fatal("FromPeer: a failed pull must return no state")
	}
}

func TestG3RestoreCoverage_FromPeerEmptyHistory(t *testing.T) {
	st, err := FromPeer(g748Peer{}, g748Verifier{})
	if !errors.Is(err, ErrNoHistory) {
		t.Fatalf("FromPeer: want ErrNoHistory, got %v", err)
	}
	if st != nil {
		t.Fatal("FromPeer: an empty pull must return no state")
	}
}

func TestG3RestoreCoverage_FromPeerRefusedCopy(t *testing.T) {
	st, err := FromPeer(g748Peer{es: []entry.Entry{{}}}, g748Verifier{})
	if !errors.Is(err, ErrNotReverified) {
		t.Fatalf("FromPeer: want ErrNotReverified, got %v", err)
	}
	if st != nil {
		t.Fatal("FromPeer: a refused copy must return no state")
	}
}

func TestG3RestoreCoverage_FromExportSourceError(t *testing.T) {
	sentinel := errors.New("g748: the export cannot be read")
	st, err := FromExport(g748Export{err: sentinel}, g748Verifier{})
	if !errors.Is(err, sentinel) {
		t.Fatalf("FromExport: want the source error unchanged, got %v", err)
	}
	if st != nil {
		t.Fatal("FromExport: a failed read must return no state")
	}
}

func TestG3RestoreCoverage_FromExportEmptyHistory(t *testing.T) {
	st, err := FromExport(g748Export{}, g748Verifier{})
	if !errors.Is(err, ErrNoHistory) {
		t.Fatalf("FromExport: want ErrNoHistory, got %v", err)
	}
	if st != nil {
		t.Fatal("FromExport: an empty export must return no state")
	}
}

func TestG3RestoreCoverage_FromBackupSourceError(t *testing.T) {
	sentinel := errors.New("g748: the backup cannot be decrypted")
	st, err := FromBackup(g748Backup{err: sentinel}, g748Verifier{})
	if !errors.Is(err, sentinel) {
		t.Fatalf("FromBackup: want the source error unchanged, got %v", err)
	}
	if st != nil {
		t.Fatal("FromBackup: a failed read must return no state")
	}
}

func TestG3RestoreCoverage_FromBackupEmptyHistory(t *testing.T) {
	st, err := FromBackup(g748Backup{}, g748Verifier{})
	if !errors.Is(err, ErrNoHistory) {
		t.Fatalf("FromBackup: want ErrNoHistory, got %v", err)
	}
	if st != nil {
		t.Fatal("FromBackup: an empty backup must return no state")
	}
}

func TestG3RestoreCoverage_GateCheckpointsAllowed(t *testing.T) {
	st := fold.NewState()

	empty := NewGate(st, []string{"head-a"}, nil, true)
	if !empty.CheckpointsAllowed() {
		t.Fatal("a gate with no peer-held heads must allow checkpoints")
	}

	blocked := NewGate(st, []string{"head-a"}, []string{"head-a", "head-missing"}, true)
	if blocked.CheckpointsAllowed() {
		t.Fatal("a gate whose peers hold a head the restored log lacks must refuse checkpoints")
	}

	other := NewGate(st, nil, []string{"head-b"}, false)
	if other.CheckpointsAllowed() {
		t.Fatal("a multi-user gate with an unheld peer head must refuse checkpoints")
	}
}

func TestG3RestoreCoverage_GateWitnessDominatesHeads(t *testing.T) {
	st := fold.NewState()
	g := NewGate(st, []string{"head-a", "head-b"}, nil, true)

	if g.HighRiskAllowed() {
		t.Fatal("a restored solo node with no witness must refuse high-risk actions")
	}
	if !g.BannerMayHaveLostRevocations() {
		t.Fatal("a restored solo node with no witness must show the banner")
	}

	g.Witness([]string{"head-a"})
	if g.HighRiskAllowed() {
		t.Fatal("a partial witness must not lift the high-risk refusal")
	}
	if !g.BannerMayHaveLostRevocations() {
		t.Fatal("a partial witness must not lift the banner")
	}

	g.Witness([]string{"head-b", "head-a", "head-extra"})
	if !g.HighRiskAllowed() {
		t.Fatal("a witness covering every restored head must lift the high-risk refusal")
	}
	if g.BannerMayHaveLostRevocations() {
		t.Fatal("a witness covering every restored head must lift the banner")
	}
}

func TestG3RestoreCoverage_GateWitnessWithNoRestoredHeads(t *testing.T) {
	g := NewGate(fold.NewState(), nil, nil, true)
	g.Witness(nil)
	if !g.HighRiskAllowed() {
		t.Fatal("a node with no restored heads has nothing to witness; high-risk must be allowed")
	}
	if g.BannerMayHaveLostRevocations() {
		t.Fatal("a node with no restored heads must not show the lost-revocations banner")
	}
}

func TestG3RestoreCoverage_GateSoloWithoutHeadsStillRefuses(t *testing.T) {
	g := NewGate(fold.NewState(), nil, nil, true)
	if !g.HighRiskAllowed() == false {
		t.Fatal("unreachable")
	}
	if g.HighRiskAllowed() {
		t.Fatal("a restored solo node with no witness refuses high-risk actions even with no restored heads")
	}
	if !g.BannerMayHaveLostRevocations() {
		t.Fatal("a restored solo node with no witness shows the banner even with no restored heads")
	}
	g.Witness(nil)
	if !g.HighRiskAllowed() {
		t.Fatal("an empty witness dominates an empty head set and lifts the refusal")
	}
	if g.BannerMayHaveLostRevocations() {
		t.Fatal("an empty witness over an empty head set lifts the banner")
	}
}

func TestG3RestoreCoverage_GateMultiUserNeverRefuses(t *testing.T) {
	g := NewGate(fold.NewState(), []string{"head-a"}, nil, false)
	if !g.HighRiskAllowed() {
		t.Fatal("a restored multi-user node must not be refused high-risk actions for lack of a witness")
	}
	if g.BannerMayHaveLostRevocations() {
		t.Fatal("the lost-revocations banner is a solo-node warning only")
	}
}

func TestG3RestoreCoverage_GateKeepsItsOwnCopyOfTheHeads(t *testing.T) {
	own := []string{"head-a", "head-b"}
	g := NewGate(fold.NewState(), own, nil, true)
	own[0] = "head-c"

	g.Witness([]string{"head-c", "head-b"})
	if g.HighRiskAllowed() {
		t.Fatal("the gate must judge the witness against the heads it was built with")
	}
	g.Witness([]string{"head-a", "head-b"})
	if !g.HighRiskAllowed() {
		t.Fatal("a witness over the original heads must lift the refusal")
	}
}

func TestG3RestoreCoverage_GateObserveAloneLiftsNothing(t *testing.T) {
	g := NewGate(fold.NewState(), []string{"head-a"}, nil, true)
	g.Observe(fold.NewState())
	if g.HighRiskAllowed() {
		t.Fatal("observing a state with no signed owner.recheck must not lift the high-risk refusal")
	}
	if !g.BannerMayHaveLostRevocations() {
		t.Fatal("observing a state with no signed owner.recheck must not lift the banner")
	}
}

func TestG3RestoreCoverage_GatedWriterRefusesWithoutAGate(t *testing.T) {
	n := &g748Nexter{}
	cp, err := GatedWriter{W: n}.Next("nonce-a")
	if !errors.Is(err, ErrCheckpointsGated) {
		t.Fatalf("a gated writer with no gate: want ErrCheckpointsGated, got %v", err)
	}
	if n.calls != 0 {
		t.Fatalf("a gated writer with no gate must not reach the writer, got %d calls", n.calls)
	}
	if !reflect.DeepEqual(cp, authlog.Checkpoint{}) {
		t.Fatal("a refused checkpoint must return the zero checkpoint")
	}
}

func TestG3RestoreCoverage_GatedWriterRefusesWhileGated(t *testing.T) {
	n := &g748Nexter{}
	g := NewGate(fold.NewState(), []string{"head-a"}, []string{"head-missing"}, true)
	cp, err := GatedWriter{W: n, G: g}.Next("nonce-a")
	if !errors.Is(err, ErrCheckpointsGated) {
		t.Fatalf("while the gate refuses: want ErrCheckpointsGated, got %v", err)
	}
	if n.calls != 0 {
		t.Fatalf("while the gate refuses the writer must not be reached, got %d calls", n.calls)
	}
	if !reflect.DeepEqual(cp, authlog.Checkpoint{}) {
		t.Fatal("a refused checkpoint must return the zero checkpoint")
	}
}

func TestG3RestoreCoverage_GatedWriterIssuesWhenAllowed(t *testing.T) {
	want := authlog.Checkpoint{}
	n := &g748Nexter{cp: want}
	g := NewGate(fold.NewState(), []string{"head-a"}, nil, false)
	cp, err := GatedWriter{W: n, G: g}.Next("nonce-a")
	if err != nil {
		t.Fatalf("an allowed checkpoint: want no error, got %v", err)
	}
	if !reflect.DeepEqual(cp, want) {
		t.Fatal("an allowed checkpoint must be the one the underlying writer issued")
	}
	if n.calls != 1 || len(n.seen) != 1 || n.seen[0] != "nonce-a" {
		t.Fatalf("the underlying writer must be called once with the nonce, got %d calls %v", n.calls, n.seen)
	}
}

func TestG3RestoreCoverage_GatedWriterPropagatesWriterError(t *testing.T) {
	sentinel := errors.New("g748: the log writer failed")
	n := &g748Nexter{err: sentinel}
	g := NewGate(fold.NewState(), nil, nil, true)
	cp, err := GatedWriter{W: n, G: g}.Next("nonce-a")
	if !errors.Is(err, sentinel) {
		t.Fatalf("want the writer error unchanged, got %v", err)
	}
	if !reflect.DeepEqual(cp, authlog.Checkpoint{}) {
		t.Fatal("a failed checkpoint must return the zero checkpoint")
	}
	if n.calls != 1 {
		t.Fatalf("want exactly one call to the writer, got %d", n.calls)
	}
}

func TestG3RestoreCoverage_ReenrolOlderBackupReportsFailure(t *testing.T) {
	dir := t.TempDir()
	signer := func(entry.Entry) (entry.Signature, error) {
		return entry.Signature{}, errG748Refuse
	}
	pub, _, err := ReenrolOlderBackup(dir, signer)
	if err == nil {
		t.Fatal("ReenrolOlderBackup on a directory with no node key must fail")
	}
	if pub != nil {
		t.Fatal("a failed re-enrolment must return no node key")
	}
}
