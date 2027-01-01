package restore

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"testing"

	"skeinworks/shim/internal/node/genesis"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
)

// G3-27 tests. Synthetic keys and ids only.

var (
	rsOwner = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x41}, ed25519.SeedSize))
	rsSheet = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x53}, ed25519.SeedSize))
	rsNode  = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x4e}, ed25519.SeedSize))
)

// rsVerifier checks every owner and sheet signature with the known keys.
type rsVerifier struct{ keys map[string]ed25519.PublicKey }

func (v rsVerifier) Authorize(_ *fold.State, e entry.Entry) error {
	for _, s := range e.Signatures {
		pub, ok := v.keys[s.Signer.ID]
		if !ok {
			return fmt.Errorf("unknown signer")
		}
		if err := entry.VerifyEd25519(e, s, pub); err != nil {
			return err
		}
	}
	return nil
}

func rsGenesis(t *testing.T) (entry.Entry, rsVerifier) {
	t.Helper()
	body := genesis.Body{
		Household:       "0123456789abcdef0123456789abcdef",
		Owner:           genesis.Principal{ID: "owner-1"},
		OwnerCredential: genesis.Credential{ID: "owner-1", PubCOSE: []byte("restore-owner-credential"), Alg: -8},
		FirstNode:       genesis.NodeRef{Key: fmt.Sprintf("%x", rsNode.Public()), Tier: genesis.TierTrusted},
		Quorum:          []string{fmt.Sprintf("%x", rsNode.Public())},
		Policy:          genesis.DefaultPolicy(),
		Mode:            genesis.ModeSolo,
		Sheet:           genesis.SheetRef{Generation: genesis.SheetGeneration, SignPub: rsSheet.Public().(ed25519.PublicKey), AgeRecipient: []byte("restore-age-recipient")},
	}
	e, err := genesis.Build(body)
	if err != nil {
		t.Fatal(err)
	}
	if err := entry.SignEd25519(&e, genesis.SheetSigner(body), rsSheet); err != nil {
		t.Fatal(err)
	}
	if err := entry.SignEd25519(&e, genesis.OwnerSigner(body), rsOwner); err != nil {
		t.Fatal(err)
	}
	v := rsVerifier{keys: map[string]ed25519.PublicKey{
		genesis.SheetSigner(body).ID: rsSheet.Public().(ed25519.PublicKey),
		genesis.OwnerSigner(body).ID: rsOwner.Public().(ed25519.PublicKey),
	}}
	return e, v
}

type fakePeer struct{ es []entry.Entry }

func (f fakePeer) PullLog() ([]entry.Entry, error) { return f.es, nil }

func TestG3Restore_FromPeerReverified(t *testing.T) {
	g, v := rsGenesis(t)
	st, err := FromPeer(fakePeer{[]entry.Entry{g}}, v)
	if err != nil || st.Genesis == "" {
		t.Fatalf("restore from an intact peer copy: %v", err)
	}
	bad := g
	bad.Signatures = append([]entry.Signature(nil), g.Signatures...)
	sig := append([]byte(nil), bad.Signatures[0].Sig...)
	sig[0] ^= 0xff
	bad.Signatures[0].Sig = sig
	if _, err := FromPeer(fakePeer{[]entry.Entry{bad}}, v); !errors.Is(err, ErrNotReverified) {
		t.Fatalf("tampered peer copy: %v", err)
	}
}

func TestG3Restore_FromExportChain(t *testing.T) {
	g, v := rsGenesis(t)
	if st, err := FromExport(fakeExport{[]entry.Entry{g}}, v); err != nil || st.Genesis == "" {
		t.Fatalf("restore from an export: %v", err)
	}
	if _, err := FromExport(fakeExport{}, v); !errors.Is(err, ErrNoHistory) {
		t.Fatalf("empty export: %v", err)
	}
}

func TestG3Restore_SnapshotOnlyWitnessesHeads(t *testing.T) {
	g := NewGate(fold.NewState(), []string{"h1"}, []string{"h-peer-held"}, true)
	g.Witness([]string{"h1"})
	if !g.HighRiskAllowed() || g.BannerMayHaveLostRevocations() {
		t.Fatal("a snapshot covering the heads did not witness them")
	}
	if g.CheckpointsAllowed() {
		t.Fatal("a snapshot witness allowed checkpoints the log does not dominate")
	}
}

type fakeExport struct{ es []entry.Entry }

func (f fakeExport) LatestExport() ([]entry.Entry, error) { return f.es, nil }

func TestG3Restore_FreshLogNeedsTypedConfirmation(t *testing.T) {
	g, v := rsGenesis(t)
	if _, err := FreshLog(g, "yes", v); !errors.Is(err, ErrNeedsConfirmation) {
		t.Fatalf("fresh log without the typed confirmation: %v", err)
	}
	if st, err := FreshLog(g, TypedConfirmation, v); err != nil || st.Genesis == "" {
		t.Fatalf("fresh log with the typed confirmation: %v", err)
	}
}

func TestG3Restore_NoCheckpointsUntilHeadsDominate(t *testing.T) {
	st := fold.NewState()
	g := NewGate(st, []string{"h-own"}, []string{"h-peer-held"}, false)
	if g.CheckpointsAllowed() {
		t.Fatal("checkpoints allowed before the heads dominate the latest held by peers")
	}
	if !NewGate(st, []string{"h-own"}, nil, false).CheckpointsAllowed() {
		t.Fatal("no latest checkpoint held by peers: nothing to dominate")
	}
}

func TestG3Restore_SoloHighRiskWaitsForWitness(t *testing.T) {
	g := NewGate(fold.NewState(), []string{"h1", "h2"}, nil, true)
	if g.HighRiskAllowed() {
		t.Fatal("solo high risk allowed before a witness")
	}
	g.Witness([]string{"h1"})
	if g.HighRiskAllowed() {
		t.Fatal("a witness that does not cover every head unlocked high risk")
	}
	g.Witness([]string{"h1", "h2", "h3"})
	if !g.HighRiskAllowed() {
		t.Fatal("a dominating witness did not allow high risk")
	}
}

func TestG3Restore_BannerWithoutWitness(t *testing.T) {
	g := NewGate(fold.NewState(), []string{"h1"}, nil, true)
	if !g.BannerMayHaveLostRevocations() {
		t.Fatal("no banner without a witness")
	}
	g.OwnerRechecked()
	if g.BannerMayHaveLostRevocations() {
		t.Fatal("banner stays after the owner re-check")
	}
}

type fakeNext struct{ calls int }

func (f *fakeNext) Next(string) (authlog.Checkpoint, error) {
	f.calls++
	return authlog.Checkpoint{}, nil
}

func TestG3Restore_GatedWriterRefusesUntilDominated(t *testing.T) {
	w := &fakeNext{}
	gw := GatedWriter{W: w, G: NewGate(fold.NewState(), []string{"h1"}, []string{"h-peer-held"}, false)}
	if _, err := gw.Next("n1"); !errors.Is(err, ErrCheckpointsGated) || w.calls != 0 {
		t.Fatalf("gated writer: %v, calls %d", err, w.calls)
	}
	gw.G = NewGate(fold.NewState(), []string{"h1"}, nil, false)
	if _, err := gw.Next("n1"); err != nil || w.calls != 1 {
		t.Fatalf("open writer: %v, calls %d", err, w.calls)
	}
}
