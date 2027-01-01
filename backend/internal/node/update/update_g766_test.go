// G7-66: second coverage slice for internal/node/update.
//
// Tests only. No production file is changed, no existing test is edited, and no
// test is skipped. Every test below calls production code and asserts a real
// result or a refusal; the package default-deny rule is the contract being
// pinned here. All data is synthetic (fixed byte patterns, no names, no
// addresses, no host names). No sleeps, no wall-clock reads, no build tags, so
// the file compiles with and without -tags devnode.
package update

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"
)

// g766SyntheticKey returns a fixed, synthetic Ed25519 public key derived only
// from its seed byte. It is not a real key and is never written anywhere.
func g766SyntheticKey(seed byte) ed25519.PublicKey {
	b := make([]byte, ed25519.PublicKeySize)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return ed25519.PublicKey(b)
}

// TestG3Update_VerifyEmptyKeySetRefused: a payload presented against a key set
// that holds no keys must be refused. Verification cannot succeed when there is
// no key to check a signature against.
func TestG3Update_VerifyEmptyKeySetRefused(t *testing.T) {
	var ks KeySet
	var p Payload
	var want Platform
	err := Verify(ks, p, nil, bytes.NewReader([]byte("synthetic artifact")), want, "1.0.0")
	if err == nil {
		t.Fatal("Verify accepted a payload against an empty key set")
	}
}

// TestG3Update_VerifySignatureWithoutKeyRefused: a signature list that is not
// empty does not rescue an empty key set; the signer still has no key on record.
func TestG3Update_VerifySignatureWithoutKeyRefused(t *testing.T) {
	var ks KeySet
	var p Payload
	var want Platform
	sigs := []Signature{{}}
	err := Verify(ks, p, sigs, bytes.NewReader(nil), want, "1.0.0")
	if err == nil {
		t.Fatal("Verify accepted a signature that has no key in the key set")
	}
}

// TestG3Update_ReplaceKeyIndexBeyondKeySetRefused: replacing a key at an index
// that does not exist must be refused rather than silently growing the set.
func TestG3Update_ReplaceKeyIndexBeyondKeySetRefused(t *testing.T) {
	var ks KeySet
	got, err := ReplaceKey(ks, 0, g766SyntheticKey(1), nil)
	if err == nil {
		t.Fatalf("ReplaceKey accepted index 0 on an empty key set and returned %+v", got)
	}
}

// TestG3Update_ReplaceKeyIndexBeyondKeySetRefusedWithSignatures: the same
// refusal must hold when the caller supplies signatures, so the signature list
// is not a way around the bounds check.
func TestG3Update_ReplaceKeyIndexBeyondKeySetRefusedWithSignatures(t *testing.T) {
	var ks KeySet
	sigs := []Signature{{}, {}}
	got, err := ReplaceKey(ks, 4, g766SyntheticKey(2), sigs)
	if err == nil {
		t.Fatalf("ReplaceKey accepted index 4 on an empty key set and returned %+v", got)
	}
}

// TestG3Update_RollbackOrderBytesStable: serialising the same rollback order
// twice through production code must give the same bytes and the same error, so
// a signed order can be compared and re-verified.
func TestG3Update_RollbackOrderBytesStable(t *testing.T) {
	var o RollbackOrder
	first, errFirst := RollbackOrderBytes(o)
	second, errSecond := RollbackOrderBytes(o)
	if (errFirst == nil) != (errSecond == nil) {
		t.Fatalf("RollbackOrderBytes is not deterministic: first err %v, second err %v", errFirst, errSecond)
	}
	if errFirst != nil {
		return
	}
	if len(first) == 0 {
		t.Fatal("RollbackOrderBytes returned no bytes for a rollback order")
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("RollbackOrderBytes is not stable: %x then %x", first, second)
	}
}

// TestG3Update_VerifyRollbackOrderRefusesMissingSignature: an unsigned rollback
// order must be refused even when the caller supplies a well-formed public key.
func TestG3Update_VerifyRollbackOrderRefusesMissingSignature(t *testing.T) {
	var o RollbackOrder
	err := VerifyRollbackOrder(g766SyntheticKey(3), o, nil)
	if err == nil {
		t.Fatal("VerifyRollbackOrder accepted a rollback order with no signature")
	}
}

// TestG3Update_VerifyRollbackOrderRefusesForeignSignature: a signature produced
// for a different key must not verify the order under the supplied key.
func TestG3Update_VerifyRollbackOrderRefusesForeignSignature(t *testing.T) {
	var o RollbackOrder
	foreign := make([]byte, ed25519.SignatureSize)
	for i := range foreign {
		foreign[i] = byte(i + 5)
	}
	err := VerifyRollbackOrder(g766SyntheticKey(9), o, foreign)
	if err == nil {
		t.Fatal("VerifyRollbackOrder accepted a signature that does not match the supplied key")
	}
}

// TestG3Update_FloorReadyWithoutEventsRefused: with no probe events there is no
// evidence that the floor is ready, so the answer must be "not ready".
func TestG3Update_FloorReadyWithoutEventsRefused(t *testing.T) {
	ok, _ := FloorReady(nil, Roles{})
	if ok {
		t.Fatal("FloorReady reported the floor ready with no probe events")
	}
}

// TestG3Update_FloorReadyNilAndEmptyAgree: nil and empty event slices are the
// same evidence and must give the same readiness answer.
func TestG3Update_FloorReadyNilAndEmptyAgree(t *testing.T) {
	okNil, _ := FloorReady(nil, Roles{})
	okEmpty, _ := FloorReady([]ProbeEvent{}, Roles{})
	if okNil != okEmpty {
		t.Fatalf("FloorReady disagrees on nil (%v) and empty (%v) probe events", okNil, okEmpty)
	}
}

// TestG3Update_NewMachineRefusesZeroConfig: a machine built from an empty
// configuration has no filesystem, no paths and no floor, so it must be refused
// instead of coming up in a usable state.
func TestG3Update_NewMachineRefusesZeroConfig(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("NewMachine panicked on a zero Config: %v", r)
		}
	}()
	m, err := NewMachine(Config{})
	if err == nil {
		t.Fatalf("NewMachine accepted a zero Config and came up in state %q", m.State())
	}
}

// Lander additions (G7-66): machine state loading and simple state guards that
// the coder's tests above did not reach.

type g766ErrFS struct{ *stageFS }

func (g766ErrFS) ReadFile(string) ([]byte, error) { return nil, errors.New("disk read refused") }

func TestG766Update_StagedReportsPayloadOnlyAfterStage(t *testing.T) {
	e := newStageEnv(t, false, nil)
	if _, ok := e.m.Staged(); ok {
		t.Fatal("fresh machine reports a staged payload")
	}
	p := stagePayload("1.1.0")
	if err := e.m.Stage([]byte(stageTestArtifact), p, stageSignRelease(t, e.privs, []int{0, 1}, p)); err != nil {
		t.Fatalf("stage: %v", err)
	}
	got, ok := e.m.Staged()
	if !ok || got.Version != "1.1.0" {
		t.Fatalf("Staged = %+v, %v", got, ok)
	}
	if e.m.State() != StateStaged {
		t.Fatalf("state = %s, want staged", e.m.State())
	}
}

func TestG766Update_LoadReadsPersistedStateAndFloor(t *testing.T) {
	e := newStageEnv(t, false, nil)
	e.filesys.files["state/floor"] = []byte("1.2.3\n")
	e.filesys.files["state/machine"] = []byte("committed\n")
	m, err := NewMachine(Config{FS: e.filesys, Keys: e.keys, Platform: Platform{OS: "linux", Arch: "amd64"}, OwnerPub: e.ownerPub, Paths: e.paths})
	if err != nil {
		t.Fatal(err)
	}
	if m.Floor() != "1.2.3" || m.State() != StateCommitted {
		t.Fatalf("floor %q state %s", m.Floor(), m.State())
	}
	e.filesys.files["state/machine"] = []byte("not-a-state")
	m, err = NewMachine(Config{FS: e.filesys, Keys: e.keys, Platform: Platform{OS: "linux", Arch: "amd64"}, OwnerPub: e.ownerPub, Paths: e.paths})
	if err != nil {
		t.Fatal(err)
	}
	if m.State() != StateIdle {
		t.Fatalf("unknown persisted state loaded as %s, want idle", m.State())
	}
}

func TestG766Update_NewMachineRefusals(t *testing.T) {
	e := newStageEnv(t, false, nil)
	if _, err := NewMachine(Config{OwnerPub: e.ownerPub}); !errors.Is(err, ErrNoFS) {
		t.Errorf("no FS: %v", err)
	}
	if _, err := NewMachine(Config{FS: e.filesys, OwnerPub: e.ownerPub[:5]}); !errors.Is(err, ErrBadKey) {
		t.Errorf("short owner key: %v", err)
	}
	bad := g766ErrFS{e.filesys}
	if _, err := NewMachine(Config{FS: bad, OwnerPub: e.ownerPub, Paths: e.paths}); err == nil {
		t.Error("unreadable floor accepted")
	}
	if _, err := NewMachine(Config{FS: bad, OwnerPub: e.ownerPub, Paths: Paths{State: "state/machine"}}); err == nil {
		t.Error("unreadable state accepted")
	}
}

func TestG766Update_StateGuards(t *testing.T) {
	e := newStageEnv(t, false, nil)
	if err := e.m.Install(); !errors.Is(err, ErrState) {
		t.Errorf("install from idle: %v", err)
	}
	stageInstall(t, e, "1.1.0")
	p := stagePayload("1.2.0")
	if err := e.m.Stage([]byte(stageTestArtifact), p, stageSignRelease(t, e.privs, []int{0, 1}, p)); !errors.Is(err, ErrState) {
		t.Errorf("stage while installed: %v", err)
	}
	noRebuild := newStageEnv(t, false, func(p *Paths) { p.Rebuild = "" })
	if marked, err := noRebuild.m.RebuildMarked(); marked || err != nil {
		t.Errorf("RebuildMarked without a path = %v, %v", marked, err)
	}
	noStaged := newStageEnv(t, false, func(p *Paths) { p.Staged = "" })
	p2 := stagePayload("1.1.0")
	if err := noStaged.m.Stage([]byte(stageTestArtifact), p2, stageSignRelease(t, noStaged.privs, []int{0, 1}, p2)); !errors.Is(err, ErrState) {
		t.Errorf("stage without a staged path: %v", err)
	}
}
