package authlog

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/keystore"
)

// reenrolledEntry builds a node.reenrol with Reenrol on a state directory
// whose old key signed checkpoints 1..oldSeq, and returns it with the new
// node's id and an Admitter for the new key over the same log.
func reenrolledEntry(t *testing.T, oldSeq uint64) (*reenrolEnv, entry.Entry, *Admitter) {
	t.Helper()
	env, _ := newReenrolEnv(t)
	env.advanceTo(env.loadKey(), oldSeq)
	env.close()
	newPub, e, err := Reenrol(env.dir, env.sheetSigner)
	if err != nil {
		t.Fatal(err)
	}
	env.open()
	ks, err := keystore.Open(env.dir)
	if err != nil {
		t.Fatal(err)
	}
	newPriv, err := ks.LoadNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	a := &Admitter{Log: env.log, NodeKey: newPriv, Node: hex.EncodeToString(newPub)}
	return env, e, a
}

// A node.reenrol is self-admitted: its author is the sheet and its admission
// names the new node and checkpoint 1.
func TestG2AdmissionReenrol_SelfAdmittedEntryVerifies(t *testing.T) {
	env, e, a := reenrolledEntry(t, 3)
	if err := a.VerifyAdmission(e, env.sheetPub); err != nil {
		t.Fatalf("self-admitted node.reenrol: %v", err)
	}
	// Tampering with the admission after signing is still caught.
	bad := e
	adm := *e.Admission
	adm.Nonce = "tampered"
	bad.Admission = &adm
	if err := a.VerifyAdmission(bad, env.sheetPub); !errors.Is(err, entry.ErrBadSignature) {
		t.Fatalf("tampered admission: %v", err)
	}
	// Only the sheet's key authors it.
	other, _ := nodeKey(0x44)
	if err := a.VerifyAdmission(e, other); !errors.Is(err, entry.ErrBadSignature) {
		t.Fatalf("wrong author key: %v", err)
	}
	// The admitting node countersigns it, and the countersignature verifies.
	sig, err := a.Countersign(e)
	if err != nil {
		t.Fatalf("countersign: %v", err)
	}
	if err := entry.VerifyEd25519(e, sig, ed25519.PublicKey(a.NodeKey.Public().(ed25519.PublicKey))); err != nil {
		t.Fatal(err)
	}
}

// An old chain longer than K must not block the re-enrolment: the admission
// window is measured on the admitting node's own chain, and a new key has none.
func TestG2AdmissionReenrol_OldChainBeyondWindowDoesNotBlockReenrol(t *testing.T) {
	env, e, a := reenrolledEntry(t, DefaultPolicyK+4)
	if err := a.VerifyAdmission(e, env.sheetPub); err != nil {
		t.Fatalf("re-enrolment on a node whose old chain is past the window: %v", err)
	}
}

// The window still closes on the admitting key's own chain, and another key's
// chain does not move it.
func TestG2AdmissionReenrol_WindowClosesOnOwnChainOnly(t *testing.T) {
	env, e, a := reenrolledEntry(t, DefaultPolicyK+4)
	if err := a.VerifyAdmission(e, env.sheetPub); err != nil {
		t.Fatal(err)
	}
	tk, err := a.IssueTicket()
	if err != nil {
		t.Fatal(err)
	}
	if tk.CheckpointSeq != 0 {
		t.Fatalf("a key with no chain gets ticket 0, got %d", tk.CheckpointSeq)
	}
	w := &Writer{Log: env.log, Household: reenrolHousehold, NodeKey: a.NodeKey,
		Clock: func() int64 { env.now += 1000; return env.now }, TimeSynced: func() bool { return true }}
	for i := uint64(0); i < DefaultPolicyK+2; i++ {
		if _, err := w.Next("n"); err != nil {
			t.Fatal(err)
		}
	}
	// The own chain is at K+2, one past the window of the entry's checkpoint 1.
	if err := a.VerifyAdmission(e, env.sheetPub); !errors.Is(err, ErrWindowClosed) {
		t.Fatalf("own chain past the window: want ErrWindowClosed, got %v", err)
	}
	if _, err := a.Countersign(e); !errors.Is(err, ErrWindowClosed) {
		t.Fatalf("countersign: want ErrWindowClosed, got %v", err)
	}
	tk, err = a.IssueTicket()
	if err != nil || tk.CheckpointSeq != DefaultPolicyK+2 {
		t.Fatalf("ticket follows the own chain: %+v %v", tk, err)
	}
}
