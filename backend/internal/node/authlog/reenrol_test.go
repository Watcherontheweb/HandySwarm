package authlog

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/keystore"
)

const reenrolHousehold = "00112233445566778899aabbccddeeff"

// reenrolEnv is a node state directory with a node key, a genesis entry and
// a checkpoint writer on a fake clock.
type reenrolEnv struct {
	t        *testing.T
	dir      string
	sheetPub ed25519.PublicKey
	sheet    ed25519.PrivateKey
	now      int64
	log      *Log
}

func newReenrolEnv(t *testing.T) (*reenrolEnv, ed25519.PublicKey) {
	t.Helper()
	env := &reenrolEnv{t: t, dir: stateDir(t), now: 1_700_000_000_000}
	env.sheetPub, env.sheet = nodeKey(0x53)
	ks, err := keystore.Open(env.dir)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ks.CreateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	g, err := genesis.Build(genesis.Body{
		Household:       reenrolHousehold,
		Owner:           genesis.Principal{ID: "owner-1"},
		OwnerCredential: genesis.Credential{ID: "cred-owner-1", PubCOSE: bytes.Repeat([]byte{1}, 77), Alg: -7},
		FirstNode:       genesis.NodeRef{Key: hex.EncodeToString(pub), Tier: genesis.TierTrusted},
		Quorum:          []string{hex.EncodeToString(pub)},
		Policy:          genesis.DefaultPolicy(),
		Mode:            genesis.ModeSolo,
		Sheet:           genesis.SheetRef{Generation: 1, SignPub: env.sheetPub, AgeRecipient: bytes.Repeat([]byte{7}, 32)},
	})
	if err != nil {
		t.Fatal(err)
	}
	env.open()
	if _, err := env.log.Append(g); err != nil {
		t.Fatal(err)
	}
	return env, pub
}

func (env *reenrolEnv) open() {
	env.t.Helper()
	l, err := OpenWithClock(env.dir, fakeClock())
	if err != nil {
		env.t.Fatal(err)
	}
	env.log = l
	env.t.Cleanup(func() { l.Close() })
}

func (env *reenrolEnv) close() {
	env.t.Helper()
	if err := env.log.Close(); err != nil {
		env.t.Fatal(err)
	}
}

// writer is a checkpoint writer for the key in node.key (or priv), refusing
// retired keys found in the directory.
func (env *reenrolEnv) writer(priv ed25519.PrivateKey) *Writer {
	env.t.Helper()
	retired, err := RetiredKeys(env.dir)
	if err != nil {
		env.t.Fatal(err)
	}
	return &Writer{
		Log:        env.log,
		Household:  reenrolHousehold,
		NodeKey:    priv,
		Clock:      func() int64 { env.now += 1000; return env.now },
		TimeSynced: func() bool { return true },
		Retired:    retired,
	}
}

func (env *reenrolEnv) loadKey() ed25519.PrivateKey {
	env.t.Helper()
	ks, err := keystore.Open(env.dir)
	if err != nil {
		env.t.Fatal(err)
	}
	k, err := ks.LoadNodeKey()
	if err != nil {
		env.t.Fatal(err)
	}
	return k
}

func (env *reenrolEnv) advanceTo(priv ed25519.PrivateKey, seq uint64) {
	env.t.Helper()
	w := env.writer(priv)
	for {
		last, err := w.Resume()
		if err != nil {
			env.t.Fatal(err)
		}
		if last != nil && last.Seq >= seq {
			return
		}
		if _, err := w.Next("n"); err != nil {
			env.t.Fatal(err)
		}
	}
}

// sheetSigner signs with the synthetic sheet key.
func (env *reenrolEnv) sheetSigner(e entry.Entry) (entry.Signature, error) {
	c := e
	c.Signatures = nil
	if err := entry.SignEd25519(&c, e.Signer, env.sheet); err != nil {
		return entry.Signature{}, err
	}
	return c.Signatures[0], nil
}

func (env *reenrolEnv) dbFiles() []string {
	return []string{"authority.db", "authority.db-wal", "authority.db-shm"}
}

// snapshot copies the closed database files; restore puts them back.
func (env *reenrolEnv) snapshot() map[string][]byte {
	env.t.Helper()
	out := map[string][]byte{}
	for _, n := range env.dbFiles() {
		if b, err := os.ReadFile(filepath.Join(env.dir, n)); err == nil {
			out[n] = b
		}
	}
	if len(out["authority.db"]) == 0 {
		env.t.Fatal("no database to copy")
	}
	return out
}

func (env *reenrolEnv) restore(snap map[string][]byte) {
	env.t.Helper()
	for _, n := range env.dbFiles() {
		p := filepath.Join(env.dir, n)
		os.Remove(p)
		if b, ok := snap[n]; ok {
			if err := os.WriteFile(p, b, 0o600); err != nil {
				env.t.Fatal(err)
			}
		}
	}
}

func TestG2Reenrol_BackupRestoreGetsNewKeyAndChain(t *testing.T) {
	env, oldPub := newReenrolEnv(t)
	oldPriv := env.loadKey()
	env.advanceTo(oldPriv, 3)
	env.close()
	snap := env.snapshot()
	env.open()
	env.advanceTo(oldPriv, 6)
	env.close()
	env.restore(snap)

	newPub, e, err := Reenrol(env.dir, env.sheetSigner)
	if err != nil {
		t.Fatal(err)
	}
	if newPub.Equal(oldPub) {
		t.Fatal("re-enrolment kept the old key")
	}
	if got := env.loadKey().Public().(ed25519.PublicKey); !got.Equal(newPub) {
		t.Fatal("node.key is not the new key")
	}
	// The old key is kept, renamed after the last checkpoint it signed in the
	// restored database, still 0400.
	retiredPath := filepath.Join(env.dir, "node.key.retired-3")
	info, err := os.Lstat(retiredPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o400 {
		t.Fatalf("retired key file: %v %v", info, err)
	}
	if raw, _ := os.ReadFile(retiredPath); !bytes.Equal(raw, oldPriv) {
		t.Fatal("the retired file is not the old key")
	}

	// The entry: node.reenrol, signed by the sheet, self-admitted by the new node.
	var b reenrolBody
	if err := json.Unmarshal(e.Body, &b); err != nil {
		t.Fatal(err)
	}
	if e.Kind != "node.reenrol" || e.Household != reenrolHousehold ||
		b.OldNode != hex.EncodeToString(oldPub) || b.NewNode != hex.EncodeToString(newPub) || b.Tier != genesis.TierTrusted {
		t.Fatalf("entry: %s %+v", e.Kind, b)
	}
	if e.Signer != (entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(env.sheetPub)}) || e.SignerSeq != 1 {
		t.Fatalf("signer: %+v seq %d", e.Signer, e.SignerSeq)
	}
	if e.Admission == nil || e.Admission.Node != hex.EncodeToString(newPub) || e.Admission.CheckpointSeq != 1 {
		t.Fatalf("self-admission: %+v", e.Admission)
	}
	var sheetOK, nodeOK bool
	for _, s := range e.Signatures {
		switch s.Signer.Kind {
		case entry.SignerSheet:
			sheetOK = entry.VerifyEd25519(e, s, env.sheetPub) == nil
		case entry.SignerNode:
			nodeOK = s.Signer.ID == hex.EncodeToString(newPub) && entry.VerifyEd25519(e, s, newPub) == nil
		}
	}
	if !sheetOK || !nodeOK {
		t.Fatalf("signatures: sheet %v node %v", sheetOK, nodeOK)
	}

	// The new key starts a new chain at 1; the old key is refused.
	env.open()
	if _, err := env.log.Append(e); err != nil {
		t.Fatal(err)
	}
	c1, err := env.writer(env.loadKey()).Next("first")
	if err != nil || c1.Seq != 1 || c1.PrevHash != "" {
		t.Fatalf("new chain: %+v %v", c1, err)
	}
	h, _ := entry.Hash(e)
	if len(c1.Heads) != 1 || c1.Heads[0] != h {
		t.Fatalf("the first new checkpoint admits the entry: %v", c1.Heads)
	}
	if _, err := env.writer(oldPriv).Next("old"); !errors.Is(err, ErrKeyRetired) {
		t.Fatalf("old key: want ErrKeyRetired, got %v", err)
	}
}

func TestG2Reenrol_UnsignedBySheetRefused(t *testing.T) {
	env, _ := newReenrolEnv(t)
	oldPriv := env.loadKey()
	env.advanceTo(oldPriv, 2)
	env.close()
	notSheet := func(e entry.Entry) (entry.Signature, error) {
		_, other := nodeKey(0x77)
		c := e
		if err := entry.SignEd25519(&c, entry.Signer{Kind: entry.SignerNode, ID: "someone"}, other); err != nil {
			return entry.Signature{}, err
		}
		return c.Signatures[0], nil
	}
	if _, _, err := Reenrol(env.dir, notSheet); !errors.Is(err, ErrNeedsSheet) {
		t.Fatalf("want ErrNeedsSheet, got %v", err)
	}
	if _, _, err := Reenrol(env.dir, nil); !errors.Is(err, ErrNeedsSheet) {
		t.Fatalf("nil signer: want ErrNeedsSheet, got %v", err)
	}
	failing := func(entry.Entry) (entry.Signature, error) { return entry.Signature{}, errors.New("sheet not present") }
	if _, _, err := Reenrol(env.dir, failing); err == nil {
		t.Fatal("a failed sheet signature was accepted")
	}
}

func TestG2Reenrol_SecondReenrolRetiresTheFirstNewKey(t *testing.T) {
	env, oldPub := newReenrolEnv(t)
	oldPriv := env.loadKey()
	env.advanceTo(oldPriv, 3)
	env.close()
	pub1, e1, err := Reenrol(env.dir, env.sheetSigner)
	if err != nil {
		t.Fatal(err)
	}
	env.open()
	if _, err := env.log.Append(e1); err != nil {
		t.Fatal(err)
	}
	key1 := env.loadKey()
	env.advanceTo(key1, 2)
	env.close()

	pub2, e2, err := Reenrol(env.dir, env.sheetSigner)
	if err != nil {
		t.Fatal(err)
	}
	var b reenrolBody
	json.Unmarshal(e2.Body, &b)
	if b.OldNode != hex.EncodeToString(pub1) || b.NewNode != hex.EncodeToString(pub2) || b.Tier != genesis.TierTrusted {
		t.Fatalf("second entry: %+v", b)
	}
	h1, _ := entry.Hash(e1)
	if e2.SignerSeq != 2 || e2.PrevSignerHash != h1 {
		t.Fatalf("sheet signer chain: seq %d prev %s", e2.SignerSeq, e2.PrevSignerHash)
	}
	for _, name := range []string{"node.key.retired-3", "node.key.retired-2"} {
		info, err := os.Lstat(filepath.Join(env.dir, name))
		if err != nil || info.Mode().Perm() != 0o400 {
			t.Fatalf("%s: %v %v", name, info, err)
		}
	}
	retired, err := RetiredKeys(env.dir)
	if err != nil {
		t.Fatal(err)
	}
	if !retired(oldPub) || !retired(pub1) || retired(pub2) {
		t.Fatal("retired set: want the old and the first new key, not the current one")
	}
	env.open()
	if _, err := env.writer(key1).Next("x"); !errors.Is(err, ErrKeyRetired) {
		t.Fatalf("first new key: want ErrKeyRetired, got %v", err)
	}
}

func TestG2Reenrol_ExistingRetiredNameRefusedBeforeAnyChange(t *testing.T) {
	env, oldPub := newReenrolEnv(t)
	env.close()
	// No checkpoints: the name would be node.key.retired-0; occupy it.
	if err := os.WriteFile(filepath.Join(env.dir, "node.key.retired-0"), []byte("x"), 0o400); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Reenrol(env.dir, env.sheetSigner); err == nil {
		t.Fatal("re-enrolment overwrote a retired key file")
	}
	if got := env.loadKey().Public().(ed25519.PublicKey); !got.Equal(oldPub) {
		t.Fatal("node.key changed although re-enrolment was refused")
	}
}
