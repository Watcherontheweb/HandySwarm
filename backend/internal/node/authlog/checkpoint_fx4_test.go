package authlog

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"testing"

	"skeinworks/shim/internal/node/canon"
)

// writerFor returns a writer for key priv over l with a fixed rising clock.
func writerFor(l *Log, priv ed25519.PrivateKey, now *int64) *Writer {
	return &Writer{
		Log:        l,
		Household:  "household-1",
		NodeKey:    priv,
		Clock:      func() int64 { *now += 10; return *now },
		TimeSynced: func() bool { return true },
	}
}

func TestG2CheckpointFX4_PerKeyChains(t *testing.T) {
	l := openLog(t, stateDir(t))
	pubA, privA := nodeKey(1)
	pubB, privB := nodeKey(2)
	var now int64 = 1000
	wa := writerFor(l, privA, &now)
	for i := 1; i <= 3; i++ {
		if c, err := wa.Next("a"); err != nil || c.Seq != uint64(i) {
			t.Fatalf("A %d: %+v %v", i, c, err)
		}
	}
	wb := writerFor(l, privB, &now)
	b1, err := wb.Next("b")
	if err != nil {
		t.Fatal(err)
	}
	if b1.Seq != 1 || b1.PrevHash != "" {
		t.Fatalf("a new key must start a new chain at 1: %+v", b1)
	}
	if err := Verify(nil, b1, pubB); err != nil {
		t.Fatal(err)
	}
	a4, err := wa.Next("a")
	if err != nil || a4.Seq != 4 {
		t.Fatalf("A continues its own chain: %+v %v", a4, err)
	}
	last, err := wb.Resume()
	if err != nil || last == nil || last.Seq != 1 {
		t.Fatalf("B resume: %+v %v", last, err)
	}
	lastA, err := wa.Resume()
	if err != nil || lastA == nil || lastA.Seq != 4 {
		t.Fatalf("A resume: %+v %v", lastA, err)
	}
	if err := Verify(nil, b1, pubA); err == nil {
		t.Fatal("B's checkpoint verified under A's key")
	}
	var keyA, keyB int
	l.db.QueryRow("SELECT COUNT(*) FROM checkpoints WHERE node_key = ?", hex.EncodeToString(pubA)).Scan(&keyA)
	l.db.QueryRow("SELECT COUNT(*) FROM checkpoints WHERE node_key = ?", hex.EncodeToString(pubB)).Scan(&keyB)
	if keyA != 4 || keyB != 1 {
		t.Fatalf("rows per key: A %d B %d", keyA, keyB)
	}
}

func TestG2CheckpointFX4_UniquePerKeyAndSeq(t *testing.T) {
	l := openLog(t, stateDir(t))
	_, priv := nodeKey(1)
	var now int64 = 1000
	c, err := writerFor(l, priv, &now).Next("a")
	if err != nil {
		t.Fatal(err)
	}
	// A different checkpoint with the same key and seq must not be storable.
	c2 := c
	c2.Nonce = "other"
	hb, _ := c2.hashBytes()
	c2.Sig = ed25519.Sign(priv, hb)
	if err := l.saveCheckpointFor(hex.EncodeToString(priv.Public().(ed25519.PublicKey)), c2); err == nil {
		t.Fatal("two checkpoints with one key and one seq were stored")
	}
}

func TestG2CheckpointFX4_RetiredKeyRefused(t *testing.T) {
	l := openLog(t, stateDir(t))
	pub, priv := nodeKey(1)
	var now int64 = 1000
	w := writerFor(l, priv, &now)
	if _, err := w.Next("a"); err != nil {
		t.Fatal(err)
	}
	published := 0
	w.Publish = func(Checkpoint) { published++ }
	w.Retired = func(k ed25519.PublicKey) bool { return k.Equal(pub) }
	if _, err := w.Next("b"); !errors.Is(err, ErrKeyRetired) {
		t.Fatalf("want ErrKeyRetired, got %v", err)
	}
	all, _ := l.Checkpoints()
	if len(all) != 1 || published != 0 {
		t.Fatalf("a retired key wrote or published: %d rows, %d published", len(all), published)
	}
	w.Retired = func(ed25519.PublicKey) bool { return false }
	if c, err := w.Next("c"); err != nil || c.Seq != 2 {
		t.Fatalf("an unretired key: %+v %v", c, err)
	}
}

func TestG2CheckpointFX4_ForeignLastCheckpointRefused(t *testing.T) {
	l := openLog(t, stateDir(t))
	_, privA := nodeKey(1)
	_, privB := nodeKey(2)
	var now int64 = 1000
	c, err := writerFor(l, privA, &now).Next("a")
	if err != nil {
		t.Fatal(err)
	}
	// A row filed under B's key but signed by A: B must not continue it.
	pubB := privB.Public().(ed25519.PublicKey)
	c.Nonce = "filed-under-b"
	hb, _ := c.hashBytes()
	c.Sig = ed25519.Sign(privA, hb)
	if err := l.saveCheckpointFor(hex.EncodeToString(pubB), c); err != nil {
		t.Fatal(err)
	}
	if _, err := writerFor(l, privB, &now).Next("b"); !errors.Is(err, ErrBadCheckpointSig) {
		t.Fatalf("want ErrBadCheckpointSig, got %v", err)
	}
}

const oldCheckpointSchema = `
CREATE TABLE checkpoints (
	seq   INTEGER PRIMARY KEY,
	hash  TEXT NOT NULL UNIQUE,
	bytes BLOB NOT NULL
);
CREATE TRIGGER checkpoints_no_update BEFORE UPDATE ON checkpoints
BEGIN SELECT RAISE(ABORT, 'checkpoints are append-only'); END;
CREATE TRIGGER checkpoints_no_delete BEFORE DELETE ON checkpoints
BEGIN SELECT RAISE(ABORT, 'checkpoints are append-only'); END;
`

func TestG2CheckpointFX4_MigratesOldTable(t *testing.T) {
	dir := stateDir(t)
	pub, priv := nodeKey(1)
	l, err := OpenWithClock(dir, fakeClock())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.db.Exec(oldCheckpointSchema); err != nil {
		t.Fatal(err)
	}
	// Three checkpoints in the G2-18 format.
	var prev *Checkpoint
	for i := uint64(1); i <= 3; i++ {
		c := Checkpoint{Household: "household-1", Seq: i, Heads: []string{}, NodeTimeMs: int64(1000 * i), Nonce: "old", Citations: map[string]string{}}
		if prev != nil {
			c.PrevHash, _ = prev.Hash()
		}
		hb, _ := c.hashBytes()
		c.Sig = ed25519.Sign(priv, hb)
		h, _ := c.Hash()
		raw, _ := canon.Marshal(c)
		if _, err := l.db.Exec("INSERT INTO checkpoints(seq, hash, bytes) VALUES (?, ?, ?)", int64(i), h, raw); err != nil {
			t.Fatal(err)
		}
		cc := c
		prev = &cc
	}
	l.Close()

	l2 := openLog(t, dir)
	var now int64 = 10_000
	w := writerFor(l2, priv, &now)
	last, err := w.Resume()
	if err != nil || last == nil || last.Seq != 3 {
		t.Fatalf("resume after migration: %+v %v", last, err)
	}
	c4, err := w.Next("new")
	if err != nil || c4.Seq != 4 {
		t.Fatalf("the migrated chain does not continue: %+v %v", c4, err)
	}
	if err := Verify(last, c4, pub); err != nil {
		t.Fatal(err)
	}
	// Old rows are kept under the legacy (empty) key; a writer whose key
	// signed them treats them as its own chain.
	var legacy, mine int
	if err := l2.db.QueryRow("SELECT COUNT(*) FROM checkpoints WHERE node_key = ''").Scan(&legacy); err != nil {
		t.Fatalf("no node_key column after migration: %v", err)
	}
	l2.db.QueryRow("SELECT COUNT(*) FROM checkpoints WHERE node_key = ?", hex.EncodeToString(pub)).Scan(&mine)
	if legacy != 3 || mine != 1 {
		t.Fatalf("rows after migration: legacy %d, under the key %d", legacy, mine)
	}
	all, err := l2.Checkpoints()
	if err != nil || len(all) != 4 {
		t.Fatalf("checkpoints after migration: %d %v", len(all), err)
	}
	if _, err := l2.db.Exec("DELETE FROM checkpoints"); err == nil {
		t.Fatal("the migrated table lost its delete trigger")
	}
	if _, err := l2.db.Exec("UPDATE checkpoints SET seq = 9"); err == nil {
		t.Fatal("the migrated table lost its update trigger")
	}
}

func TestG2CheckpointFX4_MigrationKeepsUnverifiableRowsUnderUnknownKey(t *testing.T) {
	dir := stateDir(t)
	_, privA := nodeKey(1)
	_, privB := nodeKey(2)
	l, err := OpenWithClock(dir, fakeClock())
	if err != nil {
		t.Fatal(err)
	}
	l.db.Exec(oldCheckpointSchema)
	c := Checkpoint{Household: "household-1", Seq: 1, Heads: []string{}, NodeTimeMs: 1000, Nonce: "old", Citations: map[string]string{}}
	hb, _ := c.hashBytes()
	c.Sig = ed25519.Sign(privA, hb)
	h, _ := c.Hash()
	raw, _ := canon.Marshal(c)
	l.db.Exec("INSERT INTO checkpoints(seq, hash, bytes) VALUES (1, ?, ?)", h, raw)
	l.Close()
	l2 := openLog(t, dir)
	var now int64 = 10_000
	// B never signed the old row: its chain starts fresh at 1.
	c1, err := writerFor(l2, privB, &now).Next("b")
	if err != nil || c1.Seq != 1 || c1.PrevHash != "" {
		t.Fatalf("B after migration: %+v %v", c1, err)
	}
	// A still sees its own legacy row and continues at 2.
	c2, err := writerFor(l2, privA, &now).Next("a")
	if err != nil || c2.Seq != 2 {
		t.Fatalf("A after migration: %+v %v", c2, err)
	}
}
