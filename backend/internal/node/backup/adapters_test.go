package backup

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
)

func g617Recipient(t *testing.T) ([]byte, []byte) {
	t.Helper()
	k, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x44}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes(), k.Bytes()
}

func g617NodeKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x21}, 32))
}

// g617Log makes a state directory with an authority log holding n entries and
// returns the log file path.
func g617Log(t *testing.T, n int) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := authlog.OpenWithClock(dir, func() int64 { return 1 })
	if err != nil {
		t.Fatalf("authority log fixture: %v", err)
	}
	priv := g617NodeKey()
	pub := priv.Public().(ed25519.PublicKey)
	var parents []string
	for i := 0; i < n; i++ {
		e := entry.Entry{V: 1, Kind: "test.thing", Household: "household-1", SignerSeq: uint64(i), Parents: parents, Body: json.RawMessage("{}")}
		if err := entry.SignEd25519(&e, entry.Signer{Kind: entry.SignerNode, ID: "node-a"}, priv); err != nil {
			t.Fatal(err)
		}
		if _, err := l.Append(e); err != nil {
			t.Fatalf("append: %v", err)
		}
		h, _ := entry.Hash(e)
		parents = []string{h}
	}
	_ = pub
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "authority.db")
}

func g617Pipeline(t *testing.T, runtime string) *Pipeline {
	t.Helper()
	p, err := NewPipeline(runtime)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestG617_BackupRoundTripThroughAdapters(t *testing.T) {
	src := g617Log(t, 3)
	runtime := t.TempDir()
	target := t.TempDir()
	rec, id := g617Recipient(t)
	priv := g617NodeKey()
	m, err := g617Pipeline(t, runtime).Run(SQLiteSnapshotter{Source: src}, SQLiteChecker{}, AgeEncrypter{Recipient: rec}, priv, 1, &DirTarget{Dir: target}, 1000)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	names, _ := filepath.Glob(filepath.Join(target, "*.skbw"))
	if len(names) != 1 {
		t.Fatalf("backup files = %v", names)
	}
	enc, err := os.ReadFile(names[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(m, priv.Public().(ed25519.PublicKey), bytes.NewReader(enc)); err != nil {
		t.Fatalf("manifest: %v", err)
	}
	var plain bytes.Buffer
	if err := Decrypt(&plain, bytes.NewReader(enc), id); err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	orig, _ := os.ReadFile(src)
	_ = orig
	restored := filepath.Join(t.TempDir(), "restored.db")
	if err := os.WriteFile(restored, plain.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (SQLiteChecker{}).Check(restored); err != nil {
		t.Fatalf("restored copy: %v", err)
	}
	db, err := sql.Open("sqlite3", sqliteURI(restored, true))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow("SELECT count(*) FROM entries").Scan(&n); err != nil || n != 3 {
		t.Fatalf("restored entries = %d, %v", n, err)
	}
	if _, err := os.Stat(filepath.Join(runtime, SnapshotName)); !os.IsNotExist(err) {
		t.Fatal("plaintext snapshot left behind")
	}
	for _, p := range []string{names[0], names[0] + ".manifest.json"} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode: %v %v", filepath.Base(p), fi, err)
		}
	}
	var stored Manifest
	raw, err := os.ReadFile(names[0] + ".manifest.json")
	if err != nil || json.Unmarshal(raw, &stored) != nil || stored.Sig != m.Sig {
		t.Fatalf("stored manifest differs: %v", err)
	}
}

func TestG617_TamperedLogSnapshotRefused(t *testing.T) {
	src := g617Log(t, 3)
	db, err := sql.Open("sqlite3", sqliteURI(src, false))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("DROP TRIGGER IF EXISTS entries_no_update"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE entries SET hash = 'ff' WHERE seq = 2"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := (SQLiteChecker{}).Check(src); !errors.Is(err, ErrLogVerify) {
		t.Fatalf("err = %v, want ErrLogVerify", err)
	}
	runtime, target := t.TempDir(), t.TempDir()
	rec, _ := g617Recipient(t)
	if _, err := g617Pipeline(t, runtime).Run(SQLiteSnapshotter{Source: src}, SQLiteChecker{}, AgeEncrypter{Recipient: rec}, g617NodeKey(), 1, &DirTarget{Dir: target}, 1000); !errors.Is(err, ErrCheck) {
		t.Fatalf("pipeline err = %v, want ErrCheck", err)
	}
	if left, _ := filepath.Glob(filepath.Join(target, "*")); len(left) != 0 {
		t.Fatalf("target written after a refused check: %v", left)
	}
}

func TestG617_CorruptSnapshotRefused(t *testing.T) {
	p := filepath.Join(t.TempDir(), "junk.sqlite")
	if err := os.WriteFile(p, bytes.Repeat([]byte("not a database "), 400), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (SQLiteChecker{}).Check(p); err == nil {
		t.Fatal("corrupt snapshot accepted")
	}
}

func TestG617_SnapshotMissingSourceRefused(t *testing.T) {
	if _, err := (SQLiteSnapshotter{Source: filepath.Join(t.TempDir(), "missing.db")}).Snapshot(t.TempDir()); !errors.Is(err, ErrSnapshotSource) {
		t.Fatalf("err = %v", err)
	}
	if _, err := (SQLiteSnapshotter{}).Snapshot(t.TempDir()); !errors.Is(err, ErrSnapshotSource) {
		t.Fatalf("err = %v", err)
	}
}

func TestG617_SnapshotMode0600(t *testing.T) {
	src := g617Log(t, 1)
	runtime := t.TempDir()
	p, err := (SQLiteSnapshotter{Source: src}).Snapshot(runtime)
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o", fi.Mode().Perm())
	}
}

func TestG617_TargetNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	d := &DirTarget{Dir: dir}
	m := Manifest{V: 1}
	if err := d.Write("backup-a.skbw", bytes.NewReader([]byte("first")), m); err != nil {
		t.Fatal(err)
	}
	if err := d.Write("backup-a.skbw", bytes.NewReader([]byte("second")), m); !errors.Is(err, ErrTargetExists) {
		t.Fatalf("err = %v, want ErrTargetExists", err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "backup-a.skbw"))
	if string(got) != "first" {
		t.Fatalf("existing backup replaced: %q", got)
	}
}

func TestG617_TargetRefusesPathInName(t *testing.T) {
	d := &DirTarget{Dir: t.TempDir()}
	for _, n := range []string{"", "../escape.skbw", "sub/x.skbw"} {
		if err := d.Write(n, bytes.NewReader([]byte("x")), Manifest{}); !errors.Is(err, ErrTargetWrite) {
			t.Fatalf("%q: err = %v", n, err)
		}
	}
}

func TestG617_S3TargetRefused(t *testing.T) {
	tg, err := ParseTarget("s3://bucket-1/prefix")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewDirTarget(tg); !errors.Is(err, ErrTargetKind) {
		t.Fatalf("err = %v", err)
	}
	tg, err = ParseTarget("dir:" + t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewDirTarget(tg); err != nil {
		t.Fatalf("dir target refused: %v", err)
	}
}

func TestG617_EncrypterNeedsRecipient(t *testing.T) {
	if err := (AgeEncrypter{}).Encrypt(&bytes.Buffer{}, bytes.NewReader([]byte("x"))); !errors.Is(err, ErrBadRecipientKey) {
		t.Fatalf("err = %v", err)
	}
}
