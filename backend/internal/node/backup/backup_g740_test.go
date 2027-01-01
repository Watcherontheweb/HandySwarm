package backup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func g740Manifest(t *testing.T, file []byte) (Manifest, ed25519.PublicKey) {
	t.Helper()
	priv := g617NodeKey()
	pub := priv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(file)
	m, err := Sign(Manifest{Node: hex.EncodeToString(pub), SHA256: hex.EncodeToString(sum[:]), Size: int64(len(file)), SheetGeneration: 1, CreatedMs: 1000}, priv)
	if err != nil {
		t.Fatal(err)
	}
	return m, pub
}

func TestG740_SQLiteURIEscapesSpecialCharacters(t *testing.T) {
	got := sqliteURI("/tmp/a%b?c#d.db", true)
	if got != "file:/tmp/a%25b%3fc%23d.db?mode=ro" {
		t.Fatalf("read-only uri: %q", got)
	}
	if got := sqliteURI("/tmp/plain.db", false); got != "file:/tmp/plain.db" {
		t.Fatalf("writable uri: %q", got)
	}
}

func TestG740_SnapshotOfALogInAPathWithSpecialCharacters(t *testing.T) {
	src := g617Log(t, 2)
	odd := filepath.Join(filepath.Dir(src), "log %25 #1.db")
	if err := os.Rename(src, odd); err != nil {
		t.Fatal(err)
	}
	out, err := (SQLiteSnapshotter{Source: odd}).Snapshot(t.TempDir())
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if err := (SQLiteChecker{}).Check(out); err != nil {
		t.Fatalf("check: %v", err)
	}
}

func TestG740_SnapshotIntoAMissingDirectoryFails(t *testing.T) {
	src := g617Log(t, 1)
	if _, err := (SQLiteSnapshotter{Source: src}).Snapshot(filepath.Join(t.TempDir(), "missing")); !errors.Is(err, ErrSnapshotSource) {
		t.Fatalf("want ErrSnapshotSource, got %v", err)
	}
}

func TestG740_SnapshotOfSomethingThatIsNotADatabaseFails(t *testing.T) {
	p := filepath.Join(t.TempDir(), "junk.db")
	if err := os.WriteFile(p, bytes.Repeat([]byte("not sqlite "), 50), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if _, err := (SQLiteSnapshotter{Source: p}).Snapshot(dir); !errors.Is(err, ErrSnapshotSource) {
		t.Fatalf("want ErrSnapshotSource, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, SnapshotName)); !os.IsNotExist(err) {
		t.Fatal("a failed snapshot left its file behind")
	}
}

func TestG740_AgeEncrypterRefusesABadRecipient(t *testing.T) {
	var dst bytes.Buffer
	if err := (AgeEncrypter{Recipient: []byte{1, 2, 3}}).Encrypt(&dst, strings.NewReader("x")); !errors.Is(err, ErrBadRecipientKey) {
		t.Fatalf("want ErrBadRecipientKey, got %v", err)
	}
	if dst.Len() != 0 {
		t.Fatal("a refused encryption wrote output")
	}
}

func TestG740_AgeEncrypterRoundTrip(t *testing.T) {
	rec, id := g617Recipient(t)
	var dst bytes.Buffer
	if err := (AgeEncrypter{Recipient: rec}).Encrypt(&dst, strings.NewReader("backup payload")); err != nil {
		t.Fatal(err)
	}
	var plain bytes.Buffer
	if err := Decrypt(&plain, bytes.NewReader(dst.Bytes()), id); err != nil {
		t.Fatal(err)
	}
	if plain.String() != "backup payload" {
		t.Fatalf("round trip: %q", plain.String())
	}
}

func TestG740_NewDirTargetKinds(t *testing.T) {
	dir, err := ParseTarget("dir:/srv/backups")
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewDirTarget(dir)
	if err != nil || d.Dir != "/srv/backups" {
		t.Fatalf("dir target: %+v %v", d, err)
	}
	s3, err := ParseTarget("s3://bucket/prefix")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewDirTarget(s3); !errors.Is(err, ErrTargetKind) {
		t.Fatalf("s3 target: want ErrTargetKind, got %v", err)
	}
}

func TestG740_DirTargetWriteGuards(t *testing.T) {
	dir := t.TempDir()
	d := &DirTarget{Dir: dir}
	file := []byte("encrypted")
	m, _ := g740Manifest(t, file)
	for _, name := range []string{"", "sub/backup.age", "../escape.age"} {
		if err := d.Write(name, bytes.NewReader(file), m); !errors.Is(err, ErrTargetWrite) {
			t.Errorf("name %q: want ErrTargetWrite, got %v", name, err)
		}
	}
	if err := (&DirTarget{Dir: filepath.Join(dir, "missing")}).Write("b1.age", bytes.NewReader(file), m); !errors.Is(err, ErrTargetWrite) {
		t.Errorf("missing directory: want ErrTargetWrite, got %v", err)
	}
	if err := d.Write("b1.age", bytes.NewReader(file), m); err != nil {
		t.Fatalf("write: %v", err)
	}
	for _, n := range []string{"b1.age", "b1.age.manifest.json"} {
		st, err := os.Stat(filepath.Join(dir, n))
		if err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %o, want 600", n, st.Mode().Perm())
		}
	}
	if err := d.Write("b1.age", bytes.NewReader(file), m); !errors.Is(err, ErrTargetExists) {
		t.Errorf("second write: want ErrTargetExists, got %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b2.age.manifest.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.Write("b2.age", bytes.NewReader(file), m); !errors.Is(err, ErrTargetExists) {
		t.Errorf("existing manifest: want ErrTargetExists, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "b2.age")); !os.IsNotExist(err) {
		t.Error("a refused manifest write left the backup file behind")
	}
}

func TestG740_SignRefusals(t *testing.T) {
	priv := g617NodeKey()
	pub := priv.Public().(ed25519.PublicKey)
	node := hex.EncodeToString(pub)
	if _, err := Sign(Manifest{Node: node}, priv[:10]); !errors.Is(err, ErrBadSignKey) {
		t.Errorf("short key: want ErrBadSignKey, got %v", err)
	}
	if _, err := Sign(Manifest{V: 2, Node: node}, priv); !errors.Is(err, ErrVersion) {
		t.Errorf("version 2: want ErrVersion, got %v", err)
	}
	if _, err := Sign(Manifest{}, priv); !errors.Is(err, ErrEmptyNode) {
		t.Errorf("no node: want ErrEmptyNode, got %v", err)
	}
	m, err := Sign(Manifest{V: Version, Node: node}, priv)
	if err != nil || m.V != Version || m.Sig == "" {
		t.Fatalf("sign: %+v %v", m, err)
	}
}

func TestG740_VerifyRefusals(t *testing.T) {
	file := []byte("encrypted backup")
	m, pub := g740Manifest(t, file)
	if err := Verify(m, pub, bytes.NewReader(file)); err != nil {
		t.Fatalf("good manifest: %v", err)
	}
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x22}, 32)).Public().(ed25519.PublicKey)
	cases := []struct {
		name string
		m    Manifest
		key  ed25519.PublicKey
		file []byte
		want error
	}{
		{"version", func() Manifest { x := m; x.V = 2; return x }(), pub, file, ErrVersion},
		{"no node", func() Manifest { x := m; x.Node = ""; return x }(), pub, file, ErrEmptyNode},
		{"short key", m, pub[:8], file, ErrBadKey},
		{"other node", m, other, file, ErrNodeMismatch},
		{"bad base64", func() Manifest { x := m; x.Sig = "!!"; return x }(), pub, file, ErrBadSignature},
		{"changed generation", func() Manifest { x := m; x.SheetGeneration = 2; return x }(), pub, file, ErrBadSignature},
		{"short file", m, pub, file[:3], ErrSizeMismatch},
		{"changed file", m, pub, append([]byte("X"), file[1:]...), ErrHashMismatch},
	}
	for _, c := range cases {
		if err := Verify(c.m, c.key, bytes.NewReader(c.file)); !errors.Is(err, c.want) {
			t.Errorf("%s: want %v, got %v", c.name, c.want, err)
		}
	}
}

type g740ErrReader struct{}

func (g740ErrReader) Read([]byte) (int, error) { return 0, errors.New("synthetic read failure") }

func TestG740_VerifyReportsAnUnreadableFile(t *testing.T) {
	m, pub := g740Manifest(t, []byte("x"))
	if err := Verify(m, pub, g740ErrReader{}); err == nil || !strings.Contains(err.Error(), "read backup file") {
		t.Fatalf("want a read error, got %v", err)
	}
}
