package keystore

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// newTestDir makes a real 0700 directory with no symlinked ancestor.
func newTestDir(t *testing.T, name string) string {
	t.Helper()
	base := t.TempDir()
	real, err := filepath.EvalSymlinks(base)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	dir := filepath.Join(real, name)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	return dir
}

func newTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := newTestDir(t, "state")
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return s, dir
}

func entries(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	out := make([]string, 0, len(ents))
	for _, e := range ents {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

func TestG2Keystore_CreateThenLoad(t *testing.T) {
	s, dir := newTestStore(t)
	pub, err := s.CreateNodeKey()
	if err != nil {
		t.Fatalf("CreateNodeKey: %v", err)
	}
	priv, err := s.LoadNodeKey()
	if err != nil {
		t.Fatalf("LoadNodeKey: %v", err)
	}
	gotPub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("loaded private key does not carry an ed25519 public key")
	}
	if !gotPub.Equal(pub) {
		t.Fatal("loaded key does not match created key")
	}
	info, err := os.Lstat(filepath.Join(dir, "node.key"))
	if err != nil {
		t.Fatalf("Lstat: %v", err)
	}
	if info.Mode().Perm() != 0o400 {
		t.Fatalf("key mode = %v, want 0400", info.Mode().Perm())
	}
	id := NodeID(pub)
	if len(id) != nodeIDBytes*2 {
		t.Fatalf("NodeID length = %d, want %d", len(id), nodeIDBytes*2)
	}
	if NodeID(pub) != id {
		t.Fatal("NodeID is not stable")
	}
	for _, name := range entries(t, dir) {
		if name != "node.key" {
			t.Fatalf("unexpected file left behind: %s", name)
		}
	}
}

func TestG2Keystore_SecondCreateRefused(t *testing.T) {
	s, _ := newTestStore(t)
	first, err := s.CreateNodeKey()
	if err != nil {
		t.Fatalf("CreateNodeKey: %v", err)
	}
	if _, err := s.CreateNodeKey(); !errors.Is(err, ErrExists) {
		t.Fatalf("second CreateNodeKey err = %v, want ErrExists", err)
	}
	priv, err := s.LoadNodeKey()
	if err != nil {
		t.Fatalf("LoadNodeKey: %v", err)
	}
	gotPub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("loaded private key does not carry an ed25519 public key")
	}
	if !gotPub.Equal(first) {
		t.Fatal("existing key was replaced")
	}
}

func TestG2Keystore_KeyMode0600Refused(t *testing.T) {
	s, dir := newTestStore(t)
	if _, err := s.CreateNodeKey(); err != nil {
		t.Fatalf("CreateNodeKey: %v", err)
	}
	path := filepath.Join(dir, "node.key")
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	if _, err := s.LoadNodeKey(); !errors.Is(err, ErrUnsafeKey) {
		t.Fatalf("LoadNodeKey err = %v, want ErrUnsafeKey", err)
	}
}

func TestG2Keystore_KeyWrongLengthRefused(t *testing.T) {
	s, _ := newTestStore(t)
	if err := s.AtomicWrite("node.key", []byte("short"), keyMode); err != nil {
		t.Fatalf("AtomicWrite: %v", err)
	}
	if _, err := s.LoadNodeKey(); !errors.Is(err, ErrUnsafeKey) {
		t.Fatalf("LoadNodeKey err = %v, want ErrUnsafeKey", err)
	}
}

func TestG2Keystore_SymlinkKeyRefused(t *testing.T) {
	s, dir := newTestStore(t)
	other := newTestDir(t, "other")
	otherStore, err := Open(other)
	if err != nil {
		t.Fatalf("Open(other): %v", err)
	}
	if _, err := otherStore.CreateNodeKey(); err != nil {
		t.Fatalf("CreateNodeKey: %v", err)
	}
	target := filepath.Join(other, "node.key")
	if err := os.Symlink(target, filepath.Join(dir, "node.key")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := s.LoadNodeKey(); !errors.Is(err, ErrUnsafeKey) {
		t.Fatalf("LoadNodeKey err = %v, want ErrUnsafeKey", err)
	}
}

func TestG2Keystore_GroupReadableDirRefused(t *testing.T) {
	dir := newTestDir(t, "loose")
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("Open err = %v, want ErrUnsafeDir", err)
	}
	if err := os.Chmod(dir, 0o707); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("Open err = %v, want ErrUnsafeDir", err)
	}
}

func TestG2Keystore_SymlinkDirRefused(t *testing.T) {
	real := newTestDir(t, "real")
	link := filepath.Join(filepath.Dir(real), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := Open(link); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("Open err = %v, want ErrUnsafeDir", err)
	}
}

func TestG2Keystore_SymlinkParentRefused(t *testing.T) {
	base := newTestDir(t, "base")
	realChild := filepath.Join(base, "child")
	if err := os.Mkdir(realChild, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	link := filepath.Join(base, "parentlink")
	if err := os.Symlink(realChild, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := Open(filepath.Join(link, "deeper")); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("Open err = %v, want ErrUnsafeDir", err)
	}
}

func TestG2Keystore_MissingOrFileDirRefused(t *testing.T) {
	base := newTestDir(t, "base")
	if _, err := Open(filepath.Join(base, "nope")); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("Open(missing) err = %v, want ErrUnsafeDir", err)
	}
	file := filepath.Join(base, "plain")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := Open(file); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("Open(file) err = %v, want ErrUnsafeDir", err)
	}
	if _, err := Open(""); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("Open(empty) err = %v, want ErrUnsafeDir", err)
	}
}

func TestG2Keystore_ForeignOwnerRefused(t *testing.T) {
	deny := func(string) (bool, error) { return false, nil }
	dir := newTestDir(t, "state")
	if _, err := openStore(dir, deny); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("openStore err = %v, want ErrUnsafeDir", err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := s.CreateNodeKey(); err != nil {
		t.Fatalf("CreateNodeKey: %v", err)
	}
	s.owner = deny
	if _, err := s.LoadNodeKey(); !errors.Is(err, ErrUnsafeKey) {
		t.Fatalf("LoadNodeKey err = %v, want ErrUnsafeKey", err)
	}
}

func TestG2Keystore_AtomicWriteLeavesNoTempFile(t *testing.T) {
	s, dir := newTestStore(t)
	if err := s.AtomicWrite("marker", []byte("first"), 0o600); err != nil {
		t.Fatalf("AtomicWrite: %v", err)
	}
	got, err := s.ReadFile("marker")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != "first" {
		t.Fatalf("content = %q, want %q", got, "first")
	}
	names := entries(t, dir)
	if len(names) != 1 || names[0] != "marker" {
		t.Fatalf("dir entries = %v, want [marker]", names)
	}
}

func TestG2Keystore_AtomicWriteFailureKeepsOldContent(t *testing.T) {
	s, dir := newTestStore(t)
	if err := s.AtomicWrite("record", []byte("old"), 0o600); err != nil {
		t.Fatalf("AtomicWrite: %v", err)
	}
	s.rename = func(string, string) error { return errors.New("rename failed") }
	err := s.AtomicWrite("record", []byte("new"), 0o600)
	if err == nil {
		t.Fatal("AtomicWrite succeeded with a failing rename hook")
	}
	got, err := s.ReadFile("record")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != "old" {
		t.Fatalf("content = %q, want %q", got, "old")
	}
	names := entries(t, dir)
	if len(names) != 1 || names[0] != "record" {
		t.Fatalf("dir entries = %v, want [record]", names)
	}
}

func TestG2Keystore_BadNamesRefused(t *testing.T) {
	s, _ := newTestStore(t)
	bad := []string{"", ".", "..", "../escape", "a/b", "a\\b", "/tmp/escape", "x..y"}
	for _, name := range bad {
		if err := s.AtomicWrite(name, []byte("x"), 0o600); !errors.Is(err, ErrBadName) {
			t.Fatalf("AtomicWrite(%q) err = %v, want ErrBadName", name, err)
		}
		if _, err := s.ReadFile(name); !errors.Is(err, ErrBadName) {
			t.Fatalf("ReadFile(%q) err = %v, want ErrBadName", name, err)
		}
	}
	if len(entries(t, s.Dir())) != 0 {
		t.Fatalf("bad names created files: %v", entries(t, s.Dir()))
	}
}

func TestG2Keystore_ReadFileMissingRefused(t *testing.T) {
	s, _ := newTestStore(t)
	if _, err := s.ReadFile("absent"); err == nil {
		t.Fatal("ReadFile(absent) succeeded")
	}
}

func TestG2Keystore_NodeIDDiffersPerKey(t *testing.T) {
	s, _ := newTestStore(t)
	pub, err := s.CreateNodeKey()
	if err != nil {
		t.Fatalf("CreateNodeKey: %v", err)
	}
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	otherPub, ok := otherPriv.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("generated private key does not carry an ed25519 public key")
	}
	if NodeID(pub) == NodeID(otherPub) {
		t.Fatal("two keys produced the same node id")
	}
}

func TestG2Keystore_FindSecretHitsNestedHiddenAndWal(t *testing.T) {
	dir := newTestDir(t, "scan")
	seed := []byte("sheet-seed-alpha-0001")
	token := []byte("owner-1-device-token")
	mustWrite(t, filepath.Join(dir, "clean.txt"), []byte("nothing to see here"))
	mustWrite(t, filepath.Join(dir, ".hidden", "deep.bin"), append([]byte("pad"), seed...))
	mustWrite(t, filepath.Join(dir, "x.db-wal"), append([]byte("hdr"), token...))
	hits, err := FindSecret(dir, [][]byte{seed, token})
	if err != nil {
		t.Fatalf("FindSecret: %v", err)
	}
	want := []string{
		filepath.Join(dir, ".hidden", "deep.bin"),
		filepath.Join(dir, "x.db-wal"),
	}
	if len(hits) != len(want) {
		t.Fatalf("hits = %v, want %v", hits, want)
	}
	for i := range want {
		if hits[i] != want[i] {
			t.Fatalf("hits[%d] = %q, want %q", i, hits[i], want[i])
		}
	}
}

func TestG2Keystore_FindSecretCleanTree(t *testing.T) {
	dir := newTestDir(t, "clean")
	mustWrite(t, filepath.Join(dir, "a.txt"), []byte("public marker"))
	mustWrite(t, filepath.Join(dir, ".state", "b.json"), []byte("{}"))
	hits, err := FindSecret(dir, [][]byte{[]byte("sheet-seed-alpha-0001")})
	if err != nil {
		t.Fatalf("FindSecret: %v", err)
	}
	if len(hits) != 0 {
		t.Fatalf("hits = %v, want none", hits)
	}
}

func TestG2Keystore_FindSecretShortNeedleRefused(t *testing.T) {
	dir := newTestDir(t, "short")
	if _, err := FindSecret(dir, [][]byte{[]byte("abc")}); !errors.Is(err, ErrShortNeedle) {
		t.Fatalf("FindSecret err = %v, want ErrShortNeedle", err)
	}
}

func mustWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
}
