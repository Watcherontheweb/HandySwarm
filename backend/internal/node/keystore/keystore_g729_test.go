// G7-29 coverage tests for internal/node/keystore: the exported behaviour of
// Open, CreateNodeKey, LoadNodeKey, NodeID, AtomicWrite and ReadFile, plus
// the refusal paths. Synthetic data only; no sleeps, no wall clock, no skips.
package keystore

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// g729Base returns a fresh temporary directory with symlinks resolved, so the
// no-symlink rule sees a clean absolute path on every platform.
func g729Base(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("resolve temp dir: %v", err)
	}
	return resolved
}

// g729Dir returns a fresh state directory with the mode Open requires.
func g729Dir(t *testing.T) string {
	t.Helper()
	dir := g729Base(t)
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod state dir: %v", err)
	}
	return dir
}

func TestG3Keystore_OpenRefusesUnsafeDirs(t *testing.T) {
	if _, err := Open(""); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("empty dir: got %v, want ErrUnsafeDir", err)
	}
	base := g729Base(t)
	missing := filepath.Join(base, "absent")
	if _, err := Open(missing); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("missing dir: got %v, want ErrUnsafeDir", err)
	}
	plain := filepath.Join(base, "plain")
	if err := os.WriteFile(plain, []byte("not a directory"), 0o600); err != nil {
		t.Fatalf("write plain file: %v", err)
	}
	if _, err := Open(plain); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("file as dir: got %v, want ErrUnsafeDir", err)
	}
	loose := g729Dir(t)
	if err := os.Chmod(loose, 0o755); err != nil {
		t.Fatalf("chmod loose dir: %v", err)
	}
	if _, err := Open(loose); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("loose perms: got %v, want ErrUnsafeDir", err)
	}
	real := g729Dir(t)
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := Open(link); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("symlinked dir: got %v, want ErrUnsafeDir", err)
	}
}

func TestG3Keystore_OpenRefusesForeignOwner(t *testing.T) {
	dir := g729Dir(t)
	if _, err := openStore(dir, func(string) (bool, error) { return false, nil }); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("foreign owner: got %v, want ErrUnsafeDir", err)
	}
	if _, err := openStore(dir, func(string) (bool, error) { return false, errors.New("owner unknown") }); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("owner error: got %v, want ErrUnsafeDir", err)
	}
}

func TestG3Keystore_OpenReturnsStore(t *testing.T) {
	dir := g729Dir(t)
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if s.Dir() != dir {
		t.Fatalf("Dir() = %q, want %q", s.Dir(), dir)
	}
}

func TestG3Keystore_CreateNodeKeyWritesPrivateFile(t *testing.T) {
	dir := g729Dir(t)
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	pub, err := s.CreateNodeKey()
	if err != nil {
		t.Fatalf("CreateNodeKey: %v", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("public key length = %d, want %d", len(pub), ed25519.PublicKeySize)
	}
	info, err := os.Lstat(filepath.Join(dir, "node.key"))
	if err != nil {
		t.Fatalf("lstat node.key: %v", err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("node.key is not a regular file")
	}
	if info.Mode().Perm() != 0o400 {
		t.Fatalf("node.key mode = %v, want 0400", info.Mode().Perm())
	}
	priv, err := s.LoadNodeKey()
	if err != nil {
		t.Fatalf("LoadNodeKey: %v", err)
	}
	if !priv.Public().(ed25519.PublicKey).Equal(pub) {
		t.Fatalf("loaded key does not match the returned public key")
	}
	if _, err := s.CreateNodeKey(); !errors.Is(err, ErrExists) {
		t.Fatalf("second create: got %v, want ErrExists", err)
	}
	again, err := s.LoadNodeKey()
	if err != nil {
		t.Fatalf("LoadNodeKey after refused create: %v", err)
	}
	if !again.Equal(priv) {
		t.Fatalf("key changed after a refused create")
	}
}

func TestG3Keystore_CreateNodeKeyRefusesWhenRenameFails(t *testing.T) {
	dir := g729Dir(t)
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	s.rename = func(oldpath, newpath string) error { return errors.New("rename refused") }
	if _, err := s.CreateNodeKey(); err == nil || err.Error() != "rename refused" {
		t.Fatalf("create with failing rename: got %v, want rename refused", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "node.key")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("node.key after failed create: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("leftover temp files after failed create: %d", len(entries))
	}
}

func TestG3Keystore_LoadNodeKeyRefusesUnsafeFiles(t *testing.T) {
	missing := g729Dir(t)
	s, err := Open(missing)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := s.LoadNodeKey(); !errors.Is(err, ErrUnsafeKey) {
		t.Fatalf("missing key: got %v, want ErrUnsafeKey", err)
	}

	wrongMode := g729Dir(t)
	s, err = Open(wrongMode)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	priv, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wrongMode, "node.key"), priv, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	if _, err := s.LoadNodeKey(); !errors.Is(err, ErrUnsafeKey) {
		t.Fatalf("wrong mode: got %v, want ErrUnsafeKey", err)
	}

	wrongLen := g729Dir(t)
	s, err = Open(wrongLen)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wrongLen, "node.key"), []byte("short"), 0o400); err != nil {
		t.Fatalf("write key: %v", err)
	}
	if _, err := s.LoadNodeKey(); !errors.Is(err, ErrUnsafeKey) {
		t.Fatalf("wrong length: got %v, want ErrUnsafeKey", err)
	}

	symlinked := g729Dir(t)
	s, err = Open(symlinked)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	target := filepath.Join(symlinked, "target")
	if err := os.WriteFile(target, priv, 0o400); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.Symlink(target, filepath.Join(symlinked, "node.key")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := s.LoadNodeKey(); !errors.Is(err, ErrUnsafeKey) {
		t.Fatalf("symlinked key: got %v, want ErrUnsafeKey", err)
	}

	asDir := g729Dir(t)
	s, err = Open(asDir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := os.Mkdir(filepath.Join(asDir, "node.key"), 0o700); err != nil {
		t.Fatalf("mkdir node.key: %v", err)
	}
	if _, err := s.LoadNodeKey(); !errors.Is(err, ErrUnsafeKey) {
		t.Fatalf("directory as key: got %v, want ErrUnsafeKey", err)
	}
}

func TestG3Keystore_LoadNodeKeyRefusesForeignOwner(t *testing.T) {
	dir := g729Dir(t)
	priv, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "node.key"), priv, 0o400); err != nil {
		t.Fatalf("write key: %v", err)
	}

	// The directory itself is owned by us, so openStore accepts it; the key
	// file is reported as owned by someone else, which LoadNodeKey refuses.
	s, err := openStore(dir, func(p string) (bool, error) { return p == dir, nil })
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	if _, err := s.LoadNodeKey(); !errors.Is(err, ErrUnsafeKey) {
		t.Fatalf("foreign owner: got %v, want ErrUnsafeKey", err)
	}

	// The owner lookup for the key file fails outright. openStore only asks
	// about the directory, so this store is still accepted; LoadNodeKey must
	// treat the failing lookup as a refusal.
	s, err = openStore(dir, func(p string) (bool, error) {
		if p == dir {
			return true, nil
		}
		return false, errors.New("owner unknown")
	})
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	if _, err := s.LoadNodeKey(); !errors.Is(err, ErrUnsafeKey) {
		t.Fatalf("owner error: got %v, want ErrUnsafeKey", err)
	}
}

func TestG3Keystore_NodeIDIsStableHexOfKeyDigest(t *testing.T) {
	pub := ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))
	id := NodeID(pub)
	if len(id) != 2*nodeIDBytes {
		t.Fatalf("NodeID length = %d, want %d", len(id), 2*nodeIDBytes)
	}
	sum := sha256.Sum256(pub)
	if want := hex.EncodeToString(sum[:nodeIDBytes]); id != want {
		t.Fatalf("NodeID = %q, want %q", id, want)
	}
	if NodeID(pub) != id {
		t.Fatalf("NodeID is not deterministic")
	}
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if NodeID(other.Public().(ed25519.PublicKey)) == id {
		t.Fatalf("distinct keys share a NodeID")
	}
}

func TestG3Keystore_AtomicWriteRefusesBadNames(t *testing.T) {
	dir := g729Dir(t)
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	bad := []string{
		"",
		".",
		"..",
		"a/b",
		`a\b`,
		"a..b",
		"/absolute",
		"with\x00nul",
		filepath.Join(dir, "escape"),
	}
	for _, name := range bad {
		if err := s.AtomicWrite(name, []byte("data"), 0o600); !errors.Is(err, ErrBadName) {
			t.Fatalf("AtomicWrite(%q): got %v, want ErrBadName", name, err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("refused names left files behind: %d", len(entries))
	}
}

func TestG3Keystore_AtomicWriteAndReadFileRoundTrip(t *testing.T) {
	dir := g729Dir(t)
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.AtomicWrite("marker", []byte("synthetic marker"), 0o600); err != nil {
		t.Fatalf("AtomicWrite: %v", err)
	}
	got, err := s.ReadFile("marker")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != "synthetic marker" {
		t.Fatalf("ReadFile = %q, want %q", got, "synthetic marker")
	}
	if err := s.AtomicWrite("marker", []byte("second"), 0o600); err != nil {
		t.Fatalf("AtomicWrite overwrite: %v", err)
	}
	got, err = s.ReadFile("marker")
	if err != nil {
		t.Fatalf("ReadFile after overwrite: %v", err)
	}
	if string(got) != "second" {
		t.Fatalf("ReadFile after overwrite = %q, want %q", got, "second")
	}
}

func TestG3Keystore_ReadFileRefusals(t *testing.T) {
	dir := g729Dir(t)
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := s.ReadFile("../escape"); !errors.Is(err, ErrBadName) {
		t.Fatalf("ReadFile(../escape): got %v, want ErrBadName", err)
	}
	if _, err := s.ReadFile("absent"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("ReadFile(absent): got %v, want fs.ErrNotExist", err)
	}
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("data"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "link")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := s.ReadFile("link"); !errors.Is(err, ErrUnsafeKey) {
		t.Fatalf("ReadFile(symlink): got %v, want ErrUnsafeKey", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	if _, err := s.ReadFile("sub"); !errors.Is(err, ErrUnsafeKey) {
		t.Fatalf("ReadFile(directory): got %v, want ErrUnsafeKey", err)
	}
}
