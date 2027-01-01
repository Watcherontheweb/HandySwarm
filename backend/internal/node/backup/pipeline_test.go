package backup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeSnapshotter struct {
	err     error
	path    string
	created []string
	lastDir string
	calls   int
}

func (f *fakeSnapshotter) Snapshot(dir string) (string, error) {
	f.calls++
	f.lastDir = dir
	if f.err != nil {
		return "", f.err
	}
	if f.path != "" {
		if err := os.WriteFile(f.path, []byte("plaintext snapshot"), 0o600); err != nil {
			return "", err
		}
		f.created = append(f.created, f.path)
		return f.path, nil
	}
	p := filepath.Join(dir, "snapshot.sqlite")
	if err := os.WriteFile(p, []byte("plaintext snapshot"), 0o600); err != nil {
		return "", err
	}
	f.created = append(f.created, p)
	return p, nil
}

type fakeChecker struct {
	err   error
	seen  []string
	calls int
}

func (f *fakeChecker) Check(path string) error {
	f.calls++
	f.seen = append(f.seen, path)
	return f.err
}

type fakeEncrypter struct {
	err   error
	out   []byte
	calls int
}

func (f *fakeEncrypter) Encrypt(dst io.Writer, src io.Reader) error {
	f.calls++
	if f.err != nil {
		return f.err
	}
	if f.out != nil {
		_, err := dst.Write(f.out)
		return err
	}
	if _, err := dst.Write([]byte("ciphertext:")); err != nil {
		return err
	}
	_, err := io.Copy(dst, src)
	return err
}

type fakeTarget struct {
	err      error
	writes   int
	name     string
	manifest Manifest
	cipher   []byte
}

func (f *fakeTarget) Write(name string, encrypted io.Reader, m Manifest) error {
	f.writes++
	f.name = name
	f.manifest = m
	if f.err != nil {
		return f.err
	}
	b, err := io.ReadAll(encrypted)
	if err != nil {
		return err
	}
	f.cipher = b
	return nil
}

// testKey returns a fresh Ed25519 signing key built from a random seed. It is
// synthetic test material only; no key is written to a file, a log or an error.
func testKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatalf("read seed: %v", err)
	}
	sk := ed25519.NewKeyFromSeed(seed)
	if len(sk) != ed25519.PrivateKeySize {
		t.Fatalf("signing key length is %d, want %d", len(sk), ed25519.PrivateKeySize)
	}
	return sk
}

func TestG6Backup_Success(t *testing.T) {
	runtime := t.TempDir()
	p, err := NewPipeline(runtime)
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}
	priv := testKey(t)
	pub := priv.Public().(ed25519.PublicKey)
	snap := &fakeSnapshotter{}
	chk := &fakeChecker{}
	enc := &fakeEncrypter{}
	tgt := &fakeTarget{}
	nowMs := int64(1700000000000)

	m, err := p.Run(snap, chk, enc, priv, 3, tgt, nowMs)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if snap.calls != 1 || snap.lastDir != runtime {
		t.Errorf("snapshotter calls=%d lastDir=%q, want 1 call into the runtime dir", snap.calls, snap.lastDir)
	}
	if chk.calls != 1 || len(chk.seen) != 1 || chk.seen[0] != snap.created[0] {
		t.Errorf("checker saw %v, want the snapshot path", chk.seen)
	}
	if tgt.writes != 1 {
		t.Fatalf("target writes=%d, want 1", tgt.writes)
	}
	if !strings.HasPrefix(string(tgt.cipher), "ciphertext:") {
		t.Errorf("target ciphertext does not look encrypted: %q", tgt.cipher)
	}
	if m.V != Version {
		t.Errorf("manifest V=%d, want %d", m.V, Version)
	}
	if m.Node != hex.EncodeToString(pub) {
		t.Errorf("manifest node=%q, want %q", m.Node, hex.EncodeToString(pub))
	}
	if m.CreatedMs != nowMs {
		t.Errorf("manifest CreatedMs=%d, want %d", m.CreatedMs, nowMs)
	}
	if m.SheetGeneration != 3 {
		t.Errorf("manifest SheetGeneration=%d, want 3", m.SheetGeneration)
	}
	if m.Size != int64(len(tgt.cipher)) {
		t.Errorf("manifest Size=%d, want %d", m.Size, len(tgt.cipher))
	}
	sum := sha256.Sum256(tgt.cipher)
	if m.SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("manifest SHA256=%q, want %q", m.SHA256, hex.EncodeToString(sum[:]))
	}
	if err := Verify(m, pub, bytes.NewReader(tgt.cipher)); err != nil {
		t.Errorf("manifest does not verify: %v", err)
	}
	if tgt.name == "" {
		t.Error("target name is empty")
	}
	for _, sp := range snap.created {
		if _, err := os.Stat(sp); !os.IsNotExist(err) {
			t.Errorf("snapshot %q still exists after success", sp)
		}
	}
}

func TestG6Backup_CheckRefuses(t *testing.T) {
	runtime := t.TempDir()
	p, _ := NewPipeline(runtime)
	priv := testKey(t)
	snap := &fakeSnapshotter{}
	chk := &fakeChecker{err: errors.New("integrity_check failed")}
	tgt := &fakeTarget{}

	_, err := p.Run(snap, chk, &fakeEncrypter{}, priv, 1, tgt, 1)
	if !errors.Is(err, ErrCheck) {
		t.Fatalf("Run error = %v, want ErrCheck", err)
	}
	if tgt.writes != 0 {
		t.Errorf("target writes=%d, want 0", tgt.writes)
	}
	for _, sp := range snap.created {
		if _, err := os.Stat(sp); !os.IsNotExist(err) {
			t.Errorf("snapshot %q still exists after refusal", sp)
		}
	}
}

func TestG6Backup_SnapshotFails(t *testing.T) {
	runtime := t.TempDir()
	p, _ := NewPipeline(runtime)
	priv := testKey(t)
	snap := &fakeSnapshotter{err: errors.New("disk full")}
	chk := &fakeChecker{}
	tgt := &fakeTarget{}

	_, err := p.Run(snap, chk, &fakeEncrypter{}, priv, 1, tgt, 1)
	if !errors.Is(err, ErrSnapshot) {
		t.Fatalf("Run error = %v, want ErrSnapshot", err)
	}
	if chk.calls != 0 {
		t.Errorf("checker calls=%d, want 0", chk.calls)
	}
	if tgt.writes != 0 {
		t.Errorf("target writes=%d, want 0", tgt.writes)
	}
}

func TestG6Backup_EncryptFails(t *testing.T) {
	runtime := t.TempDir()
	p, _ := NewPipeline(runtime)
	priv := testKey(t)
	snap := &fakeSnapshotter{}
	chk := &fakeChecker{}
	tgt := &fakeTarget{}

	_, err := p.Run(snap, chk, &fakeEncrypter{err: errors.New("cipher boom")}, priv, 1, tgt, 1)
	if !errors.Is(err, ErrEncrypt) {
		t.Fatalf("Run error = %v, want ErrEncrypt", err)
	}
	if tgt.writes != 0 {
		t.Errorf("target writes=%d, want 0", tgt.writes)
	}
	for _, sp := range snap.created {
		if _, err := os.Stat(sp); !os.IsNotExist(err) {
			t.Errorf("snapshot %q still exists after refusal", sp)
		}
	}
}

func TestG6Backup_TargetFails(t *testing.T) {
	runtime := t.TempDir()
	p, _ := NewPipeline(runtime)
	priv := testKey(t)
	snap := &fakeSnapshotter{}
	tgt := &fakeTarget{err: errors.New("target offline")}

	_, err := p.Run(snap, &fakeChecker{}, &fakeEncrypter{}, priv, 1, tgt, 1)
	if !errors.Is(err, ErrTarget) {
		t.Fatalf("Run error = %v, want ErrTarget", err)
	}
	for _, sp := range snap.created {
		if _, err := os.Stat(sp); !os.IsNotExist(err) {
			t.Errorf("snapshot %q still exists after refusal", sp)
		}
	}
}

func TestG6Backup_OutsideRuntimeDir(t *testing.T) {
	runtime := t.TempDir()
	outside := t.TempDir()
	p, _ := NewPipeline(runtime)
	priv := testKey(t)
	snap := &fakeSnapshotter{path: filepath.Join(outside, "elsewhere.sqlite")}
	chk := &fakeChecker{}
	tgt := &fakeTarget{}

	_, err := p.Run(snap, chk, &fakeEncrypter{}, priv, 1, tgt, 1)
	if !errors.Is(err, ErrOutsideRuntime) {
		t.Fatalf("Run error = %v, want ErrOutsideRuntime", err)
	}
	if chk.calls != 0 {
		t.Errorf("checker calls=%d, want 0", chk.calls)
	}
	if tgt.writes != 0 {
		t.Errorf("target writes=%d, want 0", tgt.writes)
	}
	for _, sp := range snap.created {
		if _, err := os.Stat(sp); !os.IsNotExist(err) {
			t.Errorf("snapshot %q still exists after refusal", sp)
		}
	}
}

func TestG6Backup_BadSignKey(t *testing.T) {
	runtime := t.TempDir()
	p, _ := NewPipeline(runtime)
	snap := &fakeSnapshotter{}

	_, err := p.Run(snap, &fakeChecker{}, &fakeEncrypter{}, ed25519.PrivateKey(make([]byte, 8)), 1, &fakeTarget{}, 1)
	if !errors.Is(err, ErrBadSignKey) {
		t.Fatalf("Run error = %v, want ErrBadSignKey", err)
	}
	if snap.calls != 0 {
		t.Errorf("snapshotter calls=%d, want 0", snap.calls)
	}
}

func TestG6Backup_BadGeneration(t *testing.T) {
	runtime := t.TempDir()
	p, _ := NewPipeline(runtime)
	snap := &fakeSnapshotter{}

	_, err := p.Run(snap, &fakeChecker{}, &fakeEncrypter{}, testKey(t), -1, &fakeTarget{}, 1)
	if !errors.Is(err, ErrBadGeneration) {
		t.Fatalf("Run error = %v, want ErrBadGeneration", err)
	}
	if snap.calls != 0 {
		t.Errorf("snapshotter calls=%d, want 0", snap.calls)
	}
}

func TestG6Backup_NilDependency(t *testing.T) {
	runtime := t.TempDir()
	p, _ := NewPipeline(runtime)
	snap := &fakeSnapshotter{}

	_, err := p.Run(snap, nil, &fakeEncrypter{}, testKey(t), 1, &fakeTarget{}, 1)
	if !errors.Is(err, ErrNilDependency) {
		t.Fatalf("Run error = %v, want ErrNilDependency", err)
	}
	if snap.calls != 0 {
		t.Errorf("snapshotter calls=%d, want 0", snap.calls)
	}
}

func TestG6Backup_EmptyRuntimeDir(t *testing.T) {
	if _, err := NewPipeline(""); !errors.Is(err, ErrRuntimeDir) {
		t.Fatalf("NewPipeline error = %v, want ErrRuntimeDir", err)
	}
}

func TestG6Backup_NoClockRead(t *testing.T) {
	raw, err := os.ReadFile("pipeline.go")
	if err != nil {
		t.Fatalf("read pipeline.go: %v", err)
	}
	if strings.Contains(string(raw), "time.Now") {
		t.Error("pipeline.go reads the wall clock")
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "pipeline.go", raw, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse pipeline.go: %v", err)
	}
	for _, imp := range f.Imports {
		if imp.Path.Value == `"time"` {
			t.Error("pipeline.go imports time")
		}
	}
}
