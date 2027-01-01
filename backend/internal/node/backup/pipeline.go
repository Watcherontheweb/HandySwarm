package backup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Snapshotter makes a VACUUM INTO copy of the live database into dir and
// returns the path of the copy. dir is the memory-backed runtime directory
// the pipeline was configured with; the pipeline refuses any returned path
// that is not under it.
type Snapshotter interface {
	Snapshot(dir string) (path string, err error)
}

// Checker verifies a plaintext snapshot before it is encrypted:
// integrity_check, foreign_key_check and authority-log verification. Any
// failure refuses the backup.
type Checker interface {
	Check(path string) error
}

// Encrypter encrypts the plaintext snapshot into a stream. This is the local
// interface of the same shape as the G6-02 encrypter; when G6-02 lands, its
// type satisfies this interface and is passed in.
type Encrypter interface {
	Encrypt(dst io.Writer, src io.Reader) error
}

// TargetWriter stores the encrypted backup and its manifest.
type TargetWriter interface {
	Write(name string, encrypted io.Reader, manifest Manifest) error
}

// Refusal reasons of the backup pipeline. Compare with errors.Is.
var (
	// ErrRuntimeDir reports a pipeline built without a runtime directory.
	ErrRuntimeDir = errors.New("backup: runtime directory is not configured")
	// ErrNilDependency reports a nil snapshotter, checker, encrypter or target.
	ErrNilDependency = errors.New("backup: a pipeline dependency is nil")
	// ErrBadGeneration reports a negative sheet generation.
	ErrBadGeneration = errors.New("backup: sheet generation is negative")
	// ErrSnapshot reports a failed snapshot or a failed read of the snapshot.
	ErrSnapshot = errors.New("backup: snapshot failed")
	// ErrOutsideRuntime reports a snapshot path outside the runtime directory.
	ErrOutsideRuntime = errors.New("backup: snapshot path is outside the runtime directory")
	// ErrCheck reports a snapshot that failed its integrity checks.
	ErrCheck = errors.New("backup: snapshot check failed")
	// ErrEncrypt reports a failed encryption of the snapshot.
	ErrEncrypt = errors.New("backup: encryption failed")
	// ErrTarget reports a failed write to the backup target.
	ErrTarget = errors.New("backup: target write failed")
)

// Pipeline takes one encrypted backup: snapshot, check, encrypt, sign the
// manifest, store. The plaintext snapshot is removed on every path, success
// or failure. The pipeline reads no clock; the caller passes nowMs and it is
// recorded in the manifest only, never used to accept or refuse anything.
//
// The node serve wiring (the next slice) constructs a Pipeline with the
// memory-backed runtime directory and calls Run from the backup command.
type Pipeline struct {
	runtimeDir string
}

// NewPipeline returns a Pipeline that snapshots into runtimeDir. It refuses
// an empty runtime directory.
func NewPipeline(runtimeDir string) (*Pipeline, error) {
	if runtimeDir == "" {
		return nil, ErrRuntimeDir
	}
	return &Pipeline{runtimeDir: filepath.Clean(runtimeDir)}, nil
}

// Run makes one backup. It snapshots the database into the configured
// runtime directory, refuses a snapshot path outside that directory, runs the
// integrity checks, encrypts the snapshot, signs a manifest over the
// ciphertext digest and size, and writes the ciphertext and the manifest to
// the target. The plaintext snapshot is removed on every path.
func (p *Pipeline) Run(src Snapshotter, chk Checker, enc Encrypter, priv ed25519.PrivateKey, gen int, target TargetWriter, nowMs int64) (Manifest, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Manifest{}, ErrBadSignKey
	}
	if gen < 0 {
		return Manifest{}, ErrBadGeneration
	}
	if src == nil || chk == nil || enc == nil || target == nil {
		return Manifest{}, ErrNilDependency
	}

	path, err := src.Snapshot(p.runtimeDir)
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrSnapshot, err)
	}
	// The plaintext snapshot is removed on every path, success or failure.
	defer func() { _ = os.Remove(path) }()

	if !within(p.runtimeDir, path) {
		return Manifest{}, ErrOutsideRuntime
	}

	if err := chk.Check(path); err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrCheck, err)
	}

	f, err := os.Open(path)
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrSnapshot, err)
	}
	defer func() { _ = f.Close() }()

	var buf bytes.Buffer
	if err := enc.Encrypt(&buf, f); err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrEncrypt, err)
	}

	sum := sha256.Sum256(buf.Bytes())
	m := Manifest{
		Node:            hex.EncodeToString(priv.Public().(ed25519.PublicKey)),
		SHA256:          hex.EncodeToString(sum[:]),
		Size:            int64(buf.Len()),
		SheetGeneration: gen,
		CreatedMs:       nowMs,
	}
	m, err = Sign(m, priv)
	if err != nil {
		return Manifest{}, err
	}

	name := fmt.Sprintf("backup-%020d-g%d.skbw", nowMs, gen)
	if err := target.Write(name, bytes.NewReader(buf.Bytes()), m); err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrTarget, err)
	}
	return m, nil
}

// within reports whether path is strictly under dir.
func within(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	if err != nil {
		return false
	}
	if rel == "." {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
