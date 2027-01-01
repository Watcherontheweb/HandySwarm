// Package keystore holds the node's Ed25519 identity key inside a private
// state directory (plan 3.1). The sheet seed is never written here: only the
// node key, markers and small state records live in this directory.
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
	"strings"

	"skeinworks/shim/internal/node/fsperm"
)

// Refusals. Every rule in this package has exactly one sentinel so callers
// can map it without string matching.
var (
	// ErrUnsafeDir is returned when the state directory is missing, is not a
	// real directory, is a symlink (itself or an ancestor), has group or other
	// permission bits, or is owned by another user.
	ErrUnsafeDir = errors.New("keystore: unsafe state directory")
	// ErrUnsafeKey is returned when node.key is a symlink, is not a regular
	// file, has a mode other than 0400, is owned by another user or has the
	// wrong length.
	ErrUnsafeKey = errors.New("keystore: unsafe node key file")
	// ErrExists is returned when a node key is already present.
	ErrExists = errors.New("keystore: node key already exists")
	// ErrBadName is returned for file names that would escape the directory.
	ErrBadName = errors.New("keystore: invalid file name")
)

const (
	dirMode     os.FileMode = 0o700
	keyMode     os.FileMode = 0o400
	keyName                 = "node.key"
	nodeIDBytes             = 16
)

// Store is a handle on an already validated state directory.
type Store struct {
	dir string
	// rename is swappable in tests to simulate a failing rename.
	rename func(oldpath, newpath string) error
	// owner reports whether path is owned by the current user. Swappable in
	// tests so the foreign-owner rules can be covered without another uid.
	owner func(path string) (bool, error)
}

// Open validates dir and returns a Store for it.
func Open(dir string) (*Store, error) {
	return openStore(dir, ownerOK)
}

// openStore is Open with an injectable owner check (tests only).
func openStore(dir string, owner func(path string) (bool, error)) (*Store, error) {
	if owner == nil {
		owner = ownerOK
	}
	if dir == "" {
		return nil, ErrUnsafeDir
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, ErrUnsafeDir
	}
	abs = filepath.Clean(abs)
	if err := checkNoSymlinkPath(abs); err != nil {
		return nil, err
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return nil, ErrUnsafeDir
	}
	if !info.IsDir() {
		return nil, ErrUnsafeDir
	}
	if !fsperm.ModeIs(abs, info, dirMode) {
		return nil, ErrUnsafeDir
	}
	ok, err := owner(abs)
	if err != nil || !ok {
		return nil, ErrUnsafeDir
	}
	return &Store{dir: abs, rename: os.Rename, owner: owner}, nil
}

// Dir returns the absolute path of the state directory.
func (s *Store) Dir() string { return s.dir }

// CreateNodeKey generates a fresh Ed25519 key, writes the private key to
// node.key as 0400 and returns the public key. It refuses to overwrite an
// existing key (ErrExists).
func (s *Store) CreateNodeKey() (ed25519.PublicKey, error) {
	path := filepath.Join(s.dir, keyName)
	if _, err := os.Lstat(path); err == nil {
		return nil, ErrExists
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := s.AtomicWrite(keyName, []byte(priv), keyMode); err != nil {
		return nil, err
	}
	return pub, nil
}

// LoadNodeKey reads and validates node.key.
func (s *Store) LoadNodeKey() (ed25519.PrivateKey, error) {
	path := filepath.Join(s.dir, keyName)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, ErrUnsafeKey
	}
	if !info.Mode().IsRegular() {
		return nil, ErrUnsafeKey
	}
	if !fsperm.ModeIs(path, info, keyMode) {
		return nil, ErrUnsafeKey
	}
	ok, err := s.owner(path)
	if err != nil || !ok {
		return nil, ErrUnsafeKey
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, ErrUnsafeKey
	}
	if len(data) != ed25519.PrivateKeySize {
		return nil, ErrUnsafeKey
	}
	return ed25519.PrivateKey(data), nil
}

// NodeID is the hex of the first 16 bytes of SHA-256(pub).
func NodeID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:nodeIDBytes])
}

// AtomicWrite writes data to name inside the directory through a temp file,
// fsyncs it, renames it into place and fsyncs the directory. Names containing
// a slash or ".." are refused with ErrBadName.
func (s *Store) AtomicWrite(name string, data []byte, mode os.FileMode) error {
	if err := validName(name); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, "."+name+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	fail := func() {
		tmp.Close()
		os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		fail()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		fail()
		return err
	}
	if err := tmp.Sync(); err != nil {
		fail()
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := s.rename(tmpName, filepath.Join(s.dir, name)); err != nil {
		os.Remove(tmpName)
		return err
	}
	return s.syncDir()
}

// ReadFile reads name from the directory. Symlinks and escaping names are
// refused.
func (s *Store) ReadFile(name string) ([]byte, error) {
	if err := validName(name); err != nil {
		return nil, err
	}
	path := filepath.Join(s.dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrUnsafeKey
	}
	return os.ReadFile(path)
}

func (s *Store) syncDir() error {
	return fsperm.SyncDir(s.dir)
}

// validName refuses anything that could leave the state directory.
func validName(name string) error {
	if name == "" || name == "." || name == ".." {
		return ErrBadName
	}
	if strings.ContainsRune(name, '/') || strings.ContainsRune(name, '\\') {
		return ErrBadName
	}
	if strings.Contains(name, "..") {
		return ErrBadName
	}
	if filepath.IsAbs(name) {
		return ErrBadName
	}
	if strings.ContainsRune(name, 0) {
		return ErrBadName
	}
	return nil
}

// checkNoSymlinkPath refuses any symlink in the absolute path, from the
// filesystem root down to and including the final component.
func checkNoSymlinkPath(abs string) error {
	vol := filepath.VolumeName(abs)
	rest := filepath.Clean(abs[len(vol):])
	cur := vol + string(os.PathSeparator)
	for _, part := range strings.Split(rest, string(os.PathSeparator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return ErrUnsafeDir
		}
		if info.Mode()&os.ModeSymlink != 0 && !allowedSystemSymlink(cur) {
			return ErrUnsafeDir
		}
	}
	return nil
}

// ownerOK reports whether path is owned by the current user.
func ownerOK(path string) (bool, error) {
	return fsperm.OwnerIsCurrentUser(path)
}
