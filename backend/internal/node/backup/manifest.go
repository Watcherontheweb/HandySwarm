// Package backup holds the manifest that travels with an encrypted backup
// file. The manifest names the node that made the backup, fixes the SHA-256
// and size of the encrypted file, and carries an Ed25519 signature by the
// node key over the canonical JSON of every other field.
//
// The package is pure: it reads the backup through the io.Reader it is given
// and never touches a clock. CreatedMs is recorded for the operator and is
// never used to accept or refuse anything.
package backup

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"skeinworks/shim/internal/node/canon"
)

// Version is the only manifest version this package accepts.
const Version = 1

// Refusal reasons. Compare with errors.Is.
var (
	// ErrVersion reports a manifest whose version is not Version.
	ErrVersion = errors.New("backup: unsupported manifest version")
	// ErrEmptyNode reports a manifest with no node field.
	ErrEmptyNode = errors.New("backup: manifest has no node")
	// ErrBadKey reports a verifying key that is not an Ed25519 public key.
	ErrBadKey = errors.New("backup: node key is not an Ed25519 public key")
	// ErrNodeMismatch reports a manifest whose node field is not the hex of the verifying key.
	ErrNodeMismatch = errors.New("backup: manifest node does not match the verifying key")
	// ErrBadSignature reports a manifest signature that does not verify.
	ErrBadSignature = errors.New("backup: manifest signature is not valid")
	// ErrSizeMismatch reports a backup file whose size is not the manifest size.
	ErrSizeMismatch = errors.New("backup: file size does not match the manifest")
	// ErrHashMismatch reports a backup file whose SHA-256 is not the manifest hash.
	ErrHashMismatch = errors.New("backup: file hash does not match the manifest")
	// ErrBadSignKey reports a signing key that is not an Ed25519 private key.
	ErrBadSignKey = errors.New("backup: signing key is not an Ed25519 private key")
)

// Manifest describes one encrypted backup file.
type Manifest struct {
	// V is the manifest version; only Version is accepted.
	V int `json:"v"`
	// Node is the hex of the Ed25519 node public key that made the backup.
	Node string `json:"node"`
	// SHA256 is the hex of the SHA-256 of the encrypted backup file.
	SHA256 string `json:"sha256"`
	// Size is the size of the encrypted backup file in bytes.
	Size int64 `json:"size"`
	// SheetGeneration is the recovery sheet generation the backup was taken under.
	SheetGeneration int `json:"sheetGeneration"`
	// CreatedMs is the wall-clock reading recorded when the backup was made,
	// in milliseconds. It is recorded for the operator and never used to
	// accept anything.
	CreatedMs int64 `json:"createdMs"`
	// Sig is the base64url Ed25519 signature by the node key over the
	// canonical JSON of every other field.
	Sig string `json:"sig"`
}

// signingView is the manifest without its signature: the fields the node key
// signs over. The JSON tags match Manifest so the canonical bytes are stable.
type signingView struct {
	V               int    `json:"v"`
	Node            string `json:"node"`
	SHA256          string `json:"sha256"`
	Size            int64  `json:"size"`
	SheetGeneration int    `json:"sheetGeneration"`
	CreatedMs       int64  `json:"createdMs"`
}

func signingBytes(m Manifest) ([]byte, error) {
	return canon.Marshal(signingView{
		V:               m.V,
		Node:            m.Node,
		SHA256:          m.SHA256,
		Size:            m.Size,
		SheetGeneration: m.SheetGeneration,
		CreatedMs:       m.CreatedMs,
	})
}

// Sign returns m with V set to Version and Sig filled with an Ed25519
// signature by priv over the canonical JSON of every other field. It refuses
// a signing key that is not Ed25519, a version other than Version and an
// empty node.
func Sign(m Manifest, priv ed25519.PrivateKey) (Manifest, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Manifest{}, ErrBadSignKey
	}
	if m.V != 0 && m.V != Version {
		return Manifest{}, fmt.Errorf("%w: %d", ErrVersion, m.V)
	}
	if m.Node == "" {
		return Manifest{}, ErrEmptyNode
	}
	m.V = Version
	raw, err := signingBytes(m)
	if err != nil {
		return Manifest{}, fmt.Errorf("backup: canonical manifest: %w", err)
	}
	m.Sig = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, raw))
	return m, nil
}

// Verify checks m against nodeKey and the encrypted backup file. It refuses a
// version other than Version, an empty node, a node field that is not the hex
// of nodeKey, a signature that does not verify under nodeKey, and a file
// whose size or SHA-256 does not match the manifest. CreatedMs is never
// consulted.
func Verify(m Manifest, nodeKey ed25519.PublicKey, file io.Reader) error {
	if m.V != Version {
		return fmt.Errorf("%w: %d", ErrVersion, m.V)
	}
	if m.Node == "" {
		return ErrEmptyNode
	}
	if len(nodeKey) != ed25519.PublicKeySize {
		return ErrBadKey
	}
	if hex.EncodeToString(nodeKey) != m.Node {
		return ErrNodeMismatch
	}
	raw, err := signingBytes(m)
	if err != nil {
		return fmt.Errorf("backup: canonical manifest: %w", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(m.Sig)
	if err != nil {
		return fmt.Errorf("%w: signature is not base64url", ErrBadSignature)
	}
	if !ed25519.Verify(nodeKey, raw, sig) {
		return ErrBadSignature
	}
	h := sha256.New()
	n, err := io.Copy(h, file)
	if err != nil {
		return fmt.Errorf("backup: read backup file: %w", err)
	}
	if n != m.Size {
		return fmt.Errorf("%w: file is %d bytes, manifest says %d", ErrSizeMismatch, n, m.Size)
	}
	if hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		return ErrHashMismatch
	}
	return nil
}
