package collector

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"skeinworks/shim/internal/node/community"
)

var (
	ErrBadPublicKey = errors.New("collector: invalid Ed25519 public key")
	ErrBadSignature = errors.New("collector: invalid or unverified Ed25519 signature")
	ErrEmptyPayload = errors.New("collector: empty signed payload")
)

// VerifiedFeed holds an Ed25519-verified DailyFeed together with the exact
// canonical payload bytes and signature that verified.
type VerifiedFeed struct {
	Feed      DailyFeed
	Raw       []byte
	Signature []byte
	SHA256    string
}

// VerifiedStandards holds an Ed25519-verified SuiteManifest together with the
// exact canonical payload bytes and signature that verified.
type VerifiedStandards struct {
	Manifest  SuiteManifest
	Raw       []byte
	Signature []byte
	SHA256    string
}

// UnsignedDigestManifest records SHA-256 digests of unsigned export artifacts
// so an operator can verify integrity before signing offline.
type UnsignedDigestManifest struct {
	PublishedDay    string `json:"published_day"`
	FeedFile        string `json:"feed_file"`
	FeedSHA256      string `json:"feed_sha256"`
	StandardsFile   string `json:"standards_file"`
	StandardsSHA256 string `json:"standards_sha256"`
	DroppedOptions  int    `json:"dropped_options"`
}

// ExportOptions configures an unsigned daily bundle export.
type ExportOptions struct {
	SuiteVersion        string
	CategoryListVersion string
	PublishedDay        string
	IssueKind           string
	CandidateOptions    []community.OptItem
	Standards           *SuiteManifest
}

// UnsignedExportResult describes the files written by ExportUnsigned.
type UnsignedExportResult struct {
	FeedPath        string
	StandardsPath   string
	DigestPath      string
	FeedSHA256      string
	StandardsSHA256 string
	FeedItems       int
	KeptOptions     int
	DroppedOptions  int
}

// CanonicalJSON encodes v deterministically as compact UTF-8 JSON without
// HTML escaping so offline signing produces reproducible digests.
func CanonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// SHA256Hex returns the lowercase hex SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// DecodePublicKey decodes an Ed25519 public key from raw bytes (32 bytes),
// hex (64 chars), or standard/URL base64.
func DecodePublicKey(raw []byte) (ed25519.PublicKey, error) {
	if len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(append([]byte(nil), raw...)), nil
	}
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return nil, ErrBadPublicKey
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), nil
		}
	}
	return nil, ErrBadPublicKey
}

// DecodeSignature decodes an Ed25519 signature from raw bytes (64 bytes),
// hex (128 chars), or standard/URL base64.
func DecodeSignature(raw []byte) ([]byte, error) {
	if len(raw) == ed25519.SignatureSize {
		return append([]byte(nil), raw...), nil
	}
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return nil, ErrBadSignature
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.SignatureSize {
		return b, nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == ed25519.SignatureSize {
			return b, nil
		}
	}
	return nil, ErrBadSignature
}

// VerifyEd25519 verifies sig against payload using pubKey.
func VerifyEd25519(pubKey ed25519.PublicKey, payload, sig []byte) error {
	if len(pubKey) != ed25519.PublicKeySize {
		return ErrBadPublicKey
	}
	if len(payload) == 0 {
		return ErrEmptyPayload
	}
	if len(sig) != ed25519.SignatureSize {
		return ErrBadSignature
	}
	if !ed25519.Verify(pubKey, payload, sig) {
		return ErrBadSignature
	}
	return nil
}

// LoadSignedFeed verifies the Ed25519 signature over payload before decoding
// and validating the DailyFeed. Unsigned, tampered, or widening feeds are refused.
func LoadSignedFeed(pubKey ed25519.PublicKey, payload, sig []byte) (*VerifiedFeed, error) {
	if err := VerifyEd25519(pubKey, payload, sig); err != nil {
		return nil, err
	}
	var feed DailyFeed
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&feed); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadFeed, err)
	}
	if err := ValidateDailyFeed(feed); err != nil {
		return nil, err
	}
	rawCopy := append([]byte(nil), payload...)
	sigCopy := append([]byte(nil), sig...)
	return &VerifiedFeed{
		Feed:      feed,
		Raw:       rawCopy,
		Signature: sigCopy,
		SHA256:    SHA256Hex(rawCopy),
	}, nil
}

// LoadSignedStandards verifies the Ed25519 signature over payload before
// decoding and validating the SuiteManifest.
func LoadSignedStandards(pubKey ed25519.PublicKey, payload, sig []byte) (*VerifiedStandards, error) {
	if err := VerifyEd25519(pubKey, payload, sig); err != nil {
		return nil, err
	}
	var manifest SuiteManifest
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadStandards, err)
	}
	if err := ValidateSuiteManifest(manifest); err != nil {
		return nil, err
	}
	rawCopy := append([]byte(nil), payload...)
	sigCopy := append([]byte(nil), sig...)
	return &VerifiedStandards{
		Manifest:  manifest,
		Raw:       rawCopy,
		Signature: sigCopy,
		SHA256:    SHA256Hex(rawCopy),
	}, nil
}

// writeFileAtomic0600 writes data to path via a temp file + fsync + rename with 0600 mode.
func writeFileAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
