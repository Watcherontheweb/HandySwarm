// Package update holds the release signature policy for Gate 6.
//
// A release is accepted only when:
//
//   - the canonical payload binds the app id, version, OS, arch and the
//     artifact SHA-256,
//   - the payload matches the platform the node wants (a cross-platform
//     artifact is refused),
//   - the artifact hash matches the payload (a different binary is refused),
//   - the version is strictly above the persisted floor (a downgrade or an
//     equal version is refused),
//   - at least two distinct keys of the three-key set sign the canonical
//     payload with valid Ed25519 signatures.
//
// Replacing any one key needs two of the three current keys signing the
// replacement statement {index, new key}. The same key twice counts once.
// Unknown keys are ignored, never counted. Default deny: anything not
// explicitly accepted is refused.
//
// There is no clock in this package and no timers: nothing is approved by a
// timer, an agent or the server. Only signatures lift restrictions.
package update

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"skeinworks/shim/internal/node/canon"
)

// Errors reported by this package. Compare with errors.Is.
var (
	// ErrCrossPlatform reports an artifact whose OS or arch differs from the
	// platform the node wants.
	ErrCrossPlatform = errors.New("update: artifact is for another platform")
	// ErrHashMismatch reports an artifact whose SHA-256 differs from the
	// payload's.
	ErrHashMismatch = errors.New("update: artifact hash does not match the payload")
	// ErrDowngrade reports a version at or below the persisted floor.
	ErrDowngrade = errors.New("update: version is not above the persisted floor")
	// ErrBadVersion reports a version string that is not semver.
	ErrBadVersion = errors.New("update: version is not valid semver")
	// ErrInsufficientSignatures reports fewer than two distinct valid
	// signatures from the key set.
	ErrInsufficientSignatures = errors.New("update: two distinct valid signatures are required")
	// ErrBadIndex reports a key index outside the three-slot key set.
	ErrBadIndex = errors.New("update: key index is out of range")
	// ErrBadKey reports a key that is not an Ed25519 public key.
	ErrBadKey = errors.New("update: key is not an ed25519 public key")
)

const (
	// releaseDomain is the domain separation prefix for release payloads.
	releaseDomain = "handyswarm-release-v1"
	// rotateDomain is the domain separation prefix for key replacement
	// statements.
	rotateDomain = "handyswarm-release-key-rotate-v1"
	// KeyCount is the size of the release key set.
	KeyCount = 3
)

// KeySet is the set of three release signing keys.
type KeySet struct {
	Keys [KeyCount]ed25519.PublicKey
}

// Payload is the signed release statement. It binds the app id, version,
// OS, arch and the artifact SHA-256.
type Payload struct {
	AppID   string `json:"app_id"`
	Version string `json:"version"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	SHA256  string `json:"sha256"`
}

// Platform is the platform the node wants an update for.
type Platform struct {
	OS   string
	Arch string
}

// Signature is one signature over the canonical preimage, tagged with the
// index of the key in the key set that produced it.
type Signature struct {
	KeyIndex int
	Sig      []byte
}

// rotateStatement is the signed statement for replacing one key.
type rotateStatement struct {
	Index  int    `json:"index"`
	NewKey string `json:"new_key"`
}

// Verify checks a release against the key set, the wanted platform and the
// persisted version floor. It returns nil only when the payload matches the
// platform, the artifact hash matches the payload, the version is strictly
// above the floor, and at least two distinct keys of the key set produced
// valid Ed25519 signatures over the canonical payload. An empty floor means
// no minimum is persisted.
func Verify(ks KeySet, p Payload, sigs []Signature, artifact io.Reader, want Platform, floor string) error {
	if p.OS != want.OS || p.Arch != want.Arch {
		return ErrCrossPlatform
	}
	sum, err := hashArtifact(artifact)
	if err != nil {
		return err
	}
	if !strings.EqualFold(sum, p.SHA256) {
		return ErrHashMismatch
	}
	v, err := parseVersion(p.Version)
	if err != nil {
		return err
	}
	if floor != "" {
		f, err := parseVersion(floor)
		if err != nil {
			return err
		}
		if !v.above(f) {
			return ErrDowngrade
		}
	}
	pre, err := canonicalBytes(p, releaseDomain)
	if err != nil {
		return err
	}
	if distinctValid(ks, pre, sigs) < 2 {
		return ErrInsufficientSignatures
	}
	return nil
}

// ReplaceKey replaces the key at index with newKey. It requires two
// distinct current keys of the key set to have produced valid Ed25519
// signatures over the canonical replacement statement {index, new key}.
// Unknown keys are ignored, never counted; the same key twice counts once.
// On any refusal the input key set is returned unchanged.
func ReplaceKey(ks KeySet, index int, newKey ed25519.PublicKey, sigs []Signature) (KeySet, error) {
	if index < 0 || index >= KeyCount {
		return ks, ErrBadIndex
	}
	if len(newKey) != ed25519.PublicKeySize {
		return ks, ErrBadKey
	}
	stmt := rotateStatement{Index: index, NewKey: hex.EncodeToString(newKey)}
	pre, err := canonicalBytes(stmt, rotateDomain)
	if err != nil {
		return ks, err
	}
	if distinctValid(ks, pre, sigs) < 2 {
		return ks, ErrInsufficientSignatures
	}
	out := ks
	out.Keys[index] = newKey
	return out, nil
}

// canonicalBytes returns the domain prefix, one 0x00 byte, then the
// canonical JSON of v.
func canonicalBytes(v any, domain string) ([]byte, error) {
	raw, err := canon.Marshal(v)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(domain)+1+len(raw))
	out = append(out, domain...)
	out = append(out, 0)
	out = append(out, raw...)
	return out, nil
}

// hashArtifact reads the whole artifact and returns its SHA-256 in lower
// hex.
func hashArtifact(r io.Reader) (string, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// distinctValid counts the distinct key indices of the key set that produced
// a valid Ed25519 signature over pre. Signatures with an unknown index, a
// nil key slot, an invalid signature or a repeated key are ignored and never
// counted twice.
func distinctValid(ks KeySet, pre []byte, sigs []Signature) int {
	seen := make(map[int]bool, KeyCount)
	for _, s := range sigs {
		if s.KeyIndex < 0 || s.KeyIndex >= KeyCount {
			continue
		}
		if seen[s.KeyIndex] {
			continue
		}
		key := ks.Keys[s.KeyIndex]
		if len(key) == 0 {
			continue
		}
		if ed25519.Verify(key, pre, s.Sig) {
			seen[s.KeyIndex] = true
		}
	}
	return len(seen)
}

// version is a parsed semantic version: three numeric components and an
// optional prerelease such as "alpha" in "0.1.0-alpha".
type version struct {
	major int64
	minor int64
	patch int64
	pre   []string
}

func numericPart(part, s string) (int64, error) {
	if part == "" {
		return 0, fmt.Errorf("%w: %q", ErrBadVersion, s)
	}
	for _, c := range part {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("%w: %q", ErrBadVersion, s)
		}
	}
	n, err := strconv.ParseInt(part, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: %q", ErrBadVersion, s)
	}
	return n, nil
}

func identOK(id string) bool {
	if id == "" {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '-') {
			return false
		}
	}
	return true
}

// parseVersion parses "major.minor.patch" with an optional "-prerelease"
// suffix (dot-separated identifiers) and optional "+build" metadata, which
// is ignored for ordering. Anything else is ErrBadVersion.
func parseVersion(s string) (version, error) {
	core := s
	if i := strings.IndexByte(core, '+'); i >= 0 {
		if !identOK(strings.ReplaceAll(core[i+1:], ".", "x")) && core[i+1:] == "" {
			return version{}, fmt.Errorf("%w: %q", ErrBadVersion, s)
		}
		core = core[:i]
	}
	var pre []string
	if i := strings.IndexByte(core, '-'); i >= 0 {
		for _, id := range strings.Split(core[i+1:], ".") {
			if !identOK(id) {
				return version{}, fmt.Errorf("%w: %q", ErrBadVersion, s)
			}
			pre = append(pre, id)
		}
		core = core[:i]
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return version{}, fmt.Errorf("%w: %q", ErrBadVersion, s)
	}
	var v version
	var err error
	if v.major, err = numericPart(parts[0], s); err != nil {
		return version{}, err
	}
	if v.minor, err = numericPart(parts[1], s); err != nil {
		return version{}, err
	}
	if v.patch, err = numericPart(parts[2], s); err != nil {
		return version{}, err
	}
	v.pre = pre
	return v, nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// comparePre compares prerelease identifiers by semver rules.
// A version without a prerelease is newer than the same version with one.
func comparePre(a, b []string) int {
	if len(a) == 0 && len(b) == 0 {
		return 0
	}
	if len(a) == 0 {
		return 1
	}
	if len(b) == 0 {
		return -1
	}
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		x, y := a[i], b[i]
		if x == y {
			continue
		}
		xd, yd := isDigits(x), isDigits(y)
		switch {
		case xd && yd:
			xi, _ := strconv.ParseInt(x, 10, 64)
			yi, _ := strconv.ParseInt(y, 10, 64)
			if xi < yi {
				return -1
			}
			return 1
		case xd:
			return -1
		case yd:
			return 1
		case x < y:
			return -1
		default:
			return 1
		}
	}
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return 0
}

// above reports whether v is strictly greater than o.
func (v version) above(o version) bool {
	if v.major != o.major {
		return v.major > o.major
	}
	if v.minor != o.minor {
		return v.minor > o.minor
	}
	if v.patch != o.patch {
		return v.patch > o.patch
	}
	return comparePre(v.pre, o.pre) > 0
}
