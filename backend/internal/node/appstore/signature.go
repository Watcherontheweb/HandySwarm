// Package appstore holds the Gate 9 app store policy. signature.go is the
// signature policy: a developer signs the canonical signed payload with its
// Ed25519 key and the project countersigns the same payload with 2 of its 3
// release keys. Project apps carry project signatures only. Nothing is
// approved by a timer, an agent or the server; default deny.
package appstore

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"

	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/update"
)

// PublisherProject is the publisher id of an app the project itself ships.
// Such an app carries project countersignatures only.
const PublisherProject = "project"

// MinProjectSignatures is the floor on the number of distinct project release
// keys that must countersign a payload. The project release KeySet reused from
// internal/node/update carries the release keys; this policy never accepts
// fewer than two distinct valid project signatures over the payload.
const MinProjectSignatures = 2

// Signature is one detached Ed25519 signature over the canonical signed
// payload. KeyID names the key that made it: for a publisher signature it is
// the publisher id used as a key in the publisher key map; for a project
// countersignature it is the decimal index of the release key inside the
// project KeySet.
type Signature struct {
	KeyID string
	Sig   []byte
}

// SignedPayload is the object that is signed. It is canonicalised with
// internal/node/canon before any signature is made or checked, so a change to
// any field invalidates every signature over it.
type SignedPayload struct {
	AppID         string `json:"appId"`
	Version       string `json:"version"`
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	PackageSHA256 string `json:"packageSha256"`
	Price         string `json:"price"`
	Publisher     string `json:"publisher"`
}

var ErrBadPayload = errors.New("appstore: signed payload is incomplete")

var ErrBadSHA256 = errors.New("appstore: package sha-256 is malformed")

var ErrBadPrice = errors.New("appstore: price is not a known price")

var ErrMissingPublisherSignature = errors.New("appstore: publisher signature is missing")

var ErrBadPublisherSignature = errors.New("appstore: publisher signature does not verify")

var ErrUnknownPublisher = errors.New("appstore: publisher key is unknown")

var ErrRevokedPublisher = errors.New("appstore: publisher is revoked")

var ErrBadKeyLength = errors.New("appstore: signing key is not ed25519")

var ErrUnknownProjectKey = errors.New("appstore: project release key is unknown")

var ErrTooFewProjectSignatures = errors.New("appstore: not enough project countersignatures")

var ErrProjectPublisherSignature = errors.New("appstore: a project app carries project signatures only")

var ErrDowngrade = errors.New("appstore: version is not newer than the installed one")

// SignedPayloadBytes returns the canonical bytes that are signed and checked.
func SignedPayloadBytes(p SignedPayload) ([]byte, error) { return canon.Marshal(p) }

// VerifyApp checks a signed app payload. publisherSig is the developer
// signature; it is not required when the publisher is PublisherProject.
// projectSigs are the project countersignatures over the same canonical
// payload. installed is the version already installed, or empty for a fresh
// install; a version that is not newer than it is refused, because a rollback
// needs a signed rollback order handled in G9-06.
func VerifyApp(payload SignedPayload, publisherSig Signature, projectSigs []Signature, publisherKeys map[string]ed25519.PublicKey, projectKeys update.KeySet, installed string) error {
	return VerifyAppWithRevocations(payload, publisherSig, projectSigs, publisherKeys, projectKeys, installed, nil)
}

// VerifyAppWithRevocations is VerifyApp with the set of revoked publisher ids.
// A revoked publisher is refused even when its signature is valid.
func VerifyAppWithRevocations(payload SignedPayload, publisherSig Signature, projectSigs []Signature, publisherKeys map[string]ed25519.PublicKey, projectKeys update.KeySet, installed string, revoked map[string]bool) error {
	if err := validatePayload(payload); err != nil {
		return err
	}
	raw, err := SignedPayloadBytes(payload)
	if err != nil {
		return err
	}
	if err := verifyPublisher(payload, publisherSig, raw, publisherKeys, revoked); err != nil {
		return err
	}
	if err := verifyProject(projectSigs, raw, projectKeys); err != nil {
		return err
	}
	return checkVersion(payload.Version, installed)
}

func validatePayload(p SignedPayload) error {
	if p.AppID == "" || p.Version == "" || p.OS == "" || p.Arch == "" || p.Publisher == "" {
		return ErrBadPayload
	}
	if len(p.PackageSHA256) != 2*32 {
		return ErrBadSHA256
	}
	if _, err := hex.DecodeString(p.PackageSHA256); err != nil {
		return ErrBadSHA256
	}
	if !knownPrice(p.Price) {
		return ErrBadPrice
	}
	return nil
}

func knownPrice(price string) bool {
	for _, p := range Prices {
		if p == price {
			return true
		}
	}
	return false
}

func verifyPublisher(p SignedPayload, sig Signature, raw []byte, keys map[string]ed25519.PublicKey, revoked map[string]bool) error {
	if p.Publisher == PublisherProject {
		if len(sig.Sig) > 0 {
			return ErrProjectPublisherSignature
		}
		return nil
	}
	if revoked[p.Publisher] {
		return ErrRevokedPublisher
	}
	if len(sig.Sig) == 0 {
		return ErrMissingPublisherSignature
	}
	pub, ok := keys[p.Publisher]
	if !ok {
		return ErrUnknownPublisher
	}
	if len(pub) != ed25519.PublicKeySize {
		return ErrBadKeyLength
	}
	if !ed25519.Verify(pub, raw, sig.Sig) {
		return ErrBadPublisherSignature
	}
	return nil
}

// verifyProject counts distinct valid project countersignatures over raw. A
// duplicate key id or a repeated signature counts once. A key id that is not
// an index into the release KeySet is refused outright rather than skipped,
// because it means the payload was not made by the project. A release KeySet
// that holds fewer than the required number of usable ed25519 keys can never
// produce enough distinct signatures, so it is refused before any signature is
// looked at.
func verifyProject(sigs []Signature, raw []byte, ks update.KeySet) error {
	required := MinProjectSignatures
	usable := 0
	for _, pub := range ks.Keys {
		if len(pub) == ed25519.PublicKeySize {
			usable++
		}
	}
	if usable < required {
		return ErrTooFewProjectSignatures
	}
	if len(sigs) < required {
		return ErrTooFewProjectSignatures
	}
	byKey := make(map[string]bool, len(sigs))
	bySig := make(map[string]bool, len(sigs))
	valid := 0
	for _, s := range sigs {
		if len(s.Sig) == 0 || byKey[s.KeyID] || bySig[string(s.Sig)] {
			continue
		}
		idx, err := strconv.Atoi(s.KeyID)
		if err != nil || idx < 0 || idx >= len(ks.Keys) {
			return ErrUnknownProjectKey
		}
		pub := ks.Keys[idx]
		if len(pub) != ed25519.PublicKeySize {
			return ErrBadKeyLength
		}
		if !ed25519.Verify(pub, raw, s.Sig) {
			continue
		}
		byKey[s.KeyID] = true
		bySig[string(s.Sig)] = true
		valid++
	}
	if valid < required {
		return ErrTooFewProjectSignatures
	}
	return nil
}

func checkVersion(version, installed string) error {
	if installed == "" {
		return nil
	}
	if compareVersions(version, installed) <= 0 {
		return ErrDowngrade
	}
	return nil
}

// compareVersions orders dotted versions numerically part by part, falling
// back to a byte comparison for a part that is not a number.
func compareVersions(a, b string) int {
	as := versionParts(a)
	bs := versionParts(b)
	for i := 0; i < len(as) || i < len(bs); i++ {
		var x, y string
		if i < len(as) {
			x = as[i]
		}
		if i < len(bs) {
			y = bs[i]
		}
		if c := comparePart(x, y); c != 0 {
			return c
		}
	}
	return 0
}

func versionParts(v string) []string {
	return strings.Split(strings.TrimPrefix(v, "v"), ".")
}

func comparePart(x, y string) int {
	xn, xok := parsePart(x)
	yn, yok := parsePart(y)
	if xok && yok {
		switch {
		case xn < yn:
			return -1
		case xn > yn:
			return 1
		default:
			return 0
		}
	}
	return strings.Compare(x, y)
}

func parsePart(s string) (uint64, bool) {
	if s == "" {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}
