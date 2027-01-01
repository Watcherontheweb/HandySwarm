// Package genesis builds and verifies the genesis entry of a household (plan 3.9): the first entry of the log, which
// names the owner, the owner's passkey, the first node, the policy defaults and the sheet keys. It is pure code: no
// storage, no clock, no goroutine. The passkey check is an injected entry.AssertionVerifier.
package genesis

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/entry"
)

// Fixed values of the genesis entry.
const (
	// Kind is the entry kind of the genesis entry.
	Kind = "genesis"
	// ModeSolo is the only mode Gate 2 knows: one owner who applies changes directly with their own passkey.
	ModeSolo = "solo"
	// TierTrusted is the tier of the first node.
	TierTrusted = "trusted"
	// SheetGeneration is the generation of the first sheet.
	SheetGeneration = 1

	envelopeVersion = 1
	householdBytes  = 16
	nodeKeyBytes    = ed25519.PublicKeySize
	minTimeLimitMs  = 60000
	maxTimeLimitMs  = 1<<53 - 1 // the largest integer the canonical entry form can carry
)

// Errors of Build, Validate and Verify. Compare with errors.Is.
var (
	// ErrNotInGate2 is returned for any mode other than solo: multi-user households are not part of Gate 2.
	ErrNotInGate2 = errors.New("genesis: mode is not available in Gate 2")
	// ErrInvalid is wrapped by every refusal of a body or an envelope that breaks a genesis rule; the message names
	// the rule and never prints a key or a signature.
	ErrInvalid = errors.New("genesis: invalid")
	// ErrMissingSignature means the owner passkey signature or the sheet signature is absent. Either alone is refused.
	ErrMissingSignature = errors.New("genesis: both the owner passkey signature and the sheet signature are required")
)

// Principal is the owner of the household.
type Principal struct {
	ID string `json:"id"`
}

// Credential is the owner's passkey as recorded in the genesis entry. PubCOSE is the COSE public key (base64 in
// JSON) and Alg its COSE algorithm number. The genesis credential is never pending: it is asserted by the very
// signature that makes the entry, so Pending is always false and a genesis that says otherwise is refused.
type Credential struct {
	ID      string `json:"id"`
	PubCOSE []byte `json:"pub_cose"`
	Alg     int    `json:"alg"`
	Pending bool   `json:"pending"`
}

// NodeRef is the first node: its Ed25519 public key (64 lower case hex characters, which is also its node id) and
// its tier.
type NodeRef struct {
	Key  string `json:"key"`
	Tier string `json:"tier"`
}

// Policy holds the household's policy defaults. All of it is stored in the genesis entry; changing any value later
// is a pending change (Gate 3), never a quiet edit.
//
// Owner ruling item 7 (Dec 14): every time value below is a power-removing limit only. A time value of 0 means no
// limit. None of them may ever be used to unlock, approve or grant anything: time can end a code, a session or a
// request, and it can never start, allow or approve one. The two counts are limits on how many, not on how long.
type Policy struct {
	// AdmissionWindowK is how many checkpoints back an admission may name (1..1024).
	AdmissionWindowK int `json:"admission_window_k"`
	// PendingCap is how many pending changes one author may have at a time (1..1000); the oldest is dropped past it.
	PendingCap int `json:"pending_cap"`
	// OnboardingCodeTTLMs is how long an onboarding code lives before it dies (limit only; 0 = no limit).
	OnboardingCodeTTLMs int64 `json:"onboarding_code_ttl_ms"`
	// SessionPersonalMaxMs is the longest a personal-device session lives (limit only; 0 = no limit).
	SessionPersonalMaxMs int64 `json:"session_personal_max_ms"`
	// SessionSharedIdleMs is how long a shared-device session may sit idle before it ends (limit only; 0 = no limit).
	SessionSharedIdleMs int64 `json:"session_shared_idle_ms"`
	// SigningRequestTTLMs is how long a signing request lives before it dies (limit only; 0 = no limit).
	SigningRequestTTLMs int64 `json:"signing_request_ttl_ms"`
}

// DefaultPolicy returns the plan's defaults: K 16, pending cap 20, onboarding code 24 hours, personal session 8
// hours, shared-device idle 30 minutes, signing request 10 minutes.
func DefaultPolicy() Policy {
	return Policy{
		AdmissionWindowK:     16,
		PendingCap:           20,
		OnboardingCodeTTLMs:  86400000,
		SessionPersonalMaxMs: 28800000,
		SessionSharedIdleMs:  1800000,
		SigningRequestTTLMs:  600000,
	}
}

// SheetRef names the first sheet: generation 1, its Ed25519 signing public key, and its age recipient.
type SheetRef struct {
	Generation   uint32 `json:"generation"`
	SignPub      []byte `json:"sign_pub"`
	AgeRecipient []byte `json:"age_recipient"`
}

// Body is the body of the genesis entry.
type Body struct {
	Household       string     `json:"household"`
	Owner           Principal  `json:"owner"`
	OwnerCredential Credential `json:"owner_credential"`
	FirstNode       NodeRef    `json:"first_node"`
	Quorum          []string   `json:"quorum"`
	Policy          Policy     `json:"policy"`
	Mode            string     `json:"mode"`
	Sheet           SheetRef   `json:"sheet"`
}

// NewHousehold returns a household id: 128 random bits from r as 32 lower case hex characters. If r cannot supply 16
// bytes it returns the empty string, never a partial id (Validate refuses the empty string).
func NewHousehold(r io.Reader) string {
	var b [householdBytes]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}

// OwnerSigner is the signer of the genesis entry: the owner credential named in the body.
func OwnerSigner(b Body) entry.Signer {
	return entry.Signer{Kind: entry.SignerCredential, ID: b.OwnerCredential.ID}
}

// SheetSigner is the sheet's signer identity: its signing public key in hex.
func SheetSigner(b Body) entry.Signer {
	return entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(b.Sheet.SignPub)}
}

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Validate checks every genesis rule on a body: solo mode, quorum exactly the first node, a trusted first node,
// sheet generation 1 with both keys present, a 32 character hex household id, a non-pending owner credential, and
// policy values in range (K 1..1024, pending cap 1..1000, each time limit 0 or at least one minute).
func Validate(b Body) error {
	if b.Mode != ModeSolo {
		return fmt.Errorf("%w: mode %q", ErrNotInGate2, b.Mode)
	}
	if !isLowerHex(b.Household, 2*householdBytes) {
		return invalid("household must be 32 lower case hex characters")
	}
	if b.Owner.ID == "" {
		return invalid("owner id is empty")
	}
	c := b.OwnerCredential
	if c.ID == "" || len(c.PubCOSE) == 0 {
		return invalid("owner credential needs an id and a public key")
	}
	if c.Alg != -7 && c.Alg != -8 && c.Alg != -257 { // ES256, EdDSA, RS256
		return invalid("owner credential algorithm %d is not supported", c.Alg)
	}
	if c.Pending {
		return invalid("the genesis credential cannot be pending")
	}
	if !isLowerHex(b.FirstNode.Key, 2*nodeKeyBytes) {
		return invalid("first node key must be 64 lower case hex characters")
	}
	if b.FirstNode.Tier != TierTrusted {
		return invalid("first node tier must be %s", TierTrusted)
	}
	if len(b.Quorum) != 1 || b.Quorum[0] != b.FirstNode.Key {
		return invalid("quorum must be exactly the first node")
	}
	if b.Sheet.Generation != SheetGeneration {
		return invalid("sheet generation must be %d", SheetGeneration)
	}
	if len(b.Sheet.SignPub) != ed25519.PublicKeySize {
		return invalid("sheet signing key must be %d bytes", ed25519.PublicKeySize)
	}
	if len(b.Sheet.AgeRecipient) == 0 {
		return invalid("sheet age recipient is missing")
	}
	p := b.Policy
	if p.AdmissionWindowK < 1 || p.AdmissionWindowK > 1024 {
		return invalid("policy admission window K %d is outside 1..1024", p.AdmissionWindowK)
	}
	if p.PendingCap < 1 || p.PendingCap > 1000 {
		return invalid("policy pending cap %d is outside 1..1000", p.PendingCap)
	}
	for _, l := range []struct {
		name string
		ms   int64
	}{
		{"onboarding code TTL", p.OnboardingCodeTTLMs},
		{"personal session maximum", p.SessionPersonalMaxMs},
		{"shared-device idle limit", p.SessionSharedIdleMs},
		{"signing request TTL", p.SigningRequestTTLMs},
	} {
		if l.ms != 0 && (l.ms < minTimeLimitMs || l.ms > maxTimeLimitMs) {
			return invalid("policy %s %d must be 0 (no limit) or between %d and %d", l.name, l.ms, minTimeLimitMs, int64(maxTimeLimitMs))
		}
	}
	return nil
}

// Build validates body and returns the unsigned genesis entry: kind genesis, signed by the owner credential, signer
// sequence 1, no parents, no admission block. The body is stored in canonical form. The caller adds the two
// signatures (the owner's passkey assertion over the entry hash, and the sheet key's Ed25519 signature).
func Build(body Body) (entry.Entry, error) {
	if err := Validate(body); err != nil {
		return entry.Entry{}, err
	}
	raw, err := canon.Marshal(body)
	if err != nil {
		return entry.Entry{}, invalid("body cannot be encoded: %v", err)
	}
	return entry.Entry{
		V:         envelopeVersion,
		Kind:      Kind,
		Household: body.Household,
		Signer:    OwnerSigner(body),
		SignerSeq: 1,
		Parents:   []string{},
		Body:      raw,
	}, nil
}

// decodeBody reads the body as exactly the typed object: no unknown field, no missing field, no trailing data.
func decodeBody(raw json.RawMessage) (Body, error) {
	var b Body
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return Body{}, invalid("body is not a genesis body: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Body{}, invalid("body has data after the object")
	}
	// A field left out would decode as its zero value, and a zero time limit means "no limit": the body must carry
	// every field, which is the same as saying it equals its own re-encoding.
	have, err := canon.Canonicalize(raw)
	if err != nil {
		return Body{}, invalid("body is not canonical JSON: %v", err)
	}
	want, err := canon.Marshal(b)
	if err != nil || !bytes.Equal(have, want) {
		return Body{}, invalid("body must state every field exactly once")
	}
	return b, nil
}

// Verify checks a genesis entry. Both signatures must be present and valid: the owner's passkey signature over the
// entry hash (checked through v) and the sheet key's Ed25519 signature over the same hash. Either alone is refused
// with ErrMissingSignature. The envelope must be a genesis envelope (sequence 1, no previous hash, no parents, no
// admission block), the body must be exactly the typed body and pass Validate, and the body's credential must be the
// passkey signer. Nothing is changed.
func Verify(e entry.Entry, v entry.AssertionVerifier) error {
	if v == nil {
		return errors.New("genesis: no assertion verifier given")
	}
	if e.Kind != Kind || e.V != envelopeVersion || e.SignerSeq != 1 || e.PrevSignerHash != "" || len(e.Parents) != 0 || e.Admission != nil {
		return invalid("not a genesis envelope (kind, version, sequence 1, no previous hash, no parents, no admission block)")
	}
	body, err := decodeBody(e.Body)
	if err != nil {
		return err
	}
	if err := Validate(body); err != nil {
		return err
	}
	if e.Household != body.Household {
		return invalid("envelope household differs from the body")
	}
	owner, sheet := OwnerSigner(body), SheetSigner(body)
	if e.Signer != owner {
		return invalid("the entry signer must be the owner credential named in the body")
	}
	if len(e.Signatures) > 2 {
		return invalid("a genesis carries exactly two signatures")
	}
	var pk, sh []entry.Signature
	for _, s := range e.Signatures {
		switch s.Signer {
		case owner:
			pk = append(pk, s)
		case sheet:
			sh = append(sh, s)
		}
	}
	if len(pk) > 1 || len(sh) > 1 {
		return invalid("a signature is repeated")
	}
	if len(pk) == 0 || len(sh) == 0 {
		return ErrMissingSignature
	}
	hash, err := entry.Hash(e)
	if err != nil {
		return invalid("entry cannot be hashed: %v", err)
	}
	if err := entry.VerifyEd25519(e, sh[0], ed25519.PublicKey(body.Sheet.SignPub)); err != nil {
		return fmt.Errorf("genesis: sheet signature: %w", err)
	}
	if err := v.VerifyEntrySignature(e, hash, pk[0]); err != nil {
		return fmt.Errorf("genesis: owner passkey signature: %w", err)
	}
	return nil
}
