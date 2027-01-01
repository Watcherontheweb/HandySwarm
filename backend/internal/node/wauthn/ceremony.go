package wauthn

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// Config says which relying party a ceremony is for: the RP id the authenticator data must be bound to and the exact
// origins the browser may report. The GUI's origin is simply not listed, so a GUI-origin ceremony is refused.
type Config struct {
	RPID    string
	Origins []string
}

func (c Config) check() error {
	if c.RPID == "" {
		return errors.New("wauthn: config has no RP id")
	}
	if len(c.Origins) == 0 {
		return errors.New("wauthn: config has no allowed origins")
	}
	return nil
}

// Credential is what a verified registration yields.
type Credential struct {
	ID             []byte
	Key            Key
	SignCount      uint32
	BackupEligible bool
	BackedUp       bool
	AAGUID         [16]byte
}

// RegistrationInput is the browser's answer to navigator.credentials.create.
type RegistrationInput struct {
	ClientDataJSON    []byte
	AttestationObject []byte
	ExpectedChallenge []byte
}

// AssertionInput is the browser's answer to navigator.credentials.get.
type AssertionInput struct {
	ClientDataJSON    []byte
	AuthenticatorData []byte
	Signature         []byte
	ExpectedChallenge []byte
}

// maxCredentialIDLen is the longest credential id accepted (WebAuthn allows up to 1023 bytes).
const maxCredentialIDLen = 1023

// attestedHeadLen is the AAGUID (16 bytes) and the credential id length (2 bytes) that open the attested
// credential data.
const attestedHeadLen = 18

// VerifyRegistration checks a registration ceremony: client data of type webauthn.create with an allowed origin and
// the expected challenge; an attestation object that is exactly {fmt: "none", attStmt: {}, authData}; authenticator
// data bound to the RP id with user presence and verification, carrying an attested credential (an id of 1 to 1023
// bytes and a COSE key of an accepted algorithm). Extensions after the key are decoded and ignored; when the ED flag
// is set they must decode, and when it is clear nothing may follow the key. Backup flags are recorded, never enforced.
func VerifyRegistration(cfg Config, in RegistrationInput) (Credential, error) {
	if err := cfg.check(); err != nil {
		return Credential{}, err
	}
	cd, err := ParseClientData(in.ClientDataJSON)
	if err != nil {
		return Credential{}, err
	}
	if err := VerifyClientData(cd, TypeCreate, cfg.Origins, in.ExpectedChallenge); err != nil {
		return Credential{}, err
	}
	authData, err := attestationAuthData(in.AttestationObject)
	if err != nil {
		return Credential{}, err
	}
	ad, err := ParseAuthData(authData)
	if err != nil {
		return Credential{}, err
	}
	if err := CheckRP(ad, cfg.RPID); err != nil {
		return Credential{}, err
	}
	if !HasAttested(ad) {
		return Credential{}, errors.New("wauthn: registration carries no attested credential data")
	}
	rest := ad.Rest
	if len(rest) < attestedHeadLen {
		return Credential{}, errors.New("wauthn: attested credential data is truncated")
	}
	var cred Credential
	copy(cred.AAGUID[:], rest[:16])
	idLen := int(binary.BigEndian.Uint16(rest[16:18]))
	if idLen < 1 || idLen > maxCredentialIDLen {
		return Credential{}, fmt.Errorf("wauthn: credential id length %d is outside 1..%d", idLen, maxCredentialIDLen)
	}
	rest = rest[attestedHeadLen:]
	if len(rest) < idLen {
		return Credential{}, errors.New("wauthn: credential id is truncated")
	}
	cred.ID = append([]byte(nil), rest[:idLen]...)
	rest = rest[idLen:]

	// The COSE key is one CBOR item; Decode tells where it ends.
	_, after, err := Decode(rest)
	if err != nil {
		return Credential{}, fmt.Errorf("wauthn: credential public key: %w", err)
	}
	keyBytes := rest[:len(rest)-len(after)]
	key, err := ParseKey(keyBytes)
	if err != nil {
		return Credential{}, err
	}
	cred.Key = key
	switch {
	case HasExtensions(ad):
		ext, err := DecodeAll(after)
		if err != nil {
			return Credential{}, fmt.Errorf("wauthn: authenticator extensions: %w", err)
		}
		if _, ok := ext.(map[any]any); !ok {
			return Credential{}, errors.New("wauthn: authenticator extensions are not a map")
		}
	case len(after) != 0:
		return Credential{}, errors.New("wauthn: bytes after the credential public key with the extensions flag clear")
	}
	cred.SignCount = ad.SignCount
	cred.BackupEligible = BackupEligible(ad)
	cred.BackedUp = BackedUp(ad)
	return cred, nil
}

// attestationAuthData decodes the attestation object and returns its authData. Only fmt "none" with an empty attStmt
// is accepted, the object has exactly those three members, and nothing follows it.
func attestationAuthData(obj []byte) ([]byte, error) {
	v, err := DecodeAll(obj)
	if err != nil {
		return nil, fmt.Errorf("wauthn: attestation object: %w", err)
	}
	m, ok := v.(map[any]any)
	if !ok || len(m) != 3 {
		return nil, errors.New("wauthn: attestation object must be a map of fmt, attStmt and authData")
	}
	format, ok := m["fmt"].(string)
	if !ok {
		return nil, errors.New("wauthn: attestation fmt is missing or not text")
	}
	if format != "none" {
		return nil, fmt.Errorf("wauthn: attestation format %q is not accepted (only none)", format)
	}
	stmt, ok := m["attStmt"].(map[any]any)
	if !ok || len(stmt) != 0 {
		return nil, errors.New("wauthn: attestation statement must be an empty map")
	}
	authData, ok := m["authData"].([]byte)
	if !ok {
		return nil, errors.New("wauthn: attestation authData is missing or not bytes")
	}
	return authData, nil
}

// VerifyAssertion checks an assertion: client data of type webauthn.get with an allowed origin and the expected
// challenge, authenticator data bound to the RP id with user presence and verification, and a signature over
// authData || SHA-256(clientDataJSON) under the credential's key. The signature counter is returned for the caller
// to record and is never compared with the stored one: a counter that does not rise still verifies.
func VerifyAssertion(cfg Config, in AssertionInput, cred Credential) (uint32, error) {
	if err := cfg.check(); err != nil {
		return 0, err
	}
	cd, err := ParseClientData(in.ClientDataJSON)
	if err != nil {
		return 0, err
	}
	if err := VerifyClientData(cd, TypeGet, cfg.Origins, in.ExpectedChallenge); err != nil {
		return 0, err
	}
	ad, err := ParseAuthData(in.AuthenticatorData)
	if err != nil {
		return 0, err
	}
	if err := CheckRP(ad, cfg.RPID); err != nil {
		return 0, err
	}
	h := sha256.Sum256(in.ClientDataJSON)
	signed := make([]byte, 0, len(in.AuthenticatorData)+len(h))
	signed = append(signed, in.AuthenticatorData...)
	signed = append(signed, h[:]...)
	if err := Verify(cred.Key, signed, in.Signature); err != nil {
		return 0, err
	}
	return ad.SignCount, nil
}

// MatrixRow is one authenticator profile the ceremony tests cover.
type MatrixRow struct {
	Name           string
	Alg            int
	Attestation    string
	BackupEligible bool
	BackedUp       bool
}

// AuthenticatorMatrix is the code table of what the ceremony tests cover: each row is run through a full
// registration and assertion with a synthetic authenticator. Real devices are recorded by hand in the docs later;
// nothing here claims a physical device was tried.
func AuthenticatorMatrix() []MatrixRow {
	return []MatrixRow{
		{"es256-roaming", AlgES256, "none", false, false},
		{"es256-platform-synced", AlgES256, "none", true, true},
		{"es256-platform-single-device", AlgES256, "none", true, false},
		{"rs256-roaming", AlgRS256, "none", false, false},
		{"rs256-platform-synced", AlgRS256, "none", true, true},
		{"eddsa-roaming", AlgEdDSA, "none", false, false},
		{"eddsa-platform-synced", AlgEdDSA, "none", true, true},
	}
}
