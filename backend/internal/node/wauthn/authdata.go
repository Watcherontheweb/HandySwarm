package wauthn

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// authDataLen is the fixed prefix length of an authenticator data blob:
// 32 bytes rpIdHash, 1 byte flags, 4 bytes sign count.
const authDataLen = 37

// Authenticator data flags.
const (
	FlagUserPresent    byte = 0x01
	FlagUserVerified   byte = 0x04
	FlagBackupEligible byte = 0x08
	FlagBackedUp       byte = 0x10
	FlagHasAttested    byte = 0x40
	FlagHasExtensions  byte = 0x80
)

// AuthData is the parsed authenticator data of an assertion.
type AuthData struct {
	// RPIDHash is SHA-256 of the relying party id.
	RPIDHash [32]byte
	// Flags holds the raw flag byte.
	Flags byte
	// SignCount is the big endian signature counter.
	SignCount uint32
	// Rest holds everything after the 37 byte prefix, or nil when there is none.
	Rest []byte
}

// ParseAuthData parses an authenticator data blob. The input must be at least
// 37 bytes long.
func ParseAuthData(b []byte) (AuthData, error) {
	if len(b) < authDataLen {
		return AuthData{}, fmt.Errorf("wauthn: authData is too short: %d bytes", len(b))
	}
	var ad AuthData
	copy(ad.RPIDHash[:], b[:32])
	ad.Flags = b[32]
	ad.SignCount = binary.BigEndian.Uint32(b[33:37])
	if len(b) > authDataLen {
		ad.Rest = make([]byte, len(b)-authDataLen)
		copy(ad.Rest, b[authDataLen:])
	}
	return ad, nil
}

// RPIDHash returns SHA-256 of the relying party id, the value that must appear
// in the first 32 bytes of the authenticator data.
func RPIDHash(rpID string) [32]byte {
	return sha256.Sum256([]byte(rpID))
}

// UserPresent reports the UP flag (0x01).
func UserPresent(ad AuthData) bool { return ad.Flags&FlagUserPresent != 0 }

// UserVerified reports the UV flag (0x04).
func UserVerified(ad AuthData) bool { return ad.Flags&FlagUserVerified != 0 }

// BackupEligible reports the BE flag (0x08). It is recorded, never enforced.
func BackupEligible(ad AuthData) bool { return ad.Flags&FlagBackupEligible != 0 }

// BackedUp reports the BS flag (0x10). It is recorded, never enforced.
func BackedUp(ad AuthData) bool { return ad.Flags&FlagBackedUp != 0 }

// HasAttested reports the AT flag (0x40).
func HasAttested(ad AuthData) bool { return ad.Flags&FlagHasAttested != 0 }

// HasExtensions reports the ED flag (0x80).
func HasExtensions(ad AuthData) bool { return ad.Flags&FlagHasExtensions != 0 }

// CheckRP enforces the relying party id hash and the presence flags. The
// signature counter and the backup flags are never enforced here.
func CheckRP(ad AuthData, rpID string) error {
	if RPIDHash(rpID) != ad.RPIDHash {
		return errors.New("wauthn: authData rpIdHash does not match the relying party id")
	}
	if !UserPresent(ad) {
		return errors.New("wauthn: authData userPresent flag is not set")
	}
	if !UserVerified(ad) {
		return errors.New("wauthn: authData userVerified flag is not set")
	}
	return nil
}
