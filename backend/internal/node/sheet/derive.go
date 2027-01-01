package sheet

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
)

// Keys are the keys derived from a recovery-sheet seed.
type Keys struct {
	// SignPriv is the Ed25519 signing private key.
	SignPriv ed25519.PrivateKey
	// SignPub is the Ed25519 signing public key.
	SignPub ed25519.PublicKey
	// X25519 is the X25519 private key used to receive wrapped secrets.
	X25519 *ecdh.PrivateKey
	// Recipient is the X25519 public key peers wrap to.
	Recipient []byte
}

const (
	deriveInfoPrefix = "skein-sheet-v1"
	wrapInfo         = "skein-sheet-wrap-v1"
	wrapVersion      = 0x01
)

// Derive derives the signing and encryption keys from the seed. The HKDF info
// string is "skein-sheet-v1" 0x00 household 0x00 big-endian generation 0x00
// label, with HKDF-SHA256 and no salt.
func Derive(seed *Seed, household string, generation uint32) (Keys, error) {
	var out Keys
	if seed == nil {
		return out, errors.New("sheet: nil seed")
	}
	var material []byte
	seed.Use(func(b []byte) {
		material = make([]byte, len(b))
		copy(material, b)
	})
	if len(material) != seedLen {
		return out, errors.New("sheet: seed must be 32 bytes")
	}
	defer func() {
		for i := range material {
			material[i] = 0
		}
		material = nil
	}()

	signBytes, err := deriveKey(material, household, generation, "sign")
	if err != nil {
		return out, err
	}
	priv := ed25519.NewKeyFromSeed(signBytes)
	for i := range signBytes {
		signBytes[i] = 0
	}

	xBytes, err := deriveKey(material, household, generation, "age")
	if err != nil {
		return out, err
	}
	xpriv, err := ecdh.X25519().NewPrivateKey(xBytes)
	if err != nil {
		return out, err
	}
	for i := range xBytes {
		xBytes[i] = 0
	}

	out.SignPriv = priv
	out.SignPub = priv.Public().(ed25519.PublicKey)
	out.X25519 = xpriv
	out.Recipient = xpriv.PublicKey().Bytes()
	return out, nil
}

func deriveKey(secret []byte, household string, generation uint32, label string) ([]byte, error) {
	info := make([]byte, 0, len(deriveInfoPrefix)+len(household)+8+len(label))
	info = append(info, deriveInfoPrefix...)
	info = append(info, 0x00)
	info = append(info, household...)
	info = append(info, 0x00)
	var gen [4]byte
	binary.BigEndian.PutUint32(gen[:], generation)
	info = append(info, gen[:]...)
	info = append(info, 0x00)
	info = append(info, label...)
	return hkdfSHA256(secret, nil, info, 32)
}

// HouseholdFingerprint returns the first 8 bytes of
// SHA-256("skein-household-fp-v1" || householdID), the fingerprint carried by the words of a sheet. The household id
// exists before the genesis entry is built, so the words can be shown before the genesis exists.
func HouseholdFingerprint(householdID string) [8]byte {
	h := sha256.New()
	h.Write([]byte("skein-household-fp-v1"))
	h.Write([]byte(householdID))
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))
	var fp [8]byte
	copy(fp[:], sum[:8])
	return fp
}

// GenesisFingerprint returns the first 8 bytes of
// SHA-256("skein-genesis-fp-v1" || hash).
//
// Kept for now, but it is not the fingerprint a sheet carries: a fingerprint over the genesis hash would be circular,
// because the genesis contains the sheet public key. Recovery compares the fingerprint in the words against
// HouseholdFingerprint(genesis.household).
func GenesisFingerprint(genesisHash [32]byte) [8]byte {
	h := sha256.New()
	h.Write([]byte("skein-genesis-fp-v1"))
	h.Write(genesisHash[:])
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))
	var fp [8]byte
	copy(fp[:], sum[:8])
	return fp
}

// WrapTo encrypts plaintext to the recipient X25519 public key using an
// ephemeral X25519 key, HKDF-SHA256 and AES-256-GCM. The output format is
// 0x01 | ephemeral public key | nonce | ciphertext.
//
// This is a stand-in for the age format: the age library is not available
// offline, so the wire format is defined here instead.
func WrapTo(recipient, plaintext []byte) ([]byte, error) {
	if len(recipient) != 32 {
		return nil, errors.New("sheet: recipient must be 32 bytes")
	}
	pub, err := ecdh.X25519().NewPublicKey(recipient)
	if err != nil {
		return nil, err
	}
	epriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	epub := epriv.PublicKey()
	shared, err := epriv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	key, err := hkdfSHA256(shared, nil, []byte(wrapInfo), 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	out := make([]byte, 0, 1+32+len(nonce)+len(ct))
	out = append(out, wrapVersion)
	out = append(out, epub.Bytes()...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// Unwrap decrypts a WrapTo output with the recipient private key.
func Unwrap(priv *ecdh.PrivateKey, wrapped []byte) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("sheet: nil private key")
	}
	const header = 1 + 32 + 12
	if len(wrapped) < header {
		return nil, errors.New("sheet: wrapped data too short")
	}
	if wrapped[0] != wrapVersion {
		return nil, errors.New("sheet: unsupported wrap version")
	}
	pub, err := ecdh.X25519().NewPublicKey(wrapped[1 : 1+32])
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	key, err := hkdfSHA256(shared, nil, []byte(wrapInfo), 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := wrapped[1+32 : 1+32+gcm.NonceSize()]
	ct := wrapped[1+32+gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, nil)
}

// hkdfSHA256 is a small in-house HKDF (RFC 5869) with SHA-256. A nil salt is
// treated as a zero-filled salt of hash length, per RFC 5869.
func hkdfSHA256(secret, salt, info []byte, outLen int) ([]byte, error) {
	if outLen <= 0 || outLen > 255*sha256.Size {
		return nil, errors.New("sheet: invalid HKDF output length")
	}
	if salt == nil {
		salt = make([]byte, sha256.Size)
	}
	prk := hmac.New(sha256.New, salt)
	prk.Write(secret)
	prkSum := prk.Sum(nil)

	var okm []byte
	var prev []byte
	for counter := byte(1); len(okm) < outLen; counter++ {
		h := hmac.New(sha256.New, prkSum)
		h.Write(prev)
		h.Write(info)
		h.Write([]byte{counter})
		prev = h.Sum(nil)
		okm = append(okm, prev...)
	}
	out := make([]byte, outLen)
	copy(out, okm)
	for i := range okm {
		okm[i] = 0
	}
	return out, nil
}
