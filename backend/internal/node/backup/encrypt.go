// Package backup: encrypt.go writes and reads backup files in the age v1
// format (age-encryption.org/v1) to one X25519 recipient, the sheet's
// derived recipient (sheet.Derived.Recipient). It streams: plaintext never
// goes to a temporary file, and errors carry no key or plaintext bytes.
//
// Layout (age v1):
//
//	age-encryption.org/v1
//	-> X25519 <ephemeral share, base64 raw>
//	<file key wrapped with ChaCha20-Poly1305, base64 raw>
//	--- <HMAC-SHA-256 of the header, base64 raw>
//	<16-byte payload nonce><STREAM chunks of 64 KiB plaintext + 16-byte tag>
//
// The file key is 16 bytes. The wrap key is HKDF-SHA-256(shared secret,
// salt = share || recipient, info "age-encryption.org/v1/X25519"); the MAC
// key is HKDF-SHA-256(file key, no salt, info "header"); the payload key is
// HKDF-SHA-256(file key, salt = nonce, info "payload"). Chunk i uses the
// nonce i as an 11-byte big-endian counter followed by a last-chunk flag
// byte (1 on the final chunk only). The callers that mount these functions
// are the backup pipeline slices (G6-05 writes, G6-07 checks).
package backup

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	// ChunkSize is the plaintext size of every payload chunk but the last.
	ChunkSize = 64 * 1024
	// tagSize is the Poly1305 tag carried by each chunk.
	tagSize = chacha20poly1305.Overhead
	// sealedChunk is the on-disk size of a full chunk.
	sealedChunk = ChunkSize + tagSize
	// fileKeySize is the age file key size.
	fileKeySize = 16
	// nonceSize is the payload nonce written after the header.
	nonceSize = 16
	// maxHeaderLine bounds one header line so a hostile file cannot make the
	// reader buffer without limit.
	maxHeaderLine = 4096

	headerIntro  = "age-encryption.org/v1"
	stanzaPrefix = "-> X25519 "
	macPrefix    = "---"
	x25519Label  = "age-encryption.org/v1/X25519"
)

var (
	// ErrBadRecipient refuses a recipient that is not 32 bytes.
	ErrBadRecipient = errors.New("backup: recipient must be a 32-byte X25519 public key")
	// ErrLowOrder refuses a low-order recipient (the shared secret would be zero).
	ErrLowOrder = errors.New("backup: recipient is a low-order point")
	// ErrBadIdentity refuses an identity that is not a 32-byte X25519 private key.
	ErrBadIdentity = errors.New("backup: identity must be a 32-byte X25519 private key")
	// ErrHeader reports a header that is missing or not well formed.
	ErrHeader = errors.New("backup: header is missing or malformed")
	// ErrNotRecipient reports a file whose stanza does not open with the identity.
	ErrNotRecipient = errors.New("backup: file is not encrypted to this identity")
	// ErrHeaderMAC reports a header whose MAC does not verify (it was modified).
	ErrHeaderMAC = errors.New("backup: header MAC does not verify")
	// ErrTruncated reports a file cut inside the header, the nonce or a chunk tag.
	ErrTruncated = errors.New("backup: file is truncated")
	// ErrLastChunk reports a payload whose final chunk lacks the last-chunk flag.
	ErrLastChunk = errors.New("backup: payload has no last chunk")
	// ErrChunkAuth reports a chunk that does not authenticate at its position
	// (modified, reordered, dropped, or data after the last chunk).
	ErrChunkAuth = errors.New("backup: payload chunk does not authenticate")
)

// HeaderInfo is what CheckHeader learns without any key.
type HeaderInfo struct {
	// Ephemeral is the X25519 share carried by the stanza (not the recipient).
	Ephemeral []byte
	// Chunks is the number of payload chunks the file carries.
	Chunks uint64
	// PayloadBytes is the plaintext size the chunk layout implies.
	PayloadBytes uint64
}

var b64 = base64.RawStdEncoding.Strict()

// checkRecipient parses a recipient and refuses a low-order point.
func checkRecipient(recipient []byte) (*ecdh.PublicKey, error) {
	if len(recipient) != 32 {
		return nil, ErrBadRecipient
	}
	pub, err := ecdh.X25519().NewPublicKey(recipient)
	if err != nil {
		return nil, ErrBadRecipient
	}
	return pub, nil
}

// checkIdentity parses a 32-byte X25519 private key.
func checkIdentity(identity []byte) (*ecdh.PrivateKey, error) {
	if len(identity) != 32 {
		return nil, ErrBadIdentity
	}
	priv, err := ecdh.X25519().NewPrivateKey(identity)
	if err != nil {
		return nil, ErrBadIdentity
	}
	return priv, nil
}

// Encrypt writes src to dst as an age v1 file to recipient.
func Encrypt(dst io.Writer, src io.Reader, recipient []byte) error {
	return encryptWith(dst, src, recipient, rand.Reader)
}

// encryptWith draws the file key, the ephemeral key and the payload nonce
// from rnd, in that order; tests pin rnd to fix the output.
func encryptWith(dst io.Writer, src io.Reader, recipient []byte, rnd io.Reader) error {
	pub, err := checkRecipient(recipient)
	if err != nil {
		return err
	}
	fileKey := make([]byte, fileKeySize)
	defer zero(fileKey)
	if _, err := io.ReadFull(rnd, fileKey); err != nil {
		return errors.New("backup: no randomness for the file key")
	}
	ephBytes := make([]byte, 32)
	defer zero(ephBytes)
	if _, err := io.ReadFull(rnd, ephBytes); err != nil {
		return errors.New("backup: no randomness for the ephemeral key")
	}
	eph, err := ecdh.X25519().NewPrivateKey(ephBytes)
	if err != nil {
		return errors.New("backup: ephemeral key refused")
	}
	shared, err := eph.ECDH(pub)
	if err != nil {
		// crypto/ecdh refuses an all-zero result: a low-order recipient.
		return ErrLowOrder
	}
	defer zero(shared)
	share := eph.PublicKey().Bytes()
	wrapKey, err := derive(shared, append(append([]byte{}, share...), recipient...), x25519Label)
	if err != nil {
		return err
	}
	defer zero(wrapKey)
	aead, err := chacha20poly1305.New(wrapKey)
	if err != nil {
		return errors.New("backup: wrap cipher refused")
	}
	wrapped := aead.Seal(nil, make([]byte, chacha20poly1305.NonceSize), fileKey, nil)

	var hdr bytes.Buffer
	hdr.WriteString(headerIntro + "\n")
	hdr.WriteString(stanzaPrefix + b64.EncodeToString(share) + "\n")
	hdr.WriteString(b64.EncodeToString(wrapped) + "\n")
	hdr.WriteString(macPrefix)
	mac, err := headerMAC(fileKey, hdr.Bytes())
	if err != nil {
		return err
	}
	hdr.WriteString(" " + b64.EncodeToString(mac) + "\n")

	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rnd, nonce); err != nil {
		return errors.New("backup: no randomness for the payload nonce")
	}
	hdr.Write(nonce)
	if _, err := dst.Write(hdr.Bytes()); err != nil {
		return err
	}
	payloadKey, err := derive(fileKey, nonce, "payload")
	if err != nil {
		return err
	}
	defer zero(payloadKey)
	return writePayload(dst, src, payloadKey)
}

// writePayload seals src as STREAM chunks. It reads one chunk ahead so it
// knows which chunk is last; an empty input is one empty last chunk.
func writePayload(dst io.Writer, src io.Reader, key []byte) error {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return errors.New("backup: payload cipher refused")
	}
	cur := make([]byte, ChunkSize)
	next := make([]byte, ChunkSize)
	defer zero(cur)
	defer zero(next)
	n, err := readChunk(src, cur)
	if err != nil {
		return err
	}
	var seq uint64
	out := make([]byte, 0, sealedChunk)
	for {
		m := 0
		if n == ChunkSize {
			if m, err = readChunk(src, next); err != nil {
				return err
			}
		}
		last := m == 0
		out = aead.Seal(out[:0], chunkNonce(seq, last), cur[:n], nil)
		if _, err := dst.Write(out); err != nil {
			return err
		}
		if last {
			return nil
		}
		seq++
		cur, next, n = next, cur, m
	}
}

// readChunk fills buf as far as src allows and reports the count.
func readChunk(src io.Reader, buf []byte) (int, error) {
	n, err := io.ReadFull(src, buf)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return n, nil
	}
	return n, err
}

// Decrypt reads an age v1 file from src with identity and writes the
// plaintext to dst one authenticated chunk at a time.
func Decrypt(dst io.Writer, src io.Reader, identity []byte) error {
	priv, err := checkIdentity(identity)
	if err != nil {
		return err
	}
	br := bufio.NewReaderSize(src, sealedChunk+1)
	h, err := readHeader(br)
	if err != nil {
		return err
	}
	peer, err := ecdh.X25519().NewPublicKey(h.share)
	if err != nil {
		return ErrHeader
	}
	shared, err := priv.ECDH(peer)
	if err != nil {
		return ErrHeader
	}
	defer zero(shared)
	ours := priv.PublicKey().Bytes()
	wrapKey, err := derive(shared, append(append([]byte{}, h.share...), ours...), x25519Label)
	if err != nil {
		return err
	}
	defer zero(wrapKey)
	aead, err := chacha20poly1305.New(wrapKey)
	if err != nil {
		return errors.New("backup: wrap cipher refused")
	}
	fileKey, err := aead.Open(nil, make([]byte, chacha20poly1305.NonceSize), h.wrapped, nil)
	if err != nil {
		return ErrNotRecipient
	}
	defer zero(fileKey)
	want, err := headerMAC(fileKey, h.macInput)
	if err != nil {
		return err
	}
	if !hmac.Equal(want, h.mac) {
		return ErrHeaderMAC
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(br, nonce); err != nil {
		return ErrTruncated
	}
	payloadKey, err := derive(fileKey, nonce, "payload")
	if err != nil {
		return err
	}
	defer zero(payloadKey)
	return readPayload(dst, br, payloadKey)
}

// readPayload opens chunks in order. A chunk is last when nothing follows
// it; it must then carry the last flag, and only the last chunk may.
func readPayload(dst io.Writer, br *bufio.Reader, key []byte) error {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return errors.New("backup: payload cipher refused")
	}
	buf := make([]byte, sealedChunk)
	plain := make([]byte, 0, ChunkSize)
	defer zero(plain[:cap(plain)])
	var seq uint64
	for {
		n, err := io.ReadFull(br, buf)
		if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
			return err
		}
		if n < tagSize {
			if n == 0 && seq > 0 {
				// The previous full chunk was not flagged last.
				return ErrLastChunk
			}
			return ErrTruncated
		}
		atEnd := n < sealedChunk
		if !atEnd {
			if _, perr := br.Peek(1); perr == io.EOF {
				atEnd = true
			} else if perr != nil {
				return perr
			}
		}
		if atEnd {
			p, oerr := aead.Open(plain[:0], chunkNonce(seq, true), buf[:n], nil)
			if oerr != nil {
				if _, nerr := aead.Open(plain[:0], chunkNonce(seq, false), buf[:n], nil); nerr == nil {
					return ErrLastChunk
				}
				return ErrChunkAuth
			}
			if len(p) == 0 && seq > 0 {
				// age: only an empty file has an empty last chunk.
				return ErrChunkAuth
			}
			_, err := dst.Write(p)
			return err
		}
		p, oerr := aead.Open(plain[:0], chunkNonce(seq, false), buf[:n], nil)
		if oerr != nil {
			return ErrChunkAuth
		}
		if _, err := dst.Write(p); err != nil {
			return err
		}
		seq++
	}
}

// CheckHeader parses and checks the header and that the payload length fits
// the chunk layout, without any key. It reads src to the end.
func CheckHeader(src io.Reader) (HeaderInfo, error) {
	br := bufio.NewReaderSize(src, maxHeaderLine)
	h, err := readHeader(br)
	if err != nil {
		return HeaderInfo{}, err
	}
	if _, err := ecdh.X25519().NewPublicKey(h.share); err != nil {
		return HeaderInfo{}, ErrHeader
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(br, nonce); err != nil {
		return HeaderInfo{}, ErrTruncated
	}
	n, err := io.Copy(io.Discard, br)
	if err != nil {
		return HeaderInfo{}, err
	}
	size := uint64(n)
	full, rem := size/sealedChunk, size%sealedChunk
	info := HeaderInfo{Ephemeral: h.share}
	switch {
	case size == tagSize:
		info.Chunks = 1
	case rem == 0 && full > 0:
		info.Chunks, info.PayloadBytes = full, full*ChunkSize
	case rem > tagSize:
		info.Chunks, info.PayloadBytes = full+1, full*ChunkSize+rem-tagSize
	default:
		return HeaderInfo{}, ErrTruncated
	}
	return info, nil
}

type header struct {
	share    []byte
	wrapped  []byte
	mac      []byte
	macInput []byte
}

// readHeader reads the four header lines and refuses anything but exactly
// one X25519 stanza in canonical base64.
func readHeader(br *bufio.Reader) (header, error) {
	var h header
	var raw bytes.Buffer
	intro, err := readLine(br)
	if err != nil {
		return h, err
	}
	if intro != headerIntro {
		return h, ErrHeader
	}
	raw.WriteString(intro + "\n")
	stanza, err := readLine(br)
	if err != nil {
		return h, err
	}
	if !strings.HasPrefix(stanza, stanzaPrefix) {
		return h, ErrHeader
	}
	share, err := b64.DecodeString(strings.TrimPrefix(stanza, stanzaPrefix))
	if err != nil || len(share) != 32 {
		return h, ErrHeader
	}
	raw.WriteString(stanza + "\n")
	body, err := readLine(br)
	if err != nil {
		return h, err
	}
	wrapped, err := b64.DecodeString(body)
	if err != nil || len(wrapped) != fileKeySize+tagSize {
		return h, ErrHeader
	}
	raw.WriteString(body + "\n")
	macLine, err := readLine(br)
	if err != nil {
		return h, err
	}
	if !strings.HasPrefix(macLine, macPrefix+" ") {
		return h, ErrHeader
	}
	mac, err := b64.DecodeString(strings.TrimPrefix(macLine, macPrefix+" "))
	if err != nil || len(mac) != sha256.Size {
		return h, ErrHeader
	}
	raw.WriteString(macPrefix)
	h.share, h.wrapped, h.mac, h.macInput = share, wrapped, mac, raw.Bytes()
	return h, nil
}

// readLine reads one LF-terminated header line of bounded length.
func readLine(br *bufio.Reader) (string, error) {
	var b []byte
	for {
		c, err := br.ReadByte()
		if err == io.EOF {
			return "", ErrTruncated
		}
		if err != nil {
			return "", err
		}
		if c == '\n' {
			return string(b), nil
		}
		if len(b) >= maxHeaderLine {
			return "", ErrHeader
		}
		b = append(b, c)
	}
}

func headerMAC(fileKey, header []byte) ([]byte, error) {
	key, err := derive(fileKey, nil, "header")
	if err != nil {
		return nil, err
	}
	defer zero(key)
	m := hmac.New(sha256.New, key)
	m.Write(header)
	return m.Sum(nil), nil
}

// derive is HKDF-SHA-256 to 32 bytes.
func derive(secret, salt []byte, info string) ([]byte, error) {
	out := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, secret, salt, []byte(info)), out); err != nil {
		return nil, errors.New("backup: key derivation failed")
	}
	return out, nil
}

// chunkNonce is the STREAM nonce: an 11-byte big-endian counter and the
// last-chunk flag.
func chunkNonce(seq uint64, last bool) []byte {
	n := make([]byte, chacha20poly1305.NonceSize)
	for i := 10; i >= 3; i-- {
		n[i] = byte(seq)
		seq >>= 8
	}
	if last {
		n[11] = 1
	}
	return n
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
