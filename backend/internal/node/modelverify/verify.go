// Package modelverify checks a model file before the node loads it.
//
// Verify reads a file exactly once from a caller-supplied reader, hashes it
// with SHA-256 and scans the leading bytes for the file format. It never
// touches a path and never opens a network connection.
//
// Default deny: anything that is not GGUF or safetensors, anything whose hash
// does not match the catalog hash, and anything truncated or empty is refused
// and the result is marked for quarantine, which means the file must not be
// loaded.
//
// Pickle-based files (a pickle protocol marker, or a zip archive holding a
// ".pkl" entry) are unsafe. They are refused unless the caller supplies a
// signed per-file user approval given after a warning; even then the result
// records Format "pickle" and Unsafe true.
//
// A Result never carries file content.
package modelverify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"strings"
)

// Accepted and refused format names recorded in Result.Format.
const (
	FormatGGUF         = "gguf"
	FormatSafetensors  = "safetensors"
	FormatPickle       = "pickle"
	FormatUnknown      = "unknown"
	FormatEmpty        = "empty"
	FormatTruncated    = "truncated"
	FormatUnreadable   = "unreadable"
	FormatHashMismatch = "hash_mismatch"
	FormatBadExpected  = "bad_expected"
)

// ScanBytes is the leading window scanned for the file format.
const ScanBytes = 1 << 16

// TailBytes is the trailing window kept so a zip central directory can be read
// without holding the whole file in memory.
const TailBytes = 1 << 16

// MaxSafetensorsHeader bounds the declared safetensors header length.
const MaxSafetensorsHeader = 1 << 24

// ApprovalDomain labels the bytes a user signs for a per-file unsafe approval.
const ApprovalDomain = "skein-model-approval-v1"

// Refusal reasons. None of them carry file content.
const (
	ReasonBadExpected  = "the expected hash is not 64 hex characters"
	ReasonUnreadable   = "the file could not be read to the end"
	ReasonEmpty        = "the file is empty"
	ReasonHashMismatch = "the file hash does not match the catalog hash"
	ReasonTruncated    = "the file is shorter than its own header says"
	ReasonUnknown      = "the file format is not recognised"
	ReasonUnsafe       = "pickle formats need a signed per-file approval"
	ReasonApproved     = "pickle format allowed by a signed per-file approval"
	ReasonAccepted     = "the file matches the catalog hash and an accepted format"
)

var (
	ErrBadExpectedHash = errors.New("modelverify: the expected hash is malformed")
	ErrUnreadable      = errors.New("modelverify: the file could not be read")
	ErrEmptyFile       = errors.New("modelverify: the file is empty")
	ErrHashMismatch    = errors.New("modelverify: the file hash does not match the catalog hash")
	ErrTruncated       = errors.New("modelverify: the file is truncated")
	ErrUnknownFormat   = errors.New("modelverify: the file format is not recognised")
	ErrUnsafeFormat    = errors.New("modelverify: pickle formats are refused without a signed per-file approval")
)

// Result describes one verified file. It carries digests and labels only,
// never file content.
type Result struct {
	// SHA256 is the lowercase hex digest of the file, empty when the file
	// could not be read to the end.
	SHA256 string
	// Format is one of the Format* constants.
	Format string
	// Unsafe is true when the file is a pickle-based file, approved or not.
	Unsafe bool
	// Quarantine is true whenever the file must not be loaded.
	Quarantine bool
	// Reason is a fixed label from the Reason* constants.
	Reason string
}

// Loadable reports whether the file may be loaded.
func (r Result) Loadable() bool { return !r.Quarantine }

// Approval is a signed per-file user approval for an unsafe format. The user
// signs after a warning, bound to the exact file hash.
type Approval struct {
	// FileSHA256 is the hash the user approved, hex, any case.
	FileSHA256 string
	// ApprovedUnsafe is the user's decision.
	ApprovedUnsafe bool
	// Signer is the user's Ed25519 public key.
	Signer ed25519.PublicKey
	// Signature is the user's Ed25519 signature over ApprovalPreimage.
	Signature []byte
}

// ApprovalPreimage returns the bytes a user signs to approve one file.
func ApprovalPreimage(fileSHA256 string) []byte {
	return []byte(ApprovalDomain + ":" + strings.ToLower(fileSHA256))
}

// SignApproval builds an approval for fileSHA256 with priv.
func SignApproval(priv ed25519.PrivateKey, fileSHA256 string) (Approval, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Approval{}, errors.New("modelverify: the approval key is not an Ed25519 key")
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return Approval{}, errors.New("modelverify: the approval key is not an Ed25519 key")
	}
	return Approval{
		FileSHA256:     strings.ToLower(fileSHA256),
		ApprovedUnsafe: true,
		Signer:         pub,
		Signature:      ed25519.Sign(priv, ApprovalPreimage(fileSHA256)),
	}, nil
}

// ValidFor reports whether the approval is a signed, in-force approval for
// this exact file hash.
func (a Approval) ValidFor(fileSHA256 string) bool {
	if !a.ApprovedUnsafe {
		return false
	}
	if len(a.Signer) != ed25519.PublicKeySize {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(a.FileSHA256), fileSHA256) {
		return false
	}
	return ed25519.Verify(a.Signer, ApprovalPreimage(fileSHA256), a.Signature)
}

// Verify reads r once, hashes it and checks the format against wantSHA256.
// It refuses pickle formats; use VerifyWith to pass a signed approval.
func Verify(r io.Reader, wantSHA256 string) (Result, error) {
	return VerifyWith(r, wantSHA256, Approval{})
}

// VerifyWith is Verify with an optional signed per-file unsafe approval.
func VerifyWith(r io.Reader, wantSHA256 string, approval Approval) (Result, error) {
	res := Result{Format: FormatUnknown, Quarantine: true}

	want, err := parseExpected(wantSHA256)
	if err != nil {
		res.Format = FormatBadExpected
		res.Reason = ReasonBadExpected
		return res, err
	}

	head := make([]byte, ScanBytes)
	n, rerr := io.ReadFull(r, head)
	if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
		res.Format = FormatUnreadable
		res.Reason = ReasonUnreadable
		return res, ErrUnreadable
	}
	head = head[:n]

	h := sha256.New()
	h.Write(head)
	ring := newTailRing(TailBytes)
	copied, cerr := io.Copy(io.MultiWriter(h, ring), r)
	if cerr != nil {
		res.Format = FormatUnreadable
		res.Reason = ReasonUnreadable
		return res, ErrUnreadable
	}
	total := int64(n) + copied
	sum := h.Sum(nil)
	res.SHA256 = hex.EncodeToString(sum)

	if total == 0 {
		res.Format = FormatEmpty
		res.Reason = ReasonEmpty
		return res, ErrEmptyFile
	}
	if !bytes.Equal(sum, want) {
		res.Format = FormatHashMismatch
		res.Reason = ReasonHashMismatch
		return res, ErrHashMismatch
	}

	format, pickle, trunc := classify(head, ring.Bytes(), total)
	switch {
	case trunc:
		res.Format = FormatTruncated
		res.Reason = ReasonTruncated
		return res, ErrTruncated
	case pickle:
		res.Format = FormatPickle
		res.Unsafe = true
		if !approval.ValidFor(res.SHA256) {
			res.Reason = ReasonUnsafe
			return res, ErrUnsafeFormat
		}
		res.Quarantine = false
		res.Reason = ReasonApproved
		return res, nil
	case format == FormatGGUF || format == FormatSafetensors:
		res.Format = format
		res.Quarantine = false
		res.Reason = ReasonAccepted
		return res, nil
	default:
		res.Format = FormatUnknown
		res.Reason = ReasonUnknown
		return res, ErrUnknownFormat
	}
}

func parseExpected(s string) ([]byte, error) {
	t := strings.TrimSpace(s)
	if len(t) != 2*sha256.Size {
		return nil, ErrBadExpectedHash
	}
	b, err := hex.DecodeString(t)
	if err != nil {
		return nil, ErrBadExpectedHash
	}
	return b, nil
}

// classify scans the leading and trailing windows and reports the format,
// whether the file is pickle-based, and whether it is truncated.
func classify(head, tail []byte, total int64) (format string, pickle bool, trunc bool) {
	if len(head) >= 4 && string(head[:4]) == "GGUF" {
		if total < 8 {
			return FormatGGUF, false, true
		}
		return FormatGGUF, false, false
	}
	if len(head) >= 2 && head[0] == 0x80 && head[1] >= 2 && head[1] <= 5 {
		return FormatPickle, true, false
	}
	if len(head) >= 9 {
		hlen := binary.LittleEndian.Uint64(head[:8])
		if hlen > 0 && hlen <= MaxSafetensorsHeader {
			if total < int64(8)+int64(hlen) {
				return FormatSafetensors, false, true
			}
			if head[8] == '{' {
				return FormatSafetensors, false, false
			}
		}
	}
	if len(head) >= 4 && (string(head[:4]) == "PK\x03\x04" || string(head[:4]) == "PK\x05\x06") {
		names, ok := zipEntryNames(head, tail, total)
		if !ok {
			return FormatUnknown, false, true
		}
		for _, name := range names {
			if isPickleName(name) {
				return FormatPickle, true, false
			}
		}
		return FormatUnknown, false, false
	}
	return FormatUnknown, false, false
}

func isPickleName(name string) bool {
	if strings.HasSuffix(name, ".pkl") {
		return true
	}
	return name == "data.pkl"
}

// zipEntryNames lists the entry names of a zip archive. It reads the end of
// central directory record and the central directory from the tail window, so
// the whole file is never held in memory.
func zipEntryNames(head, tail []byte, total int64) ([]string, bool) {
	var content []byte
	var base uint64
	if total <= int64(len(head)) {
		content = head
		base = 0
	} else {
		content = tail
		base = uint64(total) - uint64(len(tail))
	}
	cdOffset, cdSize, ok := findEOCD(content)
	if !ok {
		return nil, false
	}
	if cdOffset < base || cdSize > uint64(total)-cdOffset {
		return nil, false
	}
	start := int(cdOffset - base)
	end := start + int(cdSize)
	if end > len(content) {
		return nil, false
	}
	return centralNames(content[start:end])
}

func findEOCD(b []byte) (cdOffset, cdSize uint64, ok bool) {
	if len(b) < 22 {
		return 0, 0, false
	}
	for i := len(b) - 22; i >= 0; i-- {
		if binary.LittleEndian.Uint32(b[i:i+4]) != 0x06054b50 {
			continue
		}
		cdSize = uint64(binary.LittleEndian.Uint32(b[i+12 : i+16]))
		cdOffset = uint64(binary.LittleEndian.Uint32(b[i+16 : i+20]))
		return cdOffset, cdSize, true
	}
	return 0, 0, false
}

func centralNames(cd []byte) ([]string, bool) {
	var names []string
	for len(cd) >= 46 {
		if binary.LittleEndian.Uint32(cd[0:4]) != 0x02014b50 {
			break
		}
		namelen := int(binary.LittleEndian.Uint16(cd[28:30]))
		extralen := int(binary.LittleEndian.Uint16(cd[30:32]))
		commentlen := int(binary.LittleEndian.Uint16(cd[32:34]))
		if len(cd) < 46+namelen {
			break
		}
		names = append(names, string(cd[46:46+namelen]))
		cd = cd[46+namelen+extralen+commentlen:]
	}
	return names, true
}

// tailRing keeps the last n bytes written to it.
type tailRing struct {
	buf  []byte
	pos  int
	full bool
}

func newTailRing(n int) *tailRing {
	if n <= 0 {
		n = 1
	}
	return &tailRing{buf: make([]byte, n)}
}

func (t *tailRing) Write(p []byte) (int, error) {
	written := len(p)
	for len(p) > 0 {
		n := copy(t.buf[t.pos:], p)
		t.pos += n
		p = p[n:]
		if t.pos == len(t.buf) {
			t.pos = 0
			t.full = true
		}
	}
	return written, nil
}

func (t *tailRing) Bytes() []byte {
	if !t.full {
		return t.buf[:t.pos]
	}
	out := make([]byte, 0, len(t.buf))
	out = append(out, t.buf[t.pos:]...)
	out = append(out, t.buf[:t.pos]...)
	return out
}
