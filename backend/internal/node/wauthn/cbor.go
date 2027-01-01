// Package wauthn implements the small CBOR subset and the COSE key handling
// needed by the node attestation path. Only the Go standard library is used.
package wauthn

import (
	"errors"
	"math"
	"unicode/utf8"
)

// CBOR major types understood by the decoder.
const (
	majorUint   = 0
	majorNeg    = 1
	majorBytes  = 2
	majorText   = 3
	majorArray  = 4
	majorMap    = 5
	majorSimple = 7
)

// maxDepth is the deepest nesting level the decoder accepts.
const maxDepth = 8

// Errors reported by the strict CBOR subset decoder.
var (
	// ErrCBOR reports input that is truncated or otherwise malformed.
	ErrCBOR = errors.New("wauthn: invalid cbor")
	// ErrCBORUnsupported reports a well formed CBOR item outside the subset.
	ErrCBORUnsupported = errors.New("wauthn: unsupported cbor item")
	// ErrCBORDepth reports nesting deeper than maxDepth.
	ErrCBORDepth = errors.New("wauthn: cbor nesting too deep")
	// ErrCBORDuplicateKey reports a map with a repeated key.
	ErrCBORDuplicateKey = errors.New("wauthn: duplicate cbor map key")
	// ErrCBORTrailing reports bytes left over after a complete value.
	ErrCBORTrailing = errors.New("wauthn: trailing bytes after cbor value")
)

// Decode decodes the first CBOR value in b and returns it together with the
// unconsumed remainder of b.
func Decode(b []byte) (any, []byte, error) { return decode(b, 0) }

// DecodeAll decodes exactly one CBOR value and refuses trailing bytes.
func DecodeAll(b []byte) (any, error) {
	v, rest, err := decode(b, 0)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, ErrCBORTrailing
	}
	return v, nil
}

func decode(b []byte, depth int) (any, []byte, error) {
	if len(b) == 0 {
		return nil, nil, ErrCBOR
	}
	head := b[0]
	major := head >> 5
	ai := head & 0x1f
	b = b[1:]
	switch major {
	case majorUint:
		n, rest, err := readArg(b, ai)
		if err != nil {
			return nil, nil, err
		}
		return int64(n), rest, nil
	case majorNeg:
		n, rest, err := readArg(b, ai)
		if err != nil {
			return nil, nil, err
		}
		if n > uint64(math.MaxInt64) {
			return nil, nil, ErrCBORUnsupported
		}
		return -1 - int64(n), rest, nil
	case majorBytes:
		n, rest, err := readArg(b, ai)
		if err != nil {
			return nil, nil, err
		}
		if uint64(len(rest)) < n {
			return nil, nil, ErrCBOR
		}
		out := make([]byte, n)
		copy(out, rest[:n])
		return out, rest[n:], nil
	case majorText:
		n, rest, err := readArg(b, ai)
		if err != nil {
			return nil, nil, err
		}
		if uint64(len(rest)) < n {
			return nil, nil, ErrCBOR
		}
		s := string(rest[:n])
		if !utf8.ValidString(s) {
			return nil, nil, ErrCBOR
		}
		return s, rest[n:], nil
	case majorArray:
		n, rest, err := readArg(b, ai)
		if err != nil {
			return nil, nil, err
		}
		if uint64(len(rest)) < n {
			return nil, nil, ErrCBOR
		}
		if depth+1 > maxDepth {
			return nil, nil, ErrCBORDepth
		}
		out := []any{}
		for i := uint64(0); i < n; i++ {
			var item any
			item, rest, err = decode(rest, depth+1)
			if err != nil {
				return nil, nil, err
			}
			out = append(out, item)
		}
		return out, rest, nil
	case majorMap:
		n, rest, err := readArg(b, ai)
		if err != nil {
			return nil, nil, err
		}
		if uint64(len(rest)) < 2*n {
			return nil, nil, ErrCBOR
		}
		if depth+1 > maxDepth {
			return nil, nil, ErrCBORDepth
		}
		out := map[any]any{}
		for i := uint64(0); i < n; i++ {
			var key any
			key, rest, err = decode(rest, depth+1)
			if err != nil {
				return nil, nil, err
			}
			switch key.(type) {
			case int64, string:
				// integer and text keys are the only accepted key shapes.
			default:
				return nil, nil, ErrCBORUnsupported
			}
			if _, dup := out[key]; dup {
				return nil, nil, ErrCBORDuplicateKey
			}
			var val any
			val, rest, err = decode(rest, depth+1)
			if err != nil {
				return nil, nil, err
			}
			out[key] = val
		}
		return out, rest, nil
	case majorSimple:
		switch ai {
		case 20:
			return false, b, nil
		case 21:
			return true, b, nil
		case 22:
			return nil, b, nil
		default:
			return nil, nil, ErrCBORUnsupported
		}
	default:
		// major 6 is tagging, which is outside the subset.
		return nil, nil, ErrCBORUnsupported
	}
}

// readArg reads the argument that follows a head byte with additional
// information ai. Non minimal encodings are refused.
func readArg(b []byte, ai byte) (uint64, []byte, error) {
	switch {
	case ai < 24:
		return uint64(ai), b, nil
	case ai == 24:
		if len(b) < 1 {
			return 0, nil, ErrCBOR
		}
		v := uint64(b[0])
		if v < 24 {
			return 0, nil, ErrCBOR
		}
		return v, b[1:], nil
	case ai == 25:
		if len(b) < 2 {
			return 0, nil, ErrCBOR
		}
		v := uint64(b[0])<<8 | uint64(b[1])
		if v < 0x100 {
			return 0, nil, ErrCBOR
		}
		return v, b[2:], nil
	case ai == 26:
		if len(b) < 4 {
			return 0, nil, ErrCBOR
		}
		var v uint64
		for i := 0; i < 4; i++ {
			v = v<<8 | uint64(b[i])
		}
		if v < 0x10000 {
			return 0, nil, ErrCBOR
		}
		return v, b[4:], nil
	case ai == 27:
		if len(b) < 8 {
			return 0, nil, ErrCBOR
		}
		var v uint64
		for i := 0; i < 8; i++ {
			v = v<<8 | uint64(b[i])
		}
		if v < 0x100000000 {
			return 0, nil, ErrCBOR
		}
		return v, b[8:], nil
	default:
		// 28..30 are reserved, 31 is the indefinite length marker.
		return 0, nil, ErrCBORUnsupported
	}
}

// encHead appends a definite length head for the given major type.
func encHead(out []byte, major byte, n uint64) []byte {
	switch {
	case n < 24:
		return append(out, major<<5|byte(n))
	case n <= 0xff:
		return append(out, major<<5|24, byte(n))
	case n <= 0xffff:
		return append(out, major<<5|25, byte(n>>8), byte(n))
	case n <= 0xffffffff:
		return append(out, major<<5|26, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	default:
		out = append(out, major<<5|27)
		for shift := 56; shift >= 0; shift -= 8 {
			out = append(out, byte(n>>uint(shift)))
		}
		return out
	}
}

// encInt appends the canonical encoding of a signed integer.
func encInt(out []byte, n int64) []byte {
	if n >= 0 {
		return encHead(out, majorUint, uint64(n))
	}
	return encHead(out, majorNeg, uint64(-1-n))
}

// encBytes appends the canonical encoding of a byte string.
func encBytes(out []byte, b []byte) []byte {
	out = encHead(out, majorBytes, uint64(len(b)))
	return append(out, b...)
}

// encText appends the canonical encoding of a text string.
func encText(out []byte, s string) []byte {
	out = encHead(out, majorText, uint64(len(s)))
	return append(out, s...)
}

// encArrayHead appends an array head for count items.
func encArrayHead(out []byte, count int) []byte {
	return encHead(out, majorArray, uint64(count))
}

// encMapHead appends a map head for count pairs.
func encMapHead(out []byte, count int) []byte {
	return encHead(out, majorMap, uint64(count))
}
