// Package canon provides one canonical byte form for every log entry so that
// hashes and signatures agree on every node.
//
// The encoding follows the JSON Canonicalization Scheme (RFC 8785) restricted
// to a deliberately small, strict subset of JSON:
//
//   - object keys are sorted by the UTF-16 code units of the key,
//   - strings use the JCS escape set and nothing else (no \/ escaping,
//     non-ASCII bytes stay raw),
//   - numbers must be integers with |value| <= 2^53-1,
//   - there is no insignificant whitespace anywhere,
//   - duplicate object keys, trailing data, invalid UTF-8 and non-integer or
//     out-of-range numbers are refused.
//
// The package depends only on the Go standard library.
package canon

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Errors reported by this package. Compare with errors.Is.
var (
	// ErrSyntax reports input that is not well formed JSON.
	ErrSyntax = errors.New("canon: invalid JSON syntax")
	// ErrDuplicateKey reports an object that repeats a key.
	ErrDuplicateKey = errors.New("canon: duplicate object key")
	// ErrTrailingData reports bytes after the top level JSON value.
	ErrTrailingData = errors.New("canon: trailing data after JSON value")
	// ErrInvalidUTF8 reports input that is not valid UTF-8.
	ErrInvalidUTF8 = errors.New("canon: input is not valid UTF-8")
	// ErrNumber reports a number that is not an integer within 2^53-1.
	ErrNumber = errors.New("canon: number is not an integer within 2^53-1")
	// ErrUnsupportedType reports a Go value this package cannot encode.
	ErrUnsupportedType = errors.New("canon: unsupported Go type")
)

// maxSafeInt is 2^53-1, the largest integer exactly representable as an
// IEEE 754 double.
const maxSafeInt int64 = 1<<53 - 1

const hexLower = "0123456789abcdef"

// signaturesKey is the top level member removed before hashing an entry.
const signaturesKey = "signatures"

// Canonicalize parses raw JSON text and returns its canonical byte form.
//
// It refuses duplicate object keys, trailing data, invalid UTF-8 and any
// number that is not an integer with |value| <= 2^53-1.
func Canonicalize(raw []byte) ([]byte, error) {
	if !utf8.Valid(raw) {
		return nil, ErrInvalidUTF8
	}
	p := &parser{s: string(raw)}
	p.space()
	v, err := p.value()
	if err != nil {
		return nil, err
	}
	p.space()
	if !p.eof() {
		return nil, ErrTrailingData
	}
	return encodeValue(nil, v)
}

// Marshal encodes v with encoding/json and canonicalizes the result.
//
// Values that json.Marshal renders as floats (float32, float64) are refused
// with ErrNumber.
func Marshal(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("canon: marshal: %w", err)
	}
	return Canonicalize(raw)
}

// EntryHash returns SHA-256 over the canonical entry bytes for a domain
// prefix. The top level member "signatures", when present, is removed first,
// so two entries that differ only in their signatures hash identically.
//
// The hashed bytes are: prefix, one 0x00 byte, then the canonical entry.
func EntryHash(prefix string, entryJSON []byte) ([32]byte, error) {
	var out [32]byte
	if !utf8.Valid(entryJSON) {
		return out, ErrInvalidUTF8
	}
	p := &parser{s: string(entryJSON)}
	p.space()
	v, err := p.value()
	if err != nil {
		return out, err
	}
	p.space()
	if !p.eof() {
		return out, ErrTrailingData
	}
	if obj, ok := v.(map[string]any); ok {
		delete(obj, signaturesKey)
	}
	canonical, err := encodeValue(nil, v)
	if err != nil {
		return out, err
	}
	h := sha256.New()
	h.Write([]byte(prefix))
	h.Write([]byte{0x00})
	h.Write(canonical)
	copy(out[:], h.Sum(nil))
	return out, nil
}

// parser is a small recursive descent JSON parser over a string. It keeps the
// input as a string so that every byte of the source is accounted for and
// trailing data can be detected.
type parser struct {
	s string
	i int
}

func (p *parser) eof() bool { return p.i >= len(p.s) }

func (p *parser) peek() byte {
	if p.eof() {
		return 0
	}
	return p.s[p.i]
}

func (p *parser) space() {
	for !p.eof() {
		switch p.s[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *parser) lit(word string) error {
	if !strings.HasPrefix(p.s[p.i:], word) {
		return fmt.Errorf("%w: expected %s", ErrSyntax, word)
	}
	p.i += len(word)
	return nil
}

func (p *parser) value() (any, error) {
	if p.eof() {
		return nil, fmt.Errorf("%w: unexpected end of input", ErrSyntax)
	}
	switch c := p.peek(); {
	case c == '{':
		return p.object()
	case c == '[':
		return p.array()
	case c == '"':
		return p.str()
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	case c == 't':
		if err := p.lit("true"); err != nil {
			return nil, err
		}
		return true, nil
	case c == 'f':
		if err := p.lit("false"); err != nil {
			return nil, err
		}
		return false, nil
	case c == 'n':
		if err := p.lit("null"); err != nil {
			return nil, err
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("%w: unexpected character %q", ErrSyntax, rune(c))
	}
}

func (p *parser) object() (any, error) {
	p.i++ // '{'
	obj := make(map[string]any)
	p.space()
	if p.peek() == '}' {
		p.i++
		return obj, nil
	}
	for {
		p.space()
		if p.peek() != '"' {
			return nil, fmt.Errorf("%w: expected object key", ErrSyntax)
		}
		key, err := p.str()
		if err != nil {
			return nil, err
		}
		if _, dup := obj[key]; dup {
			return nil, ErrDuplicateKey
		}
		p.space()
		if p.peek() != ':' {
			return nil, fmt.Errorf("%w: expected colon after object key", ErrSyntax)
		}
		p.i++
		p.space()
		val, err := p.value()
		if err != nil {
			return nil, err
		}
		obj[key] = val
		p.space()
		switch p.peek() {
		case ',':
			p.i++
		case '}':
			p.i++
			return obj, nil
		default:
			return nil, fmt.Errorf("%w: expected comma or closing brace in object", ErrSyntax)
		}
	}
}

func (p *parser) array() (any, error) {
	p.i++ // '['
	arr := make([]any, 0, 4)
	p.space()
	if p.peek() == ']' {
		p.i++
		return arr, nil
	}
	for {
		p.space()
		val, err := p.value()
		if err != nil {
			return nil, err
		}
		arr = append(arr, val)
		p.space()
		switch p.peek() {
		case ',':
			p.i++
		case ']':
			p.i++
			return arr, nil
		default:
			return nil, fmt.Errorf("%w: expected comma or closing bracket in array", ErrSyntax)
		}
	}
}

// str parses a quoted string. Escape sequences are decoded; the result is
// re-escaped by the encoder, so the input form never leaks into the output.
func (p *parser) str() (string, error) {
	p.i++ // opening quote
	var b strings.Builder
	for {
		if p.eof() {
			return "", fmt.Errorf("%w: unterminated string", ErrSyntax)
		}
		c := p.s[p.i]
		switch {
		case c == '"':
			p.i++
			return b.String(), nil
		case c == '\\':
			p.i++
			if p.eof() {
				return "", fmt.Errorf("%w: unterminated escape", ErrSyntax)
			}
			e := p.s[p.i]
			p.i++
			switch e {
			case '"':
				b.WriteByte('"')
			case '\\':
				b.WriteByte('\\')
			case '/':
				b.WriteByte('/')
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				r, err := p.hex4()
				if err != nil {
					return "", err
				}
				if utf16.IsSurrogate(r) {
					lo, ok, err2 := p.lowSurrogate()
					if err2 != nil {
						return "", err2
					}
					if !ok {
						return "", fmt.Errorf("%w: unpaired surrogate escape", ErrSyntax)
					}
					r = utf16.DecodeRune(r, lo)
				}
				if r == utf8.RuneError {
					return "", fmt.Errorf("%w: invalid escape", ErrSyntax)
				}
				b.WriteRune(r)
			default:
				return "", fmt.Errorf("%w: invalid escape %q", ErrSyntax, rune(e))
			}
		case c < 0x20:
			// Control characters are accepted in the input and re-escaped on
			// output, so canonicalization stays idempotent.
			b.WriteByte(c)
			p.i++
		default:
			_, size := utf8.DecodeRuneInString(p.s[p.i:])
			b.WriteString(p.s[p.i : p.i+size])
			p.i += size
		}
	}
}

func (p *parser) hex4() (rune, error) {
	if p.i+4 > len(p.s) {
		return 0, fmt.Errorf("%w: truncated unicode escape", ErrSyntax)
	}
	hex := p.s[p.i : p.i+4]
	for i := 0; i < 4; i++ {
		c := hex[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return 0, fmt.Errorf("%w: invalid unicode escape", ErrSyntax)
		}
	}
	v, err := strconv.ParseUint(hex, 16, 32)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid unicode escape", ErrSyntax)
	}
	p.i += 4
	return rune(v), nil
}

// lowSurrogate consumes a following \uDC00-\uDFFF escape, if present. The
// parser position is only advanced when a complete low surrogate follows.
func (p *parser) lowSurrogate() (rune, bool, error) {
	if p.i+6 > len(p.s) || p.s[p.i] != '\\' || p.s[p.i+1] != 'u' {
		return 0, false, nil
	}
	hex := p.s[p.i+2 : p.i+6]
	for i := 0; i < 4; i++ {
		c := hex[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return 0, false, nil
		}
	}
	v, err := strconv.ParseUint(hex, 16, 32)
	if err != nil {
		return 0, false, nil
	}
	if v < 0xdc00 || v > 0xdfff {
		return 0, false, nil
	}
	p.i += 6
	return rune(v), true, nil
}

// number parses a JSON number literal. Only integers within 2^53-1 are
// accepted; fractions, exponents and larger values are ErrNumber.
func (p *parser) number() (any, error) {
	start := p.i
	if p.peek() == '-' {
		p.i++
	}
	if p.eof() {
		return nil, fmt.Errorf("%w: truncated number", ErrSyntax)
	}
	c := p.peek()
	if c == '0' {
		p.i++
		if !p.eof() && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
			return nil, fmt.Errorf("%w: leading zero in number", ErrSyntax)
		}
	} else if c >= '1' && c <= '9' {
		for !p.eof() && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
			p.i++
		}
	} else {
		return nil, fmt.Errorf("%w: invalid number", ErrSyntax)
	}
	if !p.eof() && p.s[p.i] == '.' {
		return nil, ErrNumber
	}
	if !p.eof() && (p.s[p.i] == 'e' || p.s[p.i] == 'E') {
		return nil, ErrNumber
	}
	lit := p.s[start:p.i]
	n, err := strconv.ParseInt(lit, 10, 64)
	if err != nil {
		return nil, ErrNumber
	}
	if n > maxSafeInt || n < -maxSafeInt {
		return nil, ErrNumber
	}
	return n, nil
}

func encodeValue(buf []byte, v any) ([]byte, error) {
	switch t := v.(type) {
	case nil:
		return append(buf, "null"...), nil
	case bool:
		if t {
			return append(buf, "true"...), nil
		}
		return append(buf, "false"...), nil
	case int64:
		return strconv.AppendInt(buf, t, 10), nil
	case string:
		return appendString(buf, t), nil
	case []any:
		buf = append(buf, '[')
		for i, el := range t {
			if i > 0 {
				buf = append(buf, ',')
			}
			var err error
			buf, err = encodeValue(buf, el)
			if err != nil {
				return nil, err
			}
		}
		return append(buf, ']'), nil
	case map[string]any:
		return encodeObject(buf, t)
	default:
		return nil, fmt.Errorf("%w: %T", ErrUnsupportedType, v)
	}
}

func encodeObject(buf []byte, obj map[string]any) ([]byte, error) {
	type member struct {
		key   string
		units []uint16
	}
	members := make([]member, 0, len(obj))
	for k := range obj {
		members = append(members, member{key: k, units: utf16.Encode([]rune(k))})
	}
	sort.Slice(members, func(i, j int) bool {
		return lessUTF16(members[i].units, members[j].units)
	})
	buf = append(buf, '{')
	for i, m := range members {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendString(buf, m.key)
		buf = append(buf, ':')
		var err error
		buf, err = encodeValue(buf, obj[m.key])
		if err != nil {
			return nil, err
		}
	}
	return append(buf, '}'), nil
}

// lessUTF16 compares two UTF-16 code unit sequences, the JCS key order.
func lessUTF16(a, b []uint16) bool {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}

// appendString writes s as a JCS quoted string: only " and \ and the control
// characters below 0x20 are escaped, everything else stays raw.
func appendString(buf []byte, s string) []byte {
	buf = append(buf, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			buf = append(buf, c)
			continue
		}
		switch c {
		case '"':
			buf = append(buf, '\\', '"')
		case '\\':
			buf = append(buf, '\\', '\\')
		case '\b':
			buf = append(buf, '\\', 'b')
		case '\f':
			buf = append(buf, '\\', 'f')
		case '\n':
			buf = append(buf, '\\', 'n')
		case '\r':
			buf = append(buf, '\\', 'r')
		case '\t':
			buf = append(buf, '\\', 't')
		default:
			if c < 0x20 {
				buf = append(buf, '\\', 'u', '0', '0', hexLower[c>>4], hexLower[c&0x0f])
				continue
			}
			buf = append(buf, c)
		}
	}
	return append(buf, '"')
}
