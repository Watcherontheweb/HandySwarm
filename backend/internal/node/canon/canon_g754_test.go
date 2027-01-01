package canon

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

// g754Canonical runs Canonicalize on in and compares the canonical bytes with
// want. Every case here calls production code and asserts the documented
// result; nothing is skipped.
func g754Canonical(t *testing.T, in, want string) {
	t.Helper()
	got, err := Canonicalize([]byte(in))
	if err != nil {
		t.Fatalf("Canonicalize(%q) returned error %v, want canonical bytes %q", in, err, want)
	}
	if string(got) != want {
		t.Errorf("Canonicalize(%q) = %q, want %q", in, string(got), want)
	}
}

// g754CanonicalErr runs Canonicalize on in and requires the sentinel want and
// no bytes.
func g754CanonicalErr(t *testing.T, in string, want error) {
	t.Helper()
	got, err := Canonicalize([]byte(in))
	if !errors.Is(err, want) {
		t.Fatalf("Canonicalize(%q) error = %v, want %v", in, err, want)
	}
	if got != nil {
		t.Errorf("Canonicalize(%q) returned bytes %q together with error %v, want nil bytes", in, string(got), err)
	}
}

func TestG3Canon_CanonicalizeScalarsAndEmptyContainers(t *testing.T) {
	cases := []struct{ in, want string }{
		{"null", "null"},
		{"true", "true"},
		{"false", "false"},
		{"  7  ", "7"},
		{"\"node-a\"", "\"node-a\""},
		{"[]", "[]"},
		{"{}", "{}"},
		{"[ ]", "[]"},
		{"{ }", "{}"},
		{"[1,[2,{}],null,true]", "[1,[2,{}],null,true]"},
		{"\n\t\r 7 \n", "7"},
	}
	for _, c := range cases {
		g754Canonical(t, c.in, c.want)
	}
}

func TestG3Canon_CanonicalizeRefusesWhitespaceOnlyInput(t *testing.T) {
	// Whitespace only is not a JSON value at all.
	g754CanonicalErr(t, "", ErrSyntax)
	g754CanonicalErr(t, "\n\t\r ", ErrSyntax)
	g754CanonicalErr(t, "   ", ErrSyntax)
}

func TestG3Canon_CanonicalizeStripsSurroundingWhitespace(t *testing.T) {
	// Whitespace around the top level value is insignificant: it is accepted
	// in the input and never appears in the canonical form.
	g754Canonical(t, `{"a":1} `, `{"a":1}`)
	g754Canonical(t, " \t\n {\"a\":1}\r\n ", `{"a":1}`)
	g754Canonical(t, "[1, 2]  \n", "[1,2]")
}

func TestG3Canon_CanonicalizeSortsKeysAndRemovesWhitespace(t *testing.T) {
	g754Canonical(t,
		"{\n  \"zebra\": 1,\n  \"Alpha\": 2,\n  \"beta\": [ 3 , 4 ]\n}",
		`{"Alpha":2,"beta":[3,4],"zebra":1}`)
}

func TestG3Canon_CanonicalizeOrdersKeysByUTF16CodeUnits(t *testing.T) {
	// Keys are ordered by their UTF-16 code units: "A" (0041) before "a"
	// (0061) before "b" (0062) before U+00E9 (00E9) before the astral
	// character U+1F600 (D83D DE00). A key that is a prefix of another sorts
	// first, and the empty key sorts before everything.
	g754Canonical(t,
		`{"b":2,"A":3,"a":4,"é":5,"\ud83d\ude00":6}`,
		"{\"A\":3,\"a\":4,\"b\":2,\"é\":5,\"\U0001F600\":6}")
	g754Canonical(t,
		`{"ab":2,"a":3,"":4,"B":5}`,
		`{"":4,"B":5,"a":3,"ab":2}`)
}

func TestG3Canon_CanonicalizeNormalizesEscapeForms(t *testing.T) {
	// Input uses \/ and \u0041; the canonical form keeps "/" and "A" raw and
	// re-escapes every control character with the JCS escape set.
	g754Canonical(t,
		`{"a":"\/\u0041\n\t\b\f\r\\\"\u0001"}`,
		"{\"a\":\"/A\\n\\t\\b\\f\\r\\\\\\\"\\u0001\"}")

	// A raw control character in the input is accepted and re-escaped.
	g754Canonical(t, "{\"a\":\"\x01\"}", "{\"a\":\"\\u0001\"}")
	// A raw DEL byte stays raw: it is not below 0x20.
	g754Canonical(t, "\"\x7f\"", "\"\x7f\"")
	// Non-ASCII stays raw, no \u escaping on output.
	g754Canonical(t, "\"\\u00e9\\u65e5\"", "\"é日\"")
}

func TestG3Canon_CanonicalizeIsIdempotent(t *testing.T) {
	inputs := []string{
		`{"b":[1,{"d":null,"c":true}],"a":"x\/y"}`,
		`{"\ud83d\ude00":1,"a":2}`,
		`[[[[1]]],{"":[]}]`,
		"{\"a\":\"\x01\"}",
	}
	for _, in := range inputs {
		once, err := Canonicalize([]byte(in))
		if err != nil {
			t.Fatalf("Canonicalize(%q) returned error %v", in, err)
		}
		twice, err := Canonicalize(once)
		if err != nil {
			t.Fatalf("Canonicalize of canonical form %q returned error %v", string(once), err)
		}
		if !bytes.Equal(once, twice) {
			t.Errorf("canonicalization is not idempotent for %q: %q then %q", in, string(once), string(twice))
		}
		if strings.ContainsAny(string(once), " \t\n\r") {
			t.Errorf("canonical form %q of %q contains insignificant whitespace", string(once), in)
		}
	}
}

func TestG3Canon_CanonicalizeAcceptsSafeIntegersOnly(t *testing.T) {
	g754Canonical(t, "0", "0")
	g754Canonical(t, "-0", "0")
	g754Canonical(t, "9007199254740991", "9007199254740991")
	g754Canonical(t, "-9007199254740991", "-9007199254740991")
	g754Canonical(t, `{"seq":9007199254740991}`, `{"seq":9007199254740991}`)
}

func TestG3Canon_CanonicalizeRefusesBadNumbers(t *testing.T) {
	cases := []struct {
		in   string
		want error
	}{
		{"1.0", ErrNumber},
		{"-1.5", ErrNumber},
		{"1e3", ErrNumber},
		{"1E3", ErrNumber},
		{"1e-3", ErrNumber},
		{"9007199254740992", ErrNumber},
		{"-9007199254740992", ErrNumber},
		{"123456789012345678901234567890", ErrNumber},
		{"01", ErrSyntax},
		{"00", ErrSyntax},
		{"-", ErrSyntax},
		{"- 1", ErrSyntax},
		{"1.2.3", ErrNumber},
	}
	for _, c := range cases {
		g754CanonicalErr(t, c.in, c.want)
	}
}

func TestG3Canon_CanonicalizeRefusesDuplicateKeys(t *testing.T) {
	g754CanonicalErr(t, `{"a":1,"a":2}`, ErrDuplicateKey)
	g754CanonicalErr(t, `{"b":{"c":1,"c":2}}`, ErrDuplicateKey)
	// The same key spelled with a unicode escape is still a duplicate.
	g754CanonicalErr(t, `{"a":1,"\u0061":2}`, ErrDuplicateKey)
	g754CanonicalErr(t, `{"":1,"":2}`, ErrDuplicateKey)
}

func TestG3Canon_CanonicalizeRefusesTrailingData(t *testing.T) {
	// Only real bytes after the top level value are trailing data; the parser
	// skips insignificant whitespace first.
	g754CanonicalErr(t, `{"a":1}{}`, ErrTrailingData)
	g754CanonicalErr(t, `[1] x`, ErrTrailingData)
	g754CanonicalErr(t, `null null`, ErrTrailingData)
	g754CanonicalErr(t, `1 2`, ErrTrailingData)
	g754CanonicalErr(t, `{"a":1} {"b":2}`, ErrTrailingData)
	g754CanonicalErr(t, `"a" "b"`, ErrTrailingData)
}

func TestG3Canon_CanonicalizeRefusesInvalidUTF8(t *testing.T) {
	g754CanonicalErr(t, string([]byte{0x7b, 0xff, 0x7d}), ErrInvalidUTF8)
	g754CanonicalErr(t, string([]byte{'"', 0xc3, 0x28, '"'}), ErrInvalidUTF8)
}

func TestG3Canon_CanonicalizeRefusesMalformedSyntax(t *testing.T) {
	cases := []string{
		"{",
		"[",
		`{"a"}`,
		`{"a" 1}`,
		`{"a":}`,
		`{"a":1,}`,
		`{a:1}`,
		`{"a":1 "b":2}`,
		`[1 2]`,
		`[1,]`,
		`[,1]`,
		`"abc`,
		`"abc\`,
		`"\q"`,
		`"\u12"`,
		`"\uZZZZ"`,
		`tru`,
		`fals`,
		`nul`,
		`@`,
		`'a'`,
	}
	for _, in := range cases {
		g754CanonicalErr(t, in, ErrSyntax)
	}
}

func TestG3Canon_CanonicalizeAcceptsPairedSurrogateEscape(t *testing.T) {
	g754Canonical(t, `"\ud83d\ude00"`, "\"\U0001F600\"")
	// A high surrogate followed by a non-surrogate escape is refused.
	g754CanonicalErr(t, `"\ud83d\u0041"`, ErrSyntax)
	// A lone high surrogate at the end of the string is refused too.
	g754CanonicalErr(t, `"\ud83d"`, ErrSyntax)
}

func TestG3Canon_MarshalEncodesStructsAndMapsCanonically(t *testing.T) {
	type g754Entry struct {
		Zebra string `json:"zebra"`
		Alpha int64  `json:"alpha"`
		Nil   *int64 `json:"nil,omitempty"`
	}
	got, err := Marshal(g754Entry{Zebra: "b", Alpha: 2})
	if err != nil {
		t.Fatalf("Marshal returned error %v", err)
	}
	if string(got) != `{"alpha":2,"zebra":"b"}` {
		t.Errorf("Marshal = %q, want %q", string(got), `{"alpha":2,"zebra":"b"}`)
	}

	got, err = Marshal(map[string]any{"b": 1, "a": []int{2, 3}, "C": true})
	if err != nil {
		t.Fatalf("Marshal of map returned error %v", err)
	}
	if string(got) != `{"C":true,"a":[2,3],"b":1}` {
		t.Errorf("Marshal of map = %q, want %q", string(got), `{"C":true,"a":[2,3],"b":1}`)
	}

	got, err = Marshal(nil)
	if err != nil {
		t.Fatalf("Marshal(nil) returned error %v", err)
	}
	if string(got) != "null" {
		t.Errorf("Marshal(nil) = %q, want %q", string(got), "null")
	}
}

func TestG3Canon_MarshalRefusesFloats(t *testing.T) {
	cases := []any{
		1.5,
		float32(1.5),
		1e20,
		map[string]any{"x": 0.25},
	}
	for _, v := range cases {
		got, err := Marshal(v)
		if !errors.Is(err, ErrNumber) {
			t.Fatalf("Marshal(%v) error = %v (bytes %q), want %v", v, err, string(got), ErrNumber)
		}
		if got != nil {
			t.Errorf("Marshal(%v) returned bytes %q with error %v, want nil bytes", v, string(got), err)
		}
	}
	// An integral float renders as an integer literal and is accepted.
	got, err := Marshal(float64(3))
	if err != nil {
		t.Fatalf("Marshal(float64(3)) returned error %v", err)
	}
	if string(got) != "3" {
		t.Errorf("Marshal(float64(3)) = %q, want %q", string(got), "3")
	}
}

func TestG3Canon_MarshalReportsEncodingFailure(t *testing.T) {
	got, err := Marshal(make(chan int))
	if err == nil {
		t.Fatalf("Marshal of a channel returned no error, bytes %q", string(got))
	}
	if !strings.Contains(err.Error(), "canon: marshal") {
		t.Errorf("Marshal of a channel error = %q, want it to mention %q", err.Error(), "canon: marshal")
	}
	if got != nil {
		t.Errorf("Marshal of a channel returned bytes %q, want nil", string(got))
	}
}

func TestG3Canon_MarshalKeepsSignaturesMember(t *testing.T) {
	// Marshal does not strip anything; only EntryHash does.
	got, err := Marshal(map[string]any{"signatures": map[string]any{}, "id": "e-1"})
	if err != nil {
		t.Fatalf("Marshal returned error %v", err)
	}
	if string(got) != `{"id":"e-1","signatures":{}}` {
		t.Errorf("Marshal = %q, want %q", string(got), `{"id":"e-1","signatures":{}}`)
	}
}

// g754WantHash computes the documented preimage: prefix, one 0x00 byte, then
// the canonical entry bytes.
func g754WantHash(t *testing.T, prefix, canonical string) [32]byte {
	t.Helper()
	h := sha256.New()
	h.Write([]byte(prefix))
	h.Write([]byte{0x00})
	h.Write([]byte(canonical))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func TestG3Canon_EntryHashMatchesDocumentedPreimage(t *testing.T) {
	got, err := EntryHash("skein-entry-v1", []byte(`{"b":2,"a":1}`))
	if err != nil {
		t.Fatalf("EntryHash returned error %v", err)
	}
	want := g754WantHash(t, "skein-entry-v1", `{"a":1,"b":2}`)
	if got != want {
		t.Errorf("EntryHash = %x, want %x", got, want)
	}

	// An empty prefix still hashes the 0x00 separator byte.
	got, err = EntryHash("", []byte(`{"a":1}`))
	if err != nil {
		t.Fatalf("EntryHash with empty prefix returned error %v", err)
	}
	if want := g754WantHash(t, "", `{"a":1}`); got != want {
		t.Errorf("EntryHash with empty prefix = %x, want %x", got, want)
	}
}

func TestG3Canon_EntryHashIgnoresTopLevelSignatures(t *testing.T) {
	signed, err := EntryHash("skein-entry-v1", []byte(`{"signatures":{"node-a":"00"},"id":"e-1"}`))
	if err != nil {
		t.Fatalf("EntryHash of signed entry returned error %v", err)
	}
	bare, err := EntryHash("skein-entry-v1", []byte(`{"id":"e-1"}`))
	if err != nil {
		t.Fatalf("EntryHash of bare entry returned error %v", err)
	}
	if signed != bare {
		t.Errorf("EntryHash differs when only the signatures member differs: %x vs %x", signed, bare)
	}
	// An empty signatures member is removed too, so it hashes like the bare
	// entry.
	empty, err := EntryHash("skein-entry-v1", []byte(`{"signatures":{},"id":"e-1"}`))
	if err != nil {
		t.Fatalf("EntryHash with empty signatures returned error %v", err)
	}
	if empty != bare {
		t.Errorf("EntryHash with empty signatures = %x, want %x", empty, bare)
	}
	// A nested signatures member is data and is kept.
	nested, err := EntryHash("skein-entry-v1", []byte(`{"body":{"signatures":[]},"id":"e-1"}`))
	if err != nil {
		t.Fatalf("EntryHash with nested signatures returned error %v", err)
	}
	if want := g754WantHash(t, "skein-entry-v1", `{"body":{"signatures":[]},"id":"e-1"}`); nested != want {
		t.Errorf("EntryHash with nested signatures = %x, want %x", nested, want)
	}
}

func TestG3Canon_EntryHashSeparatesByPrefix(t *testing.T) {
	a, err := EntryHash("prefix-a", []byte(`{"id":"e-1"}`))
	if err != nil {
		t.Fatalf("EntryHash returned error %v", err)
	}
	b, err := EntryHash("prefix-b", []byte(`{"id":"e-1"}`))
	if err != nil {
		t.Fatalf("EntryHash returned error %v", err)
	}
	if a == b {
		t.Errorf("EntryHash did not separate prefixes: both are %x", a)
	}
	// The same entry text with different whitespace hashes the same.
	c, err := EntryHash("prefix-a", []byte("{\n  \"id\": \"e-1\"\n}"))
	if err != nil {
		t.Fatalf("EntryHash returned error %v", err)
	}
	if a != c {
		t.Errorf("EntryHash depends on input whitespace: %x vs %x", a, c)
	}
}

func TestG3Canon_EntryHashAcceptsNonObjectTopLevel(t *testing.T) {
	got, err := EntryHash("skein-entry-v1", []byte("[1, 2]"))
	if err != nil {
		t.Fatalf("EntryHash of an array returned error %v", err)
	}
	if want := g754WantHash(t, "skein-entry-v1", "[1,2]"); got != want {
		t.Errorf("EntryHash of an array = %x, want %x", got, want)
	}
}

func TestG3Canon_EntryHashLeavesInputUnchanged(t *testing.T) {
	raw := []byte(`{"signatures":{"node-a":"00"},"b":2,"a":1}`)
	before := append([]byte(nil), raw...)
	if _, err := EntryHash("skein-entry-v1", raw); err != nil {
		t.Fatalf("EntryHash returned error %v", err)
	}
	if !bytes.Equal(raw, before) {
		t.Errorf("EntryHash modified its input: %q became %q", string(before), string(raw))
	}
}

func TestG3Canon_EntryHashRefusesBadInput(t *testing.T) {
	var zero [32]byte
	cases := []struct {
		in   []byte
		want error
	}{
		{[]byte{0x7b, 0xff, 0x7d}, ErrInvalidUTF8},
		{[]byte(`{"a":1} {}`), ErrTrailingData},
		{[]byte(`{"a":1,"a":2}`), ErrDuplicateKey},
		{[]byte(`{"a":1.5}`), ErrNumber},
		{[]byte(``), ErrSyntax},
		{[]byte(`{"a"`), ErrSyntax},
	}
	for _, c := range cases {
		got, err := EntryHash("skein-entry-v1", c.in)
		if !errors.Is(err, c.want) {
			t.Fatalf("EntryHash(%q) error = %v, want %v", string(c.in), err, c.want)
		}
		if got != zero {
			t.Errorf("EntryHash(%q) returned %x with an error, want the zero hash", string(c.in), got)
		}
	}
}

func TestG3Canon_ErrorTextIsPartOfTheContract(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{ErrSyntax, "canon: invalid JSON syntax"},
		{ErrDuplicateKey, "canon: duplicate object key"},
		{ErrTrailingData, "canon: trailing data after JSON value"},
		{ErrInvalidUTF8, "canon: input is not valid UTF-8"},
		{ErrNumber, "canon: number is not an integer within 2^53-1"},
		{ErrUnsupportedType, "canon: unsupported Go type"},
	}
	for _, c := range cases {
		if c.err.Error() != c.want {
			t.Errorf("error text = %q, want %q", c.err.Error(), c.want)
		}
	}
}
