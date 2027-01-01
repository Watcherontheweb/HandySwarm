package canon

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

// mustCanonical fails the test when Canonicalize reports an error.
func mustCanonical(t *testing.T, raw string) []byte {
	t.Helper()
	out, err := Canonicalize([]byte(raw))
	if err != nil {
		t.Fatalf("Canonicalize(%q) unexpected error: %v", raw, err)
	}
	return out
}

func TestG2Canon_KeyOrdering(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "ascii case sensitive order",
			raw:  `{"b":1,"a":2,"B":3,"A":4}`,
			want: `{"A":4,"B":3,"a":2,"b":1}`,
		},
		{
			name: "nested objects sorted independently",
			raw:  `{"z":{"y":1,"b":2},"a":[]}`,
			want: `{"a":[],"z":{"b":2,"y":1}}`,
		},
		{
			name: "utf16 order puts astral key before halfwidth",
			// U+1F600 is D83D DE00 in UTF-16 and U+FFFD is FFFD, so the astral
			// key sorts first. The canonical output keeps the astral key raw.
			raw:  "{\"￾\":1,\"\U0001F600\":2}",
			want: "{\"😀\":2,\"￾\":1}",
		},
		{
			name: "utf16 order differs from utf8 byte order",
			raw:  "{\"￾\":1,\"\U0001F600\":2}",
			want: "{\"😀\":2,\"￾\":1}",
		},
		{
			name: "empty object stays empty",
			raw:  `{ }`,
			want: `{}`,
		},
		{
			name: "whitespace removed everywhere",
			raw:  "{\n  \"a\" : [ 1 , 2 ] ,\n  \"b\" : {}\n}\n",
			want: `{"a":[1,2],"b":{}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := string(mustCanonical(t, tc.raw))
			if got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestG2Canon_KeyOrdering_UTF16IsNotUTF8Bytes(t *testing.T) {
	// The canonical form must order by UTF-16 code units, not by UTF-8 bytes.
	// U+FFFD is FFFD in UTF-16 and EF BF BD in UTF-8; U+1F600 is D83D DE00 in
	// UTF-16 and F0 9F 98 80 in UTF-8. UTF-8 byte order puts U+FFFD first,
	// UTF-16 order puts the astral key first, so the two orders disagree.
	raw := "{\"￾\":1,\"\U0001F600\":2}"
	got := mustCanonical(t, raw)
	want := "{\"😀\":2,\"￾\":1}"
	if string(got) != want {
		t.Fatalf("got %q, want %q", string(got), want)
	}
	// The astral key must come first even though its UTF-8 bytes sort last.
	if !bytes.HasPrefix(got, []byte("{\"😀\"")) {
		t.Fatalf("astral key not first: %s", string(got))
	}
	// And the plain UTF-8 byte order of the same two keys is the reverse.
	if bytes.Compare([]byte("￾"), []byte("😀")) >= 0 {
		t.Fatalf("test premise broken: utf8 order is not the reverse")
	}
}

func TestG2Canon_Escaping(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "short escapes kept short",
			raw:  `"\b\t\n\f\r\"\\"`,
			want: "\"\\b\\t\\n\\f\\r\\\"\\\\\"",
		},
		{
			name: "solidus is not escaped",
			raw:  `"\/"`,
			want: `"/"`,
		},
		{
			name: "control characters use lowercase u escapes",
			raw:  "\"\\u0000\\u0001\\u001f\"",
			want: "\"\\u0000\\u0001\\u001f\"",
		},
		{
			name: "uppercase u escape is lowercased",
			raw:  "\"\\u001F\"",
			want: "\"\\u001f\"",
		},
		{
			name: "delete is not escaped",
			raw:  "\"\x7f\"",
			want: "\"\x7f\"",
		},
		{
			name: "quote and backslash inside longer string",
			raw:  `"a\"b\\c"`,
			want: "\"a\\\"b\\\\c\"",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := string(mustCanonical(t, tc.raw))
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestG2Canon_Escaping_ControlByteTable(t *testing.T) {
	// Every byte below 0x20 must be escaped, and nothing at or above 0x20
	// except the quote and the backslash.
	for b := 0; b < 0x80; b++ {
		raw := []byte{'"', byte(b), '"'}
		if b == '"' || b == '\\' {
			// a bare quote or backslash inside quotes is not valid JSON; the
			// escaped forms are covered by the escaping table test above
			if _, err := Canonicalize(raw); err == nil {
				t.Fatalf("byte %#02x: invalid JSON string accepted", b)
			}
			continue
		}
		got, err := Canonicalize(raw)
		if err != nil {
			t.Fatalf("byte %#02x: unexpected error %v", b, err)
		}
		if b < 0x20 {
			want := fmt.Sprintf("\"\\%s\"", shortEscape(byte(b)))
			if string(got) != want {
				t.Fatalf("byte %#02x: got %q, want %q", b, string(got), want)
			}
			continue
		}
		if !bytes.Equal(got, raw) {
			t.Fatalf("byte %#02x: got %q, want raw passthrough", b, string(got))
		}
	}
}

func shortEscape(b byte) string {
	switch b {
	case '\b':
		return "b"
	case '\t':
		return "t"
	case '\n':
		return "n"
	case '\f':
		return "f"
	case '\r':
		return "r"
	}
	return fmt.Sprintf("u00%02x", b)
}

func TestG2Canon_UnicodeRaw(t *testing.T) {
	cases := []string{
		`"hello world"`,
		`"café s"`,
		`"日本語"`,
		"\"\U0001F600\U0001F680\"",
		`"node-a.example"`,
	}
	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			got := string(mustCanonical(t, raw))
			if got != raw {
				t.Fatalf("got %q, want unchanged %q", got, raw)
			}
		})
	}
}

func TestG2Canon_UnicodeEscapesBecomeRaw(t *testing.T) {
	got := string(mustCanonical(t, "\"\\u0061\\u00e9\\ud83d\\ude00\""))
	want := "\"aé\U0001F600\""
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestG2Canon_Numbers(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"0", "0"},
		{"-0", "0"},
		{"1", "1"},
		{"-1", "-1"},
		{"9007199254740991", "9007199254740991"},
		{"-9007199254740991", "-9007199254740991"},
		{"[0,-1,1000000]", "[0,-1,1000000]"},
	}
	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			got := string(mustCanonical(t, tc.raw))
			if got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestG2Canon_Refuse_DuplicateKey(t *testing.T) {
	cases := []string{
		`{"a":1,"a":2}`,
		`{"a":1,"b":2,"a":3}`,
		`{"outer":{"k":1,"k":2}}`,
		`[{"k":1,"k":2}]`,
	}
	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			_, err := Canonicalize([]byte(raw))
			if !errors.Is(err, ErrDuplicateKey) {
				t.Fatalf("got err %v, want ErrDuplicateKey", err)
			}
		})
	}
}

func TestG2Canon_Refuse_Float(t *testing.T) {
	cases := []string{
		`1.5`,
		`{"a":2.5}`,
		`[0.0]`,
		`-0.5`,
	}
	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			_, err := Canonicalize([]byte(raw))
			if !errors.Is(err, ErrNumber) {
				t.Fatalf("got err %v, want ErrNumber", err)
			}
		})
	}
}

func TestG2Canon_Refuse_Exponent(t *testing.T) {
	cases := []string{
		`1e3`,
		`{"a":1E3}`,
		`[2e-1]`,
		`1e400`,
	}
	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			_, err := Canonicalize([]byte(raw))
			if !errors.Is(err, ErrNumber) {
				t.Fatalf("got err %v, want ErrNumber", err)
			}
		})
	}
}

func TestG2Canon_Refuse_TooLargeInteger(t *testing.T) {
	cases := []string{
		`9007199254740992`,
		`-9007199254740992`,
		`9223372036854775807`,
		`{"seq":9007199254740992}`,
		`[9007199254740992]`,
	}
	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			_, err := Canonicalize([]byte(raw))
			if !errors.Is(err, ErrNumber) {
				t.Fatalf("got err %v, want ErrNumber", err)
			}
		})
	}
}

func TestG2Canon_Refuse_NaN(t *testing.T) {
	cases := []string{`NaN`, `Infinity`, `{"a":NaN}`, `[NaN]`}
	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			_, err := Canonicalize([]byte(raw))
			if err == nil {
				t.Fatalf("expected an error for %s", raw)
			}
			if !errors.Is(err, ErrSyntax) && !errors.Is(err, ErrNumber) {
				t.Fatalf("got err %v, want ErrSyntax or ErrNumber", err)
			}
		})
	}
}

func TestG2Canon_Refuse_BadUTF8(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
	}{
		{"in string value", []byte("{\"a\":\"" + string([]byte{0xff}) + "\"}")},
		{"in key", []byte("{\"a" + string([]byte{0x80}) + "\":1}")},
		{"bare", []byte{0xc3, 0x28}},
		{"lone surrogate encoding", []byte("\"" + string([]byte{0xed, 0xa0, 0x80}) + "\"")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Canonicalize(tc.raw)
			if !errors.Is(err, ErrInvalidUTF8) {
				t.Fatalf("got err %v, want ErrInvalidUTF8", err)
			}
		})
	}
}

func TestG2Canon_Refuse_TrailingGarbage(t *testing.T) {
	cases := []string{
		`{"a":1} garbage`,
		`{"a":1}{}`,
		`1 2`,
		`[1] x`,
		`{"a":1}}`,
		`null,null`,
	}
	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			_, err := Canonicalize([]byte(raw))
			if !errors.Is(err, ErrTrailingData) {
				t.Fatalf("got err %v, want ErrTrailingData", err)
			}
		})
	}
}

func TestG2Canon_Refuse_Syntax(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"empty", ``},
		{"whitespace only", "   \n\t "},
		{"unterminated object", `{"a":1`},
		{"unterminated array", `[1,2`},
		{"unquoted key", `{a:1}`},
		{"single quotes", `{'a':1}`},
		{"trailing comma", `{"a":1,}`},
		{"leading zero", `01`},
		{"non string key", `{1:2}`},
		{"bare word", `truee`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Canonicalize([]byte(tc.raw))
			if err == nil {
				t.Fatalf("expected an error for %q", tc.raw)
			}
		})
	}
}

func TestG2Canon_Idempotent(t *testing.T) {
	inputs := []string{
		`{"b":[1,2,{"d":null,"c":true}],"a":"x"}`,
		"{\"\U0001F600\":1,\"￾\":2,\"A\":3}",
		`["\/","\b",""]`,
		`{"n":-9007199254740991}`,
		`[]`,
		`{}`,
		`null`,
		`"plain"`,
	}
	for _, raw := range inputs {
		t.Run(raw, func(t *testing.T) {
			first := mustCanonical(t, raw)
			second := mustCanonical(t, string(first))
			if !bytes.Equal(first, second) {
				t.Fatalf("not idempotent: %q then %q", first, second)
			}
			third := mustCanonical(t, string(second))
			if !bytes.Equal(second, third) {
				t.Fatalf("not idempotent on third pass: %q then %q", second, third)
			}
		})
	}
}

func TestG2Canon_Marshal_StructAndMapAgree(t *testing.T) {
	type payload struct {
		Note string `json:"note"`
	}
	type entry struct {
		Type    string            `json:"type"`
		Seq     int64             `json:"seq"`
		Owner   string            `json:"owner"`
		Payload payload           `json:"payload"`
		Flags   map[string]bool   `json:"flags"`
		Tags    []string          `json:"tags"`
		Empty   map[string]string `json:"empty"`
	}
	v := entry{
		Type:    "log.append",
		Seq:     7,
		Owner:   "owner-1",
		Payload: payload{Note: "hello"},
		Flags:   map[string]bool{"z": true, "a": false},
		Tags:    []string{"b", "a"},
		Empty:   map[string]string{},
	}
	fromStruct, err := Marshal(v)
	if err != nil {
		t.Fatalf("Marshal(struct): %v", err)
	}
	fromMap, err := Marshal(map[string]any{
		"type":    "log.append",
		"seq":     7,
		"owner":   "owner-1",
		"payload": map[string]any{"note": "hello"},
		"flags":   map[string]any{"z": true, "a": false},
		"tags":    []any{"b", "a"},
		"empty":   map[string]any{},
	})
	if err != nil {
		t.Fatalf("Marshal(map): %v", err)
	}
	if !bytes.Equal(fromStruct, fromMap) {
		t.Fatalf("struct and map disagree:\n%s\n%s", fromStruct, fromMap)
	}
	want := `{"empty":{},"flags":{"a":false,"z":true},"owner":"owner-1","payload":{"note":"hello"},"seq":7,"tags":["b","a"],"type":"log.append"}`
	if string(fromStruct) != want {
		t.Fatalf("got %s, want %s", fromStruct, want)
	}
}

func TestG2Canon_Marshal_RejectsFloat(t *testing.T) {
	_, err := Marshal(map[string]any{"ratio": 1.5})
	if !errors.Is(err, ErrNumber) {
		t.Fatalf("got err %v, want ErrNumber", err)
	}
	_, err = Marshal(float64(2))
	if err != nil {
		t.Fatalf("whole float64(2) should marshal, got %v", err)
	}
}

func TestG2Canon_Marshal_IsCanonical(t *testing.T) {
	out, err := Marshal(map[string]any{"b": 1, "a": map[string]any{"z": "￾", "a": "\U0001F600"}})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	again := mustCanonical(t, string(out))
	if !bytes.Equal(out, again) {
		t.Fatalf("Marshal output is not canonical: %q vs %q", out, again)
	}
}

func TestG2Canon_EntryHash_SignaturesExcluded(t *testing.T) {
	base := `{"type":"log.append","seq":1,"owner":"owner-1"}`
	signed := `{"type":"log.append","seq":1,"owner":"owner-1","signatures":[{"device":"device-1","sig":"abc"}]}`
	emptySigs := `{"signatures":[],"type":"log.append","seq":1,"owner":"owner-1"}`

	hBase, err := EntryHash("node/entry", []byte(base))
	if err != nil {
		t.Fatalf("EntryHash(base): %v", err)
	}
	hSigned, err := EntryHash("node/entry", []byte(signed))
	if err != nil {
		t.Fatalf("EntryHash(signed): %v", err)
	}
	hEmpty, err := EntryHash("node/entry", []byte(emptySigs))
	if err != nil {
		t.Fatalf("EntryHash(emptySigs): %v", err)
	}
	if hBase != hSigned {
		t.Fatalf("signatures changed the hash: %x vs %x", hBase, hSigned)
	}
	if hBase != hEmpty {
		t.Fatalf("empty signatures changed the hash: %x vs %x", hBase, hEmpty)
	}

	other := `{"type":"log.append","seq":2,"owner":"owner-1"}`
	hOther, err := EntryHash("node/entry", []byte(other))
	if err != nil {
		t.Fatalf("EntryHash(other): %v", err)
	}
	if hBase == hOther {
		t.Fatalf("different entries produced the same hash %x", hBase)
	}
}

func TestG2Canon_EntryHash_PrefixSeparation(t *testing.T) {
	entry := `{"type":"log.append","seq":1}`
	hA, err := EntryHash("prefix-a", []byte(entry))
	if err != nil {
		t.Fatalf("EntryHash: %v", err)
	}
	hB, err := EntryHash("prefix-b", []byte(entry))
	if err != nil {
		t.Fatalf("EntryHash: %v", err)
	}
	if hA == hB {
		t.Fatalf("different prefixes produced the same hash %x", hA)
	}
	hEmptyPrefix, err := EntryHash("", []byte(entry))
	if err != nil {
		t.Fatalf("EntryHash: %v", err)
	}
	if hEmptyPrefix == hA {
		t.Fatalf("empty prefix collided with prefix-a %x", hEmptyPrefix)
	}
}

func TestG2Canon_EntryHash_MatchesManualDigest(t *testing.T) {
	entry := `  {"seq":  2, "type" : "log.append" }  `
	prefix := "node/entry/v1"
	h, err := EntryHash(prefix, []byte(entry))
	if err != nil {
		t.Fatalf("EntryHash: %v", err)
	}
	canonical := mustCanonical(t, `{"seq":2,"type":"log.append"}`)
	digest := sha256.Sum256(append(append([]byte(prefix), 0x00), canonical...))
	if h != digest {
		t.Fatalf("got %x, want %x", h, digest)
	}
}

func TestG2Canon_EntryHash_IgnoresFormatting(t *testing.T) {
	a := `{"a":1,"b":{"c":[1,2]}}`
	b := "{\n\t\"b\": { \"c\" : [ 1, 2 ] },\n\t\"a\" : 1\n}\n"
	hA, err := EntryHash("p", []byte(a))
	if err != nil {
		t.Fatalf("EntryHash: %v", err)
	}
	hB, err := EntryHash("p", []byte(b))
	if err != nil {
		t.Fatalf("EntryHash: %v", err)
	}
	if hA != hB {
		t.Fatalf("formatting changed the hash: %x vs %x", hA, hB)
	}
}

func TestG2Canon_EntryHash_RejectsBadInput(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want error
	}{
		{"duplicate key", `{"a":1,"a":2}`, ErrDuplicateKey},
		{"float", `{"a":1.5}`, ErrNumber},
		{"exponent", `{"a":1e3}`, ErrNumber},
		{"too large", `{"a":9007199254740992}`, ErrNumber},
		{"trailing", `{"a":1} x`, ErrTrailingData},
		{"empty", ``, ErrSyntax},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := EntryHash("p", []byte(tc.raw))
			if !errors.Is(err, tc.want) {
				t.Fatalf("got err %v, want %v", err, tc.want)
			}
		})
	}
}

func TestG2Canon_EntryHash_NonObjectTopLevel(t *testing.T) {
	h, err := EntryHash("p", []byte(`[1,2,3]`))
	if err != nil {
		t.Fatalf("EntryHash: %v", err)
	}
	if h == ([32]byte{}) {
		t.Fatalf("hash is all zeroes")
	}
}

func TestG2Canon_EntryHash_DeterministicAcrossRuns(t *testing.T) {
	entry := `{"owner":"owner-1","agent":"agent-1","device":"device-1","seq":42,"type":"log.append"}`
	first, err := EntryHash("node/entry", []byte(entry))
	if err != nil {
		t.Fatalf("EntryHash: %v", err)
	}
	for i := 0; i < 8; i++ {
		next, err := EntryHash("node/entry", []byte(entry))
		if err != nil {
			t.Fatalf("EntryHash: %v", err)
		}
		if next != first {
			t.Fatalf("hash not deterministic: %x vs %x", next, first)
		}
	}
	if len(hex.EncodeToString(first[:])) != 64 {
		t.Fatalf("unexpected hex length")
	}
}

func TestG2Canon_CanonicalizeRoundTripsThroughStdlib(t *testing.T) {
	raw := `{"b":1,"a":[{"x":null,"y":true},{"z":"￾"}]}`
	canonical := mustCanonical(t, raw)
	var back map[string]any
	if err := json.Unmarshal(canonical, &back); err != nil {
		t.Fatalf("canonical output does not parse: %v", err)
	}
	if back["a"] == nil {
		t.Fatalf("canonical output lost data")
	}
}
