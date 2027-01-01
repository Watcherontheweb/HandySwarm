package wauthn

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
)

func mustDecode(t *testing.T, in []byte) any {
	t.Helper()
	v, err := DecodeAll(in)
	if err != nil {
		t.Fatalf("DecodeAll(%x) = %v, want ok", in, err)
	}
	return v
}

func mustFail(t *testing.T, in []byte, want error) {
	t.Helper()
	_, err := DecodeAll(in)
	if err == nil {
		t.Fatalf("DecodeAll(%x) = ok, want %v", in, want)
	}
	if want != nil && !errors.Is(err, want) {
		t.Fatalf("DecodeAll(%x) error = %v, want %v", in, err, want)
	}
}

func TestG2CborUnsignedIntegers(t *testing.T) {
	cases := []struct {
		in   []byte
		want int64
	}{
		{[]byte{0x00}, 0},
		{[]byte{0x01}, 1},
		{[]byte{0x17}, 23},
		{[]byte{0x18, 0x18}, 24},
		{[]byte{0x18, 0x19}, 25},
		{[]byte{0x18, 0xff}, 255},
		{[]byte{0x19, 0x01, 0x00}, 256},
		{[]byte{0x19, 0xff, 0xff}, 65535},
		{[]byte{0x1a, 0x00, 0x01, 0x00, 0x00}, 65536},
		{[]byte{0x1a, 0xff, 0xff, 0xff, 0xff}, 4294967295},
		{[]byte{0x1b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}, 4294967296},
	}
	for _, c := range cases {
		if got := mustDecode(t, c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("DecodeAll(%x) = %#v, want %#v", c.in, got, c.want)
		}
	}
}

func TestG2CborNegativeIntegers(t *testing.T) {
	cases := []struct {
		in   []byte
		want int64
	}{
		{[]byte{0x20}, -1},
		{[]byte{0x26}, -7},
		{[]byte{0x37}, -24},
		{[]byte{0x38, 0x63}, -100},
		{[]byte{0x38, 0xff}, -256},
		{[]byte{0x39, 0x01, 0x00}, -257},
		{[]byte{0x3a, 0xff, 0xff, 0xff, 0xff}, -4294967296},
	}
	for _, c := range cases {
		if got := mustDecode(t, c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("DecodeAll(%x) = %#v, want %#v", c.in, got, c.want)
		}
	}
}

func TestG2CborByteStrings(t *testing.T) {
	cases := []struct {
		in   []byte
		want []byte
	}{
		{[]byte{0x40}, []byte{}},
		{[]byte{0x43, 0x01, 0x02, 0x03}, []byte{1, 2, 3}},
		{[]byte{0x42, 0xaa, 0xbb}, []byte{0xaa, 0xbb}},
		{[]byte{0x58, 0x19, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18},
			[]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24}},
	}
	for _, c := range cases {
		got := mustDecode(t, c.in)
		b, ok := got.([]byte)
		if !ok {
			t.Fatalf("DecodeAll(%x) = %T, want []byte", c.in, got)
		}
		if !bytes.Equal(b, c.want) {
			t.Errorf("DecodeAll(%x) = %x, want %x", c.in, b, c.want)
		}
	}
}

func TestG2CborTextStrings(t *testing.T) {
	cases := []struct {
		in   []byte
		want string
	}{
		{[]byte{0x60}, ""},
		{[]byte{0x61, 0x61}, "a"},
		{[]byte{0x64, 'n', 'o', 'd', 'e'}, "node"},
		{[]byte{0x63, 0xe4, 0xb8, 0xad}, "\u4e2d"},
	}
	for _, c := range cases {
		got := mustDecode(t, c.in)
		s, ok := got.(string)
		if !ok {
			t.Fatalf("DecodeAll(%x) = %T, want string", c.in, got)
		}
		if s != c.want {
			t.Errorf("DecodeAll(%x) = %q, want %q", c.in, s, c.want)
		}
	}
}

func TestG2CborArrays(t *testing.T) {
	if got := mustDecode(t, []byte{0x80}); !reflect.DeepEqual(got, []any{}) {
		t.Errorf("empty array = %#v, want empty slice", got)
	}
	got := mustDecode(t, []byte{0x83, 0x01, 0x61, 0x62, 0xf5})
	want := []any{int64(1), "b", true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("DecodeAll = %#v, want %#v", got, want)
	}
}

func TestG2CborMaps(t *testing.T) {
	if got := mustDecode(t, []byte{0xa0}); !reflect.DeepEqual(got, map[any]any{}) {
		t.Errorf("empty map = %#v, want empty map", got)
	}
	got := mustDecode(t, []byte{0xa2, 0x01, 0x02, 0x03, 0x04})
	want := map[any]any{int64(1): int64(2), int64(3): int64(4)}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("DecodeAll = %#v, want %#v", got, want)
	}
	got = mustDecode(t, []byte{0xa1, 0x61, 0x61, 0x18, 0x2a})
	if _, ok := got.(map[any]any); !ok {
		t.Fatalf("map decoded as %T, want map[any]any", got)
	}
	want = map[any]any{"a": int64(42)}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("DecodeAll = %#v, want %#v", got, want)
	}
}

func TestG2CborBooleansAndNull(t *testing.T) {
	if got := mustDecode(t, []byte{0xf4}); got != false {
		t.Errorf("0xf4 = %#v, want false", got)
	}
	if got := mustDecode(t, []byte{0xf5}); got != true {
		t.Errorf("0xf5 = %#v, want true", got)
	}
	if got := mustDecode(t, []byte{0xf6}); got != nil {
		t.Errorf("0xf6 = %#v, want nil", got)
	}
}

func TestG2CborDecodeReturnsRest(t *testing.T) {
	in := []byte{0x82, 0x01, 0x02, 0x03, 0x04}
	v, rest, err := Decode(in)
	if err != nil {
		t.Fatalf("Decode = %v, want ok", err)
	}
	if !reflect.DeepEqual(v, []any{int64(1), int64(2)}) {
		t.Errorf("Decode value = %#v", v)
	}
	if !bytes.Equal(rest, []byte{0x03, 0x04}) {
		t.Errorf("Decode rest = %x, want 0304", rest)
	}
}

func TestG2CborDecodeAllRefusesTrailing(t *testing.T) {
	mustFail(t, []byte{0x01, 0x02}, ErrCBORTrailing)
	mustFail(t, []byte{0x41, 0x01, 0xff}, ErrCBORTrailing)
}

func TestG2CborRefusesIndefiniteLengths(t *testing.T) {
	mustFail(t, []byte{0x5f, 0x41, 0x01, 0xff}, ErrCBORUnsupported)
	mustFail(t, []byte{0x7f}, ErrCBORUnsupported)
	mustFail(t, []byte{0x81, 0x9f, 0x01, 0xff}, ErrCBORUnsupported)
	mustFail(t, []byte{0x81, 0xbf, 0x61, 0x61, 0x01, 0xff}, ErrCBORUnsupported)
	mustFail(t, []byte{0x9f, 0x01, 0x02, 0xff}, ErrCBORUnsupported)
	mustFail(t, []byte{0xbf, 0x61, 0x61, 0x01, 0xff}, ErrCBORUnsupported)
}

func TestG2CborRefusesTags(t *testing.T) {
	mustFail(t, []byte{0xc0, 0x61, 0x61}, ErrCBORUnsupported)
	mustFail(t, []byte{0xc1, 0x1a, 0x00, 0x00, 0x00, 0x00}, ErrCBORUnsupported)
	mustFail(t, []byte{0xdb, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}, ErrCBORUnsupported)
}

func TestG2CborRefusesFloats(t *testing.T) {
	mustFail(t, []byte{0xf9, 0x00, 0x00}, ErrCBORUnsupported)
	mustFail(t, []byte{0xfa, 0x47, 0xc3, 0x50, 0x00}, ErrCBORUnsupported)
	mustFail(t, []byte{0xfb, 0x3f, 0xf1, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a}, ErrCBORUnsupported)
}

func TestG2CborRefusesSimpleValues(t *testing.T) {
	mustFail(t, []byte{0xf0}, ErrCBORUnsupported)
	mustFail(t, []byte{0xf3}, ErrCBORUnsupported)
	mustFail(t, []byte{0xf7}, ErrCBORUnsupported)
	mustFail(t, []byte{0xf8, 0x2a}, ErrCBORUnsupported)
	mustFail(t, []byte{0xe0}, ErrCBORUnsupported)
	mustFail(t, []byte{0xe7}, ErrCBORUnsupported)
}

func TestG2CborRefusesDeepNesting(t *testing.T) {
	// build returns depth nested single element arrays wrapping one integer.
	build := func(depth int) []byte {
		out := []byte{}
		for i := 0; i < depth; i++ {
			out = append(out, 0x81)
		}
		return append(out, 0x01)
	}
	if _, err := DecodeAll(build(maxDepth)); err != nil {
		t.Fatalf("depth %d refused: %v", maxDepth, err)
	}
	_, err := DecodeAll(build(maxDepth + 1))
	if !errors.Is(err, ErrCBORDepth) {
		t.Fatalf("depth %d error = %v, want %v", maxDepth+1, err, ErrCBORDepth)
	}
	// The same limit applies to nested maps.
	mapNest := func(depth int) []byte {
		out := []byte{}
		for i := 0; i < depth; i++ {
			out = append(out, 0xa1, 0x01)
		}
		return append(out, 0x01)
	}
	if _, err := DecodeAll(mapNest(maxDepth)); err != nil {
		t.Fatalf("map depth %d refused: %v", maxDepth, err)
	}
	if _, err := DecodeAll(mapNest(maxDepth + 1)); !errors.Is(err, ErrCBORDepth) {
		t.Fatalf("map depth %d error = %v, want %v", maxDepth+1, err, ErrCBORDepth)
	}
}

func TestG2CborRefusesLengthBeyondInput(t *testing.T) {
	mustFail(t, []byte{0x45, 0x01, 0x02}, ErrCBOR)
	mustFail(t, []byte{0x58, 0x05, 0x01}, ErrCBOR)
	mustFail(t, []byte{0x63, 0x61, 0x62}, ErrCBOR)
	mustFail(t, []byte{0x79, 0x00, 0x05, 0x61}, ErrCBOR)
	mustFail(t, []byte{0x82, 0x01}, ErrCBOR)
	mustFail(t, []byte{0x83, 0x01, 0x02}, ErrCBOR)
	mustFail(t, []byte{0x9b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}, ErrCBOR)
	mustFail(t, []byte{0xa1, 0x01}, ErrCBOR)
}

func TestG2CborRefusesNonMinimalIntegers(t *testing.T) {
	mustFail(t, []byte{0x18, 0x17}, ErrCBOR)
	mustFail(t, []byte{0x19, 0x00, 0xff}, ErrCBOR)
	mustFail(t, []byte{0x1a, 0x00, 0x00, 0xff, 0xff}, ErrCBOR)
	mustFail(t, []byte{0x1b, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff}, ErrCBOR)
	mustFail(t, []byte{0x38, 0x17}, ErrCBOR)
	mustFail(t, []byte{0x39, 0x00, 0xff}, ErrCBOR)
	mustFail(t, []byte{0x3a, 0x00, 0x00, 0x00, 0x10}, ErrCBOR)
	// The same minimality rule covers the argument of every major type.
	mustFail(t, []byte{0x58, 0x02, 0xaa, 0xbb}, ErrCBOR)
	mustFail(t, []byte{0x78, 0x01, 0x61}, ErrCBOR)
	mustFail(t, []byte{0x98, 0x01, 0x01}, ErrCBOR)
	mustFail(t, []byte{0xb8, 0x01, 0x01, 0x02}, ErrCBOR)
}

func TestG2CborRefusesDuplicateKeys(t *testing.T) {
	mustFail(t, []byte{0xa2, 0x01, 0x01, 0x01, 0x02}, ErrCBORDuplicateKey)
	mustFail(t, []byte{0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02}, ErrCBORDuplicateKey)
}

func TestG2CborRefusesNonIntegerOrStringKeys(t *testing.T) {
	mustFail(t, []byte{0xa1, 0x41, 0x01, 0x01}, ErrCBORUnsupported)
	mustFail(t, []byte{0xa1, 0xf4, 0x01}, ErrCBORUnsupported)
	mustFail(t, []byte{0xa1, 0xf6, 0x01}, ErrCBORUnsupported)
	mustFail(t, []byte{0xa1, 0x80, 0x01}, ErrCBORUnsupported)
	mustFail(t, []byte{0xa1, 0x9f, 0xff}, ErrCBORUnsupported)
}

func TestG2CborRefusesTruncatedInput(t *testing.T) {
	mustFail(t, nil, ErrCBOR)
	mustFail(t, []byte{}, ErrCBOR)
	mustFail(t, []byte{0x18}, ErrCBOR)
	mustFail(t, []byte{0x19, 0x01}, ErrCBOR)
	mustFail(t, []byte{0x1a, 0x00, 0x00}, ErrCBOR)
	mustFail(t, []byte{0x1b, 0x00}, ErrCBOR)
	mustFail(t, []byte{0x41}, ErrCBOR)
	mustFail(t, []byte{0x58}, ErrCBOR)
	mustFail(t, []byte{0x81}, ErrCBOR)
}

func TestG2CborRefusesInvalidUTF8(t *testing.T) {
	mustFail(t, []byte{0x62, 0xff, 0xfe}, ErrCBOR)
	mustFail(t, []byte{0x61, 0x80}, ErrCBOR)
}

func TestG2CborRoundTripCanonical(t *testing.T) {
	out := encMapHead(nil, 2)
	out = encInt(out, labelKty)
	out = encInt(out, KtyEC2)
	out = encInt(out, labelAlg)
	out = encInt(out, AlgES256)
	v, err := DecodeAll(out)
	if err != nil {
		t.Fatalf("round trip failed: %v", err)
	}
	want := map[any]any{int64(labelKty): int64(KtyEC2), int64(labelAlg): int64(AlgES256)}
	if !reflect.DeepEqual(v, want) {
		t.Errorf("round trip = %#v, want %#v", v, want)
	}
}
