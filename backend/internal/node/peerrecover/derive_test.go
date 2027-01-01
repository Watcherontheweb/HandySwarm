package peerrecover

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/readback"
)

// G3-35: the code-derived key. Synthetic codes and ids only.

func code(n byte) []byte { return bytes.Repeat([]byte{n}, CodeBytes) }

func TestG3PeerRecoverDerive_Deterministic(t *testing.T) {
	a := CodeKey(code(1), "hh-1", "rec-1")
	b := CodeKey(code(1), "hh-1", "rec-1")
	if a == nil || !bytes.Equal(a, b) {
		t.Fatal("the code key is not deterministic")
	}
	if !bytes.Equal(CodePub(code(1), "hh-1", "rec-1"), a.Public().(ed25519.PublicKey)) {
		t.Fatal("CodePub is not the public half")
	}
}

func TestG3PeerRecoverDerive_BoundToCodeHouseholdAndRecovery(t *testing.T) {
	base := CodePub(code(1), "hh-1", "rec-1")
	for name, other := range map[string]ed25519.PublicKey{
		"code":      CodePub(code(2), "hh-1", "rec-1"),
		"household": CodePub(code(1), "hh-2", "rec-1"),
		"recovery":  CodePub(code(1), "hh-1", "rec-2"),
		"shifted":   CodePub(code(1), "hh-1r", "ec-1"),
	} {
		if bytes.Equal(base, other) {
			t.Errorf("changing the %s gives the same key", name)
		}
	}
}

func TestG3PeerRecoverDerive_DomainSeparatedLabel(t *testing.T) {
	// The seed is HKDF-SHA256 under this label; another label gives another key.
	want, err := hkdf.Key(sha256.New, code(1), nil, "skein-peer-recovery-v1\x00hh-1\x00rec-1", ed25519.SeedSize)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(CodeKey(code(1), "hh-1", "rec-1").Seed(), want) {
		t.Fatal("the seed is not HKDF-SHA256 under the peer-recovery label")
	}
	other, _ := hkdf.Key(sha256.New, code(1), nil, "skein-other-v1\x00hh-1\x00rec-1", ed25519.SeedSize)
	if bytes.Equal(other, want) {
		t.Fatal("labels are not separated")
	}
	// The raw code is never the seed.
	if bytes.Equal(CodeKey(code(1), "hh-1", "rec-1").Seed(), code(1)) {
		t.Fatal("the code is used as the seed")
	}
}

func TestG3PeerRecoverDerive_ShortCodeRefused(t *testing.T) {
	if CodeKey(code(1)[:31], "hh-1", "rec-1") != nil || CodePub(nil, "hh-1", "rec-1") != nil {
		t.Fatal("a short code gave a key")
	}
	if _, err := NewCode(bytes.NewReader(make([]byte, 10))); err == nil {
		t.Fatal("a short reader gave a code")
	}
	c, err := NewCode(bytes.NewReader(code(7)))
	if err != nil || !bytes.Equal(c, code(7)) {
		t.Fatalf("NewCode: %v", err)
	}
}

func TestG3PeerRecoverDerive_CodeHashAndReadBack(t *testing.T) {
	sum := sha256.Sum256(code(3))
	if CodeHash(code(3)) != hex.EncodeToString(sum[:]) || len(CodeHash(code(3))) != 64 {
		t.Fatal("code hash")
	}
	pub := CodePub(code(3), "hh-1", "rec-1")
	if ReadBack(pub) != readback.Code8(pub) || len(ReadBack(pub)) != 8 {
		t.Fatal("read-back code")
	}
}

func TestG3PeerRecoverDerive_NoClockRead(t *testing.T) {
	src, err := os.ReadFile("derive.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"time.", "Sleep", "go func"} {
		if strings.Contains(string(src), bad) {
			t.Errorf("derive.go uses %q", bad)
		}
	}
}
