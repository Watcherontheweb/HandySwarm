package inventory

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"skeinworks/shim/internal/node/canon"
)

func testKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return pub, priv
}

func validRecord(pub ed25519.PublicKey) Record {
	return Record{V: Version, Node: hex.EncodeToString(pub), Label: "model-host-1", GPUClass: "gpu-a",
		VRAMBytes: 8 << 30, RAMBytes: 16 << 30, CPUCores: 8, OSClass: "linux", Runtime: "runtime-1"}
}

func mustSign(t *testing.T, r Record, priv ed25519.PrivateKey) Record {
	t.Helper()
	s, err := Sign(r, priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return s
}

func TestG8Inventory_RoundTripKeepsExactSizes(t *testing.T) {
	pub, priv := testKeys(t)
	r := validRecord(pub)
	r.VRAMBytes = 25769803777
	s := mustSign(t, r, priv)
	if s.Sig == "" {
		t.Fatal("no signature")
	}
	if err := Verify(s, pub); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if s.VRAMBytes != 25769803777 {
		t.Fatalf("VRAMBytes = %d", s.VRAMBytes)
	}
}

func TestG8Inventory_SignRefusals(t *testing.T) {
	pub, priv := testKeys(t)
	cases := map[string]func(*Record){
		"version 2":       func(r *Record) { r.V = 2 },
		"version 0":       func(r *Record) { r.V = 0 },
		"empty node":      func(r *Record) { r.Node = "" },
		"empty label":     func(r *Record) { r.Label = "" },
		"host name label": func(r *Record) { r.Label = "kitchen-pc" },
		"address label":   func(r *Record) { r.Label = "node.example.org" },
		"prefix only":     func(r *Record) { r.Label = "model-host-" },
		"suffix letters":  func(r *Record) { r.Label = "model-host-1a" },
		"negative vram":   func(r *Record) { r.VRAMBytes = -1 },
		"negative ram":    func(r *Record) { r.RAMBytes = -1 },
		"negative cores":  func(r *Record) { r.CPUCores = -1 },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			r := validRecord(pub)
			mut(&r)
			if _, err := Sign(r, priv); err == nil {
				t.Fatal("Sign accepted an invalid record")
			}
			good := mustSign(t, validRecord(pub), priv)
			mut(&good)
			if err := Verify(good, pub); err == nil {
				t.Fatal("Verify accepted an invalid record")
			}
		})
	}
	if _, err := Sign(validRecord(pub), ed25519.PrivateKey{1, 2}); err == nil {
		t.Fatal("Sign accepted a short private key")
	}
}

func TestG8Inventory_VerifyRefusals(t *testing.T) {
	pub, priv := testKeys(t)
	other, otherPriv := testKeys(t)
	s := mustSign(t, validRecord(pub), priv)

	if err := Verify(s, other); err == nil {
		t.Error("node field differing from the verifying key accepted")
	}
	if err := Verify(s, ed25519.PublicKey{1}); err == nil {
		t.Error("short verifying key accepted")
	}
	byOther := mustSign(t, validRecord(pub), otherPriv)
	if err := Verify(byOther, pub); err == nil {
		t.Error("signature by another key accepted")
	}
	noSig := s
	noSig.Sig = ""
	if err := Verify(noSig, pub); err == nil {
		t.Error("empty signature accepted")
	}
	badB64 := s
	badB64.Sig = "!!not base64!!"
	if err := Verify(badB64, pub); err == nil {
		t.Error("non-base64url signature accepted")
	}
	flipped := s
	b := []byte(flipped.Sig)
	if b[0] == 'A' {
		b[0] = 'B'
	} else {
		b[0] = 'A'
	}
	flipped.Sig = string(b)
	if err := Verify(flipped, pub); err == nil {
		t.Error("flipped signature byte accepted")
	}
	changed := s
	changed.RAMBytes++
	if err := Verify(changed, pub); err == nil {
		t.Error("changed field accepted")
	}
}

func TestG8Inventory_SecondNodeRecord(t *testing.T) {
	pubA, privA := testKeys(t)
	pubB, privB := testKeys(t)
	a := mustSign(t, validRecord(pubA), privA)
	rb := validRecord(pubB)
	rb.Label = "model-host-2"
	b := mustSign(t, rb, privB)
	if Verify(a, pubA) != nil || Verify(b, pubB) != nil {
		t.Fatal("own records must verify")
	}
	if Verify(a, pubB) == nil || Verify(b, pubA) == nil {
		t.Fatal("cross-node verification accepted")
	}
}

func TestG8Inventory_CanonicalEncodingStable(t *testing.T) {
	pub, _ := testKeys(t)
	r := validRecord(pub)
	x, err := canon.Marshal(r.payload())
	if err != nil {
		t.Fatal(err)
	}
	y, _ := canon.Marshal(r.payload())
	if !bytes.Equal(x, y) {
		t.Fatal("canonical encoding not stable")
	}
	if bytes.Contains(x, []byte("sig")) {
		t.Fatal("signed payload must not include the signature field")
	}
	want := "{\"cpu_cores\":8,\"gpu_class\":\"gpu-a\",\"label\":\"model-host-1\",\"node\":\"" + r.Node +
		"\",\"os_class\":\"linux\",\"ram_bytes\":17179869184,\"runtime\":\"runtime-1\",\"v\":1,\"vram_bytes\":8589934592}"
	if string(x) != want {
		t.Fatalf("canonical payload =\n%s\nwant\n%s", x, want)
	}
}
