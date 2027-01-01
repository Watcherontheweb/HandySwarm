package backup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func testNodeKey(seed byte) ed25519.PrivateKey {
	var s [32]byte
	s[0] = seed
	return ed25519.NewKeyFromSeed(s[:])
}

func testNodeHex(priv ed25519.PrivateKey) string {
	return hex.EncodeToString(priv.Public().(ed25519.PublicKey))
}

func testBackupFile() []byte {
	return []byte("synthetic encrypted backup bytes for node-a")
}

func signedManifest(t *testing.T, priv ed25519.PrivateKey, file []byte) Manifest {
	t.Helper()
	sum := sha256.Sum256(file)
	m, err := Sign(Manifest{
		Node:            testNodeHex(priv),
		SHA256:          hex.EncodeToString(sum[:]),
		Size:            int64(len(file)),
		SheetGeneration: 2,
		CreatedMs:       1700000000000,
	}, priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return m
}

func TestG3BackupManifestRoundTrip(t *testing.T) {
	priv := testNodeKey(1)
	pub := priv.Public().(ed25519.PublicKey)
	file := testBackupFile()
	m := signedManifest(t, priv, file)
	if m.V != Version {
		t.Fatalf("V = %d, want %d", m.V, Version)
	}
	if m.Node != testNodeHex(priv) {
		t.Fatalf("node field is not the node key hex")
	}
	if err := Verify(m, pub, bytes.NewReader(file)); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestG3BackupManifestSignSetsVersion(t *testing.T) {
	priv := testNodeKey(1)
	file := testBackupFile()
	sum := sha256.Sum256(file)
	m, err := Sign(Manifest{
		Node:   testNodeHex(priv),
		SHA256: hex.EncodeToString(sum[:]),
		Size:   int64(len(file)),
	}, priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if m.V != Version {
		t.Fatalf("V = %d, want %d", m.V, Version)
	}
}

func TestG3BackupManifestRefusesBadVersion(t *testing.T) {
	priv := testNodeKey(1)
	pub := priv.Public().(ed25519.PublicKey)
	file := testBackupFile()
	m := signedManifest(t, priv, file)

	bad := m
	bad.V = 2
	if err := Verify(bad, pub, bytes.NewReader(file)); !errors.Is(err, ErrVersion) {
		t.Fatalf("Verify(V=2) = %v, want ErrVersion", err)
	}

	zero := m
	zero.V = 0
	if err := Verify(zero, pub, bytes.NewReader(file)); !errors.Is(err, ErrVersion) {
		t.Fatalf("Verify(V=0) = %v, want ErrVersion", err)
	}

	if _, err := Sign(Manifest{V: 2, Node: testNodeHex(priv)}, priv); !errors.Is(err, ErrVersion) {
		t.Fatalf("Sign(V=2) = %v, want ErrVersion", err)
	}
}

func TestG3BackupManifestRefusesEmptyNode(t *testing.T) {
	priv := testNodeKey(1)
	pub := priv.Public().(ed25519.PublicKey)
	file := testBackupFile()

	if _, err := Sign(Manifest{SHA256: "00"}, priv); !errors.Is(err, ErrEmptyNode) {
		t.Fatalf("Sign(empty node) = %v, want ErrEmptyNode", err)
	}

	m := signedManifest(t, priv, file)
	m.Node = ""
	if err := Verify(m, pub, bytes.NewReader(file)); !errors.Is(err, ErrEmptyNode) {
		t.Fatalf("Verify(empty node) = %v, want ErrEmptyNode", err)
	}
}

func TestG3BackupManifestRefusesSizeMismatch(t *testing.T) {
	priv := testNodeKey(1)
	pub := priv.Public().(ed25519.PublicKey)
	file := testBackupFile()
	m := signedManifest(t, priv, file)

	grown := append(append([]byte(nil), file...), 0x00)
	if err := Verify(m, pub, bytes.NewReader(grown)); !errors.Is(err, ErrSizeMismatch) {
		t.Fatalf("Verify(grown file) = %v, want ErrSizeMismatch", err)
	}
}

func TestG3BackupManifestRefusesHashMismatch(t *testing.T) {
	priv := testNodeKey(1)
	pub := priv.Public().(ed25519.PublicKey)
	file := testBackupFile()
	m := signedManifest(t, priv, file)

	other := append([]byte(nil), file...)
	other[0] = other[0] ^ 0x00
	other[len(other)-1] = other[len(other)-1] ^ 0xff
	if err := Verify(m, pub, bytes.NewReader(other)); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("Verify(different file, same size) = %v, want ErrHashMismatch", err)
	}
}

func TestG3BackupManifestRefusesFlippedByte(t *testing.T) {
	priv := testNodeKey(1)
	pub := priv.Public().(ed25519.PublicKey)
	file := testBackupFile()
	m := signedManifest(t, priv, file)

	flipped := append([]byte(nil), file...)
	flipped[len(flipped)/2] ^= 0x01
	if err := Verify(m, pub, bytes.NewReader(flipped)); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("Verify(flipped byte) = %v, want ErrHashMismatch", err)
	}
}

func TestG3BackupManifestRefusesSecondNodeSignature(t *testing.T) {
	nodeA := testNodeKey(1)
	nodeB := testNodeKey(2)
	pubA := nodeA.Public().(ed25519.PublicKey)
	file := testBackupFile()

	m := signedManifest(t, nodeA, file)
	// Re-sign the same fields with node-b's key while the node field still
	// names node-a: the signature is by any other key.
	sum := sha256.Sum256(file)
	forged, err := Sign(Manifest{
		Node:            testNodeHex(nodeA),
		SHA256:          hex.EncodeToString(sum[:]),
		Size:            int64(len(file)),
		SheetGeneration: 2,
		CreatedMs:       1700000000000,
	}, nodeB)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if forged.Node != m.Node {
		t.Fatalf("forged node field changed")
	}
	if err := Verify(forged, pubA, bytes.NewReader(file)); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("Verify(second node signature) = %v, want ErrBadSignature", err)
	}
}

func TestG3BackupManifestRefusesNodeMismatch(t *testing.T) {
	nodeA := testNodeKey(1)
	nodeB := testNodeKey(2)
	pubA := nodeA.Public().(ed25519.PublicKey)
	file := testBackupFile()

	// A manifest signed by node-b whose node field names node-b, verified
	// against node-a's key: the node field differs from the verifying key.
	m := signedManifest(t, nodeB, file)
	if err := Verify(m, pubA, bytes.NewReader(file)); !errors.Is(err, ErrNodeMismatch) {
		t.Fatalf("Verify(node mismatch) = %v, want ErrNodeMismatch", err)
	}
}

func TestG3BackupManifestRefusesShortKey(t *testing.T) {
	priv := testNodeKey(1)
	file := testBackupFile()
	m := signedManifest(t, priv, file)
	if err := Verify(m, []byte{1, 2, 3}, bytes.NewReader(file)); !errors.Is(err, ErrBadKey) {
		t.Fatalf("Verify(short key) = %v, want ErrBadKey", err)
	}
}

func TestG3BackupManifestCanonicalStable(t *testing.T) {
	priv := testNodeKey(1)
	file := testBackupFile()
	sum := sha256.Sum256(file)
	fields := Manifest{
		Node:            testNodeHex(priv),
		SHA256:          hex.EncodeToString(sum[:]),
		Size:            int64(len(file)),
		SheetGeneration: 2,
		CreatedMs:       1700000000000,
	}

	first, err := Sign(fields, priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	second, err := Sign(fields, priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if first.Sig != second.Sig {
		t.Fatalf("canonical signing is not stable: %q != %q", first.Sig, second.Sig)
	}

	raw, err := signingBytes(first)
	if err != nil {
		t.Fatalf("signingBytes: %v", err)
	}
	want := fmt.Sprintf(
		`{"createdMs":%d,"node":"%s","sha256":"%s","sheetGeneration":%d,"size":%d,"v":%d}`,
		first.CreatedMs, first.Node, first.SHA256, first.SheetGeneration, first.Size, first.V,
	)
	if string(raw) != want {
		t.Fatalf("canonical bytes are not the sorted-key form:\n got %s\nwant %s", raw, want)
	}
}

func TestG3BackupManifestCreatedMsNeverUsed(t *testing.T) {
	priv := testNodeKey(1)
	pub := priv.Public().(ed25519.PublicKey)
	file := testBackupFile()
	sum := sha256.Sum256(file)

	for _, created := range []int64{0, 1700000000000, 4102444800000} {
		m, err := Sign(Manifest{
			Node:            testNodeHex(priv),
			SHA256:          hex.EncodeToString(sum[:]),
			Size:            int64(len(file)),
			SheetGeneration: 2,
			CreatedMs:       created,
		}, priv)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		if err := Verify(m, pub, bytes.NewReader(file)); err != nil {
			t.Fatalf("Verify(CreatedMs=%d): %v", created, err)
		}
	}
}

func TestG3BackupManifestNoClockUse(t *testing.T) {
	src, err := os.ReadFile("manifest.go")
	if err != nil {
		t.Fatalf("read manifest.go: %v", err)
	}
	text := string(src)
	for _, banned := range []string{`"time"`, "time.Now", "time."} {
		if strings.Contains(text, banned) {
			t.Fatalf("manifest.go must not use a clock, found %q", banned)
		}
	}
}
