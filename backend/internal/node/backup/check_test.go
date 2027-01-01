package backup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"testing"
)

// g6CheckNowMs is a fixed injected reading; the package under test reads no clock.
const g6CheckNowMs = int64(1_800_000_000_000)

// g6CheckBodyLen is long enough that cutting a file in half still leaves the
// whole age header intact, so a truncated file is refused by the size check
// and not by the header shape check.
const g6CheckBodyLen = 200

func g6CheckAgeFile(t *testing.T, body []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	b.WriteString(ageHeaderLine)
	b.WriteString("\n")
	b.WriteString("-> X25519 ZmFrZS1yZWNpcGllbnQ=")
	b.WriteString("\n")
	b.WriteString("--- fakeheadermac")
	b.WriteString("\n")
	b.Write(body)
	return b.Bytes()
}

func g6CheckBody() []byte {
	return bytes.Repeat([]byte("x"), g6CheckBodyLen)
}

func g6CheckKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return priv
}

func g6CheckPub(priv ed25519.PrivateKey) ed25519.PublicKey {
	return priv.Public().(ed25519.PublicKey)
}

func g6CheckSignedManifest(t *testing.T, data []byte, priv ed25519.PrivateKey) Manifest {
	t.Helper()
	sum := sha256.Sum256(data)
	m, err := Sign(Manifest{
		Node:            hex.EncodeToString(g6CheckPub(priv)),
		SHA256:          hex.EncodeToString(sum[:]),
		Size:            int64(len(data)),
		SheetGeneration: 1,
		CreatedMs:       g6CheckNowMs,
	}, priv)
	if err != nil {
		t.Fatalf("sign manifest: %v", err)
	}
	return m
}

func TestG6Backup_GoodFilePasses(t *testing.T) {
	priv := g6CheckKey(t)
	data := g6CheckAgeFile(t, g6CheckBody())
	m := g6CheckSignedManifest(t, data, priv)
	if err := CheckBackup(bytes.NewReader(data), m, g6CheckPub(priv)); err != nil {
		t.Fatalf("good backup refused: %v", err)
	}
}

func TestG6Backup_BadHeaderRefused(t *testing.T) {
	priv := g6CheckKey(t)
	data := g6CheckAgeFile(t, g6CheckBody())
	data = bytes.Replace(data, []byte(ageHeaderLine), []byte("age-encryption.org/v2"), 1)
	m := g6CheckSignedManifest(t, data, priv)
	err := CheckBackup(bytes.NewReader(data), m, g6CheckPub(priv))
	if !errors.Is(err, ErrBadHeader) {
		t.Fatalf("bad header: got %v, want ErrBadHeader", err)
	}
}

func TestG6Backup_EmptyFileRefused(t *testing.T) {
	priv := g6CheckKey(t)
	data := g6CheckAgeFile(t, g6CheckBody())
	m := g6CheckSignedManifest(t, data, priv)
	err := CheckBackup(bytes.NewReader(nil), m, g6CheckPub(priv))
	if !errors.Is(err, ErrBadHeader) {
		t.Fatalf("empty file: got %v, want ErrBadHeader", err)
	}
}

func TestG6Backup_NoX25519Refused(t *testing.T) {
	priv := g6CheckKey(t)
	var b bytes.Buffer
	b.WriteString(ageHeaderLine)
	b.WriteString("\n")
	b.WriteString("-> X2551519 ZmFrZS1yZWNpcGllbnQ=")
	b.WriteString("\n")
	b.WriteString("--- fakeheadermac")
	b.WriteString("\n")
	b.Write(g6CheckBody())
	data := b.Bytes()
	m := g6CheckSignedManifest(t, data, priv)
	err := CheckBackup(bytes.NewReader(data), m, g6CheckPub(priv))
	if !errors.Is(err, ErrNoX25519) {
		t.Fatalf("no X25519 stanza: got %v, want ErrNoX25519", err)
	}
}

func TestG6Backup_NoHeaderMACRefused(t *testing.T) {
	priv := g6CheckKey(t)
	var b bytes.Buffer
	b.WriteString(ageHeaderLine)
	b.WriteString("\n")
	b.WriteString("-> X25519 ZmFrZS1yZWNpcGllbnQ=")
	b.WriteString("\n")
	b.Write(g6CheckBody())
	data := b.Bytes()
	m := g6CheckSignedManifest(t, data, priv)
	err := CheckBackup(bytes.NewReader(data), m, g6CheckPub(priv))
	if !errors.Is(err, ErrNoHeaderMAC) {
		t.Fatalf("no header MAC: got %v, want ErrNoHeaderMAC", err)
	}
}

func TestG6Backup_TruncatedFileRefused(t *testing.T) {
	priv := g6CheckKey(t)
	data := g6CheckAgeFile(t, g6CheckBody())
	m := g6CheckSignedManifest(t, data, priv)
	truncated := data[:len(data)/2]
	err := CheckBackup(bytes.NewReader(truncated), m, g6CheckPub(priv))
	if !errors.Is(err, ErrSizeMismatch) {
		t.Fatalf("truncated file: got %v, want ErrSizeMismatch", err)
	}
}

func TestG6Backup_FlippedByteRefused(t *testing.T) {
	priv := g6CheckKey(t)
	data := g6CheckAgeFile(t, g6CheckBody())
	m := g6CheckSignedManifest(t, data, priv)
	flipped := append([]byte(nil), data...)
	flipped[len(flipped)-1] ^= 0x01
	err := CheckBackup(bytes.NewReader(flipped), m, g6CheckPub(priv))
	if !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("flipped byte: got %v, want ErrHashMismatch", err)
	}
}

func TestG6Backup_ForeignNodeRefused(t *testing.T) {
	own := g6CheckKey(t)
	other := g6CheckKey(t)
	data := g6CheckAgeFile(t, g6CheckBody())
	m := g6CheckSignedManifest(t, data, other)
	err := CheckBackup(bytes.NewReader(data), m, g6CheckPub(own))
	if !errors.Is(err, ErrNodeMismatch) {
		t.Fatalf("foreign node manifest: got %v, want ErrNodeMismatch", err)
	}
}

func TestG6Backup_BadSignatureRefused(t *testing.T) {
	priv := g6CheckKey(t)
	data := g6CheckAgeFile(t, g6CheckBody())
	m := g6CheckSignedManifest(t, data, priv)
	m.Sig = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	err := CheckBackup(bytes.NewReader(data), m, g6CheckPub(priv))
	if !errors.Is(err, ErrBadSignature) {
		t.Fatalf("bad signature: got %v, want ErrBadSignature", err)
	}
}

func TestG6Backup_DueBoundaries(t *testing.T) {
	if !Due(g6CheckNowMs-CheckIntervalMs, g6CheckNowMs) {
		t.Fatal("exactly 30 days since the last check must be due")
	}
	if Due(g6CheckNowMs-CheckIntervalMs+1, g6CheckNowMs) {
		t.Fatal("one millisecond short of 30 days must not be due")
	}
	if !Due(0, g6CheckNowMs) {
		t.Fatal("a never-checked backup must be due")
	}
	if Due(g6CheckNowMs+1, g6CheckNowMs) {
		t.Fatal("a last check in the future must not be due")
	}
}

func TestG6Backup_RestoreTestDueBoundaries(t *testing.T) {
	if !RestoreTestDue(g6CheckNowMs-RestoreTestIntervalMs, g6CheckNowMs) {
		t.Fatal("exactly 365 days since the last restore test must be due")
	}
	if RestoreTestDue(g6CheckNowMs-RestoreTestIntervalMs+1, g6CheckNowMs) {
		t.Fatal("one millisecond short of 365 days must not be due")
	}
	if !RestoreTestDue(0, g6CheckNowMs) {
		t.Fatal("a never-tested backup must be due")
	}
	if RestoreTestDue(g6CheckNowMs+1, g6CheckNowMs) {
		t.Fatal("a last restore test in the future must not be due")
	}
}

// TestG6Backup_CheckReadsNoClock guards R1 and CONTRACTS 4: the backup check
// is pure and must never read a wall clock, so check.go must not import time.
func TestG6Backup_CheckReadsNoClock(t *testing.T) {
	src, err := os.ReadFile("check.go")
	if err != nil {
		t.Fatalf("read check.go: %v", err)
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "check.go", src, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse check.go: %v", err)
	}
	for _, imp := range f.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			t.Fatalf("unquote import: %v", err)
		}
		if p == "time" {
			t.Fatal("check.go imports time; the backup check must read no clock")
		}
	}
}
