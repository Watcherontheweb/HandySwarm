//go:build devnode

package main

// G7-05: tests for thin spots in the Gate 6 wiring commands. Tests only; no
// production change. No test skips.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/backup"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/sheet"
	"skeinworks/shim/internal/node/wauthn"
)

// g705State builds an initialized state directory like newServeState, and also
// returns the backupKey X25519 identity of sheet generation 1.
func g705State(t *testing.T) (string, []byte) {
	t.Helper()
	a := newSvAuth()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ks, err := keystore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ks.CreateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	seed, err := sheet.NewSeed(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := sheet.Derive(seed, svHousehold, 1)
	if err != nil {
		t.Fatal(err)
	}
	node := hex.EncodeToString(pub)
	g, err := genesis.Build(genesis.Body{
		Household: svHousehold, Owner: genesis.Principal{ID: "owner-1"},
		OwnerCredential: genesis.Credential{ID: a.id(), PubCOSE: a.cose(), Alg: wauthn.AlgEdDSA},
		FirstNode:       genesis.NodeRef{Key: node, Tier: genesis.TierTrusted}, Quorum: []string{node},
		Policy: genesis.DefaultPolicy(), Mode: genesis.ModeSolo,
		Sheet: genesis.SheetRef{Generation: 1, SignPub: k.SignPub, AgeRecipient: k.Recipient},
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := entry.Hash(g)
	if err != nil {
		t.Fatal(err)
	}
	cd, ad, sig := a.sign(wauthn.Challenge(wauthn.EntrySign, []byte(h)), 1)
	ps, err := api.PasskeySignature(a.id(), cd, ad, sig)
	if err != nil {
		t.Fatal(err)
	}
	g.Signatures = append(g.Signatures, ps)
	if err := entry.SignEd25519(&g, entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(k.SignPub)}, k.SignPriv); err != nil {
		t.Fatal(err)
	}
	log, err := authlog.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(g); err != nil {
		t.Fatal(err)
	}
	_ = log.Close()
	return dir, k.X25519.Bytes()
}

// The backup written by "skein-node backup" decrypts with the backupKey
// identity, and the plaintext is a SQLite database holding the authority log.
func TestG7Thin_BackupCommandDecryptsWithBackupKey(t *testing.T) {
	state, identity := g705State(t)
	dest := filepath.Join(t.TempDir(), "backups")
	if err := os.MkdirAll(dest, 0o700); err != nil {
		t.Fatal(err)
	}
	if code := backupTargetMain([]string{"-state", state, "-set", "dir:" + dest}, &bytes.Buffer{}, &bytes.Buffer{}); code != 0 {
		t.Fatalf("backup-target -set exit = %d", code)
	}
	var out, errb bytes.Buffer
	if code := backupMain([]string{"-state", state}, &out, &errb); code != 0 {
		t.Fatalf("backup exit = %d (%s)", code, errb.String())
	}
	f, err := os.Open(filepath.Join(dest, strings.TrimSpace(out.String())))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var plain bytes.Buffer
	if err := backup.Decrypt(&plain, f, identity); err != nil {
		t.Fatalf("decrypt with the backupKey identity: %v", err)
	}
	if !bytes.HasPrefix(plain.Bytes(), []byte("SQLite format 3\x00")) {
		t.Fatalf("decrypted backup is not a SQLite file (%d bytes)", plain.Len())
	}
	// A different identity must not decrypt it.
	f2, err := os.Open(filepath.Join(dest, strings.TrimSpace(out.String())))
	if err != nil {
		t.Fatal(err)
	}
	defer f2.Close()
	wrong := append([]byte(nil), identity...)
	wrong[0] ^= 0xff
	if err := backup.Decrypt(&bytes.Buffer{}, f2, wrong); err == nil {
		t.Fatal("backup decrypted with the wrong identity")
	}
}

// serve start with a stored directory target: the stored text does not record
// append-only, so the not-append-only warning is printed once. This pins the
// current behaviour.
func TestG7Thin_ServeWarnsStoredDirTargetNotAppendOnly(t *testing.T) {
	state := newServeState(t, newSvAuth(), true)
	dest := filepath.Join(t.TempDir(), "backups")
	if err := os.MkdirAll(dest, 0o700); err != nil {
		t.Fatal(err)
	}
	if code := backupTargetMain([]string{"-state", state, "-set", "dir:" + dest}, &bytes.Buffer{}, &bytes.Buffer{}); code != 0 {
		t.Fatalf("backup-target -set exit = %d", code)
	}
	var errb bytes.Buffer
	warnBackupTarget(state, &errb)
	if n := strings.Count(errb.String(), backup.NotAppendOnlyWarning); n != 1 {
		t.Fatalf("not-append-only warning printed %d times, want once (stderr %q)", n, errb.String())
	}
	if strings.Contains(errb.String(), backup.NoTargetWarning) {
		t.Fatalf("no-target warning printed for a stored target: %q", errb.String())
	}
}

// export refuses -after with a head that is not in the log, and refuses -out
// inside the state directory; neither writes a file.
func TestG7Thin_ExportRefusals(t *testing.T) {
	state := newServeState(t, newSvAuth(), true)
	unknown := strings.Repeat("ab", 32)
	out1 := filepath.Join(t.TempDir(), "x.skw")
	if code := runExportWriters([]string{"-state", state, "-out", out1, "-after", unknown}, &bytes.Buffer{}, &bytes.Buffer{}); code == 0 {
		t.Fatal("export -after with an unknown head succeeded")
	}
	if _, err := os.Stat(out1); !os.IsNotExist(err) {
		t.Fatal("refused export left an output file")
	}
	inside := filepath.Join(state, "inside.skw")
	if code := runExportWriters([]string{"-state", state, "-out", inside}, &bytes.Buffer{}, &bytes.Buffer{}); code == 0 {
		t.Fatal("export -out inside the state directory succeeded")
	}
	if _, err := os.Stat(inside); !os.IsNotExist(err) {
		t.Fatal("refused export wrote inside the state directory")
	}
}

// update status before any stage succeeds and reports no staged release.
func TestG7Thin_UpdateStatusBeforeStage(t *testing.T) {
	state := t.TempDir()
	code, out, errOut := updateTestRun(t, "status", "-state", state)
	if code != 0 {
		t.Fatalf("status before any stage exit = %d (%s)", code, errOut)
	}
	if strings.Contains(out, "state=staged") {
		t.Fatalf("status before any stage reports staged: %q", out)
	}
}
