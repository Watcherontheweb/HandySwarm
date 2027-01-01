//go:build devnode

package main

// G6-22: end-to-end coverage of the Gate 6 wiring commands (G6-18 backup-target and backup,
// G6-19 backup-check and the serve-start warning, G6-20 export) against a real initialized
// state directory. No test here skips.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/backup"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/export"
	"skeinworks/shim/internal/node/keystore"
)

func g622NodePub(t *testing.T, state string) ed25519.PublicKey {
	t.Helper()
	ks, err := keystore.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ks.LoadNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	return priv.Public().(ed25519.PublicKey)
}

func TestG6Exit_BackupCommandNoDefaultTarget(t *testing.T) {
	state := newServeState(t, newSvAuth(), true)
	var out, errb bytes.Buffer
	if code := backupMain([]string{"-state", state}, &out, &errb); code != 2 {
		t.Fatalf("backup with no stored target and no -target exit = %d, want 2", code)
	}
	if !strings.Contains(errb.String(), backup.Warning(nil)) {
		t.Fatalf("refusal did not print the no-target warning: %q", errb.String())
	}
	if _, err := os.Stat(filepath.Join(state, "backup-runtime")); !os.IsNotExist(err) {
		t.Fatal("backup with no target created a runtime directory")
	}
}

func TestG6Exit_BackupCommandRoundTrip(t *testing.T) {
	state := newServeState(t, newSvAuth(), true)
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
	name := strings.TrimSpace(out.String())
	file := filepath.Join(dest, name)
	if _, err := os.Stat(file); err != nil {
		t.Fatalf("backup file missing: %v", err)
	}
	if _, err := os.Stat(file + ".manifest.json"); err != nil {
		t.Fatalf("manifest missing: %v", err)
	}
	var cout, cerr bytes.Buffer
	if code := backupCheckMain([]string{"-state", state, "-file", file}, &cout, &cerr); code != 0 {
		t.Fatalf("backup-check exit = %d (%s)", code, cerr.String())
	}
}

func TestG6Exit_ServeWarnsWithoutBackupTarget(t *testing.T) {
	state := newServeState(t, newSvAuth(), true)
	var out, errb bytes.Buffer
	_ = serveMain(context.Background(), serveArgs(state, filepath.Join(shortSockDir(t), "n.sock")), &out, &errb)
	if n := strings.Count(errb.String(), backup.Warning(nil)); n != 1 {
		t.Fatalf("serve start printed the no-target warning %d times, want once (stderr %q)", n, errb.String())
	}
}

func TestG6Exit_ExportCommand(t *testing.T) {
	state := newServeState(t, newSvAuth(), true)
	pub := g622NodePub(t, state)
	lg, err := authlog.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	all, err := lg.All()
	_ = lg.Close()
	if err != nil {
		t.Fatal(err)
	}
	genesisHash, err := entry.Hash(all[0])
	if err != nil {
		t.Fatal(err)
	}
	inc := filepath.Join(t.TempDir(), "inc.skw")
	if code := runExportWriters([]string{"-state", "-out"}, &bytes.Buffer{}, &bytes.Buffer{}); code != 2 {
		t.Fatalf("export without -state exit = %d, want 2", code)
	}
	if code := runExportWriters([]string{"-state", state, "-out", inc, "-after", genesisHash}, &bytes.Buffer{}, &bytes.Buffer{}); code != 0 {
		t.Fatalf("incremental export exit = %d", code)
	}
	if code := runExportWriters([]string{"-state", state, "-out", inc}, &bytes.Buffer{}, &bytes.Buffer{}); code != 2 {
		t.Fatalf("export over an existing file exit = %d, want 2", code)
	}
	fi, err := os.Open(inc)
	if err != nil {
		t.Fatal(err)
	}
	ibase, ientries, err := export.Read(fi, pub)
	_ = fi.Close()
	if err != nil || ibase != genesisHash || len(ientries) != len(all)-1 {
		t.Fatalf("incremental export: base %q, %d entries, err %v", ibase, len(ientries), err)
	}
	full := filepath.Join(t.TempDir(), "full.skw")
	if code := runExportWriters([]string{"-state", state, "-out", full}, &bytes.Buffer{}, &bytes.Buffer{}); code != 0 {
		t.Fatalf("full export exit = %d", code)
	}
	f, err := os.Open(full)
	if err != nil {
		t.Fatal(err)
	}
	base, entries, err := export.Read(f, pub)
	_ = f.Close()
	if err != nil {
		t.Fatalf("full export does not verify: %v", err)
	}
	if base != "" || len(entries) != len(all) {
		t.Fatalf("full export base %q, %d entries, want empty base and %d entries", base, len(entries), len(all))
	}
}
