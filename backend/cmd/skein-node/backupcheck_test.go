//go:build devnode

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/backup"
	"skeinworks/shim/internal/node/keystore"
)

// backupCheckSnapshot is a stand-in snapshotter for the backup-check tests: it
// writes one small synthetic file and returns its path. No database is involved
// and no real household data is used.
type backupCheckSnapshot struct{ body []byte }

func (s backupCheckSnapshot) Snapshot(dir string) (string, error) {
	p := filepath.Join(dir, "snapshot.sqlite")
	if err := os.WriteFile(p, s.body, 0o600); err != nil {
		return "", err
	}
	return p, nil
}

// backupCheckChecker is a stand-in checker: the snapshot is synthetic, so there
// is nothing for it to verify.
type backupCheckChecker struct{}

func (backupCheckChecker) Check(string) error { return nil }

// backupCheckFixture makes a state directory with a node key and one encrypted
// backup written through the backup pipeline, the same code path
// `skein-node backup` (G6-18) uses. It returns the state dir, the target dir
// and the backup file path. The manifest sits beside the backup file at
// <file>.manifest.json, the default backup-check reads.
func backupCheckFixture(t *testing.T) (state, targetDir, backupFile string) {
	t.Helper()
	state = filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := keystore.Open(state)
	if err != nil {
		t.Fatalf("open the state directory: %v", err)
	}
	if _, err := store.CreateNodeKey(); err != nil {
		t.Fatalf("create the node key: %v", err)
	}
	// The pipeline signs the manifest with the node's private key, so the
	// fixture loads the private half rather than the public one CreateNodeKey
	// returns.
	priv, err := store.LoadNodeKey()
	if err != nil {
		t.Fatalf("load the node key: %v", err)
	}
	targetDir = t.TempDir()
	target, err := backup.ParseTarget("dir:" + targetDir)
	if err != nil {
		t.Fatalf("parse the backup target: %v", err)
	}
	dirTarget, err := backup.NewDirTarget(target)
	if err != nil {
		t.Fatalf("open the backup target: %v", err)
	}
	recipient := make([]byte, 32)
	if _, err := rand.Read(recipient); err != nil {
		t.Fatalf("read the recipient: %v", err)
	}
	runtimeDir := filepath.Join(t.TempDir(), "runtime")
	if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
		t.Fatalf("create the runtime directory: %v", err)
	}
	pipeline, err := backup.NewPipeline(runtimeDir)
	if err != nil {
		t.Fatalf("open the backup pipeline: %v", err)
	}
	m, err := pipeline.Run(backupCheckSnapshot{body: []byte("synthetic snapshot body")},
		backupCheckChecker{}, backup.AgeEncrypter{Recipient: recipient}, priv, 1, dirTarget, 1700000000000)
	if err != nil {
		t.Fatalf("the backup pipeline refused: %v", err)
	}
	name := fmt.Sprintf("backup-%020d-g%d.skbw", m.CreatedMs, m.SheetGeneration)
	backupFile = filepath.Join(targetDir, name)
	if _, serr := os.Stat(backupFile); serr != nil {
		t.Fatalf("the backup file is missing: %v", serr)
	}
	manifestPath := backupFile + ".manifest.json"
	if _, serr := os.Stat(manifestPath); serr != nil {
		data, merr := json.Marshal(m)
		if merr != nil {
			t.Fatalf("marshal the manifest: %v", merr)
		}
		if err := os.WriteFile(manifestPath, data, 0o600); err != nil {
			t.Fatalf("write the manifest: %v", err)
		}
	}
	return state, targetDir, backupFile
}

// TestG6BackupCheck_Passes checks that a backup made through the backup
// pipeline passes backup-check, that the due warnings are printed, and that the
// check time is recorded for the file at mode 0600.
func TestG6BackupCheck_Passes(t *testing.T) {
	state, _, file := backupCheckFixture(t)
	var out, errb bytes.Buffer
	code := backupCheckMain([]string{"-state", state, "-file", file}, &out, &errb)
	if code != 0 {
		t.Fatalf("backup-check refused a good backup: code %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), backupCheckDueMsg) {
		t.Errorf("backup-check did not print the monthly due warning: %q", out.String())
	}
	if !strings.Contains(out.String(), backupRestoreDueMsg) {
		t.Errorf("backup-check did not print the restore-test due warning: %q", out.String())
	}
	recordPath := filepath.Join(state, backupChecksFile)
	data, rerr := os.ReadFile(recordPath)
	if rerr != nil {
		t.Fatalf("no check record was written: %v", rerr)
	}
	var checks map[string]int64
	if err := json.Unmarshal(data, &checks); err != nil {
		t.Fatalf("the check record is not a JSON object: %v", err)
	}
	if checks[filepath.Base(file)] == 0 {
		t.Errorf("the check record holds no time for %q: %v", filepath.Base(file), checks)
	}
	info, serr := os.Stat(recordPath)
	if serr != nil {
		t.Fatalf("check record stat: %v", serr)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("check record mode is %o, want 600", perm)
	}
}

// TestG6BackupCheck_FlippedByteFails is the negative test for a corrupted
// backup: a flipped byte fails the check, records nothing and exits 1.
func TestG6BackupCheck_FlippedByteFails(t *testing.T) {
	state, _, file := backupCheckFixture(t)
	raw, rerr := os.ReadFile(file)
	if rerr != nil {
		t.Fatalf("read the backup: %v", rerr)
	}
	if len(raw) == 0 {
		t.Fatal("the backup file is empty")
	}
	raw[len(raw)-1] ^= 0x01
	bad := filepath.Join(t.TempDir(), "flipped.skbw")
	if err := os.WriteFile(bad, raw, 0o600); err != nil {
		t.Fatalf("write the flipped backup: %v", err)
	}
	var out, errb bytes.Buffer
	code := backupCheckMain([]string{"-state", state, "-file", bad, "-manifest", file + ".manifest.json"}, &out, &errb)
	if code != 1 {
		t.Fatalf("flipped backup check exit code is %d, want 1 (stderr %q)", code, errb.String())
	}
	if _, serr := os.Stat(filepath.Join(state, backupChecksFile)); serr == nil {
		t.Error("a failed check recorded a check time")
	}
}

// TestG6BackupCheck_ForeignManifestFails is the negative test for a manifest
// signed by another key: the check refuses and records nothing.
func TestG6BackupCheck_ForeignManifestFails(t *testing.T) {
	state, _, file := backupCheckFixture(t)
	raw, rerr := os.ReadFile(file + ".manifest.json")
	if rerr != nil {
		t.Fatalf("read the manifest: %v", rerr)
	}
	var m backup.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("the manifest is not JSON: %v", err)
	}
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate a foreign key: %v", err)
	}
	signed, serr := backup.Sign(m, otherPriv)
	if serr != nil {
		t.Fatalf("re-sign the manifest: %v", serr)
	}
	data, merr := json.Marshal(signed)
	if merr != nil {
		t.Fatalf("marshal the manifest: %v", merr)
	}
	forged := filepath.Join(t.TempDir(), "foreign.manifest.json")
	if err := os.WriteFile(forged, data, 0o600); err != nil {
		t.Fatalf("write the forged manifest: %v", err)
	}
	var out, errb bytes.Buffer
	code := backupCheckMain([]string{"-state", state, "-file", file, "-manifest", forged}, &out, &errb)
	if code != 1 {
		t.Fatalf("foreign manifest check exit code is %d, want 1 (stderr %q)", code, errb.String())
	}
	if _, serr := os.Stat(filepath.Join(state, backupChecksFile)); serr == nil {
		t.Error("a refused check recorded a check time")
	}
}

// TestG6BackupCheck_MissingManifestFails is the negative test for a missing
// manifest: the check refuses and records nothing.
func TestG6BackupCheck_MissingManifestFails(t *testing.T) {
	state, _, file := backupCheckFixture(t)
	var out, errb bytes.Buffer
	code := backupCheckMain([]string{"-state", state, "-file", file,
		"-manifest", filepath.Join(t.TempDir(), "absent.manifest.json")}, &out, &errb)
	if code != 1 {
		t.Fatalf("missing manifest check exit code is %d, want 1 (stderr %q)", code, errb.String())
	}
	if _, serr := os.Stat(filepath.Join(state, backupChecksFile)); serr == nil {
		t.Error("a refused check recorded a check time")
	}
}

// TestG6BackupCheck_RequiresFlags is the negative test for the usage rule:
// without -state or -file the command refuses with exit 2.
func TestG6BackupCheck_RequiresFlags(t *testing.T) {
	var out, errb bytes.Buffer
	if code := backupCheckMain([]string{"-state", t.TempDir()}, &out, &errb); code != 2 {
		t.Errorf("backup-check without -file exit code is %d, want 2", code)
	}
	out.Reset()
	errb.Reset()
	if code := backupCheckMain([]string{"-file", "x.skbw"}, &out, &errb); code != 2 {
		t.Errorf("backup-check without -state exit code is %d, want 2", code)
	}
}

// g6ServeArgs are the serve arguments the backup-target warning tests use. The
// node has no household, so serve refuses after the warning; only the warning
// is under test here.
func g6ServeArgs(state string) []string {
	return []string{"-state", state, "-socket", filepath.Join(state, "node.sock"),
		"-signing-host", "node-a.example:443"}
}

// TestG6Serve_NoTargetWarningOnce checks that serve start with no stored
// backup target writes the fixed no-target warning to stderr exactly once.
func TestG6Serve_NoTargetWarningOnce(t *testing.T) {
	state := newServeState(t, newSvAuth(), true)
	var out, errb bytes.Buffer
	_ = serveMain(context.Background(), g6ServeArgs(state), &out, &errb)
	want := backup.Warning(nil)
	if want == "" {
		t.Fatal("backup.Warning(nil) is empty")
	}
	if n := strings.Count(errb.String(), want); n != 1 {
		t.Errorf("the no-target warning printed %d times, want once (stderr %q)", n, errb.String())
	}
}

// TestG6Serve_AppendOnlyTargetNoWarning checks that serve start with a stored
// append-only target writes no backup warning at all.
func TestG6Serve_AppendOnlyTargetNoWarning(t *testing.T) {
	state := newServeState(t, newSvAuth(), true)
	targetDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(state, backupTargetFile), []byte("dir:"+targetDir), 0o600); err != nil {
		t.Fatalf("write the backup target: %v", err)
	}
	var out, errb bytes.Buffer
	_ = serveMain(context.Background(), g6ServeArgs(state), &out, &errb)
	if strings.Contains(errb.String(), backup.Warning(nil)) {
		t.Errorf("serve warned about the backup target despite an append-only target: %q", errb.String())
	}
}

// TestG6Serve_UnparsableTargetWarns is the negative test for a stored target
// that no longer parses: it is treated as none and the no-target warning is
// written once.
func TestG6Serve_UnparsableTargetWarns(t *testing.T) {
	state := newServeState(t, newSvAuth(), true)
	if err := os.WriteFile(filepath.Join(state, backupTargetFile), []byte("not-a-target"), 0o600); err != nil {
		t.Fatalf("write the backup target: %v", err)
	}
	var out, errb bytes.Buffer
	_ = serveMain(context.Background(), g6ServeArgs(state), &out, &errb)
	want := backup.Warning(nil)
	if n := strings.Count(errb.String(), want); n != 1 {
		t.Errorf("an unparsable target printed the no-target warning %d times, want once (stderr %q)", n, errb.String())
	}
}
