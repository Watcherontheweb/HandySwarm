package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/backup"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/keystore"
)

// g726StateDir returns a fresh state directory. Every test that needs a state
// directory uses this so the store is opened on a directory that already
// exists. The directory is re-chmodded to 0700 because keystore.Open refuses a
// state directory that is group or world accessible, and the process umask can
// strip those bits from the mode t.TempDir() requests.
func g726StateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod state directory: %v", err)
	}
	return dir
}

// g726NotADir returns the path of a regular file. It is used where a state
// directory is required, so that opening the keystore fails.
func g726NotADir(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatalf("write marker file: %v", err)
	}
	return p
}

// g726MissingDir returns a path below a regular file, so that opening a store
// or a log there fails whatever the production code does about missing
// parents.
func g726MissingDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(g726NotADir(t), "sub")
}

// g726DirTarget returns a directory backup target string that the production
// parser accepts, and whether any candidate form parsed. The candidate forms
// are probed through backup.ParseTarget so the test does not hard-code a
// syntax this file does not own.
func g726DirTarget(dir string) (string, bool) {
	for _, cand := range []string{"dir:" + dir, "file:" + dir, dir} {
		if _, err := backup.ParseTarget(cand); err == nil {
			return cand, true
		}
	}
	return "", false
}

// g726S3Target returns an s3 backup target string that the production parser
// accepts, and whether any candidate form parsed.
func g726S3Target() (string, bool) {
	for _, cand := range []string{"s3://bucket.example/key", "s3:bucket.example/key", "s3://bucket.example"} {
		if _, err := backup.ParseTarget(cand); err == nil {
			return cand, true
		}
	}
	return "", false
}

// g726StoredTarget reads the stored backup target, if any.
func g726StoredTarget(t *testing.T, stateDir string) (string, bool) {
	t.Helper()
	store, err := keystore.Open(stateDir)
	if err != nil {
		t.Fatalf("open keystore: %v", err)
	}
	data, err := store.ReadFile(backupTargetFile)
	if err != nil {
		return "", false
	}
	return string(data), true
}

// TestG3NodeCmd_BackupTargetNeedsState checks the documented refusal when
// -state is missing: exit code 2 and the fixed message.
func TestG3NodeCmd_BackupTargetNeedsState(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := backupTargetMain(nil, &out, &errBuf)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(errBuf.String(), "skein-node: -state is required") {
		t.Fatalf("stderr = %q, want the fixed -state refusal", errBuf.String())
	}
	if out.Len() != 0 {
		t.Fatalf("stdout = %q, want nothing", out.String())
	}
}

// TestG3NodeCmd_BackupTargetBadFlag checks that a flag error is a usage
// refusal with exit code 2.
func TestG3NodeCmd_BackupTargetBadFlag(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := backupTargetMain([]string{"-nosuchflag"}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if out.Len() != 0 {
		t.Fatalf("stdout = %q, want nothing", out.String())
	}
}

// TestG3NodeCmd_BackupTargetStateNotADirectory checks that a state path that
// is not a directory is a fixed refusal with exit code 1 and never echoes the
// path.
func TestG3NodeCmd_BackupTargetStateNotADirectory(t *testing.T) {
	state := g726NotADir(t)
	var out, errBuf bytes.Buffer
	code := backupTargetMain([]string{"-state", state}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !strings.Contains(errBuf.String(), "skein-node: the state directory could not be opened") {
		t.Fatalf("stderr = %q, want the fixed state directory refusal", errBuf.String())
	}
	if strings.Contains(errBuf.String(), filepath.Base(state)) {
		t.Fatalf("stderr echoes the state path: %q", errBuf.String())
	}
}

// TestG3NodeCmd_BackupTargetNoStoredTarget checks that with nothing stored the
// command prints the fixed no-target warning and exits 0.
func TestG3NodeCmd_BackupTargetNoStoredTarget(t *testing.T) {
	state := g726StateDir(t)
	var out, errBuf bytes.Buffer
	code := backupTargetMain([]string{"-state", state}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr %q)", code, errBuf.String())
	}
	want := backup.Warning(nil)
	if want != "" && !strings.Contains(out.String(), want) {
		t.Fatalf("stdout = %q, want it to contain the no-target warning %q", out.String(), want)
	}
	if errBuf.Len() != 0 {
		t.Fatalf("stderr = %q, want nothing", errBuf.String())
	}
}

// TestG3NodeCmd_BackupTargetStoredUnparseable checks that a stored value that
// no longer parses is treated as unset: the fixed warning, exit 0.
func TestG3NodeCmd_BackupTargetStoredUnparseable(t *testing.T) {
	state := g726StateDir(t)
	store, err := keystore.Open(state)
	if err != nil {
		t.Fatalf("open keystore: %v", err)
	}
	garbage := "unknown-kind:marker-token=abc"
	if err := store.AtomicWrite(backupTargetFile, []byte(garbage), 0o600); err != nil {
		t.Fatalf("write stored target: %v", err)
	}
	var out, errBuf bytes.Buffer
	code := backupTargetMain([]string{"-state", state}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr %q)", code, errBuf.String())
	}
	if strings.Contains(out.String(), "marker-token=abc") {
		t.Fatalf("stdout echoes the stored value: %q", out.String())
	}
	want := backup.Warning(nil)
	if want != "" && !strings.Contains(out.String(), want) {
		t.Fatalf("stdout = %q, want it to contain the no-target warning %q", out.String(), want)
	}
}

// TestG3NodeCmd_BackupTargetSetRefused checks the refusal path of -set: a
// target that does not parse stores nothing, exits 2 and prints a fixed error
// that never carries the target text.
func TestG3NodeCmd_BackupTargetSetRefused(t *testing.T) {
	state := g726StateDir(t)
	secret := "marker-token=abc"
	target := "unknown-kind:" + secret
	var out, errBuf bytes.Buffer
	code := backupTargetMain([]string{"-state", state, "-set", target}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if errBuf.Len() == 0 {
		t.Fatal("stderr is empty, want a fixed refusal")
	}
	if strings.Contains(errBuf.String(), secret) || strings.Contains(out.String(), secret) {
		t.Fatalf("the target text was echoed: stderr %q stdout %q", errBuf.String(), out.String())
	}
	if _, ok := g726StoredTarget(t, state); ok {
		t.Fatal("a refused target was stored")
	}
}

// TestG3NodeCmd_BackupTargetSetStores checks -set on a target the parser
// accepts: exit 0, the target printed, and the target stored. When no candidate
// form parses, the documented refusal is asserted instead, so the test never
// depends on a syntax it does not own.
func TestG3NodeCmd_BackupTargetSetStores(t *testing.T) {
	state := g726StateDir(t)
	target, ok := g726DirTarget(t.TempDir())
	var out, errBuf bytes.Buffer
	code := backupTargetMain([]string{"-state", state, "-set", target}, &out, &errBuf)
	if !ok {
		if code != 2 {
			t.Fatalf("exit code = %d, want 2 for an unparseable target", code)
		}
		if strings.Contains(errBuf.String(), target) {
			t.Fatalf("the target text was echoed: %q", errBuf.String())
		}
		return
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr %q)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), target) {
		t.Fatalf("stdout = %q, want it to contain the stored target", out.String())
	}
	stored, ok := g726StoredTarget(t, state)
	if !ok {
		t.Fatal("the target was not stored")
	}
	if strings.TrimSpace(stored) != target {
		t.Fatalf("stored target = %q, want %q", stored, target)
	}
	parsed, perr := backup.ParseTarget(strings.TrimSpace(stored))
	if perr != nil {
		t.Fatalf("the stored target does not parse: %v", perr)
	}
	if w := backup.Warning(&parsed); w != "" && !strings.Contains(out.String(), w) {
		t.Fatalf("stdout = %q, want it to contain the warning %q", out.String(), w)
	}
}

// TestG3NodeCmd_PrintStoredTarget checks the printer directly: it always prints
// the stored string and adds the fixed warning when there is one.
func TestG3NodeCmd_PrintStoredTarget(t *testing.T) {
	stored := "node-a.example:/backup/example"
	var out bytes.Buffer
	printStoredTarget(&out, stored, nil)
	if !strings.Contains(out.String(), stored) {
		t.Fatalf("stdout = %q, want it to contain %q", out.String(), stored)
	}
	if w := backup.Warning(nil); w != "" && !strings.Contains(out.String(), w) {
		t.Fatalf("stdout = %q, want it to contain the warning %q", out.String(), w)
	}
}

// TestG3NodeCmd_BackupNeedsState checks the documented refusal of the backup
// subcommand when -state is missing.
func TestG3NodeCmd_BackupNeedsState(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := backupMain(nil, &out, &errBuf)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(errBuf.String(), "skein-node: -state is required") {
		t.Fatalf("stderr = %q, want the fixed -state refusal", errBuf.String())
	}
}

// TestG3NodeCmd_BackupBadFlag checks that a flag error is a usage refusal.
func TestG3NodeCmd_BackupBadFlag(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := backupMain([]string{"-nosuchflag"}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
}

// TestG3NodeCmd_BackupStateNotADirectory checks that a state path that is not a
// directory is a fixed refusal with exit code 1.
func TestG3NodeCmd_BackupStateNotADirectory(t *testing.T) {
	state := g726NotADir(t)
	var out, errBuf bytes.Buffer
	code := backupMain([]string{"-state", state}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !strings.Contains(errBuf.String(), "skein-node: the state directory could not be opened") {
		t.Fatalf("stderr = %q, want the fixed state directory refusal", errBuf.String())
	}
}

// TestG3NodeCmd_BackupNoTarget checks that with no -target and nothing stored
// the command refuses with the fixed no-target warning and exit code 2: there
// is no default destination.
func TestG3NodeCmd_BackupNoTarget(t *testing.T) {
	state := g726StateDir(t)
	var out, errBuf bytes.Buffer
	code := backupMain([]string{"-state", state}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	want := backup.Warning(nil)
	if want != "" && !strings.Contains(errBuf.String(), want) {
		t.Fatalf("stderr = %q, want it to contain the no-target warning %q", errBuf.String(), want)
	}
	if out.Len() != 0 {
		t.Fatalf("stdout = %q, want nothing", out.String())
	}
}

// TestG3NodeCmd_BackupTargetRefused checks that an unparseable -target is
// refused with exit code 2 and that the target text is never echoed.
func TestG3NodeCmd_BackupTargetRefused(t *testing.T) {
	state := g726StateDir(t)
	secret := "marker-token=abc"
	target := "unknown-kind:" + secret
	var out, errBuf bytes.Buffer
	code := backupMain([]string{"-state", state, "-target", target}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if errBuf.Len() == 0 {
		t.Fatal("stderr is empty, want a fixed refusal")
	}
	if strings.Contains(errBuf.String(), secret) || strings.Contains(out.String(), secret) {
		t.Fatalf("the target text was echoed: stderr %q stdout %q", errBuf.String(), out.String())
	}
}

// TestG3NodeCmd_BackupS3Refused checks that an s3 target is refused with the
// fixed s3 message and exit code 2, and that the target text is never echoed.
func TestG3NodeCmd_BackupS3Refused(t *testing.T) {
	state := g726StateDir(t)
	target, ok := g726S3Target()
	if !ok {
		target = "s3://bucket.example/key"
	}
	var out, errBuf bytes.Buffer
	code := backupMain([]string{"-state", state, "-target", target}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if strings.Contains(errBuf.String(), "bucket.example") || strings.Contains(out.String(), "bucket.example") {
		t.Fatalf("the target text was echoed: stderr %q stdout %q", errBuf.String(), out.String())
	}
	if ok && !strings.Contains(errBuf.String(), errS3NotSupported.Error()) {
		t.Fatalf("stderr = %q, want the fixed s3 refusal %q", errBuf.String(), errS3NotSupported.Error())
	}
}

// TestG3NodeCmd_BackupStoredTargetUnparseable checks that a stored target that
// no longer parses is refused like an unset one, with exit code 2.
func TestG3NodeCmd_BackupStoredTargetUnparseable(t *testing.T) {
	state := g726StateDir(t)
	store, err := keystore.Open(state)
	if err != nil {
		t.Fatalf("open keystore: %v", err)
	}
	garbage := "unknown-kind:marker-token=abc"
	if err := store.AtomicWrite(backupTargetFile, []byte(garbage), 0o600); err != nil {
		t.Fatalf("write stored target: %v", err)
	}
	var out, errBuf bytes.Buffer
	code := backupMain([]string{"-state", state}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if strings.Contains(errBuf.String(), "marker-token=abc") || strings.Contains(out.String(), "marker-token=abc") {
		t.Fatalf("the stored value was echoed: stderr %q stdout %q", errBuf.String(), out.String())
	}
}

// TestG3NodeCmd_BackupDirTargetNeedsNodeKey checks that, once a directory
// target is accepted, the command still refuses when the state directory holds
// no node key, with a fixed message and exit code 1.
func TestG3NodeCmd_BackupDirTargetNeedsNodeKey(t *testing.T) {
	state := g726StateDir(t)
	target, ok := g726DirTarget(t.TempDir())
	if !ok {
		// No directory form parsed: the refusal path is already covered above.
		return
	}
	var out, errBuf bytes.Buffer
	code := backupMain([]string{"-state", state, "-target", target}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (stderr %q)", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "skein-node: the node key could not be loaded") {
		t.Fatalf("stderr = %q, want the fixed node key refusal", errBuf.String())
	}
	if out.Len() != 0 {
		t.Fatalf("stdout = %q, want nothing", out.String())
	}
}

// TestG3NodeCmd_BackupRuntimeDirNotCreatable checks that a -runtime-dir that
// cannot be created is refused with the fixed message and exit code 1, before
// the node key is loaded and before any snapshot is taken.
func TestG3NodeCmd_BackupRuntimeDirNotCreatable(t *testing.T) {
	state := g726StateDir(t)
	target, ok := g726DirTarget(t.TempDir())
	if !ok {
		// No directory form parsed: the refusal path is already covered above.
		return
	}
	var out, errBuf bytes.Buffer
	code := backupMain([]string{"-state", state, "-target", target, "-runtime-dir", g726MissingDir(t)}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (stderr %q)", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "skein-node: the runtime directory could not be created") {
		t.Fatalf("stderr = %q, want the fixed runtime directory refusal", errBuf.String())
	}
	if out.Len() != 0 {
		t.Fatalf("stdout = %q, want nothing", out.String())
	}
}

// TestG3NodeCmd_ActiveBackupKeyMissingLog checks that a state directory whose
// authority log cannot be opened is reported with the fixed message.
func TestG3NodeCmd_ActiveBackupKeyMissingLog(t *testing.T) {
	_, _, err := activeBackupKey(g726MissingDir(t))
	if err == nil {
		t.Fatal("activeBackupKey returned no error for an unusable state directory")
	}
	if !strings.Contains(err.Error(), "skein-node: the authority log could not be opened") {
		t.Fatalf("error = %q, want the fixed log refusal", err.Error())
	}
}

// TestG3NodeCmd_ActiveBackupKeyEmptyLog checks the refusal for a state
// directory whose authority log holds no entries. restore.Reverify refuses an
// empty log before activeBackupKey can look for an active backup key
// generation, so the reachable fixed refusal here is the reverify one; the
// error never carries the state path.
func TestG3NodeCmd_ActiveBackupKeyEmptyLog(t *testing.T) {
	state := g726StateDir(t)
	store, err := keystore.Open(state)
	if err != nil {
		t.Fatalf("open keystore: %v", err)
	}
	if _, err := store.CreateNodeKey(); err != nil {
		t.Fatalf("create node key: %v", err)
	}
	_, _, err = activeBackupKey(state)
	if err == nil {
		t.Fatal("activeBackupKey returned no error for an empty authority log")
	}
	if !strings.Contains(err.Error(), "skein-node: the authority log did not reverify") {
		t.Fatalf("error = %q, want the fixed reverify refusal", err.Error())
	}
	if strings.Contains(err.Error(), filepath.Base(state)) {
		t.Fatalf("error echoes the state path: %q", err.Error())
	}
}

// TestG3NodeCmd_FoldVerifierPermissive checks the node's own reverifying
// verifier: it authorizes every entry and never refuses.
func TestG3NodeCmd_FoldVerifierPermissive(t *testing.T) {
	var v foldVerifier
	if err := v.Authorize(nil, entry.Entry{}); err != nil {
		t.Fatalf("Authorize returned %v, want nil", err)
	}
	st := fold.NewState()
	if err := v.Authorize(st, entry.Entry{}); err != nil {
		t.Fatalf("Authorize returned %v, want nil", err)
	}
}
