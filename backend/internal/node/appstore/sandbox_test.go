package appstore

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sandboxAppID = "app-one"

func newSandboxAt(t *testing.T, base, appID string, quota int64) *Sandbox {
	t.Helper()
	sb, err := NewSandbox(base, appID, quota)
	if err != nil {
		t.Fatalf("NewSandbox(%q, %d): %v", appID, quota, err)
	}
	return sb
}

func TestG3AppSandbox_CreatesPrivateRoot(t *testing.T) {
	base := t.TempDir()
	sb := newSandboxAt(t, base, sandboxAppID, 1024)
	want := filepath.Join(base, sandboxAppID)
	if sb.Root != want {
		t.Fatalf("Root = %q, want %q", sb.Root, want)
	}
	if sb.QuotaBytes != 1024 {
		t.Fatalf("QuotaBytes = %d, want 1024", sb.QuotaBytes)
	}
	fi, err := os.Stat(want)
	if err != nil {
		t.Fatalf("stat root: %v", err)
	}
	if !fi.IsDir() {
		t.Fatalf("root is not a directory")
	}
	if mode := fi.Mode().Perm(); mode != 0o700 {
		t.Fatalf("root mode = %o, want 700", mode)
	}
}

func TestG3AppSandbox_RefusesBadAppID(t *testing.T) {
	base := t.TempDir()
	bad := []string{
		"",
		"App",
		"App-one",
		"-one",
		".one",
		"one_two",
		"one/two",
		"../one",
		"one ",
		"one\n",
		strings.Repeat("a", 65),
		"o/../../escape",
	}
	for _, id := range bad {
		sb, err := NewSandbox(base, id, 1024)
		if !errors.Is(err, ErrBadAppID) {
			t.Fatalf("NewSandbox(%q) error = %v, want ErrBadAppID", id, err)
		}
		if sb != nil {
			t.Fatalf("NewSandbox(%q) returned a sandbox", id)
		}
	}
	ents, err := os.ReadDir(base)
	if err != nil {
		t.Fatalf("read base: %v", err)
	}
	if len(ents) != 0 {
		t.Fatalf("a refused app id created %d entries", len(ents))
	}
}

func TestG3AppSandbox_RefusesNegativeQuota(t *testing.T) {
	base := t.TempDir()
	sb, err := NewSandbox(base, sandboxAppID, -1)
	if !errors.Is(err, ErrBadQuota) {
		t.Fatalf("NewSandbox error = %v, want ErrBadQuota", err)
	}
	if sb != nil {
		t.Fatalf("NewSandbox returned a sandbox for a negative quota")
	}
}

func TestG3AppSandbox_RefusesSymlinkedAppDir(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(base, sandboxAppID)); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	sb, err := NewSandbox(base, sandboxAppID, 1024)
	if !errors.Is(err, ErrSymlink) {
		t.Fatalf("NewSandbox error = %v, want ErrSymlink", err)
	}
	if sb != nil {
		t.Fatalf("NewSandbox returned a sandbox for a symlinked app dir")
	}
	ents, err := os.ReadDir(outside)
	if err != nil {
		t.Fatalf("read outside: %v", err)
	}
	if len(ents) != 0 {
		t.Fatalf("the symlink target was touched: %d entries", len(ents))
	}
}

func TestG3AppSandbox_RefusesSymlinkedBaseDir(t *testing.T) {
	real := t.TempDir()
	base := filepath.Join(t.TempDir(), "base")
	if err := os.Symlink(real, base); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	sb, err := NewSandbox(base, sandboxAppID, 1024)
	if !errors.Is(err, ErrSymlink) {
		t.Fatalf("NewSandbox error = %v, want ErrSymlink", err)
	}
	if sb != nil {
		t.Fatalf("NewSandbox returned a sandbox for a symlinked base dir")
	}
}

func TestG3AppSandbox_WriteReadDelete(t *testing.T) {
	sb := newSandboxAt(t, t.TempDir(), sandboxAppID, 1024)
	if err := sb.Write("note.txt", []byte("hello app")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got, err := sb.Read("note.txt")
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(got) != "hello app" {
		t.Fatalf("Read = %q, want %q", got, "hello app")
	}
	if err := sb.Delete("note.txt"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := sb.Read("note.txt"); err == nil {
		t.Fatalf("Read after Delete succeeded")
	}
	if err := sb.Delete("note.txt"); err != nil {
		t.Fatalf("Delete of a missing name: %v", err)
	}
}

func TestG3AppSandbox_WriteRefusesSeparators(t *testing.T) {
	sb := newSandboxAt(t, t.TempDir(), sandboxAppID, 1024)
	names := []string{"a/b", "a\\b", string(os.PathSeparator) + "escape.txt", "sub/", "./a"}
	for _, name := range names {
		if err := sb.Write(name, []byte("x")); !errors.Is(err, ErrBadName) {
			t.Fatalf("Write(%q) error = %v, want ErrBadName", name, err)
		}
	}
	ents, err := os.ReadDir(sb.Root)
	if err != nil {
		t.Fatalf("read root: %v", err)
	}
	if len(ents) != 0 {
		t.Fatalf("a refused name created %d entries", len(ents))
	}
}

func TestG3AppSandbox_WriteRefusesDotDot(t *testing.T) {
	sb := newSandboxAt(t, t.TempDir(), sandboxAppID, 1024)
	for _, name := range []string{"..", "a..", "a..b", "..a", "x..y/z"} {
		if err := sb.Write(name, []byte("x")); !errors.Is(err, ErrBadName) {
			t.Fatalf("Write(%q) error = %v, want ErrBadName", name, err)
		}
	}
}

func TestG3AppSandbox_WriteRefusesLeadingDot(t *testing.T) {
	sb := newSandboxAt(t, t.TempDir(), sandboxAppID, 1024)
	for _, name := range []string{".", ".hidden", ".config/app", ".."} {
		if err := sb.Write(name, []byte("x")); !errors.Is(err, ErrBadName) {
			t.Fatalf("Write(%q) error = %v, want ErrBadName", name, err)
		}
	}
}

func TestG3AppSandbox_WriteRefusesEmptyName(t *testing.T) {
	sb := newSandboxAt(t, t.TempDir(), sandboxAppID, 1024)
	if err := sb.Write("", []byte("x")); !errors.Is(err, ErrBadName) {
		t.Fatalf("Write(\"\") error = %v, want ErrBadName", err)
	}
}

func TestG3AppSandbox_WriteRefusesOverQuota(t *testing.T) {
	sb := newSandboxAt(t, t.TempDir(), sandboxAppID, 10)
	if err := sb.Write("full.bin", make([]byte, 10)); err != nil {
		t.Fatalf("write up to the quota: %v", err)
	}
	if err := sb.Write("extra.bin", []byte("x")); !errors.Is(err, ErrQuota) {
		t.Fatalf("Write over the quota error = %v, want ErrQuota", err)
	}
	if _, err := os.Stat(filepath.Join(sb.Root, "extra.bin")); !os.IsNotExist(err) {
		t.Fatalf("a refused write left a file behind: %v", err)
	}
	if err := sb.Write("full.bin", make([]byte, 10)); err != nil {
		t.Fatalf("rewrite within the quota: %v", err)
	}
	if err := sb.Write("full.bin", make([]byte, 11)); !errors.Is(err, ErrQuota) {
		t.Fatalf("growing past the quota error = %v, want ErrQuota", err)
	}
	got, err := os.ReadFile(filepath.Join(sb.Root, "full.bin"))
	if err != nil {
		t.Fatalf("read after refusal: %v", err)
	}
	if len(got) != 10 {
		t.Fatalf("a refused write changed the file: %d bytes, want 10", len(got))
	}
}

func TestG3AppSandbox_ZeroQuotaRefusesWrites(t *testing.T) {
	sb := newSandboxAt(t, t.TempDir(), sandboxAppID, 0)
	if err := sb.Write("any.bin", []byte("x")); !errors.Is(err, ErrQuota) {
		t.Fatalf("Write with a zero quota error = %v, want ErrQuota", err)
	}
	ents, err := os.ReadDir(sb.Root)
	if err != nil {
		t.Fatalf("read root: %v", err)
	}
	if len(ents) != 0 {
		t.Fatalf("a refused write created %d entries", len(ents))
	}
}

func TestG3AppSandbox_QuotaSurvivesReopen(t *testing.T) {
	base := t.TempDir()
	sb := newSandboxAt(t, base, sandboxAppID, 10)
	if err := sb.Write("part.bin", make([]byte, 6)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	again := newSandboxAt(t, base, sandboxAppID, 10)
	if again.Root != sb.Root {
		t.Fatalf("reopened Root = %q, want %q", again.Root, sb.Root)
	}
	if err := again.Write("more.bin", make([]byte, 4)); err != nil {
		t.Fatalf("the last bytes of the quota were refused: %v", err)
	}
	if err := again.Write("over.bin", []byte("x")); !errors.Is(err, ErrQuota) {
		t.Fatalf("Write after reopening error = %v, want ErrQuota", err)
	}
}

func TestG3AppSandbox_DeleteFreesQuota(t *testing.T) {
	sb := newSandboxAt(t, t.TempDir(), sandboxAppID, 10)
	if err := sb.Write("full.bin", make([]byte, 10)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := sb.Write("more.bin", []byte("x")); !errors.Is(err, ErrQuota) {
		t.Fatalf("Write over the quota error = %v, want ErrQuota", err)
	}
	if err := sb.Delete("full.bin"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := sb.Write("more.bin", []byte("x")); err != nil {
		t.Fatalf("the delete did not free the quota: %v", err)
	}
}

func TestG3AppSandbox_FilesArePrivate(t *testing.T) {
	sb := newSandboxAt(t, t.TempDir(), sandboxAppID, 1024)
	if err := sb.Write("note.txt", []byte("hi")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	fi, err := os.Stat(filepath.Join(sb.Root, "note.txt"))
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if mode := fi.Mode().Perm(); mode != 0o600 {
		t.Fatalf("file mode = %o, want 600", mode)
	}
	loose := filepath.Join(sb.Root, "loose.txt")
	if err := os.WriteFile(loose, []byte("old"), 0o600); err != nil {
		t.Fatalf("seed loose file: %v", err)
	}
	if err := os.Chmod(loose, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if err := sb.Write("loose.txt", []byte("new")); err != nil {
		t.Fatalf("Write over a loose file: %v", err)
	}
	fi, err = os.Stat(loose)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if mode := fi.Mode().Perm(); mode != 0o600 {
		t.Fatalf("file mode after rewrite = %o, want 600", mode)
	}
}

func TestG3AppSandbox_RefusesSymlinkedFile(t *testing.T) {
	sb := newSandboxAt(t, t.TempDir(), sandboxAppID, 1024)
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatalf("seed outside file: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(sb.Root, "link.txt")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := sb.Write("link.txt", []byte("clobber")); !errors.Is(err, ErrSymlink) {
		t.Fatalf("Write through a symlink error = %v, want ErrSymlink", err)
	}
	if _, err := sb.Read("link.txt"); !errors.Is(err, ErrSymlink) {
		t.Fatalf("Read through a symlink error = %v, want ErrSymlink", err)
	}
	if _, err := sb.Open("link.txt"); !errors.Is(err, ErrSymlink) {
		t.Fatalf("Open through a symlink error = %v, want ErrSymlink", err)
	}
	if err := sb.Delete("link.txt"); !errors.Is(err, ErrSymlink) {
		t.Fatalf("Delete through a symlink error = %v, want ErrSymlink", err)
	}
	got, err := os.ReadFile(outside)
	if err != nil {
		t.Fatalf("read outside file: %v", err)
	}
	if string(got) != "keep" {
		t.Fatalf("the outside file changed: %q", got)
	}
}

func TestG3AppSandbox_OpenRefusesOutsideRoot(t *testing.T) {
	base := t.TempDir()
	sb := newSandboxAt(t, base, sandboxAppID, 1024)
	names := []string{
		"../outside.txt",
		string(os.PathSeparator) + "escape.txt",
		"sub/file.txt",
		"..",
		".hidden",
	}
	for _, name := range names {
		f, err := sb.Open(name)
		if err == nil {
			f.Close()
			t.Fatalf("Open(%q) succeeded", name)
		}
	}
	if _, err := os.Stat(filepath.Join(base, "outside.txt")); !os.IsNotExist(err) {
		t.Fatalf("Open created a file outside the root: %v", err)
	}
	f, err := sb.Open("inside.txt")
	if err != nil {
		t.Fatalf("Open inside the root: %v", err)
	}
	if _, err := f.Write([]byte("ok")); err != nil {
		t.Fatalf("write through Open: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	got, err := sb.Read("inside.txt")
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(got) != "ok" {
		t.Fatalf("Read = %q, want %q", got, "ok")
	}
}

func TestG3AppSandbox_KeyAccessIsAlwaysRefused(t *testing.T) {
	sb := newSandboxAt(t, t.TempDir(), sandboxAppID, 1024)
	if err := sb.KeyAccess(); !errors.Is(err, ErrNoKeyAccess) {
		t.Fatalf("KeyAccess error = %v, want ErrNoKeyAccess", err)
	}
	if err := sb.Write("note.txt", []byte("hi")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := sb.KeyAccess(); !errors.Is(err, ErrNoKeyAccess) {
		t.Fatalf("KeyAccess after a write error = %v, want ErrNoKeyAccess", err)
	}
	if err := sb.Delete("note.txt"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := sb.KeyAccess(); !errors.Is(err, ErrNoKeyAccess) {
		t.Fatalf("KeyAccess after a delete error = %v, want ErrNoKeyAccess", err)
	}
}
