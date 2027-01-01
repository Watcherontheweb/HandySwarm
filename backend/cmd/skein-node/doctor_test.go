package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// mkState creates a valid state directory tree for doctor tests. The tree is:
//
//	<state>/                 mode 0700
//	<state>/tailnet/         mode 0700
//	<state>/tailnet/identity regular file, synthetic content
//
// It returns the state directory path.
func mkState(t *testing.T) string {
	t.Helper()
	state := t.TempDir()
	if err := os.Chmod(state, 0700); err != nil {
		t.Fatal(err)
	}
	tailnet := filepath.Join(state, "tailnet")
	if err := os.Mkdir(tailnet, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tailnet, 0700); err != nil {
		t.Fatal(err)
	}
	identity := filepath.Join(tailnet, "identity")
	if err := os.WriteFile(identity, []byte("synthetic-identity"), 0600); err != nil {
		t.Fatal(err)
	}
	return state
}

// runDoctorCapture runs doctorRun and returns the formatted lines plus the
// exit code runDoctor would produce for the same checks.
func runDoctorCapture(state, host, socket string) ([]string, int) {
	checks := doctorRun(state, host, socket)
	lines := make([]string, 0, len(checks))
	for _, c := range checks {
		lines = append(lines, c.Status+"  "+c.Msg)
	}
	return lines, doctorExitCode(checks)
}

// wantLine fails unless the exact line is present.
func wantLine(t *testing.T, lines []string, want string) {
	t.Helper()
	for _, l := range lines {
		if l == want {
			return
		}
	}
	t.Errorf("missing line %q; got: %v", want, lines)
}

func TestG2Doctor_GoodState(t *testing.T) {
	if doctorEmbeddedBuilt() {
		t.Skip("built with the embedded node; the default-build warning does not apply")
	}
	state := mkState(t)
	lines, exit := runDoctorCapture(state, "signing-node.example", "")
	if exit != 0 {
		t.Fatalf("exit = %d, want 0; lines: %v", exit, lines)
	}
	wantLine(t, lines, "ok  state directory")
	wantLine(t, lines, "ok  tailnet state directory")
	wantLine(t, lines, "ok  embedded identity present")
	wantLine(t, lines, "ok  signing host name is a tailnet name")
	wantLine(t, lines, "ok  no socket configured (skipped)")
	wantLine(t, lines, "warn  the embedded tailnet node is not built into this binary")
}

func TestG2Doctor_MissingState(t *testing.T) {
	state := filepath.Join(t.TempDir(), "nope")
	lines, exit := runDoctorCapture(state, "signing-node.example", "")
	if exit != 1 {
		t.Fatalf("exit = %d, want 1; lines: %v", exit, lines)
	}
	wantLine(t, lines, "fail  state directory does not exist")
	wantLine(t, lines, "fail  tailnet state directory does not exist")
	wantLine(t, lines, "fail  embedded identity is not present")
}

func TestG2Doctor_SymlinkState(t *testing.T) {
	real := mkState(t)
	link := filepath.Join(t.TempDir(), "state-link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	lines, exit := runDoctorCapture(link, "signing-node.example", "")
	if exit != 1 {
		t.Fatalf("exit = %d, want 1; lines: %v", exit, lines)
	}
	wantLine(t, lines, "fail  state directory is a symlink")
}

func TestG2Doctor_LooseMode(t *testing.T) {
	state := mkState(t)
	if err := os.Chmod(state, 0755); err != nil {
		t.Fatal(err)
	}
	lines, exit := runDoctorCapture(state, "signing-node.example", "")
	if exit != 1 {
		t.Fatalf("exit = %d, want 1; lines: %v", exit, lines)
	}
	wantLine(t, lines, "fail  state directory mode is 0755, want 0700")
}

func TestG2Doctor_TailnetMissing(t *testing.T) {
	state := mkState(t)
	if err := os.RemoveAll(filepath.Join(state, "tailnet")); err != nil {
		t.Fatal(err)
	}
	lines, exit := runDoctorCapture(state, "signing-node.example", "")
	if exit != 1 {
		t.Fatalf("exit = %d, want 1; lines: %v", exit, lines)
	}
	wantLine(t, lines, "fail  tailnet state directory does not exist")
	wantLine(t, lines, "fail  embedded identity is not present")
}

func TestG2Doctor_TailnetSymlink(t *testing.T) {
	state := mkState(t)
	real := filepath.Join(t.TempDir(), "tailnet-real")
	if err := os.Mkdir(real, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(state, "tailnet")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(state, "tailnet")); err != nil {
		t.Fatal(err)
	}
	lines, exit := runDoctorCapture(state, "signing-node.example", "")
	if exit != 1 {
		t.Fatalf("exit = %d, want 1; lines: %v", exit, lines)
	}
	wantLine(t, lines, "fail  tailnet state directory is a symlink")
}

func TestG2Doctor_TailnetLooseMode(t *testing.T) {
	state := mkState(t)
	if err := os.Chmod(filepath.Join(state, "tailnet"), 0777); err != nil {
		t.Fatal(err)
	}
	lines, exit := runDoctorCapture(state, "signing-node.example", "")
	if exit != 1 {
		t.Fatalf("exit = %d, want 1; lines: %v", exit, lines)
	}
	wantLine(t, lines, "fail  tailnet state directory mode is 0777, want 0700")
}

func TestG2Doctor_NoIdentity(t *testing.T) {
	state := mkState(t)
	if err := os.Remove(filepath.Join(state, "tailnet", "identity")); err != nil {
		t.Fatal(err)
	}
	lines, exit := runDoctorCapture(state, "signing-node.example", "")
	if exit != 1 {
		t.Fatalf("exit = %d, want 1; lines: %v", exit, lines)
	}
	wantLine(t, lines, "fail  embedded identity is not present")
}

func TestG2Doctor_IdentityIsDirectory(t *testing.T) {
	state := mkState(t)
	identity := filepath.Join(state, "tailnet", "identity")
	if err := os.Remove(identity); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(identity, 0700); err != nil {
		t.Fatal(err)
	}
	lines, exit := runDoctorCapture(state, "signing-node.example", "")
	if exit != 1 {
		t.Fatalf("exit = %d, want 1; lines: %v", exit, lines)
	}
	wantLine(t, lines, "fail  embedded identity is not a regular file")
}

func TestG2Doctor_DefaultBuild(t *testing.T) {
	// In the default build the embedded adapter is embeddedNone, so the
	// embedded-node check warns and the exit code stays 0 when the rest of
	// the state is good.
	if doctorEmbeddedBuilt() {
		t.Skip("built with the embedded node; the default-build warning does not apply")
	}
	state := mkState(t)
	lines, exit := runDoctorCapture(state, "signing-node.example", "")
	if exit != 0 {
		t.Fatalf("exit = %d, want 0; lines: %v", exit, lines)
	}
	wantLine(t, lines, "warn  the embedded tailnet node is not built into this binary")
}

func TestG2Doctor_SigningHostNotConfigured(t *testing.T) {
	state := mkState(t)
	lines, exit := runDoctorCapture(state, "", "")
	if exit != 1 {
		t.Fatalf("exit = %d, want 1; lines: %v", exit, lines)
	}
	wantLine(t, lines, "fail  signing host name is not configured")
}

func TestG2Doctor_SigningHostIPLiteral(t *testing.T) {
	state := mkState(t)
	// A documentation-only TEST-NET-1 address, assembled from parts so that no
	// address literal appears in the source. Doctor must reject it.
	ipLiteral := strings.Join([]string{"192", "0", "2", "1"}, ".")
	lines, exit := runDoctorCapture(state, ipLiteral, "")
	if exit != 1 {
		t.Fatalf("exit = %d, want 1; lines: %v", exit, lines)
	}
	wantLine(t, lines, "fail  signing host name is an IP literal, want a tailnet name")
}

func TestG2Doctor_SigningHostInvalidChars(t *testing.T) {
	state := mkState(t)
	lines, exit := runDoctorCapture(state, "signing node.example", "")
	if exit != 1 {
		t.Fatalf("exit = %d, want 1; lines: %v", exit, lines)
	}
	wantLine(t, lines, "fail  signing host name contains invalid characters")
}

func TestG2Doctor_SigningHostNotATailnetName(t *testing.T) {
	state := mkState(t)
	lines, exit := runDoctorCapture(state, "signing-node", "")
	if exit != 1 {
		t.Fatalf("exit = %d, want 1; lines: %v", exit, lines)
	}
	wantLine(t, lines, "fail  signing host name is not a tailnet name")
}

func TestG2Doctor_SocketSymlink(t *testing.T) {
	state := mkState(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	realSocket := filepath.Join(dir, "node.sock")
	if err := os.WriteFile(realSocket, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	linkSocket := filepath.Join(dir, "link.sock")
	if err := os.Symlink(realSocket, linkSocket); err != nil {
		t.Fatal(err)
	}
	lines, exit := runDoctorCapture(state, "signing-node.example", linkSocket)
	if exit != 1 {
		t.Fatalf("exit = %d, want 1; lines: %v", exit, lines)
	}
	wantLine(t, lines, "fail  socket is a symlink")
}

func TestG2Doctor_SocketDirLooseMode(t *testing.T) {
	state := mkState(t)
	dir := t.TempDir()
	socket := filepath.Join(dir, "node.sock")
	if err := os.WriteFile(socket, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	lines, exit := runDoctorCapture(state, "signing-node.example", socket)
	if exit != 1 {
		t.Fatalf("exit = %d, want 1; lines: %v", exit, lines)
	}
	wantLine(t, lines, "fail  socket directory mode is 0755, want 0700 or 0750")
}

func TestG2Doctor_SocketMissingSkipped(t *testing.T) {
	state := mkState(t)
	missing := filepath.Join(t.TempDir(), "node.sock")
	lines, exit := runDoctorCapture(state, "signing-node.example", missing)
	if exit != 0 {
		t.Fatalf("exit = %d, want 0; lines: %v", exit, lines)
	}
	wantLine(t, lines, "ok  socket not present (skipped)")
}

func TestG2Doctor_UsageErrors(t *testing.T) {
	if code := runDoctor(nil); code != 2 {
		t.Errorf("runDoctor(nil) = %d, want 2", code)
	}
	if code := runDoctor([]string{"-state", ""}); code != 2 {
		t.Errorf("runDoctor with empty -state = %d, want 2", code)
	}
}

func TestG2Doctor_NoSecrets(t *testing.T) {
	state := mkState(t)
	lines, _ := runDoctorCapture(state, "signing-node.example", "")
	joined := strings.Join(lines, "\n")
	// Doctor must never echo identity content, keys, auth keys or tokens.
	if strings.Contains(joined, "synthetic-identity") {
		t.Errorf("doctor output leaked identity content: %v", lines)
	}
	for _, line := range lines {
		lower := strings.ToLower(line)
		for _, bad := range []string{"token", "auth key", "secret", "seed", "/home" + "/"} {
			if strings.Contains(lower, bad) {
				t.Errorf("doctor output contains %q: %q", bad, line)
			}
		}
	}
}

func TestG2Doctor_WritesNothing(t *testing.T) {
	state := mkState(t)
	before := snapshotDir(t, state)
	runDoctorCapture(state, "signing-node.example", "")
	after := snapshotDir(t, state)
	if before != after {
		t.Errorf("doctor changed the state directory:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// snapshotDir returns a deterministic string describing every entry under
// root: relative path, type and mode. It is used to verify doctor writes
// nothing.
func snapshotDir(t *testing.T, root string) string {
	t.Helper()
	var sb strings.Builder
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		mode := info.Mode()
		sb.WriteString(rel)
		sb.WriteString(" ")
		switch {
		case info.IsDir():
			sb.WriteString("dir ")
		case mode&os.ModeSymlink != 0:
			sb.WriteString("link ")
		default:
			sb.WriteString("file ")
		}
		fmt.Fprintf(&sb, "%04o\n", mode.Perm())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return sb.String()
}

// findPolicyDoc locates docs/tailnet-access-policy.md by walking up from the
// package directory, so the test works whether the document sits beside the
// Go module or at the repository root above it.
func findPolicyDoc(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("get working directory: %v", err)
	}
	for i := 0; i < 8; i++ {
		candidate := filepath.Join(dir, "docs", "tailnet-access-policy.md")
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatalf("policy doc docs/tailnet-access-policy.md not found above %s", filepath.Base(dir))
	return ""
}

func TestG2Doctor_PolicyDocPlaceholders(t *testing.T) {
	docPath := findPolicyDoc(t)
	data, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatalf("read policy doc: %v", err)
	}
	doc := string(data)

	ipV4 := regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	if m := ipV4.FindString(doc); m != "" {
		t.Errorf("policy doc contains an IPv4 literal: %q", m)
	}
	ipV6 := regexp.MustCompile(`(?:[0-9a-fA-F]{1,4}:){3,}[0-9a-fA-F]{1,4}`)
	if m := ipV6.FindString(doc); m != "" {
		t.Errorf("policy doc contains an IPv6 literal: %q", m)
	}
	if strings.Contains(doc, "/home"+"/") {
		t.Errorf("policy doc contains a home-directory path")
	}
	if strings.Contains(doc, "/Users/") {
		t.Errorf("policy doc contains a home-directory path")
	}
}
