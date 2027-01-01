// G4-09 doctor tests. A missing gateway socket warns (slice flag 1); a present but
// wrong socket fails, and a failing check makes the exit code non-zero.
package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// gatewayDir makes a private directory for a gateway socket and its model.
func gatewayDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestG4Wire_DoctorGatewayOpenSocketFails(t *testing.T) {
	dir := gatewayDir(t)
	socket := filepath.Join(dir, "gateway.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.WriteFile(filepath.Join(dir, gatewayModelName), []byte("model"), 0o600); err != nil {
		t.Fatal(err)
	}
	checks := checkGateway(socket)
	if len(checks) != 1 || checks[0].Status != "ok" {
		t.Fatalf("checks = %+v, want one ok", checks)
	}
	// A world-writable ancestor fails.
	if err := os.Chmod(dir, 0o707); err != nil {
		t.Fatal(err)
	}
	checks = checkGateway(socket)
	if len(checks) != 1 || checks[0].Status != "fail" {
		t.Fatalf("checks = %+v, want one fail", checks)
	}
	if doctorExitCode(checks) != 1 {
		t.Fatalf("exit code = %d, want 1", doctorExitCode(checks))
	}
	// A socket that is not a socket fails.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	checks = checkGateway(plain)
	if len(checks) != 1 || checks[0].Status != "fail" {
		t.Fatalf("checks = %+v, want one fail", checks)
	}
	// A symlinked socket fails.
	link := filepath.Join(dir, "link.sock")
	if err := os.Symlink(socket, link); err != nil {
		t.Fatal(err)
	}
	checks = checkGateway(link)
	if len(checks) != 1 || checks[0].Status != "fail" {
		t.Fatalf("checks = %+v, want one fail", checks)
	}
}

func TestG4Wire_DoctorGatewayMissingSocketWarns(t *testing.T) {
	dir := gatewayDir(t)
	checks := checkGateway(filepath.Join(dir, "gateway.sock"))
	if len(checks) != 1 || checks[0].Status != "warn" {
		t.Fatalf("checks = %+v, want one warn", checks)
	}
	if doctorExitCode(checks) != 0 {
		t.Fatalf("exit code = %d, want 0: a missing gateway socket is a warning", doctorExitCode(checks))
	}
	none := checkGateway("")
	if len(none) != 1 || none[0].Status != "warn" {
		t.Fatalf("checks = %+v, want one warn", none)
	}
	if doctorExitCode(none) != 0 {
		t.Fatalf("exit code = %d, want 0", doctorExitCode(none))
	}
	// A socket with no model next to it warns, and still does not fail the doctor.
	socket := filepath.Join(dir, "gateway.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	checks = checkGateway(socket)
	if len(checks) != 1 || checks[0].Status != "warn" {
		t.Fatalf("checks = %+v, want one warn", checks)
	}
	if doctorExitCode(checks) != 0 {
		t.Fatalf("exit code = %d, want 0", doctorExitCode(checks))
	}
}
