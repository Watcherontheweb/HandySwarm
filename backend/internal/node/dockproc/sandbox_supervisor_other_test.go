//go:build !linux

package dockproc

import (
	"errors"
	"runtime"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/dock"
)

func TestNonLinuxSupervisor_FailClosedAndHonestCapability(t *testing.T) {
	sup := NewOSSupervisor(t.TempDir())
	defer sup.Close()

	cap := sup.Capability()
	if cap.SandboxAvailable {
		t.Fatalf("expected SandboxAvailable=false on %s", runtime.GOOS)
	}
	if cap.Platform != runtime.GOOS {
		t.Fatalf("platform = %q, want %q", cap.Platform, runtime.GOOS)
	}
	if cap.Backend != "none" {
		t.Fatalf("backend = %q, want none", cap.Backend)
	}
	if strings.TrimSpace(cap.Reason) == "" {
		t.Fatalf("expected non-empty honest reason on %s", runtime.GOOS)
	}

	// Sandboxed launch must fail closed with SandboxUnavailableError.
	_, err := sup.Launch(dock.LaunchRequest{
		InstanceID: "test-inst",
		Mode:       dock.ModeSandboxed,
		Argv:       []string{"echo", "hello"},
	})
	var su *dock.SandboxUnavailableError
	if !errors.As(err, &su) {
		t.Fatalf("Launch(sandboxed) err = %v, want *dock.SandboxUnavailableError", err)
	}
	if sup.Running("test-inst") {
		t.Fatalf("expected no running process after refused sandboxed launch")
	}
}
