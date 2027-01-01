package swarmdecomp

import (
	"strings"
	"testing"
)

func TestVerifyPreflight_MissingProgramFailsBeforeModelWork(t *testing.T) {
	err := PreflightVerifyCommand([]string{"definitely-not-a-real-binary-xyz-999"})
	if err == nil || !strings.Contains(err.Error(), "was not found on this machine") {
		t.Fatalf("expected clear missing-program error, got %v", err)
	}
}

func TestVerifyPreflight_ResolvesExistingProgram(t *testing.T) {
	tc, err := ResolveVerifyProgram([]string{"go", "version"})
	if err != nil {
		t.Fatalf("expected go to resolve via PATH or GOROOT, got %v", err)
	}
	if tc.BinDir == "" || tc.ProgramPath == "" {
		t.Fatalf("expected non-empty BinDir and ProgramPath, got %+v", tc)
	}
}
