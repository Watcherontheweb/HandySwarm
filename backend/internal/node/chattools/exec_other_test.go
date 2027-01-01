//go:build !linux

package chattools

import (
	"context"
	"testing"
)

func TestS3_NonLinuxRefusesRunCommand(t *testing.T) {
	caps := CommandCapabilities()
	if caps.Available || caps.Reason != CodePlatformUnsupported {
		t.Fatalf("expected CommandCapabilities unavailable/platform_unsupported, got %+v", caps)
	}

	_, ws, _ := mustOpenWorkspace(t, "bot-nonlinux")
	req := RunCommandRequest{Argv: []string{"echo", "hello"}}

	// Unauthorized still gets CodeUnauthorized first.
	if _, err := RunCommand(context.Background(), ws, req, Authorization{}); !IsCode(err, CodeUnauthorized) {
		t.Fatalf("expected CodeUnauthorized without auth, got %v", err)
	}

	// Authorized call on Windows/macOS refuses clearly with CodePlatformUnsupported.
	auth, err := AuthorizeRunCommand(ws.BotID(), req)
	if err != nil {
		t.Fatalf("AuthorizeRunCommand: %v", err)
	}
	if _, err := RunCommand(context.Background(), ws, req, auth); !IsCode(err, CodePlatformUnsupported) {
		t.Fatalf("expected CodePlatformUnsupported on non-Linux, got %v", err)
	}
}
