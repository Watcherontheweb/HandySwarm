package dock

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type stubDownloader struct {
	payload  []byte
	expected string
	err      error
}

func (d *stubDownloader) Download(_ context.Context, _ string) ([]byte, string, error) {
	return d.payload, d.expected, d.err
}

func TestInstallManager_OneTapReferenceLifecycleAndChecksumGate(t *testing.T) {
	root := t.TempDir()
	installRoot := filepath.Join(root, "adapters")
	statePath := filepath.Join(root, "installs.json")

	var stages []InstallState
	mgr, err := NewInstallManager(InstallManagerConfig{
		InstallRoot: installRoot,
		StatePath:   statePath,
		OnProgress: func(_ string, st InstallState) {
			stages = append(stages, st)
		},
	})
	if err != nil {
		t.Fatalf("NewInstallManager: %v", err)
	}

	hermesRec, ok := mgr.Get("hermes")
	if !ok || hermesRec.State != InstallAvailable || hermesRec.NativeUIEnabled || !hermesRec.PolicyEnforced {
		t.Fatalf("unexpected initial hermes record: %+v", hermesRec)
	}

	ready, err := mgr.InstallReference(context.Background(), "hermes")
	if err != nil {
		t.Fatalf("InstallReference(hermes): %v", err)
	}
	if ready.State != InstallReady || ready.VerifiedSHA256 == "" || ready.InstallDir == "" {
		t.Fatalf("unexpected ready record: %+v", ready)
	}
	if len(stages) != 3 || stages[0] != InstallDownloading || stages[1] != InstallIntegrating || stages[2] != InstallReady {
		t.Fatalf("unexpected stage transitions: %v", stages)
	}
	fi, err := os.Stat(ready.InstallDir)
	if err != nil || fi.Mode().Perm() != SandboxDirMode.Perm() {
		t.Fatalf("install dir must be 0700, got mode=%v err=%v", fi.Mode().Perm(), err)
	}

	if _, err := mgr.InstallReference(context.Background(), "unknown-bot"); !errors.Is(err, ErrUnknownReferenceAdapter) {
		t.Fatalf("unknown adapter err = %v, want ErrUnknownReferenceAdapter", err)
	}

	badDL := &stubDownloader{payload: []byte("tampered"), expected: strings.Repeat("a", 64)}
	mgrBad, err := NewInstallManager(InstallManagerConfig{
		InstallRoot: filepath.Join(root, "adapters-bad"),
		Downloader:  badDL,
	})
	if err != nil {
		t.Fatal(err)
	}
	failedRec, err := mgrBad.InstallReference(context.Background(), "openclaw")
	if !errors.Is(err, ErrChecksumMismatch) || failedRec.State != InstallFailed {
		t.Fatalf("checksum mismatch: rec=%+v err=%v", failedRec, err)
	}

	sum := sha256.Sum256(badDL.payload)
	badDL.expected = hex.EncodeToString(sum[:])
	retried, err := mgrBad.InstallReference(context.Background(), "openclaw")
	if err != nil || retried.State != InstallReady {
		t.Fatalf("retry after fix failed: rec=%+v err=%v", retried, err)
	}
}

func TestInstallManager_CustomAgentDefaultDenyAndSignedAdminApproval(t *testing.T) {
	root := t.TempDir()
	statePath := filepath.Join(root, "installs.json")
	mgr, err := NewInstallManager(InstallManagerConfig{
		InstallRoot: filepath.Join(root, "adapters"),
		StatePath:   statePath,
	})
	if err != nil {
		t.Fatal(err)
	}

	checksum := strings.Repeat("b", 64)
	pending, err := mgr.SubmitCustomAgent(CustomAgentRequest{
		AdapterType:           "my-harness",
		Label:                 "My Custom Harness",
		Entrypoint:            "/usr/local/bin/my-harness",
		ExpectedSHA256:        checksum,
		RequestedCapabilities: []string{"dock.adapter", "tools.read_file", "egress.docs"},
	})
	if err != nil {
		t.Fatalf("SubmitCustomAgent: %v", err)
	}
	if pending.State != InstallPendingApproval || len(pending.ApprovedCapabilities) != 0 || pending.NativeUIEnabled || !pending.PolicyEnforced {
		t.Fatalf("custom agent must start pending_approval with 0 approved capabilities: %+v", pending)
	}
	if mgr.IsReady("my-harness") {
		t.Fatal("pending custom agent must not be ready")
	}

	if _, err := mgr.ApproveCustomAgent(context.Background(), CustomAgentApprovalRequest{
		AdapterType: "my-harness",
		Signer:      "owner-1",
	}); !errors.Is(err, ErrApprovalSignatureNeeded) {
		t.Fatalf("unsigned approval err = %v, want ErrApprovalSignatureNeeded", err)
	}

	approved, err := mgr.ApproveCustomAgent(context.Background(), CustomAgentApprovalRequest{
		AdapterType:         "my-harness",
		Signer:              "owner-1",
		Signature:           "signed-ed25519-payload",
		GrantedCapabilities: []string{"dock.adapter", "tools.read_file", "tools.shell"},
	})
	if err != nil {
		t.Fatalf("ApproveCustomAgent: %v", err)
	}
	if approved.State != InstallReady || !mgr.IsReady("my-harness") {
		t.Fatalf("expected ready custom agent, got %+v", approved)
	}
	if len(approved.ApprovedCapabilities) != 2 || approved.ApprovedCapabilities[0] != "dock.adapter" || approved.ApprovedCapabilities[1] != "tools.read_file" {
		t.Fatalf("approved capabilities = %v, want [dock.adapter tools.read_file]", approved.ApprovedCapabilities)
	}

	rawState, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawState), "signed-ed25519-payload") {
		t.Fatal("raw approval signature must never be written to disk")
	}

	reloaded, err := NewInstallManager(InstallManagerConfig{StatePath: statePath})
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reloaded.Get("my-harness")
	if !ok || got.State != InstallReady || len(got.ApprovedCapabilities) != 2 {
		t.Fatalf("reloaded custom agent = %+v ok=%v", got, ok)
	}
}
