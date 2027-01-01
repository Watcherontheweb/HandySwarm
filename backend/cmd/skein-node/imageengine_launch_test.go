package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStartImageEngineUnknownPathRejected(t *testing.T) {
	_, err := startImageEngine("/definitely/not/a/real/engine")
	if err == nil {
		t.Fatal("expected error for unknown path, got nil")
	}
	if !strings.Contains(err.Error(), "not a recognized") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestStopImageEngineUnknownPathRejected(t *testing.T) {
	if err := stopImageEngine("/definitely/not/a/real/engine"); err == nil {
		t.Fatal("expected error for unknown path, got nil")
	}
}

func TestImageEngineLaunchArgsContainsListen(t *testing.T) {
	dir := t.TempDir()
	engineDir := filepath.Join(dir, "ComfyUI")
	if err := os.MkdirAll(engineDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(engineDir, "main.py"), []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "python_embeded"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "python_embeded", "python.exe"), []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := identifyImageEngine(engineDir); !ok {
		t.Skip("fixture not recognized by identifyImageEngine in this build")
	}
	_, args, err := imageEngineLaunchArgs(engineDir, 8188)
	if err != nil {
		t.Fatalf("imageEngineLaunchArgs: %v", err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--listen") || !strings.Contains(joined, "127.0.0.1") {
		t.Fatalf("args missing --listen 127.0.0.1: %v", args)
	}
	if !strings.Contains(joined, "8188") {
		t.Fatalf("args missing port: %v", args)
	}
	// ComfyUI portable launch must include -s before main.py.
	if len(args) < 2 || args[0] != "-s" || !strings.HasSuffix(args[1], "main.py") {
		t.Fatalf("expected -s before main.py, got: %v", args)
	}
}

func TestImageEngineRunningReturnsSlice(t *testing.T) {
	got := imageEngineRunning()
	if got == nil {
		t.Fatal("expected non-nil slice")
	}
	for _, m := range got {
		if _, ok := m["path"]; !ok {
			t.Fatalf("running entry missing path: %v", m)
		}
		if _, ok := m["running"]; !ok {
			t.Fatalf("running entry missing running flag: %v", m)
		}
	}
}
