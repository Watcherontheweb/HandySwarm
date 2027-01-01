package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDoctorSkipsUnixModeOnWindows(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	check, ok := checkPrivateDir(dir, "state directory")
	if !ok {
		t.Fatal("directory should exist")
	}
	text := check.Status + " " + check.Msg
	if runtime.GOOS == "windows" {
		if strings.Contains(text, "want 0700") {
			t.Fatalf("windows doctor used a Unix mode check: %s", text)
		}
		return
	}
	if !strings.Contains(text, "want 0700") {
		t.Fatalf("unix doctor should still require 0700, got %s", text)
	}
}
