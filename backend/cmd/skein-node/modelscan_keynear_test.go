package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStartupKeyNearServerReadsKeyBesideExecutable(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "api-key.txt"), []byte("  test-key-value \n"), 0o600); err != nil {
		panic("write")
	}
	old := serverProcessDirs
	serverProcessDirs = func(l listeningModelPort) []string { return []string{dir} }
	defer func() { serverProcessDirs = old }()
	k := startupKeyNearServer(listeningModelPort{PID: 1})
	if k.key != "test-key-value" {
		t.Fatalf("key not read from nearby file")
	}
	if filepath.Base(k.file) != "api-key.txt" {
		t.Fatalf("unexpected file %q", filepath.Base(k.file))
	}
}

func TestStartupKeyNearServerMissingFile(t *testing.T) {
	dir := t.TempDir()
	old := serverProcessDirs
	serverProcessDirs = func(l listeningModelPort) []string { return []string{dir} }
	defer func() { serverProcessDirs = old }()
	if k := startupKeyNearServer(listeningModelPort{PID: 1}); k.key != "" {
		t.Fatalf("expected no key")
	}
}
