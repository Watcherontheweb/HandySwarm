package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReuseExistingModelDoesNotStartAgain(t *testing.T) {
	f := testDownloadFlow(t)
	body := testGGUF()
	j := newTestDownload(f, "https://example.invalid/model.gguf", body)
	j.Status = "verified"
	j.Name = "qwen-test.gguf"
	j.File = "qwen-test.gguf"
	if err := os.MkdirAll(filepath.Dir(f.final(j)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.final(j), body, 0o600); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	before := len(f.jobs)
	got := f.reuseExistingModel(modelDownloadFile{Name: "qwen-test.gguf", Size: j.Size, SHA256: j.SHA256, URL: j.URL})
	if got == nil {
		t.Fatal("expected the existing model")
	}
	if got.Notice != "Already on this computer" {
		t.Fatalf("notice %q", got.Notice)
	}
	if len(f.jobs) != before {
		t.Fatalf("a second request created another job: %d -> %d", before, len(f.jobs))
	}
	if len(f.active) != 0 {
		t.Fatal("a second request started a download")
	}
}

func TestReusePartialModelResumesInsteadOfNewJob(t *testing.T) {
	f := testDownloadFlow(t)
	body := testGGUF()
	j := newTestDownload(f, "https://example.invalid/partial.gguf", body)
	j.Status = "paused"
	j.File = "partial.gguf"
	j.Name = "partial.gguf"
	if err := os.MkdirAll(filepath.Dir(f.partial(j)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.partial(j), body[:len(body)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	got := f.reuseExistingModel(modelDownloadFile{Name: "partial.gguf", Size: j.Size, SHA256: j.SHA256, URL: j.URL})
	if got == nil || got.ID != j.ID {
		t.Fatal("partial download was not reused")
	}
	if got.Status != "paused" {
		t.Fatalf("status %s", got.Status)
	}
}

func TestEngineInstallSecondRequestReuses(t *testing.T) {
	if os.Getenv("HS_TEST_ENGINE_INSTALL") == "" {
		t.Skip("set HS_TEST_ENGINE_INSTALL to download the official engine once")
	}
	home := t.TempDir()
	if keep := os.Getenv("HS_TEST_ENGINE_HOME"); keep != "" {
		home = keep
	}
	t.Setenv("HOME", home)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	if err := installEngine(ctx, "llama.cpp"); err != nil {
		t.Fatal(err)
	}
	first := recordedEnginePath("llama.cpp")
	if first == "" {
		t.Fatal("engine was not recorded")
	}
	cache := engineCacheDir()
	entries, err := os.ReadDir(cache)
	if err != nil {
		t.Fatal(err)
	}
	before := map[string]int64{}
	for _, e := range entries {
		info, _ := e.Info()
		before[e.Name()] = info.Size()
	}
	engineInstalls.mu.Lock()
	engineInstalls.Reused = false
	engineInstalls.Message = ""
	engineInstalls.mu.Unlock()
	if err := installEngine(ctx, "llama.cpp"); err != nil {
		t.Fatal(err)
	}
	engineInstalls.mu.Lock()
	msg := engineInstalls.Message
	reused := engineInstalls.Reused
	engineInstalls.mu.Unlock()
	if !reused || msg != "Already on this computer" {
		t.Fatalf("second install reused=%v message=%q", reused, msg)
	}
	after, err := os.ReadDir(cache)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("cache grew on second install: %d -> %d", len(before), len(after))
	}
	for _, e := range after {
		info, _ := e.Info()
		if before[e.Name()] != info.Size() {
			t.Fatalf("cache file changed: %s", e.Name())
		}
	}
	t.Logf("installed %s cache files %d", first, len(before))
}
