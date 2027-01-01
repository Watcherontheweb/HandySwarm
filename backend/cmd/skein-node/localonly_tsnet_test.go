//go:build tsnet

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func startTsnetServe(t *testing.T, state string) (string, string, int) {
	t.Helper()
	sock := filepath.Join(shortSockDirTsnet(t), "n.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan string, 1)
	prev := serveStarted
	serveStarted = func(addr string) { started <- addr }
	defer func() { serveStarted = prev }()
	var out, errOut bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- serveMain(ctx, []string{"-state", state, "-socket", sock, "-signing-host", "test-node.local", "-headless"}, &out, &errOut)
	}()
	select {
	case <-started:
	case rc := <-done:
		return out.String(), errOut.String(), rc
	case <-time.After(8 * time.Second):
		cancel()
		<-done
		t.Fatalf("serve did not start: stdout=%q stderr=%q", out.String(), errOut.String())
	}
	cancel()
	rc := <-done
	return out.String(), errOut.String(), rc
}

func shortSockDirTsnet(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "sv")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	if err := os.Chmod(d, 0o750); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestTsnetFreshStateStartsLocalOnly(t *testing.T) {
	state := filepath.Join(t.TempDir(), "fresh")
	out, errOut, rc := startTsnetServe(t, state)
	if rc != 0 {
		t.Fatalf("fresh tsnet serve exit=%d stdout=%q stderr=%q", rc, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(state, "node.key")); err != nil {
		t.Fatalf("node key missing: %v", err)
	}
}

func TestTsnetDevnodeIdentityStartsLocalOnly(t *testing.T) {
	state := filepath.Join(t.TempDir(), "existing")
	out, errOut, rc := startTsnetServe(t, state)
	if rc != 0 {
		t.Fatalf("setup serve exit=%d stderr=%q", rc, errOut)
	}
	marker := filepath.Join(state, "gui", "keep.txt")
	if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(state, "tailnet"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "tailnet", "devnode-identity"), []byte("devnode-node"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Drop any local identity the first start wrote, leaving only the devnode marker.
	_ = os.Rename(filepath.Join(state, "tailnet", "local-identity"), filepath.Join(state, "tailnet", "local-identity.saved"))
	out, errOut, rc = startTsnetServe(t, state)
	if rc != 0 {
		t.Fatalf("devnode-identity tsnet serve exit=%d stdout=%q stderr=%q", rc, out, errOut)
	}
	b, err := os.ReadFile(marker)
	if err != nil || string(b) != "keep-me" {
		t.Fatalf("existing data not preserved: %q %v", b, err)
	}
}
