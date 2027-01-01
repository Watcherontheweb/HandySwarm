//go:build devnode

package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestServe_AutoInitsFreshStateWithoutTerminalInit(t *testing.T) {
	state := filepath.Join(t.TempDir(), "fresh-state")
	sock := filepath.Join(shortSockDir(t), "auto.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	started := make(chan string, 1)
	prev := serveStarted
	serveStarted = func(addr string) { started <- addr }
	defer func() { serveStarted = prev }()

	var out, errOut bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- serveMain(ctx, append(serveArgs(state, sock), "-headless"), &out, &errOut)
	}()

	select {
	case <-started:
	case rc := <-done:
		t.Fatalf("serveMain exited early rc=%d stdout=%q stderr=%q", rc, out.String(), errOut.String())
	case <-time.After(5 * time.Second):
		t.Fatalf("serveMain did not start in time; stdout=%q stderr=%q", out.String(), errOut.String())
	}
	cancel()
	rc := <-done
	if rc != 0 {
		t.Fatalf("serveMain exit=%d want 0; stderr=%q", rc, errOut.String())
	}
	if !strings.Contains(out.String(), "auto-initialized fresh local state directory") {
		t.Fatalf("expected auto-init notice in stdout, got %q", out.String())
	}
	if !strings.Contains(out.String(), "running in headless mode") {
		t.Fatalf("expected headless notice in stdout, got %q", out.String())
	}
}
