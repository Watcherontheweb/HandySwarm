//go:build devnode

package main

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type syncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestServeMainStartsPeerListen(t *testing.T) {
	auth := newSvAuth()
	state := newServeState(t, auth, true)
	if err := os.MkdirAll(filepath.Join(state, "tailnet"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "tailnet", devnodeIdentityFile), []byte("devnode-node"), 0o600); err != nil {
		t.Fatal(err)
	}
	sockDir := cwSockDir(t)
	sockPath := filepath.Join(sockDir, "n.sock")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout, stderr syncBuf
	started := make(chan string, 1)
	prev := serveStarted
	serveStarted = func(addr string) { started <- addr }
	defer func() { serveStarted = prev }()

	done := make(chan int, 1)
	go func() {
		done <- serveMain(ctx, []string{
			"-state", state,
			"-socket", sockPath,
			"-signing-host", svHost,
			"-allow-uid", "0",
			"-peer-listen", "127.0.0.1:0",
		}, &stdout, &stderr)
	}()

	select {
	case <-started:
	case code := <-done:
		t.Fatalf("serveMain exited early with %d: stderr=%s", code, stderr.String())
	}

	out := stdout.String()
	const prefix = "skein-node: serving household peer sync on "
	idx := strings.Index(out, prefix)
	if idx < 0 {
		cancel()
		<-done
		t.Fatalf("serveMain did not announce peer sync listener; stdout=%q stderr=%q", out, stderr.String())
	}
	rest := out[idx+len(prefix):]
	peerAddr := strings.TrimSpace(strings.SplitN(rest, "\n", 2)[0])
	if !strings.HasPrefix(peerAddr, "127.0.0.1:") {
		cancel()
		<-done
		t.Fatalf("unexpected peer sync addr %q", peerAddr)
	}

	resp, err := http.Get("http://" + peerAddr + "/sync/v1/conv/heads")
	if err != nil {
		cancel()
		<-done
		t.Fatalf("GET peer sync listener %s: %v", peerAddr, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusUnauthorized {
		cancel()
		<-done
		t.Fatalf("expected fail-closed 401/403 from unauthenticated PeerHandler, got %d", resp.StatusCode)
	}

	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("serveMain exit = %d, want 0; stderr=%s", code, stderr.String())
	}
	_ = os.Remove(sockPath)
}
