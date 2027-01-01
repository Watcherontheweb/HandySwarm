package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/node/engines"
)

func slowEngine(t *testing.T) *modelWiring {
	t.Helper()
	eng := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		f, _ := w.(http.Flusher)
		for i := 0; i < 40; i++ {
			_, err := io.WriteString(w, "data: chunk\n\n")
			if err != nil {
				return
			}
			if f != nil {
				f.Flush()
			}
			time.Sleep(250 * time.Millisecond)
		}
	}))
	t.Cleanup(eng.Close)
	dir := t.TempDir()
	cfg := map[string]any{"selected": engines.IDLlamaCpp, "endpoints": map[string]string{engines.IDLlamaCpp: eng.URL}}
	raw, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := engines.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	return &modelWiring{engineStore: store}
}

func TestLockout_RemovedPeerRoutesAndOpenStream(t *testing.T) {
	_, privA, _ := ed25519.GenerateKey(rand.Reader)
	_, privB, _ := ed25519.GenerateKey(rand.Reader)
	mgrA := newLANPeerManager(t.TempDir(), &nodeProc{nodeKey: privA}, false)
	defer mgrA.Close()
	mgrB := newLANPeerManager(t.TempDir(), &nodeProc{nodeKey: privB, models: slowEngine(t)}, false)
	defer mgrB.Close()
	srvB := httptest.NewServer(mgrB.PeerHandler(nil))
	defer srvB.Close()
	if _, err := mgrA.PairWith(context.Background(), srvB.Listener.Addr().String(), mgrB.pairCode); err != nil {
		t.Fatalf("pair: %v", err)
	}
	chat, err := mgrA.newSignedRequest(context.Background(), http.MethodPost, srvB.URL+"/lan/v1/chat", strings.NewReader(`{"messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(chat)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("paired chat stream status %d", resp.StatusCode)
	}
	reader := bufio.NewReader(resp.Body)
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatalf("no first chunk: %v", err)
	}

	if _, ok := mgrB.removePeer(mgrA.nodeID); !ok {
		t.Fatal("B did not have A paired")
	}

	for _, route := range []struct{ method, path string }{{http.MethodGet, "/lan/v1/status"}, {http.MethodPost, "/lan/v1/chat"}} {
		req, _ := mgrA.newSignedRequest(context.Background(), route.method, srvB.URL+route.path, strings.NewReader(`{}`))
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		t.Logf("new signed %s after removal: HTTP %d", route.path, r.StatusCode)
	}

	// Does the stream that was already open keep delivering?
	got := 0
	deadline := time.Now().Add(3 * time.Second)
	ended := make(chan struct{})
	go func() {
		for {
			line, err := reader.ReadString('\n')
			if strings.HasPrefix(line, "data:") {
				got++
			}
			if err != nil {
				close(ended)
				return
			}
		}
	}()
	select {
	case <-ended:
		t.Logf("open stream ended after removal; chunks after removal: %d", got)
	case <-time.After(time.Until(deadline)):
		t.Logf("open stream still delivering 3s after removal; chunks after removal: %d", got)
	}
}
