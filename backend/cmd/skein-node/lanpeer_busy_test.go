package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"skeinworks/shim/internal/node/swarmoverview"
	"skeinworks/shim/internal/workers"
)

func TestForwardChatPrefersIdlePeerAndNotifiesWhenBusy(t *testing.T) {
	_, privA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mgrA := newLANPeerManager(t.TempDir(), &nodeProc{nodeKey: privA}, false)
	defer mgrA.Close()

	var busyChats atomic.Int32
	var idleChats atomic.Int32
	var busyPeerBusy atomic.Bool
	busyPeerBusy.Store(true)

	makeFakePeer := func(name string, busyFlag *atomic.Bool, chatCounter *atomic.Int32) (*httptest.Server, string, ed25519.PublicKey) {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		nodeID := "peer-" + name
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/lan/v1/status":
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(lanStatusPayload{
					NodeID:        nodeID,
					DisplayName:   name,
					ModelsVisible: true,
					EngineBusy:    busyFlag.Load(),
					Model:         swarmoverview.ModelInfo{Models: []string{"nemochonk-nano"}},
				})
			case "/lan/v1/chat":
				chatCounter.Add(1)
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte("data: " + `{"choices":[{"delta":{"content":"from-` + name + `"}}]}` + "\n\ndata: [DONE]\n\n"))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		return srv, nodeID, pub
	}

	var idleFlag atomic.Bool
	srvBusy, idBusy, pubBusy := makeFakePeer("BusyPeer", &busyPeerBusy, &busyChats)
	defer srvBusy.Close()
	srvIdle, idIdle, pubIdle := makeFakePeer("IdlePeer", &idleFlag, &idleChats)
	defer srvIdle.Close()

	mgrA.mu.Lock()
	mgrA.peers[idBusy] = lanPeerRecord{NodeID: idBusy, DisplayName: "BusyPeer", Addr: srvBusy.Listener.Addr().String(), PubKeyHex: string(pubBusy)}
	mgrA.peers[idIdle] = lanPeerRecord{NodeID: idIdle, DisplayName: "IdlePeer", Addr: srvIdle.Listener.Addr().String(), PubKeyHex: string(pubIdle)}
	mgrA.mu.Unlock()

	// 1. With both a busy peer and an idle peer, ForwardChatToBestPeer must pick IdlePeer.
	notified := ""
	ctx := workers.WithBusyNotify(context.Background(), func(peerName string) { notified = peerName })
	resp, _, peerName, err := mgrA.ForwardChatToBestPeer(ctx, "nemochonk-nano", []byte(`{"messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatalf("ForwardChatToBestPeer: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if peerName != "IdlePeer" || idleChats.Load() != 1 || busyChats.Load() != 0 {
		t.Fatalf("expected IdlePeer to be chosen; peer=%q idle=%d busy=%d", peerName, idleChats.Load(), busyChats.Load())
	}
	if notified != "" {
		t.Fatalf("did not expect busy notification when idle peer was chosen, got %q", notified)
	}

	// 2. When only BusyPeer is paired and busy, ForwardChatToBestPeer notifies busy before sending.
	mgrA.mu.Lock()
	delete(mgrA.peers, idIdle)
	mgrA.mu.Unlock()

	resp2, _, peerName2, err := mgrA.ForwardChatToBestPeer(ctx, "nemochonk-nano", []byte(`{"messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatalf("ForwardChatToBestPeer busy-only: %v", err)
	}
	raw2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if peerName2 != "BusyPeer" || notified != "BusyPeer" || !strings.Contains(string(raw2), "from-BusyPeer") {
		t.Fatalf("expected BusyPeer with busy notification; peer=%q notified=%q body=%q", peerName2, notified, string(raw2))
	}
}
