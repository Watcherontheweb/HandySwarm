package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func signedPeerStatus(t *testing.T, from *lanPeerManager, base string) int {
	t.Helper()
	req, err := from.newSignedRequest(context.Background(), http.MethodGet, base+"/lan/v1/status", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func signedPeerChat(t *testing.T, from *lanPeerManager, base string) int {
	t.Helper()
	req, err := from.newSignedRequest(context.Background(), http.MethodPost, base+"/lan/v1/chat", strings.NewReader(`{"messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func TestLANUnpair_RemovedPeerSignedRequestsRefused(t *testing.T) {
	_, privA, _ := ed25519.GenerateKey(rand.Reader)
	_, privB, _ := ed25519.GenerateKey(rand.Reader)
	mgrA := newLANPeerManager(t.TempDir(), &nodeProc{nodeKey: privA}, false)
	defer mgrA.Close()
	mgrB := newLANPeerManager(t.TempDir(), &nodeProc{nodeKey: privB}, false)
	defer mgrB.Close()
	srvB := httptest.NewServer(mgrB.PeerHandler(nil))
	defer srvB.Close()
	if _, err := mgrA.PairWith(context.Background(), srvB.Listener.Addr().String(), mgrB.pairCode); err != nil {
		t.Fatalf("pair: %v", err)
	}
	if got := signedPeerStatus(t, mgrA, srvB.URL); got != http.StatusOK {
		t.Fatalf("paired status = %d, want 200", got)
	}
	before := signedPeerChat(t, mgrA, srvB.URL)
	if before == http.StatusUnauthorized {
		t.Fatalf("paired chat was refused")
	}
	mgrB.mu.Lock()
	delete(mgrB.peers, mgrA.nodeID)
	mgrB.savePeersLocked()
	mgrB.mu.Unlock()
	if got := signedPeerStatus(t, mgrA, srvB.URL); got != http.StatusUnauthorized {
		t.Errorf("removed peer status = %d, want 401", got)
	}
	if got := signedPeerChat(t, mgrA, srvB.URL); got != http.StatusUnauthorized {
		t.Errorf("removed peer chat = %d, want 401", got)
	}
}

func TestLANUnpair_OtherSideDropsPairingAndOldCodeFails(t *testing.T) {
	_, privA, _ := ed25519.GenerateKey(rand.Reader)
	_, privB, _ := ed25519.GenerateKey(rand.Reader)
	mgrA := newLANPeerManager(t.TempDir(), &nodeProc{nodeKey: privA}, false)
	defer mgrA.Close()
	mgrB := newLANPeerManager(t.TempDir(), &nodeProc{nodeKey: privB}, false)
	defer mgrB.Close()
	srvA := httptest.NewServer(mgrA.PeerHandler(nil))
	defer srvA.Close()
	srvB := httptest.NewServer(mgrB.PeerHandler(nil))
	defer srvB.Close()
	mgrA.peerPort = srvA.Listener.Addr().(*net.TCPAddr).Port
	mgrB.peerPort = srvB.Listener.Addr().(*net.TCPAddr).Port
	oldCode := mgrB.pairCode
	if _, err := mgrA.PairWith(context.Background(), srvB.Listener.Addr().String(), oldCode); err != nil {
		t.Fatalf("pair: %v", err)
	}
	rec, ok := mgrB.removePeer(mgrA.nodeID)
	if !ok {
		t.Fatal("B did not have A paired")
	}
	if mgrB.pairCode == oldCode {
		t.Fatal("pairing code was not rotated after removal")
	}
	t.Logf("B stored A at %q, A listens %s", rec.Addr, srvA.Listener.Addr())
	mgrB.notifyUnpaired(rec)
	// B saved A at the address A gave when pairing. The notice goes only there;
	// it is not retried on loopback, so A drops the pairing on its next contact
	// with B when that saved address does not reach A.
	if host, _, err := net.SplitHostPort(rec.Addr); err == nil && net.ParseIP(host) != nil && !net.ParseIP(host).IsLoopback() {
		if len(mgrA.PairedPeers()) != 1 {
			t.Fatalf("notice for a non-loopback pairing address reached A some other way")
		}
		if _, err := mgrA.ProbePeer(context.Background(), mgrA.PairedPeers()[0]); err == nil {
			t.Fatal("removed peer status was not refused")
		}
		if len(mgrA.PairedPeers()) != 0 {
			t.Fatalf("A still lists the pairing after contacting B: %+v", mgrA.PairedPeers())
		}
	} else if len(mgrA.PairedPeers()) != 0 {
		t.Fatalf("A still lists the pairing after B removed it: %+v", mgrA.PairedPeers())
	}
	// The side that started the loopback pairing saved B at B's loopback address,
	// so its notice reaches B directly.
	if _, err := mgrA.PairWith(context.Background(), srvB.Listener.Addr().String(), mgrB.pairCode); err != nil {
		t.Fatalf("pair again: %v", err)
	}
	recA, ok := mgrA.removePeer(mgrB.nodeID)
	if !ok {
		t.Fatal("A did not have B paired")
	}
	mgrA.notifyUnpaired(recA)
	if len(mgrB.PairedPeers()) != 0 {
		t.Fatalf("B still lists the pairing after A removed it over loopback: %+v (saved %q)", mgrB.PairedPeers(), recA.Addr)
	}
	if _, err := mgrA.PairWith(context.Background(), srvB.Listener.Addr().String(), oldCode); err == nil {
		t.Fatal("old pairing code still worked after removal")
	}
	if _, err := mgrA.PairWith(context.Background(), srvB.Listener.Addr().String(), mgrB.pairCode); err != nil {
		t.Fatalf("pairing again with the fresh code failed: %v", err)
	}
}

func TestLANUnpair_OfflineSideLearnsOnNextContact(t *testing.T) {
	_, privA, _ := ed25519.GenerateKey(rand.Reader)
	_, privB, _ := ed25519.GenerateKey(rand.Reader)
	mgrA := newLANPeerManager(t.TempDir(), &nodeProc{nodeKey: privA}, false)
	defer mgrA.Close()
	mgrB := newLANPeerManager(t.TempDir(), &nodeProc{nodeKey: privB}, false)
	defer mgrB.Close()
	srvB := httptest.NewServer(mgrB.PeerHandler(nil))
	defer srvB.Close()
	rec, err := mgrA.PairWith(context.Background(), srvB.Listener.Addr().String(), mgrB.pairCode)
	if err != nil {
		t.Fatalf("pair: %v", err)
	}
	// A is offline, so B's notice cannot arrive. B removes A.
	mgrB.removePeer(mgrA.nodeID)
	if len(mgrA.PairedPeers()) != 1 {
		t.Fatal("A should still list the pairing until it contacts B")
	}
	if _, err := mgrA.ProbePeer(context.Background(), rec); err == nil {
		t.Fatal("removed peer status was not refused")
	}
	if len(mgrA.PairedPeers()) != 0 {
		t.Fatalf("A still lists the pairing after being told it was removed: %+v", mgrA.PairedPeers())
	}
}

func TestLANUnpair_UnpairedNoticeOnlyFromOwnPeer(t *testing.T) {
	_, privA, _ := ed25519.GenerateKey(rand.Reader)
	_, privB, _ := ed25519.GenerateKey(rand.Reader)
	_, privC, _ := ed25519.GenerateKey(rand.Reader)
	mgrA := newLANPeerManager(t.TempDir(), &nodeProc{nodeKey: privA}, false)
	defer mgrA.Close()
	mgrB := newLANPeerManager(t.TempDir(), &nodeProc{nodeKey: privB}, false)
	defer mgrB.Close()
	mgrC := newLANPeerManager(t.TempDir(), &nodeProc{nodeKey: privC}, false)
	defer mgrC.Close()
	srvA := httptest.NewServer(mgrA.PeerHandler(nil))
	defer srvA.Close()
	srvB := httptest.NewServer(mgrB.PeerHandler(nil))
	defer srvB.Close()
	if _, err := mgrA.PairWith(context.Background(), srvB.Listener.Addr().String(), mgrB.pairCode); err != nil {
		t.Fatalf("pair: %v", err)
	}
	req, _ := mgrC.newSignedRequest(context.Background(), http.MethodPost, srvA.URL+"/lan/v1/unpaired", strings.NewReader("{}"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("stranger notice = %d, want 401", resp.StatusCode)
	}
	if len(mgrA.PairedPeers()) != 1 {
		t.Fatal("a stranger ended someone else's pairing")
	}
}
