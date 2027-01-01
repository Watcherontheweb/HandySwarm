package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Removed peers are remembered with their public key, so a later signed request
// from a removed computer can be recognised and told that the pairing ended.
// The removed computer then drops its own side of the pairing.

func (m *lanPeerManager) loadRemoved() {
	if m.dir == "" {
		return
	}
	var removed map[string]string
	if benchReadJSON(filepath.Join(m.dir, "lan_removed.json"), &removed) {
		m.mu.Lock()
		for id, pub := range removed {
			if id != "" && pub != "" {
				m.removed[id] = pub
			}
		}
		m.mu.Unlock()
	}
}

func (m *lanPeerManager) saveRemovedLocked() {
	if m.dir == "" {
		return
	}
	if raw, err := json.MarshalIndent(m.removed, "", "  "); err == nil {
		_ = benchWriteAtomic(filepath.Join(m.dir, "lan_removed.json"), append(raw, '\n'))
	}
}

func (m *lanPeerManager) rotatePairCodeLocked() {
	m.pairCode = generatePairCode()
	m.savePairCodeLocked()
}

// peerAuth checks a signed peer request. removed is true when the signature is
// valid but this computer removed that peer.
func (m *lanPeerManager) peerAuth(r *http.Request) (rec lanPeerRecord, ok bool, removed bool) {
	nodeID := strings.TrimSpace(r.Header.Get(lanHeaderNode))
	tsStr := strings.TrimSpace(r.Header.Get(lanHeaderTs))
	sigHex := strings.TrimSpace(r.Header.Get(lanHeaderSig))
	if nodeID == "" || tsStr == "" || sigHex == "" {
		return lanPeerRecord{}, false, false
	}
	tsSec, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return lanPeerRecord{}, false, false
	}
	diff := time.Since(time.Unix(tsSec, 0))
	if diff < -lanAuthSkew || diff > lanAuthSkew {
		return lanPeerRecord{}, false, false
	}
	m.mu.RLock()
	rec, paired := m.peers[nodeID]
	removedPub := m.removed[nodeID]
	m.mu.RUnlock()
	pubHex := ""
	if paired && rec.PubKeyHex != "" {
		pubHex = rec.PubKeyHex
	} else if removedPub != "" {
		pubHex = removedPub
	} else {
		return lanPeerRecord{}, false, false
	}
	pub, err := hex.DecodeString(pubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return lanPeerRecord{}, false, false
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return lanPeerRecord{}, false, false
	}
	msg := []byte(lanAuthDomain + nodeID + "\n" + tsStr)
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		return lanPeerRecord{}, false, false
	}
	if !paired || rec.PubKeyHex == "" {
		return lanPeerRecord{NodeID: nodeID, PubKeyHex: pubHex}, false, true
	}
	return rec, true, false
}

func writeUnpaired(w http.ResponseWriter) {
	writeGate89(w, http.StatusUnauthorized, map[string]string{"error": "unpaired"})
}

// trackPeerStream ties an open peer response to the peer, so removing the peer
// ends a response that is still streaming.
func (m *lanPeerManager) trackPeerStream(nodeID string) (context.Context, func()) {
	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	if m.streams == nil {
		m.streams = map[string]map[uint64]context.CancelFunc{}
	}
	if m.streams[nodeID] == nil {
		m.streams[nodeID] = map[uint64]context.CancelFunc{}
	}
	m.streamSeq++
	id := m.streamSeq
	m.streams[nodeID][id] = cancel
	m.mu.Unlock()
	return ctx, func() {
		cancel()
		m.mu.Lock()
		if set := m.streams[nodeID]; set != nil {
			delete(set, id)
		}
		m.mu.Unlock()
	}
}

func (m *lanPeerManager) cancelPeerStreamsLocked(nodeID string) {
	for _, cancel := range m.streams[nodeID] {
		cancel()
	}
	delete(m.streams, nodeID)
}

// removePeer drops one pairing on this computer, remembers it, ends its open
// streams and rotates the pairing code so pairing again needs a fresh code.
func (m *lanPeerManager) removePeer(nodeID string) (lanPeerRecord, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.peers[nodeID]
	if !ok {
		return lanPeerRecord{}, false
	}
	delete(m.peers, nodeID)
	if rec.PubKeyHex != "" {
		m.removed[nodeID] = rec.PubKeyHex
	}
	m.cancelPeerStreamsLocked(nodeID)
	if m.proc != nil && m.proc.remoteJobs != nil {
		go m.proc.remoteJobs.RevokePeer(nodeID)
	}
	if m.proc != nil && m.proc.remoteModels != nil {
		go m.proc.remoteModels.RevokePeer(nodeID)
	}
	m.savePeersLocked()
	m.saveRemovedLocked()
	m.rotatePairCodeLocked()
	return rec, true
}

// dropPeerRemovedByOther drops a pairing because the other computer ended it.
func (m *lanPeerManager) dropPeerRemovedByOther(nodeID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.peers[nodeID]; !ok {
		return
	}
	delete(m.peers, nodeID)
	m.cancelPeerStreamsLocked(nodeID)
	if m.proc != nil && m.proc.remoteJobs != nil {
		go m.proc.remoteJobs.RevokePeer(nodeID)
	}
	if m.proc != nil && m.proc.remoteModels != nil {
		go m.proc.remoteModels.RevokePeer(nodeID)
	}
	m.savePeersLocked()
	m.rotatePairCodeLocked()
}

// notifyUnpaired tells the removed computer, when it is reachable.
func (m *lanPeerManager) notifyUnpaired(rec lanPeerRecord) {
	if strings.TrimSpace(rec.Addr) == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	url := "http://" + strings.TrimPrefix(strings.TrimRight(rec.Addr, "/"), "http://") + "/lan/v1/unpaired"
	req, err := m.newSignedRequest(ctx, http.MethodPost, url, strings.NewReader("{}"))
	if err != nil {
		return
	}
	resp, err := m.httpClient.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return
		}
	}
	// The notice goes only to the address the pairing was made with. It is never
	// retried on this computer's own loopback address: when the pairing was made
	// over loopback, the saved address is already that loopback address.
}

// handlePeerUnpaired accepts "I removed you" only from the computer that is
// this computer's own paired peer, proven by that peer's signature.
func (m *lanPeerManager) handlePeerUnpaired(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	rec, ok, removed := m.peerAuth(r)
	if !ok && !removed {
		writeGate89(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized_peer"})
		return
	}
	m.dropPeerRemovedByOther(rec.NodeID)
	writeGate89(w, http.StatusOK, map[string]bool{"ok": true})
}

// lanPairingManager reports whether the caller may change pairing. Pairing is
// managed by an adult owner or administrator of this computer. A direct call on
// the local Unix socket is the person at this computer.
func (s *swarmWiring) lanPairingManager(r *http.Request) bool {
	uid, ok := guiBridgeUser(r)
	if !ok {
		return true
	}
	if s == nil || s.proc == nil || s.proc.gui == nil || s.proc.gui.srv == nil {
		return false
	}
	return s.proc.gui.srv.DockActorInfo(uid).AdultAdmin
}
