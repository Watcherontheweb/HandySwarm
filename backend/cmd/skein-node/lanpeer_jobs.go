package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	lanHeaderNonce   = "X-Skein-LAN-Nonce"
	lanJobAuthDomain = "skein-lan-job-v1\n"
)

func (m *lanPeerManager) newSignedJobRequest(ctx context.Context, method, rawURL string, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	var nb [16]byte
	_, _ = rand.Read(nb[:])
	nonce := hex.EncodeToString(nb[:])
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	bodySum := sha256.Sum256(body)
	path := req.URL.Path
	msg := []byte(lanJobAuthDomain + m.nodeID + "\n" + method + "\n" + path + "\n" + ts + "\n" + nonce + "\n" + hex.EncodeToString(bodySum[:]))
	sig := ""
	if len(m.nodeKey) == ed25519.PrivateKeySize {
		sig = hex.EncodeToString(ed25519.Sign(m.nodeKey, msg))
	}
	req.Header.Set(lanHeaderNode, m.nodeID)
	req.Header.Set(lanHeaderTs, ts)
	req.Header.Set(lanHeaderNonce, nonce)
	req.Header.Set(lanHeaderSig, sig)
	return req, nil
}

func (m *lanPeerManager) handlePeerJobs(w http.ResponseWriter, r *http.Request) {
	if m.proc == nil || m.proc.remoteJobs == nil {
		writeGate89(w, http.StatusServiceUnavailable, map[string]string{"error": "remote_jobs_unavailable"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeGate89(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	nodeID := strings.TrimSpace(r.Header.Get(lanHeaderNode))
	tsStr := strings.TrimSpace(r.Header.Get(lanHeaderTs))
	nonce := strings.TrimSpace(r.Header.Get(lanHeaderNonce))
	sigHex := strings.TrimSpace(r.Header.Get(lanHeaderSig))
	if nodeID == "" || tsStr == "" || nonce == "" || sigHex == "" {
		writeGate89(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized_peer"})
		return
	}
	tsSec, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		writeGate89(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized_peer"})
		return
	}
	diff := time.Since(time.Unix(tsSec, 0))
	if diff < -lanAuthSkew || diff > lanAuthSkew {
		writeGate89(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized_peer"})
		return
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
		writeGate89(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized_peer"})
		return
	}
	pub, err := hex.DecodeString(pubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		writeGate89(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized_peer"})
		return
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		writeGate89(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized_peer"})
		return
	}
	bodySum := sha256.Sum256(body)
	msg := []byte(lanJobAuthDomain + nodeID + "\n" + r.Method + "\n" + r.URL.Path + "\n" + tsStr + "\n" + nonce + "\n" + hex.EncodeToString(bodySum[:]))
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		writeGate89(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized_peer"})
		return
	}
	if !paired {
		writeUnpaired(w)
		return
	}
	if !m.proc.remoteJobs.nonces.CheckAndRemember(nodeID, nonce, time.Now()) {
		writeGate89(w, http.StatusForbidden, map[string]string{"error": "replay_detected", "reason": "replay_detected"})
		return
	}
	sub := strings.TrimPrefix(r.URL.Path, "/lan/v1/jobs")
	m.proc.remoteJobs.server.ServeSubpath(w, r, nodeID, sub)
}

const lanModelAuthDomain = "skein-lan-model-v1\n"

func (m *lanPeerManager) newSignedModelRequest(ctx context.Context, method, rawURL string, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	var nb [16]byte
	_, _ = rand.Read(nb[:])
	nonce := hex.EncodeToString(nb[:])
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	bodySum := sha256.Sum256(body)
	path := req.URL.Path
	msg := []byte(lanModelAuthDomain + m.nodeID + "\n" + method + "\n" + path + "\n" + ts + "\n" + nonce + "\n" + hex.EncodeToString(bodySum[:]))
	sig := ""
	if len(m.nodeKey) == ed25519.PrivateKeySize {
		sig = hex.EncodeToString(ed25519.Sign(m.nodeKey, msg))
	}
	req.Header.Set(lanHeaderNode, m.nodeID)
	req.Header.Set(lanHeaderTs, ts)
	req.Header.Set(lanHeaderNonce, nonce)
	req.Header.Set(lanHeaderSig, sig)
	return req, nil
}

func (m *lanPeerManager) handlePeerModels(w http.ResponseWriter, r *http.Request) {
	if m.proc == nil || m.proc.remoteModels == nil {
		writeGate89(w, http.StatusServiceUnavailable, map[string]string{"error": "remote_models_unavailable"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 128*1024))
	if err != nil {
		writeGate89(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	nodeID := strings.TrimSpace(r.Header.Get(lanHeaderNode))
	tsStr := strings.TrimSpace(r.Header.Get(lanHeaderTs))
	nonce := strings.TrimSpace(r.Header.Get(lanHeaderNonce))
	sigHex := strings.TrimSpace(r.Header.Get(lanHeaderSig))
	if nodeID == "" || tsStr == "" || nonce == "" || sigHex == "" {
		writeGate89(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized_peer"})
		return
	}
	tsSec, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		writeGate89(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized_peer"})
		return
	}
	diff := time.Since(time.Unix(tsSec, 0))
	if diff < -lanAuthSkew || diff > lanAuthSkew {
		writeGate89(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized_peer"})
		return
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
		writeGate89(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized_peer"})
		return
	}
	pub, err := hex.DecodeString(pubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		writeGate89(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized_peer"})
		return
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		writeGate89(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized_peer"})
		return
	}
	bodySum := sha256.Sum256(body)
	msg := []byte(lanModelAuthDomain + nodeID + "\n" + r.Method + "\n" + r.URL.Path + "\n" + tsStr + "\n" + nonce + "\n" + hex.EncodeToString(bodySum[:]))
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		writeGate89(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized_peer"})
		return
	}
	if !paired {
		writeUnpaired(w)
		return
	}
	if !m.proc.remoteModels.nonces.CheckAndRemember(nodeID, nonce, time.Now()) {
		writeGate89(w, http.StatusForbidden, map[string]string{"error": "replay_detected", "reason": "replay_detected"})
		return
	}
	sub := strings.TrimPrefix(r.URL.Path, "/lan/v1/models")
	m.proc.remoteModels.server.ServeSubpath(w, r, nodeID, nodeID, "", sub)
}
