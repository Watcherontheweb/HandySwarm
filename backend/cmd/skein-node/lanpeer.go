package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/swarmoverview"
	"skeinworks/shim/internal/workers"
)

const (
	lanPrefix           = swarmDecompPrefix + "/lan"
	lanDiscoveryPort    = 48444
	lanDefaultPeerPort  = 8444
	lanBeaconInterval   = 3 * time.Second
	lanDiscoveryTTL     = 35 * time.Second
	lanPairDomain       = "handyswarm-lan-pair-v1:"
	lanAuthDomain       = "handyswarm-lan-auth-v1:"
	lanHeaderNode       = "X-Swarm-Node"
	lanHeaderTs         = "X-Swarm-Ts"
	lanHeaderSig        = "X-Swarm-Sig"
	lanAuthSkew         = 90 * time.Second
	lanPairCodeAlphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
)

// lanPeerRecord is a mutually authenticated LAN peer persisted in lan_peers.json.
type lanPeerRecord struct {
	NodeID      string `json:"node_id"`
	PubKeyHex   string `json:"pub_key_hex"`
	DisplayName string `json:"display_name"`
	Addr        string `json:"addr"`
	PairedAtMs  int64  `json:"paired_at_ms"`
}

// lanDiscoveredPeer is a nearby HandySwarm computer heard via UDP LAN beacon.
type lanDiscoveredPeer struct {
	NodeID      string `json:"node_id"`
	DisplayName string `json:"display_name"`
	Addr        string `json:"addr"`
	PeerPort    int    `json:"peer_port"`
	LastSeenMs  int64  `json:"last_seen_ms"`
	Dismissed   bool   `json:"dismissed"`
	Paired      bool   `json:"paired"`
}

type lanBeaconPacket struct {
	V           int    `json:"v"`
	NodeID      string `json:"node_id"`
	DisplayName string `json:"display_name"`
	PeerPort    int    `json:"peer_port"`
}

type lanStatusPayload struct {
	NodeID            string                  `json:"node_id"`
	DisplayName       string                  `json:"display_name"`
	GeneratedAtMs     int64                   `json:"generated_at_ms"`
	Connection        string                  `json:"connection"`
	Workload          string                  `json:"workload"`
	Model             swarmoverview.ModelInfo `json:"model"`
	Activity          string                  `json:"activity"`
	Queue             swarmoverview.QueueInfo `json:"queue"`
	Headless          bool                    `json:"headless"`
	Telemetry         overviewTelemetry       `json:"telemetry"`
	Hardware          *swarmoverview.Hardware `json:"hardware,omitempty"`
	ProtocolVersion   int                     `json:"protocol_version,omitempty"`
	Capabilities      []string                `json:"capabilities,omitempty"`
	ModelsVisible     bool                    `json:"models_visible"`
	AcceptsRemoteJobs bool                    `json:"accepts_remote_jobs"`
	FreeSlots         int                     `json:"free_slots,omitempty"`
	ContextTokens     int                     `json:"context_tokens,omitempty"`
	OutputReservation int                     `json:"output_reservation,omitempty"`
	EngineBusy        bool                    `json:"engine_busy,omitempty"`
	ModelLines        []lanPeerModelLines     `json:"model_lines,omitempty"`
	DeviceClass       string                  `json:"device_class,omitempty"`
}

type lanPeerManager struct {
	mu         sync.RWMutex
	dir        string
	nodeID     string
	nodeKey    ed25519.PrivateKey
	peerPort   int
	headless   bool
	pairCode   string
	peers      map[string]lanPeerRecord
	removed    map[string]string
	streams    map[string]map[uint64]context.CancelFunc
	streamSeq  uint64
	discovered map[string]lanDiscoveredPeer
	dismissed  map[string]bool
	proc       *nodeProc
	stopCh     chan struct{}
	stopOnce   sync.Once
	httpClient *http.Client
}

func newLANPeerManager(dir string, proc *nodeProc, headless bool) *lanPeerManager {
	nodeID := ""
	var key ed25519.PrivateKey
	if proc != nil && len(proc.nodeKey) == ed25519.PrivateKeySize {
		key = proc.nodeKey
		nodeID = keystore.NodeID(key.Public().(ed25519.PublicKey))
	}
	m := &lanPeerManager{
		dir:        dir,
		nodeID:     nodeID,
		nodeKey:    key,
		headless:   headless,
		peers:      map[string]lanPeerRecord{},
		removed:    map[string]string{},
		discovered: map[string]lanDiscoveredPeer{},
		dismissed:  map[string]bool{},
		proc:       proc,
		stopCh:     make(chan struct{}),
		httpClient: &http.Client{Timeout: 4 * time.Second},
	}
	if dir != "" {
		_ = os.MkdirAll(dir, 0o700)
		m.load()
		m.loadRemoved()
	}
	if m.pairCode == "" {
		m.pairCode = generatePairCode()
		m.savePairCodeLocked()
	}
	return m
}

func generatePairCode() string {
	buf := make([]byte, 6)
	_, _ = rand.Read(buf)
	out := make([]byte, 6)
	for i := range buf {
		out[i] = lanPairCodeAlphabet[int(buf[i])%len(lanPairCodeAlphabet)]
	}
	return string(out)
}

func normalizePairCode(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

func (m *lanPeerManager) Close() {
	if m == nil {
		return
	}
	m.stopOnce.Do(func() { close(m.stopCh) })
}

func (m *lanPeerManager) load() {
	if m.dir == "" {
		return
	}
	var peers []lanPeerRecord
	if benchReadJSON(filepath.Join(m.dir, "lan_peers.json"), &peers) {
		for _, p := range peers {
			if p.NodeID != "" {
				m.peers[p.NodeID] = p
			}
		}
	}
	var dismissed []string
	if benchReadJSON(filepath.Join(m.dir, "lan_dismissed.json"), &dismissed) {
		for _, id := range dismissed {
			if id != "" {
				m.dismissed[id] = true
			}
		}
	}
	if b, err := os.ReadFile(filepath.Join(m.dir, "lan_pair_code.txt")); err == nil {
		if code := normalizePairCode(string(b)); len(code) == 6 {
			m.pairCode = code
		}
	}
}

func (m *lanPeerManager) savePeersLocked() {
	if m.dir == "" {
		return
	}
	list := make([]lanPeerRecord, 0, len(m.peers))
	for _, p := range m.peers {
		list = append(list, p)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].NodeID < list[j].NodeID })
	if raw, err := json.MarshalIndent(list, "", "  "); err == nil {
		_ = benchWriteAtomic(filepath.Join(m.dir, "lan_peers.json"), append(raw, '\n'))
	}
}

func (m *lanPeerManager) saveDismissedLocked() {
	if m.dir == "" {
		return
	}
	list := make([]string, 0, len(m.dismissed))
	for id, ok := range m.dismissed {
		if ok {
			list = append(list, id)
		}
	}
	sort.Strings(list)
	if raw, err := json.MarshalIndent(list, "", "  "); err == nil {
		_ = benchWriteAtomic(filepath.Join(m.dir, "lan_dismissed.json"), append(raw, '\n'))
	}
}

func (m *lanPeerManager) savePairCodeLocked() {
	if m.dir == "" || m.pairCode == "" {
		return
	}
	_ = benchWriteAtomic(filepath.Join(m.dir, "lan_pair_code.txt"), []byte(m.pairCode+"\n"))
}

func (m *lanPeerManager) displayName() string {
	if name := strings.TrimSpace(LocalNodeNameStore().Name()); name != "" {
		return name
	}
	if name := OSNodeName(); name != "" {
		return name
	}
	return "HandySwarm Node"
}

func (m *lanPeerManager) localLANAddrs() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return []string{}
	}
	var out []string
	seen := map[string]bool{}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			v4 := ip.To4()
			if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() {
				continue
			}
			s := v4.String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return rankLANAddrs(out)
}

// rankLANAddrs puts RFC-1918 LAN addresses ahead of CGNAT/Tailscale
// (100.64.0.0/10) and other non-LAN addresses, so reverse pairing advertises
// an address the other computer can actually reach on the local network.
func rankLANAddrs(addrs []string) []string {
	out := append([]string(nil), addrs...)
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := lanAddrRank(out[i]), lanAddrRank(out[j])
		if ri != rj {
			return ri < rj
		}
		return out[i] < out[j]
	})
	return out
}

func lanAddrRank(addr string) int {
	ip := net.ParseIP(strings.TrimSpace(addr))
	if ip == nil {
		return 3
	}
	v4 := ip.To4()
	if v4 == nil {
		return 3
	}
	switch {
	case v4[0] == 10:
		return 0
	case v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31:
		return 0
	case v4[0] == 192 && v4[1] == 168:
		return 0
	case v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127:
		return 2
	default:
		return 1
	}
}

// StartDiscovery launches the UDP LAN beacon broadcaster and listener.
func (m *lanPeerManager) StartDiscovery(peerPort int) {
	if m == nil || peerPort <= 0 {
		return
	}
	m.mu.Lock()
	m.peerPort = peerPort
	m.mu.Unlock()

	go m.runBeaconSender(peerPort)
	go m.runBeaconListener()
}

func (m *lanPeerManager) runBeaconSender(peerPort int) {
	sendOnce := func() {
		pkt := lanBeaconPacket{
			V:           1,
			NodeID:      m.nodeID,
			DisplayName: m.displayName(),
			PeerPort:    peerPort,
		}
		raw, err := json.Marshal(pkt)
		if err != nil {
			return
		}
		targets := []string{fmt.Sprintf("255.255.255.255:%d", lanDiscoveryPort)}
		for _, ipStr := range m.localLANAddrs() {
			if ip := net.ParseIP(ipStr).To4(); ip != nil {
				bcast := net.IPv4(ip[0], ip[1], ip[2], 255).String()
				targets = append(targets, fmt.Sprintf("%s:%d", bcast, lanDiscoveryPort))
			}
		}
		for _, tgt := range targets {
			conn, err := net.DialTimeout("udp4", tgt, 500*time.Millisecond)
			if err != nil {
				continue
			}
			_, _ = conn.Write(raw)
			_ = conn.Close()
		}
	}
	sendOnce()
	for {
		select {
		case <-m.stopCh:
			return
		case <-time.After(lanBeaconInterval):
			sendOnce()
		}
	}
}

func (m *lanPeerManager) runBeaconListener() {
	pc, err := net.ListenPacket("udp4", fmt.Sprintf(":%d", lanDiscoveryPort))
	if err != nil {
		return
	}
	defer pc.Close()
	go func() {
		<-m.stopCh
		_ = pc.Close()
	}()
	buf := make([]byte, 2048)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			select {
			case <-m.stopCh:
				return
			default:
				continue
			}
		}
		var pkt lanBeaconPacket
		if err := json.Unmarshal(buf[:n], &pkt); err != nil {
			continue
		}
		if pkt.V != 1 || pkt.NodeID == "" || pkt.NodeID == m.nodeID || pkt.PeerPort <= 0 || pkt.PeerPort > 65535 {
			continue
		}
		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok || udpAddr.IP == nil {
			continue
		}
		ip := udpAddr.IP.To4()
		if ip == nil {
			continue
		}
		peerAddr := fmt.Sprintf("%s:%d", ip.String(), pkt.PeerPort)
		name := sanitizeNodeName(pkt.DisplayName)
		if name == "" {
			name = "HandySwarm Computer"
		}
		now := time.Now().UnixMilli()
		m.mu.Lock()
		_, paired := m.peers[pkt.NodeID]
		m.discovered[pkt.NodeID] = lanDiscoveredPeer{
			NodeID:      pkt.NodeID,
			DisplayName: name,
			Addr:        peerAddr,
			PeerPort:    pkt.PeerPort,
			LastSeenMs:  now,
			Dismissed:   m.dismissed[pkt.NodeID],
			Paired:      paired,
		}
		m.mu.Unlock()
	}
}

// ---------------------------------------------------------------------------
// Signing helpers (Ed25519)
// ---------------------------------------------------------------------------

func (m *lanPeerManager) signLANAuth(ts string) string {
	if len(m.nodeKey) != ed25519.PrivateKeySize {
		return ""
	}
	msg := []byte(lanAuthDomain + m.nodeID + "\n" + ts)
	return hex.EncodeToString(ed25519.Sign(m.nodeKey, msg))
}

func (m *lanPeerManager) verifyLANAuth(r *http.Request) (lanPeerRecord, bool) {
	nodeID := strings.TrimSpace(r.Header.Get(lanHeaderNode))
	tsStr := strings.TrimSpace(r.Header.Get(lanHeaderTs))
	sigHex := strings.TrimSpace(r.Header.Get(lanHeaderSig))
	if nodeID == "" || tsStr == "" || sigHex == "" {
		return lanPeerRecord{}, false
	}
	tsSec, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return lanPeerRecord{}, false
	}
	diff := time.Since(time.Unix(tsSec, 0))
	if diff < -lanAuthSkew || diff > lanAuthSkew {
		return lanPeerRecord{}, false
	}
	m.mu.RLock()
	rec, ok := m.peers[nodeID]
	m.mu.RUnlock()
	if !ok || rec.PubKeyHex == "" {
		return lanPeerRecord{}, false
	}
	pub, err := hex.DecodeString(rec.PubKeyHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return lanPeerRecord{}, false
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return lanPeerRecord{}, false
	}
	msg := []byte(lanAuthDomain + nodeID + "\n" + tsStr)
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		return lanPeerRecord{}, false
	}
	return rec, true
}

func (m *lanPeerManager) newSignedRequest(ctx context.Context, method, url string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return nil, err
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req.Header.Set(lanHeaderNode, m.nodeID)
	req.Header.Set(lanHeaderTs, ts)
	req.Header.Set(lanHeaderSig, m.signLANAuth(ts))
	return req, nil
}

// ---------------------------------------------------------------------------
// Peer-facing HTTP handler (/lan/v1/*)
// ---------------------------------------------------------------------------

func (m *lanPeerManager) PeerHandler(fallback http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/lan/v1/") {
			m.serveLANPeer(w, r)
			return
		}
		if fallback != nil {
			fallback.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	})
}

func (m *lanPeerManager) serveLANPeer(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/lan/v1/info":
		if r.Method != http.MethodGet {
			writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		pubHex := ""
		if len(m.nodeKey) == ed25519.PrivateKeySize {
			pubHex = hex.EncodeToString(m.nodeKey.Public().(ed25519.PublicKey))
		}
		m.mu.RLock()
		port := m.peerPort
		m.mu.RUnlock()
		writeGate89(w, http.StatusOK, map[string]any{
			"node_id":      m.nodeID,
			"pub_key_hex":  pubHex,
			"display_name": m.displayName(),
			"peer_port":    port,
		})
	case "/lan/v1/pair":
		m.handlePeerPair(w, r)
	case "/lan/v1/unpaired":
		m.handlePeerUnpaired(w, r)
	case "/lan/v1/model-settings":
		m.handlePeerModelSettings(w, r)
	case "/lan/v1/status":
		m.handlePeerStatus(w, r)
	case "/lan/v1/chat":
		m.handlePeerChat(w, r)
	default:
		if strings.HasPrefix(r.URL.Path, "/lan/v1/jobs/") {
			m.handlePeerJobs(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/lan/v1/models/") {
			m.handlePeerModels(w, r)
			return
		}
		http.NotFound(w, r)
	}
}

func (m *lanPeerManager) handlePeerPair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	var req struct {
		NodeID      string `json:"node_id"`
		PubKeyHex   string `json:"pub_key_hex"`
		DisplayName string `json:"display_name"`
		Addr        string `json:"addr"`
		PairCode    string `json:"pair_code"`
		SigHex      string `json:"sig_hex"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeGate89(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
		return
	}
	m.mu.RLock()
	expectedCode := m.pairCode
	m.mu.RUnlock()
	providedCode := normalizePairCode(req.PairCode)
	if providedCode == "" || providedCode != expectedCode {
		writeGate89(w, http.StatusForbidden, map[string]string{"error": "invalid_pair_code"})
		return
	}
	pub, err := hex.DecodeString(strings.TrimSpace(req.PubKeyHex))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		writeGate89(w, http.StatusBadRequest, map[string]string{"error": "invalid_public_key"})
		return
	}
	derivedID := keystore.NodeID(ed25519.PublicKey(pub))
	if derivedID != strings.TrimSpace(req.NodeID) || derivedID == m.nodeID {
		writeGate89(w, http.StatusBadRequest, map[string]string{"error": "node_id_mismatch"})
		return
	}
	sig, err := hex.DecodeString(strings.TrimSpace(req.SigHex))
	if err != nil || len(sig) != ed25519.SignatureSize {
		writeGate89(w, http.StatusBadRequest, map[string]string{"error": "invalid_signature"})
		return
	}
	msg := []byte(lanPairDomain + providedCode + "\n" + derivedID + "\n" + m.nodeID)
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		writeGate89(w, http.StatusForbidden, map[string]string{"error": "signature_verification_failed"})
		return
	}

	callerAddr := strings.TrimSpace(req.Addr)
	if callerAddr == "" {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if host != "" {
			callerAddr = fmt.Sprintf("%s:%d", host, lanDefaultPeerPort)
		}
	}
	name := sanitizeNodeName(req.DisplayName)
	if name == "" {
		name = derivedID
	}

	m.mu.Lock()
	delete(m.removed, derivedID)
	m.saveRemovedLocked()
	m.peers[derivedID] = lanPeerRecord{
		NodeID:      derivedID,
		PubKeyHex:   hex.EncodeToString(pub),
		DisplayName: name,
		Addr:        callerAddr,
		PairedAtMs:  time.Now().UnixMilli(),
	}
	delete(m.dismissed, derivedID)
	m.savePeersLocked()
	m.mu.Unlock()

	myPubHex := hex.EncodeToString(m.nodeKey.Public().(ed25519.PublicKey))
	respMsg := []byte(lanPairDomain + providedCode + "\n" + m.nodeID + "\n" + derivedID)
	respSig := hex.EncodeToString(ed25519.Sign(m.nodeKey, respMsg))

	writeGate89(w, http.StatusOK, map[string]any{
		"ok":           true,
		"node_id":      m.nodeID,
		"pub_key_hex":  myPubHex,
		"display_name": m.displayName(),
		"sig_hex":      respSig,
	})
}

func (m *lanPeerManager) handlePeerStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	peer, ok, removed := m.peerAuth(r)
	if !ok {
		if removed {
			writeUnpaired(w)
			return
		}
		writeGate89(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized_peer"})
		return
	}
	now := time.Now().UnixMilli()
	var lm swarmoverview.Machine
	if m.proc != nil && m.proc.swarm != nil {
		ov := swarmoverview.Build(now, m.proc.swarm.localNodeSnapshot(r.Context()), nil)
		if len(ov.Machines) > 0 {
			lm = ov.Machines[0]
		}
	}
	modelsVisible := false
	acceptsJobs := false
	freeSlots := 0
	if m.proc != nil && m.proc.remoteJobs != nil {
		perm := m.proc.remoteJobs.PermissionFor(peer.NodeID)
		modelsVisible = perm.SeeModels
		acceptsJobs = perm.SendJobs
		freeSlots = m.proc.remoteJobs.FreeSlotsFor(peer.NodeID)
	}
	reportedModel := lm.Model
	if !modelsVisible {
		reportedModel = swarmoverview.ModelInfo{}
	}
	engineBusy := false
	var ctxBudget workers.ContextBudget
	if modelsVisible && m.proc != nil && m.proc.models != nil {
		if _, ep, ok := m.proc.models.resolveEngine(""); ok && strings.TrimSpace(ep) != "" {
			bctx, bcancel := context.WithTimeout(r.Context(), 800*time.Millisecond)
			engineBusy = engines.ProbeSlotsBusy(bctx, ep)
			ctxBudget = m.proc.models.localContextBudget(bctx)
			bcancel()
		}
	}
	var reportedLines []lanPeerModelLines
	if modelsVisible && r.URL.Query().Get("lines") == "1" {
		reportedLines = m.proc.peerModelLines(r.Context())
	}
	writeGate89(w, http.StatusOK, lanStatusPayload{
		ModelLines:        reportedLines,
		NodeID:            m.nodeID,
		DisplayName:       m.displayName(),
		GeneratedAtMs:     now,
		Connection:        swarmoverview.ConnOnline,
		Workload:          lm.Workload,
		Model:             reportedModel,
		Activity:          lm.Activity,
		Queue:             lm.Queue,
		Headless:          m.headless,
		Telemetry:         readOverviewTelemetry(),
		Hardware:          localHardwareSummary(),
		ProtocolVersion:   2,
		Capabilities:      []string{"remote_jobs"},
		ModelsVisible:     modelsVisible,
		AcceptsRemoteJobs: acceptsJobs,
		FreeSlots:         freeSlots,
		ContextTokens:     ctxBudget.Window,
		OutputReservation: ctxBudget.OutputReservation,
		EngineBusy:        engineBusy,
		DeviceClass:       localDeviceClass(),
	})
}

func (m *lanPeerManager) handlePeerChat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	peer, ok, removed := m.peerAuth(r)
	if !ok {
		if removed {
			writeUnpaired(w)
			return
		}
		writeGate89(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized_peer"})
		return
	}
	if m.proc == nil || m.proc.models == nil {
		writeGate89(w, http.StatusServiceUnavailable, map[string]string{"error": "no_local_engine"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		writeGate89(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
		return
	}
	id, ep, ok := m.proc.models.resolveEngine("")
	if !ok || strings.TrimSpace(ep) == "" {
		writeGate89(w, http.StatusServiceUnavailable, map[string]string{"error": "no_local_engine"})
		return
	}
	streamCtx, releaseStream := m.trackPeerStream(peer.NodeID)
	defer releaseStream()
	resp, err := engines.OpenChatStreamPrefixWithKey(m.proc.models.withOpenRouter(r.Context(), id), ep, m.proc.models.enginePrefix(id), m.proc.models.engineAPIKey(id), body)
	if err != nil {
		writeGate89(w, http.StatusBadGateway, map[string]string{"error": "engine_unreachable"})
		return
	}
	defer resp.Body.Close()
	go func() {
		select {
		case <-streamCtx.Done():
			_ = resp.Body.Close()
		case <-r.Context().Done():
		}
	}()
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 4096)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			_, _ = w.Write(buf[:n])
			if flusher != nil {
				flusher.Flush()
			}
		}
		if rerr != nil {
			break
		}
	}
}

// ---------------------------------------------------------------------------
// Outbound pairing & probing
// ---------------------------------------------------------------------------

func normalizePeerAddr(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimRight(s, "/")
	if s == "" {
		return "", errors.New("address is required")
	}
	if !strings.Contains(s, ":") {
		s = fmt.Sprintf("%s:%d", s, lanDefaultPeerPort)
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" || port == "" {
		return "", errors.New("invalid host:port address")
	}
	if ip := net.ParseIP(host); ip != nil && !ip.IsLoopback() && !isPrivateIPv4(ip) {
		return "", errors.New("only local network (LAN) addresses are allowed")
	}
	return net.JoinHostPort(host, port), nil
}

func isPrivateIPv4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return v4[0] == 10 || (v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31) || (v4[0] == 192 && v4[1] == 168)
}

func (m *lanPeerManager) PairWith(ctx context.Context, rawAddr, rawCode string) (lanPeerRecord, error) {
	if len(m.nodeKey) != ed25519.PrivateKeySize {
		return lanPeerRecord{}, errors.New("local node key unavailable")
	}
	addr, err := normalizePeerAddr(rawAddr)
	if err != nil {
		return lanPeerRecord{}, err
	}
	code := normalizePairCode(rawCode)
	if len(code) != 6 {
		return lanPeerRecord{}, errors.New("pairing code must be 6 characters")
	}

	infoReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/lan/v1/info", nil)
	if err != nil {
		return lanPeerRecord{}, err
	}
	infoResp, err := m.httpClient.Do(infoReq)
	if err != nil {
		return lanPeerRecord{}, fmt.Errorf("could not reach computer at %s: %w", addr, err)
	}
	defer infoResp.Body.Close()
	if infoResp.StatusCode != http.StatusOK {
		return lanPeerRecord{}, fmt.Errorf("computer at %s returned status %d", addr, infoResp.StatusCode)
	}
	var info struct {
		NodeID      string `json:"node_id"`
		PubKeyHex   string `json:"pub_key_hex"`
		DisplayName string `json:"display_name"`
	}
	if err := json.NewDecoder(io.LimitReader(infoResp.Body, 16<<10)).Decode(&info); err != nil {
		return lanPeerRecord{}, errors.New("invalid response from peer")
	}
	peerPub, err := hex.DecodeString(info.PubKeyHex)
	if err != nil || len(peerPub) != ed25519.PublicKeySize {
		return lanPeerRecord{}, errors.New("peer returned invalid public key")
	}
	if keystore.NodeID(ed25519.PublicKey(peerPub)) != info.NodeID {
		return lanPeerRecord{}, errors.New("peer identity check failed")
	}
	if info.NodeID == m.nodeID {
		return lanPeerRecord{}, errors.New("cannot pair a computer with itself")
	}

	myPubHex := hex.EncodeToString(m.nodeKey.Public().(ed25519.PublicKey))
	sigMsg := []byte(lanPairDomain + code + "\n" + m.nodeID + "\n" + info.NodeID)
	sigHex := hex.EncodeToString(ed25519.Sign(m.nodeKey, sigMsg))

	myAddr := ""
	m.mu.RLock()
	myPort := m.peerPort
	m.mu.RUnlock()
	if myPort == 0 {
		myPort = lanDefaultPeerPort
	}
	if addrs := m.localLANAddrs(); len(addrs) > 0 {
		myAddr = fmt.Sprintf("%s:%d", addrs[0], myPort)
	} else if host, _, err := net.SplitHostPort(addr); err == nil && net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback() {
		// No LAN address (for example two copies on one computer). The other
		// computer would otherwise guess the default port and never reach this one.
		myAddr = net.JoinHostPort(host, fmt.Sprint(myPort))
	}

	pairBody, _ := json.Marshal(map[string]string{
		"node_id":      m.nodeID,
		"pub_key_hex":  myPubHex,
		"display_name": m.displayName(),
		"addr":         myAddr,
		"pair_code":    code,
		"sig_hex":      sigHex,
	})
	pairReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+addr+"/lan/v1/pair", bytes.NewReader(pairBody))
	if err != nil {
		return lanPeerRecord{}, err
	}
	pairReq.Header.Set("Content-Type", "application/json")
	pairResp, err := m.httpClient.Do(pairReq)
	if err != nil {
		return lanPeerRecord{}, fmt.Errorf("pairing request failed: %w", err)
	}
	defer pairResp.Body.Close()
	if pairResp.StatusCode == http.StatusForbidden {
		return lanPeerRecord{}, errors.New("incorrect pairing code")
	}
	if pairResp.StatusCode != http.StatusOK {
		return lanPeerRecord{}, fmt.Errorf("peer rejected pairing (HTTP %d)", pairResp.StatusCode)
	}
	var res struct {
		OK          bool   `json:"ok"`
		NodeID      string `json:"node_id"`
		PubKeyHex   string `json:"pub_key_hex"`
		DisplayName string `json:"display_name"`
		SigHex      string `json:"sig_hex"`
	}
	if err := json.NewDecoder(io.LimitReader(pairResp.Body, 16<<10)).Decode(&res); err != nil || !res.OK {
		return lanPeerRecord{}, errors.New("invalid pairing confirmation from peer")
	}
	respSig, err := hex.DecodeString(res.SigHex)
	if err != nil || len(respSig) != ed25519.SignatureSize {
		return lanPeerRecord{}, errors.New("peer confirmation signature invalid")
	}
	verifyMsg := []byte(lanPairDomain + code + "\n" + info.NodeID + "\n" + m.nodeID)
	if !ed25519.Verify(ed25519.PublicKey(peerPub), verifyMsg, respSig) {
		return lanPeerRecord{}, errors.New("peer confirmation signature did not verify")
	}

	name := sanitizeNodeName(res.DisplayName)
	if name == "" {
		name = sanitizeNodeName(info.DisplayName)
	}
	if name == "" {
		name = info.NodeID
	}
	rec := lanPeerRecord{
		NodeID:      info.NodeID,
		PubKeyHex:   info.PubKeyHex,
		DisplayName: name,
		Addr:        addr,
		PairedAtMs:  time.Now().UnixMilli(),
	}
	m.mu.Lock()
	delete(m.removed, rec.NodeID)
	m.saveRemovedLocked()
	m.peers[rec.NodeID] = rec
	delete(m.dismissed, rec.NodeID)
	if d, ok := m.discovered[rec.NodeID]; ok {
		d.Paired = true
		d.Dismissed = false
		m.discovered[rec.NodeID] = d
	}
	m.savePeersLocked()
	m.mu.Unlock()
	return rec, nil
}

func (m *lanPeerManager) PairedPeers() []lanPeerRecord {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]lanPeerRecord, 0, len(m.peers))
	for _, p := range m.peers {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DisplayName < out[j].DisplayName })
	return out
}

func (m *lanPeerManager) ProbePeer(ctx context.Context, peer lanPeerRecord) (lanStatusPayload, error) {
	url := "http://" + strings.TrimPrefix(strings.TrimRight(peer.Addr, "/"), "http://") + "/lan/v1/status"
	req, err := m.newSignedRequest(ctx, http.MethodGet, url, nil)
	if err != nil {
		return lanStatusPayload{}, err
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return lanStatusPayload{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		var refusal struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4<<10)).Decode(&refusal)
		if refusal.Error == "unpaired" {
			// The other computer removed this pairing while this one could not be told.
			m.dropPeerRemovedByOther(peer.NodeID)
		}
		return lanStatusPayload{}, fmt.Errorf("peer status HTTP %d", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return lanStatusPayload{}, fmt.Errorf("peer status HTTP %d", resp.StatusCode)
	}
	var payload lanStatusPayload
	if err := json.NewDecoder(io.LimitReader(resp.Body, peerStatusMaxBody)).Decode(&payload); err != nil {
		return lanStatusPayload{}, err
	}
	if name := sanitizeNodeName(payload.DisplayName); name != "" && name != peer.DisplayName {
		m.mu.Lock()
		if cur, ok := m.peers[peer.NodeID]; ok {
			cur.DisplayName = name
			m.peers[peer.NodeID] = cur
			m.savePeersLocked()
		}
		m.mu.Unlock()
	}
	return payload, nil
}

// BestPeerContextBudget returns the context budget reported by the paired LAN
// peer that ForwardChatToBestPeer would pick for preferredModel.
func (m *lanPeerManager) BestPeerContextBudget(ctx context.Context, preferredModel string) (workers.ContextBudget, bool) {
	if m == nil {
		return workers.ContextBudget{}, false
	}
	peers := m.PairedPeers()
	if len(peers) == 0 {
		return workers.ContextBudget{}, false
	}
	type cand struct {
		budget    workers.ContextBudget
		busy      bool
		preferred bool
	}
	var cands []cand
	for _, p := range peers {
		pctx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
		st, err := m.ProbePeer(pctx, p)
		cancel()
		if err != nil || !st.ModelsVisible || len(st.Model.Models) == 0 {
			continue
		}
		b := workers.BudgetFromReported(st.ContextTokens, st.OutputReservation)
		if !b.Known {
			continue
		}
		pref := false
		if preferredModel != "" {
			for _, mm := range st.Model.Models {
				if strings.EqualFold(mm, preferredModel) {
					pref = true
					break
				}
			}
		}
		cands = append(cands, cand{budget: b, busy: st.EngineBusy, preferred: pref})
	}
	if len(cands) == 0 {
		return workers.ContextBudget{}, false
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].busy != cands[j].busy {
			return !cands[i].busy
		}
		return cands[i].preferred && !cands[j].preferred
	})
	return cands[0].budget, true
}

func (m *lanPeerManager) ForwardChatToBestPeer(ctx context.Context, preferredModel string, body []byte) (*http.Response, string, string, error) {
	if m == nil {
		return nil, "", "", errors.New("no LAN peer manager")
	}
	peers := m.PairedPeers()
	if len(peers) == 0 {
		return nil, "", "", errors.New("no paired LAN peers")
	}
	type candidate struct {
		peer      lanPeerRecord
		model     string
		busy      bool
		preferred bool
	}
	var cands []candidate
	for _, p := range peers {
		pctx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
		st, err := m.ProbePeer(pctx, p)
		cancel()
		if err != nil || len(st.Model.Models) == 0 {
			continue
		}
		chosen := st.Model.Models[0]
		pref := false
		if preferredModel != "" {
			for _, mm := range st.Model.Models {
				if strings.EqualFold(mm, preferredModel) {
					chosen = mm
					pref = true
					break
				}
			}
		}
		cands = append(cands, candidate{peer: p, model: chosen, busy: st.EngineBusy, preferred: pref})
	}
	if len(cands) == 0 {
		return nil, "", "", errors.New("no paired peer has a loaded model")
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].busy != cands[j].busy {
			return !cands[i].busy
		}
		return cands[i].preferred && !cands[j].preferred
	})
	target := cands[0]
	if target.busy {
		workers.NotifyModelBusy(ctx, target.peer.DisplayName)
	}
	var rawMap map[string]any
	if json.Unmarshal(body, &rawMap) == nil {
		rawMap["model"] = target.model
		if updated, err := json.Marshal(rawMap); err == nil {
			body = updated
		}
	}
	url := "http://" + strings.TrimPrefix(strings.TrimRight(target.peer.Addr, "/"), "http://") + "/lan/v1/chat"
	req, err := m.newSignedRequest(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream, application/json")
	cl := &http.Client{Timeout: engines.ChatTimeout}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, "", "", err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, "", "", fmt.Errorf("peer chat HTTP %d", resp.StatusCode)
	}
	return resp, target.model, target.peer.DisplayName, nil
}

// ---------------------------------------------------------------------------
// Local GUI API routes (/v1/swarm/lan/*)
// ---------------------------------------------------------------------------

func (s *swarmWiring) handleLANRoutes(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, lanPrefix+"/") {
		return false
	}
	if _, ok := guiBridgePrincipal(r); !ok {
		if _, err := s.verifyPoPValues(r.Method, r.URL.Path,
			strings.TrimSpace(r.Header.Get(swarmSessionHeader)),
			strings.TrimSpace(r.Header.Get(swarmNonceHeader)),
			strings.TrimSpace(r.Header.Get(swarmSigHeader))); err != nil {
			writeSwarmErr(w, err)
			return true
		}
	}
	mgr := s.proc.lanPeer
	if mgr == nil {
		writeGate89(w, http.StatusServiceUnavailable, map[string]string{"error": "lan_peer_unavailable"})
		return true
	}

	switch r.URL.Path {
	case lanPrefix + "/discovery":
		if r.Method != http.MethodGet {
			writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return true
		}
		now := time.Now().UnixMilli()
		mgr.mu.RLock()
		port := mgr.peerPort
		code := mgr.pairCode
		disc := make([]lanDiscoveredPeer, 0, len(mgr.discovered))
		for _, d := range mgr.discovered {
			if now-d.LastSeenMs > lanDiscoveryTTL.Milliseconds() {
				continue
			}
			_, isPaired := mgr.peers[d.NodeID]
			d.Paired = isPaired
			d.Dismissed = mgr.dismissed[d.NodeID]
			disc = append(disc, d)
		}
		mgr.mu.RUnlock()
		sort.Slice(disc, func(i, j int) bool { return disc[i].DisplayName < disc[j].DisplayName })
		canManage := s.lanPairingManager(r)
		if !canManage {
			// The pairing code lets another computer join this one, so only an
			// adult owner or administrator sees it.
			code = ""
		}
		writeGate89(w, http.StatusOK, map[string]any{
			"local": map[string]any{
				"node_id":      mgr.nodeID,
				"display_name": mgr.displayName(),
				"peer_port":    port,
				"lan_addrs":    mgr.localLANAddrs(),
				"pair_code":    code,
			},
			"can_manage_pairing": canManage,
			"discovered":         disc,
			"paired":             mgr.PairedPeers(),
		})
		return true

	case lanPrefix + "/pair":
		if r.Method != http.MethodPost {
			writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return true
		}
		if !s.lanPairingManager(r) {
			writeGate89(w, http.StatusForbidden, map[string]string{"error": "pairing_manage_forbidden"})
			return true
		}
		var req struct {
			Addr     string `json:"addr"`
			PairCode string `json:"pair_code"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&req); err != nil {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
			return true
		}
		rec, err := mgr.PairWith(r.Context(), req.Addr, req.PairCode)
		if err != nil {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return true
		}
		writeGate89(w, http.StatusOK, map[string]any{"ok": true, "peer": rec})
		return true

	case lanPrefix + "/dismiss":
		if r.Method != http.MethodPost {
			writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return true
		}
		var req struct {
			NodeID string `json:"node_id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil || strings.TrimSpace(req.NodeID) == "" {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
			return true
		}
		mgr.mu.Lock()
		mgr.dismissed[strings.TrimSpace(req.NodeID)] = true
		mgr.saveDismissedLocked()
		mgr.mu.Unlock()
		writeGate89(w, http.StatusOK, map[string]bool{"ok": true})
		return true

	case lanPrefix + "/unpair":
		if r.Method != http.MethodPost {
			writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return true
		}
		var req struct {
			NodeID string `json:"node_id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil || strings.TrimSpace(req.NodeID) == "" {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
			return true
		}
		if !s.lanPairingManager(r) {
			writeGate89(w, http.StatusForbidden, map[string]string{"error": "pairing_manage_forbidden"})
			return true
		}
		id := strings.TrimSpace(req.NodeID)
		if rec, ok := mgr.removePeer(id); ok {
			go mgr.notifyUnpaired(rec)
		}
		writeGate89(w, http.StatusOK, map[string]bool{"ok": true})
		return true

	case lanPrefix + "/rotate-code":
		if r.Method != http.MethodPost {
			writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return true
		}
		if !s.lanPairingManager(r) {
			writeGate89(w, http.StatusForbidden, map[string]string{"error": "pairing_manage_forbidden"})
			return true
		}
		mgr.mu.Lock()
		mgr.pairCode = generatePairCode()
		code := mgr.pairCode
		mgr.savePairCodeLocked()
		mgr.mu.Unlock()
		writeGate89(w, http.StatusOK, map[string]string{"pair_code": code})
		return true
	}
	return false
}
