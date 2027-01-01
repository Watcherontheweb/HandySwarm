// Household, minor-guardian, onboarding, node-to-node link, encrypted
// conversation sync, and quorum freshness wiring: mounts /v1/household/* on
// skein-node.
//
// It wires five household packages into the live node process:
//   - onboard:  256-bit one-time onboarding codes (SHA-256 hashed only, flood
//     protected, bounded failure delay, no lockouts)
//   - guardian: trusted-node admission for conversations involving minors, plus
//     slot/commitment self-check and mismatch notice verification
//   - convsync: pull-based encrypted conversation sync between entitled
//     household and guardian nodes
//   - nodelink: authority-log-pinned, tailnet-authenticated transport between
//     household nodes
//   - fresh:    nonce-bound quorum freshness checks for high-risk dispatch
//
// Security boundaries:
//   - The server never signs on behalf of a user or another node.
//   - Reads require a valid session proof-of-possession.
//   - Privileged household mutations (minting onboarding codes, registering
//     guardian keys, admitting minor conversations, registering conversations
//     or peer links) require a co-owner+ human session.
//   - Conversation sync and freshness checks enforce node entitlement and
//     nonce binding against the live folded authority state.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/convsync"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/fresh"
	"skeinworks/shim/internal/node/guardian"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/nodelink"
	"skeinworks/shim/internal/node/onboard"
	"skeinworks/shim/internal/node/peer"
	"skeinworks/shim/internal/node/session"
)

const (
	householdPrefix        = "/v1/household"
	householdMaxBody       = 256 << 10
	householdMaxFreshNonce = 1024
)

// ---------------------------------------------------------------------------
// Persisted state shapes (under <stateDir>/household/)
// ---------------------------------------------------------------------------

type householdLocalOffer struct {
	OfferID      string   `json:"offer_id"`
	Account      string   `json:"account"`
	AllowedTiers []string `json:"allowed_tiers"`
	ExpiresAtMs  int64    `json:"expires_at_ms"`
	Revoked      bool     `json:"revoked,omitempty"`
}

type householdOnboardFile struct {
	Offers     map[string]householdLocalOffer `json:"offers"`
	UsedHashes map[string]bool                `json:"used_hashes"`
}

type householdGuardianKeysFile struct {
	Participants map[string]string `json:"participants"` // principal -> hex 32-byte X25519 public key
	Inspection   map[string]string `json:"inspection"`   // guardian -> hex 32-byte X25519 public key
}

type householdAdmittedConv struct {
	Conversation string          `json:"conversation"`
	Participants []string        `json:"participants"`
	PolicyRef    string          `json:"policy_ref"`
	Commitment   string          `json:"commitment"`
	AdmittedBy   string          `json:"admitted_by"`
	Slots        []guardian.Slot `json:"slots"`
}

type householdConvDirFile struct {
	Conversations []convsync.Conversation `json:"conversations"`
}

type householdConvRecordsFile struct {
	Records map[string][]convsync.Record `json:"records"`
}

type householdPeerRecord struct {
	NodeID    string `json:"node_id"`
	Addr      string `json:"addr"`
	TailnetID string `json:"tailnet_id"`
}

type householdOnboardCodesFile struct {
	Codes   []onboard.PersistedCode `json:"codes"`
	Devices map[string]string       `json:"devices"`
}

type householdFreshNonce struct {
	Action string `json:"action"`
	Nonce  string `json:"nonce"`
	Spent  bool   `json:"spent"`
}

// ---------------------------------------------------------------------------
// Adapters
// ---------------------------------------------------------------------------

type peerWhoisAdapter struct {
	inner peer.Whois
}

func (a peerWhoisAdapter) Lookup(ctx context.Context, remoteAddr string) (string, error) {
	if a.inner == nil {
		return "", peer.ErrUnknownPeer
	}
	p, err := a.inner.Lookup(ctx, remoteAddr)
	if err != nil {
		return "", err
	}
	return p.NodeID, nil
}

type authlogFreshFetcher struct {
	log *authlog.Log
}

func (f authlogFreshFetcher) Fetch(hash string) (entry.Entry, error) {
	if f.log == nil {
		return entry.Entry{}, errors.New("fresh: no authority log")
	}
	return f.log.Get(hash)
}

// householdOfferGate checks authority-log offers via onboard.FoldGate first,
// then falls back to admin-minted local offers persisted under <stateDir>/household.
type householdOfferGate struct {
	hw *householdWiring
}

func (g householdOfferGate) Usable(offerID, codeHash string, nowMs int64) error {
	st := g.hw.stateOf()
	if st != nil && st.Offers != nil && st.Offers[offerID] != nil {
		return onboard.FoldGate{State: st}.Usable(offerID, codeHash, nowMs)
	}
	g.hw.mu.Lock()
	defer g.hw.mu.Unlock()
	if g.hw.usedHashes[codeHash] {
		return onboard.ErrCodeUsed
	}
	o, ok := g.hw.localOffers[offerID]
	if !ok {
		return onboard.ErrOfferUnknown
	}
	if o.Revoked {
		return onboard.ErrOfferUnusable
	}
	if o.ExpiresAtMs > 0 && nowMs >= o.ExpiresAtMs {
		return onboard.ErrOfferUnusable
	}
	return nil
}

func (g householdOfferGate) Offer(offerID string) (onboard.OfferInfo, bool) {
	st := g.hw.stateOf()
	if st != nil && st.Offers != nil && st.Offers[offerID] != nil {
		return onboard.FoldGate{State: st}.Offer(offerID)
	}
	g.hw.mu.Lock()
	defer g.hw.mu.Unlock()
	o, ok := g.hw.localOffers[offerID]
	if !ok {
		return onboard.OfferInfo{}, false
	}
	return onboard.OfferInfo{
		Account: o.Account,
		Tiers:   append([]string(nil), o.AllowedTiers...),
	}, true
}

// ---------------------------------------------------------------------------
// Wiring
// ---------------------------------------------------------------------------

type householdWiring struct {
	state   func() *fold.State
	sess    gate89Session
	dir     string
	nodeID  string
	nodeKey ed25519.PrivateKey
	clock   func() int64
	rnd     io.Reader
	whois   nodelink.Whois
	fetcher fresh.Fetcher
	revs    fresh.RevocationSource

	mu            sync.Mutex
	onboardSvc    *onboard.Service
	localOffers   map[string]householdLocalOffer
	usedHashes    map[string]bool
	guardianKeys  *guardian.MapRing
	admitted      map[string]householdAdmittedConv
	convDir       *convsync.MemoryDirectory
	convStore     *convsync.MemoryStore
	convServer    *convsync.Server
	statusHandler http.Handler
	jobsHandler   http.Handler
	modelsHandler http.Handler
	linkServer    *nodelink.Server
	peers         map[string]householdPeerRecord
	freshNonces   map[string]*householdFreshNonce
	freshOrder    []string
}

type householdConfig struct {
	Dir     string
	NodeID  string
	NodeKey ed25519.PrivateKey
	State   func() *fold.State
	Sess    gate89Session
	Clock   func() int64
	Rnd     io.Reader
	Whois   nodelink.Whois
	Fetcher fresh.Fetcher
	Revs    fresh.RevocationSource
}

func registerHousehold(p *nodeProc, stateDir string, clock func() int64, rnd io.Reader, whois peer.Whois) error {
	if p == nil || p.api == nil || p.committer == nil {
		return errors.New("skein-node: no node API to mount /v1/household routes on")
	}
	dir := ""
	if strings.TrimSpace(stateDir) != "" {
		dir = filepath.Join(stateDir, "household")
	}
	nodeID := ""
	if len(p.nodeKey) == ed25519.PrivateKeySize {
		pub := p.nodeKey.Public().(ed25519.PublicKey)
		nodeID = keystore.NodeID(pub)
	}
	hw, err := openHouseholdWiring(householdConfig{
		Dir:     dir,
		NodeID:  nodeID,
		NodeKey: p.nodeKey,
		State:   p.committer.State,
		Sess:    &nodePending{state: p.committer.State, signIns: p.signIns},
		Clock:   clock,
		Rnd:     rnd,
		Whois:   peerWhoisAdapter{inner: whois},
		Fetcher: authlogFreshFetcher{log: p.log},
	})
	if err != nil {
		return err
	}
	if err := api.Mount(p.api, householdPrefix, hw); err != nil {
		return err
	}
	if p.swarm != nil {
		hw.SetNodeStatusHandler(http.HandlerFunc(p.swarm.handlePeerNodeStatus))
	}
	p.household = hw
	p.lanPeer = newLANPeerManager(dir, p, false)
	return nil
}

// SetJobsHandler attaches the handler served at /sync/v1/jobs/* over nodelink.
func (h *householdWiring) SetJobsHandler(handler http.Handler) {
	h.mu.Lock()
	h.jobsHandler = handler
	h.mu.Unlock()
}

// SetModelsHandler attaches the handler served at /sync/v1/models/* over nodelink.
func (h *householdWiring) SetModelsHandler(handler http.Handler) {
	h.mu.Lock()
	h.modelsHandler = handler
	h.mu.Unlock()
}

// SetNodeStatusHandler attaches the handler served at /sync/v1/node/status
// behind the nodelink mutual-auth server.
func (h *householdWiring) SetNodeStatusHandler(handler http.Handler) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.statusHandler = handler
	h.mu.Unlock()
}

func openHouseholdWiring(cfg householdConfig) (*householdWiring, error) {
	if cfg.Clock == nil {
		cfg.Clock = func() int64 { return time.Now().UnixMilli() }
	}
	if cfg.Rnd == nil {
		cfg.Rnd = rand.Reader
	}
	hw := &householdWiring{
		state:   cfg.State,
		sess:    cfg.Sess,
		dir:     cfg.Dir,
		nodeID:  cfg.NodeID,
		nodeKey: cfg.NodeKey,
		clock:   cfg.Clock,
		rnd:     cfg.Rnd,
		whois:   cfg.Whois,
		fetcher: cfg.Fetcher,
		revs:    cfg.Revs,

		localOffers: map[string]householdLocalOffer{},
		usedHashes:  map[string]bool{},
		guardianKeys: &guardian.MapRing{
			Participants: map[string][]byte{},
			Inspection:   map[string][]byte{},
		},
		admitted:    map[string]householdAdmittedConv{},
		convDir:     convsync.NewMemoryDirectory(),
		convStore:   convsync.NewMemoryStore(),
		peers:       map[string]householdPeerRecord{},
		freshNonces: map[string]*householdFreshNonce{},
	}

	hw.onboardSvc = onboard.New(onboard.Config{
		Bucket: peer.NewBucket(5, 20, hw.clock),
		Delay:  peer.NewFailureDelay(),
		Clock:  hw.clock,
		Offers: householdOfferGate{hw: hw},
	})

	convSrv, err := convsync.NewServer(convsync.ServerConfig{
		Node:      hw.nodeID,
		State:     hw.stateOf,
		Directory: hw.convDir,
		Store:     hw.convStore,
		Verify:    convsync.ChainVerifier{Keys: convsync.FoldKeys{}},
		Rate:      convsync.NewBudget(1000, false),
	})
	if err != nil {
		return nil, fmt.Errorf("skein-node: convsync server: %w", err)
	}
	hw.convServer = convSrv

	if hw.dir != "" {
		if err := os.MkdirAll(hw.dir, 0o700); err != nil {
			return nil, fmt.Errorf("skein-node: household state directory: %w", err)
		}
		hw.load()
	}

	hw.rebuildLinkServer()
	return hw, nil
}

func (h *householdWiring) Close() {}

// rebuildLinkServer constructs the authority-log-pinned nodelink.Server wrapping
// convsync.Server when node identity, household id, and whois are available.
func (h *householdWiring) rebuildLinkServer() {
	if len(h.nodeKey) != ed25519.PrivateKeySize || h.nodeID == "" || h.whois == nil {
		return
	}
	st := h.stateOf()
	hh := ""
	if st != nil {
		hh = st.Household
	}
	if hh == "" {
		return
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == peerNodeStatusPath {
			h.mu.Lock()
			sh := h.statusHandler
			h.mu.Unlock()
			if sh != nil {
				sh.ServeHTTP(w, r)
				return
			}
			http.NotFound(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, peerJobsPathPrefix+"/") {
			h.mu.Lock()
			jh := h.jobsHandler
			h.mu.Unlock()
			if jh != nil {
				jh.ServeHTTP(w, r)
				return
			}
			http.NotFound(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, peerModelsPathPrefix+"/") {
			h.mu.Lock()
			mh := h.modelsHandler
			h.mu.Unlock()
			if mh != nil {
				mh.ServeHTTP(w, r)
				return
			}
			http.NotFound(w, r)
			return
		}
		h.convServer.ServeHTTP(w, r)
	})
	srv, err := nodelink.NewServer(nodelink.ServerConfig{
		Household: hh,
		Node:      h.nodeID,
		Key:       h.nodeKey,
		Pins:      func() map[string]nodelink.Pin { return nodelink.Pins(h.stateOf()) },
		Whois:     h.whois,
		Bucket:    peer.NewBucket(10, 40, h.clock),
		Next:      next,
	})
	if err == nil {
		h.linkServer = srv
	}
}

// PeerHandler returns the live nodelink-authenticated HTTP handler serving
// /sync/v1/conv/... for household peer nodes.
func (h *householdWiring) PeerHandler() http.Handler {
	h.mu.Lock()
	if h.linkServer == nil {
		h.rebuildLinkServer()
	}
	srv := h.linkServer
	h.mu.Unlock()
	if srv == nil {
		return nil
	}
	return srv
}

// NewPeerClient returns an *http.Client using a nodelink.RoundTripper pinned to
// peerNodeID from the current folded authority state.
func (h *householdWiring) NewPeerClient(peerNodeID string, base http.RoundTripper) (*http.Client, error) {
	st := h.stateOf()
	if st == nil || st.Household == "" {
		return nil, errors.New("household: no authority state")
	}
	pins := nodelink.Pins(st)
	if _, ok := nodelink.PinFor(pins, peerNodeID); !ok {
		return nil, nodelink.ErrNoPin
	}
	rt, err := nodelink.NewRoundTripper(nodelink.ClientConfig{
		Household: st.Household,
		Node:      h.nodeID,
		Key:       h.nodeKey,
		Server:    peerNodeID,
		Pins:      func() map[string]nodelink.Pin { return nodelink.Pins(h.stateOf()) },
		Transport: base,
	})
	if err != nil {
		return nil, err
	}
	return &http.Client{Transport: rt, Timeout: 15 * time.Second}, nil
}

func (h *householdWiring) NewPeerJobClient(peerNodeID string, base http.RoundTripper) (*http.Client, error) {
	cl, err := h.NewPeerClient(peerNodeID, base)
	if err != nil {
		return nil, err
	}
	cl.Timeout = 30 * time.Second
	return cl, nil
}

// ---------------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------------

func (h *householdWiring) load() {
	var ob householdOnboardFile
	if benchReadJSON(filepath.Join(h.dir, "onboard.json"), &ob) {
		for k, v := range ob.Offers {
			h.localOffers[k] = v
		}
		for k, v := range ob.UsedHashes {
			if v {
				h.usedHashes[k] = true
			}
		}
	}
	var oc householdOnboardCodesFile
	if benchReadJSON(filepath.Join(h.dir, "onboard_codes.json"), &oc) {
		h.onboardSvc.Restore(oc.Codes, oc.Devices)
	}
	var gk householdGuardianKeysFile
	if benchReadJSON(filepath.Join(h.dir, "guardian_keys.json"), &gk) {
		for p, hexKey := range gk.Participants {
			if b, err := hex.DecodeString(hexKey); err == nil && len(b) == guardian.KeySize {
				h.guardianKeys.Participants[p] = b
			}
		}
		for g, hexKey := range gk.Inspection {
			if b, err := hex.DecodeString(hexKey); err == nil && len(b) == guardian.KeySize {
				h.guardianKeys.Inspection[g] = b
			}
		}
	}
	var adm []householdAdmittedConv
	if benchReadJSON(filepath.Join(h.dir, "guardian_conversations.json"), &adm) {
		for _, c := range adm {
			if c.Conversation != "" {
				h.admitted[c.Conversation] = c
			}
		}
	}
	var dirFile householdConvDirFile
	if benchReadJSON(filepath.Join(h.dir, "convsync_dir.json"), &dirFile) {
		for _, c := range dirFile.Conversations {
			if c.ID != "" {
				h.convDir.Set(c)
			}
		}
	}
	var recFile householdConvRecordsFile
	if benchReadJSON(filepath.Join(h.dir, "convsync_records.json"), &recFile) {
		for convID, recs := range recFile.Records {
			if len(recs) > 0 {
				_ = h.convStore.Append(convID, recs)
			}
		}
	}
	var peers []householdPeerRecord
	if benchReadJSON(filepath.Join(h.dir, "nodelink_peers.json"), &peers) {
		for _, p := range peers {
			if p.NodeID != "" {
				h.peers[p.NodeID] = p
			}
		}
	}
	var nonces []householdFreshNonce
	if benchReadJSON(filepath.Join(h.dir, "fresh_nonces.json"), &nonces) {
		for _, n := range nonces {
			if n.Nonce != "" {
				cp := n
				h.freshNonces[n.Nonce] = &cp
				h.freshOrder = append(h.freshOrder, n.Nonce)
			}
		}
	}
}

func (h *householdWiring) saveJSON(name string, v any) {
	if h.dir == "" {
		return
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return
	}
	_ = benchWriteAtomic(filepath.Join(h.dir, name), append(raw, '\n'))
}

func (h *householdWiring) saveOnboardLocked() {
	h.saveJSON("onboard.json", householdOnboardFile{
		Offers:     h.localOffers,
		UsedHashes: h.usedHashes,
	})
}

func (h *householdWiring) saveGuardianKeysLocked() {
	out := householdGuardianKeysFile{
		Participants: map[string]string{},
		Inspection:   map[string]string{},
	}
	for p, b := range h.guardianKeys.Participants {
		out.Participants[p] = hex.EncodeToString(b)
	}
	for g, b := range h.guardianKeys.Inspection {
		out.Inspection[g] = hex.EncodeToString(b)
	}
	h.saveJSON("guardian_keys.json", out)
}

func (h *householdWiring) saveAdmittedLocked() {
	out := make([]householdAdmittedConv, 0, len(h.admitted))
	for _, c := range h.admitted {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Conversation < out[j].Conversation })
	h.saveJSON("guardian_conversations.json", out)
}

func (h *householdWiring) saveConvDirLocked() {
	ids := h.convDir.Conversations()
	convs := make([]convsync.Conversation, 0, len(ids))
	for _, id := range ids {
		if c, ok := h.convDir.Conversation(id); ok {
			convs = append(convs, c)
		}
	}
	h.saveJSON("convsync_dir.json", householdConvDirFile{Conversations: convs})
}

func (h *householdWiring) saveConvRecordsLocked() {
	ids := h.convDir.Conversations()
	recs := map[string][]convsync.Record{}
	for _, id := range ids {
		if list, err := h.convStore.Since(id, 0); err == nil && len(list) > 0 {
			recs[id] = list
		}
	}
	h.saveJSON("convsync_records.json", householdConvRecordsFile{Records: recs})
}

func (h *householdWiring) savePeersLocked() {
	out := make([]householdPeerRecord, 0, len(h.peers))
	for _, p := range h.peers {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	h.saveJSON("nodelink_peers.json", out)
}

func (h *householdWiring) saveFreshNoncesLocked() {
	out := make([]householdFreshNonce, 0, len(h.freshOrder))
	for _, k := range h.freshOrder {
		if n, ok := h.freshNonces[k]; ok {
			out = append(out, *n)
		}
	}
	h.saveJSON("fresh_nonces.json", out)
}

// ---------------------------------------------------------------------------
// Auth & role checks
// ---------------------------------------------------------------------------

func (h *householdWiring) stateOf() *fold.State {
	if h.state == nil {
		return nil
	}
	return h.state()
}

func (h *householdWiring) isAdmin(principal string) bool {
	st := h.stateOf()
	if st == nil {
		return false
	}
	if p := st.Principals[principal]; p != nil && p.AccountType != "" && p.AccountType != fold.AccountHuman {
		return false
	}
	r := rankOf(st, principal)
	return r != "" && fold.RankAtLeast(r, fold.RankCoOwner)
}

func (h *householdWiring) verifyPoPValues(method, path, sid, nonce, sigB64 string) (string, error) {
	if h.sess == nil {
		return "", refuse(http.StatusUnauthorized, "pop_required")
	}
	if sid == "" || nonce == "" || sigB64 == "" {
		return "", refuse(http.StatusUnauthorized, "pop_required")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(sigB64)
	if err != nil {
		return "", refuse(http.StatusBadRequest, "bad_request")
	}
	if err := h.sess.VerifyPoP(sid, nonce, method, path, sig); err != nil {
		switch {
		case errors.Is(err, session.ErrSessionUnknown):
			return "", refuse(http.StatusNotFound, "unknown_session")
		default:
			return "", refuse(http.StatusUnauthorized, "pop_refused")
		}
	}
	principal, ok := h.sess.PendingPrincipal(sid)
	if !ok || principal == "" {
		return "", refuse(http.StatusUnauthorized, "unknown_principal")
	}
	return principal, nil
}

func (h *householdWiring) readRoute(w http.ResponseWriter, r *http.Request) (string, bool) {
	if r.Method != http.MethodGet {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return "", false
	}
	if p, ok := guiBridgePrincipal(r); ok {
		return p, true
	}
	p, err := h.verifyPoPValues(r.Method, r.URL.Path,
		strings.TrimSpace(r.Header.Get(benchSessionHeader)),
		strings.TrimSpace(r.Header.Get(benchNonceHeader)),
		strings.TrimSpace(r.Header.Get(benchSigHeader)))
	if err != nil {
		writeBenchErr(w, err)
		return "", false
	}
	return p, true
}

func (h *householdWiring) authPostRoute(w http.ResponseWriter, r *http.Request) (string, []byte, bool) {
	if r.Method != http.MethodPost {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return "", nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, householdMaxBody+1))
	if err != nil || len(raw) > householdMaxBody {
		writeBenchErr(w, refuse(http.StatusRequestEntityTooLarge, "body_too_large"))
		return "", nil, false
	}
	if principal, ok := guiBridgePrincipal(r); ok {
		return principal, raw, true
	}
	sid := strings.TrimSpace(r.Header.Get(benchSessionHeader))
	nonce := strings.TrimSpace(r.Header.Get(benchNonceHeader))
	sigB64 := strings.TrimSpace(r.Header.Get(benchSigHeader))
	if sid == "" && nonce == "" && sigB64 == "" && len(bytes.TrimSpace(raw)) > 0 {
		var env struct {
			Session string `json:"session"`
			Nonce   string `json:"nonce"`
			Sig     string `json:"sig"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
			return "", nil, false
		}
		sid, nonce, sigB64 = env.Session, env.Nonce, env.Sig
	}
	principal, err := h.verifyPoPValues(r.Method, r.URL.Path, sid, nonce, sigB64)
	if err != nil {
		writeBenchErr(w, err)
		return "", nil, false
	}
	return principal, raw, true
}

func (h *householdWiring) adminRoute(w http.ResponseWriter, r *http.Request) (string, []byte, bool) {
	principal, raw, ok := h.authPostRoute(w, r)
	if !ok {
		return "", nil, false
	}
	if !h.isAdmin(principal) {
		writeBenchErr(w, refuse(http.StatusForbidden, "not_admin"))
		return "", nil, false
	}
	return principal, raw, true
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

func (h *householdWiring) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == householdPrefix+"/status":
		h.handleStatus(w, r)
	case p == householdPrefix+"/onboard/status":
		h.handleOnboardStatus(w, r)
	case p == householdPrefix+"/onboard/mint":
		h.handleOnboardMint(w, r)
	case p == householdPrefix+"/onboard/redeem":
		h.handleOnboardRedeem(w, r)
	case p == householdPrefix+"/guardian/conversations":
		h.handleGuardianConversations(w, r)
	case p == householdPrefix+"/guardian/keys":
		h.handleGuardianKeys(w, r)
	case p == householdPrefix+"/guardian/admit":
		h.handleGuardianAdmit(w, r)
	case p == householdPrefix+"/guardian/verify-slot":
		h.handleGuardianVerifySlot(w, r)
	case p == householdPrefix+"/convsync/conversations":
		h.handleConvsyncConversations(w, r)
	case p == householdPrefix+"/convsync/entitled":
		h.handleConvsyncEntitled(w, r)
	case p == householdPrefix+"/convsync/append":
		h.handleConvsyncAppend(w, r)
	case strings.HasPrefix(p, householdPrefix+"/convsync"+convsync.Prefix):
		h.handleConvsyncPull(w, r)
	case p == householdPrefix+"/nodelink/pins":
		h.handleNodelinkPins(w, r)
	case p == householdPrefix+"/nodelink/peers":
		h.handleNodelinkPeers(w, r)
	case p == householdPrefix+"/nodelink/verify-pin":
		h.handleNodelinkVerifyPin(w, r)
	case p == householdPrefix+"/fresh/challenge":
		h.handleFreshChallenge(w, r)
	case p == householdPrefix+"/fresh/verify":
		h.handleFreshVerify(w, r)
	default:
		writeBenchErr(w, refuse(http.StatusNotFound, "not_found"))
	}
}

func (h *householdWiring) saveOnboardCodes() {
	if h.dir == "" || h.onboardSvc == nil {
		return
	}
	codes, devs := h.onboardSvc.Snapshot()
	h.saveJSON("onboard_codes.json", householdOnboardCodesFile{Codes: codes, Devices: devs})
}
