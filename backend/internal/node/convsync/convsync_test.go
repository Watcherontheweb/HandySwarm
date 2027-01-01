package convsync

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/fold"
)

// Synthetic node ids used by every test in this package.
const (
	nodeA = "node-a"
	nodeB = "node-b"
	nodeC = "node-c"
	nodeD = "node-d"
)

const testConv = "conv-1"

// ---------------------------------------------------------------- helpers

func seedKey(t *testing.T, fill byte) ed25519.PrivateKey {
	t.Helper()
	var seed [32]byte
	for i := range seed {
		seed[i] = fill
	}
	return ed25519.NewKeyFromSeed(seed[:])
}

// registerKeys registers a synthetic node key for every test node and returns
// the private halves. Nothing here is a real key.
func registerKeys(t *testing.T) map[string]ed25519.PrivateKey {
	t.Helper()
	nodes := []string{nodeA, nodeB, nodeC, nodeD}
	keys := map[string]ed25519.PrivateKey{}
	for i, n := range nodes {
		priv := seedKey(t, byte(i+1))
		fold.RegisterNodeKey(n, priv.Public().(ed25519.PublicKey))
		keys[n] = priv
	}
	return keys
}

// chain builds n signed records for one conversation, each linked to the hash
// of the one before it. Body is a sealed blob placeholder, never a plaintext
// message body.
func chain(t *testing.T, node string, priv ed25519.PrivateKey, n int) []Record {
	t.Helper()
	out := []Record{}
	prev := ""
	for i := 1; i <= n; i++ {
		rec := Record{Seq: int64(i), Prev: prev, Node: node, Body: []byte{byte(i), 0xA5, 0x5C}}
		if err := SignRecord(&rec, priv); err != nil {
			t.Fatalf("sign record: %v", err)
		}
		h, err := rec.Hash()
		if err != nil {
			t.Fatalf("hash record: %v", err)
		}
		prev = h
		out = append(out, rec)
	}
	return out
}

func addNode(st *fold.State, id string) {
	st.Nodes[id] = &fold.Node{Key: id, Tier: fold.TierTrusted}
}

func addPrincipal(st *fold.State, id, accountType, rank string) {
	st.Principals[id] = &fold.Principal{ID: id, AccountType: accountType, Rank: rank}
	st.Ranks[id] = rank
}

func addDevice(st *fold.State, id, principal, node, tier string) {
	st.Devices[id] = &fold.Device{ID: id, Principal: principal, Node: node, Tier: tier, Status: "active"}
}

// buildState is the household every test in this package starts from:
// adult-1 on node-a, adult-2 on node-b, minor-1 on node-b, guardian adult-3 on
// node-c, owner adult-9 on node-d and agent-1 hosted on node-a.
func buildState(t *testing.T) *fold.State {
	t.Helper()
	st := fold.NewState()
	st.Household = "hh-example"
	st.Owner = "adult-1"
	addNode(st, nodeA)
	addNode(st, nodeB)
	addNode(st, nodeC)
	addNode(st, nodeD)
	addPrincipal(st, "adult-1", fold.AccountHuman, fold.RankAdult)
	addPrincipal(st, "adult-2", fold.AccountHuman, fold.RankAdult)
	addPrincipal(st, "adult-3", fold.AccountHuman, fold.RankAdult)
	addPrincipal(st, "adult-9", fold.AccountHuman, fold.RankOwner)
	addPrincipal(st, "minor-1", fold.AccountHuman, fold.RankMinor)
	addPrincipal(st, "agent-1", fold.AccountAgent, fold.RankAgent)
	addDevice(st, "dev-a1", "adult-1", nodeA, fold.TierTrusted)
	addDevice(st, "dev-b2", "adult-2", nodeB, fold.TierTrusted)
	addDevice(st, "dev-c3", "adult-3", nodeC, fold.TierTrusted)
	addDevice(st, "dev-m1", "minor-1", nodeB, fold.TierTrusted)
	addDevice(st, "dev-d9", "adult-9", nodeD, fold.TierTrusted)
	st.AgentHosts["agent-1"] = &fold.AgentHostRecord{Agent: "agent-1", Host: nodeA}
	st.GuardianLinks["minor-1"] = []string{"adult-3"}
	return st
}

// enableHousehold puts the state into household mode. It fails the test rather
// than quietly testing the wrong mode.
func enableHousehold(t *testing.T, st *fold.State) {
	t.Helper()
	if fold.Household(st) {
		return
	}
	st.Mode = fold.ModeMulti + "/" + fold.TemplateHousehold
	if !fold.Household(st) {
		t.Fatalf("the state cannot be put into household mode from this package")
	}
}

func testDirectory() *MemoryDirectory {
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: testConv, Participants: []string{"adult-1", "adult-2"}})
	dir.Set(Conversation{ID: "conv-2", Participants: []string{"minor-1", "adult-1"}})
	dir.Set(Conversation{ID: "conv-3", Participants: []string{"agent-1", "adult-1"}})
	return dir
}

// fakePeer is an in-process Peer. It never touches the network.
type fakePeer struct {
	heads   map[string]HeadsResponse
	entries map[string][]Record
	errs    map[string]error
	asks    []string
}

func newFakePeer(t *testing.T, recs map[string][]Record) *fakePeer {
	t.Helper()
	p := &fakePeer{
		heads:   map[string]HeadsResponse{},
		entries: map[string][]Record{},
		errs:    map[string]error{},
	}
	for conv, list := range recs {
		p.entries[conv] = list
		if len(list) == 0 {
			continue
		}
		h, err := list[len(list)-1].Hash()
		if err != nil {
			t.Fatalf("hash record: %v", err)
		}
		p.heads[conv] = HeadsResponse{Head: h, Count: int64(len(list))}
	}
	return p
}

func (f *fakePeer) Heads(_ context.Context, conversation string) (HeadsResponse, error) {
	f.asks = append(f.asks, conversation)
	if err := f.errs[conversation]; err != nil {
		return HeadsResponse{}, err
	}
	return f.heads[conversation], nil
}

func (f *fakePeer) Since(_ context.Context, conversation string, after int64) ([]Record, error) {
	if err := f.errs[conversation]; err != nil {
		return nil, err
	}
	out := []Record{}
	for _, r := range f.entries[conversation] {
		if r.Seq > after {
			out = append(out, r)
		}
	}
	return out, nil
}

func newPuller(t *testing.T, st *fold.State, dir Directory, store Store, node string, peers []string, peer Peer) *Puller {
	t.Helper()
	p, err := NewPuller(PullerConfig{
		Node:      node,
		State:     func() *fold.State { return st },
		Directory: dir,
		Store:     store,
		Peers:     peers,
		Peer:      func(string) (Peer, error) { return peer, nil },
		Verify:    ChainVerifier{Keys: FoldKeys{}},
	})
	if err != nil {
		t.Fatalf("new puller: %v", err)
	}
	return p
}

func newServer(t *testing.T, st *fold.State, dir Directory, store Store, node string, rate RateLimiter) *Server {
	t.Helper()
	s, err := NewServer(ServerConfig{
		Node:      node,
		State:     func() *fold.State { return st },
		Directory: dir,
		Store:     store,
		Verify:    ChainVerifier{Keys: FoldKeys{}},
		Rate:      rate,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	return s
}

func doRequest(t *testing.T, h http.Handler, node, path string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	if node != "" {
		r.Header.Set(HeaderNode, node)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func wantNodes(t *testing.T, got, want []string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("entitled set = %v, want %v", got, want)
	}
}

// ---------------------------------------------------------------- tests

func TestG3ConvSync_ParticipantsNodesReceive(t *testing.T) {
	keys := registerKeys(t)
	st := buildState(t)
	dir := testDirectory()

	wantNodes(t, Entitled(st, dir, testConv), []string{nodeA, nodeB})
	if EntitledTo(st, dir, testConv, nodeC) {
		t.Fatalf("node-c must not be entitled to a conversation it is not part of")
	}

	store := NewMemoryStore()
	peer := newFakePeer(t, map[string][]Record{testConv: chain(t, nodeB, keys[nodeB], 2)})
	p := newPuller(t, st, dir, store, nodeA, []string{nodeB}, peer)
	if err := p.Pull(context.Background()); err != nil {
		t.Fatalf("pull: %v", err)
	}
	if got := store.Count(testConv); got != 2 {
		t.Fatalf("stored %d records, want 2", got)
	}
	if len(p.Fetched()) != 1 || p.Fetched()[0] != testConv {
		t.Fatalf("fetched = %v, want [%s]", p.Fetched(), testConv)
	}
}

func TestG3ConvSync_AgentHostNodeReceives(t *testing.T) {
	registerKeys(t)
	st := buildState(t)
	dir := testDirectory()
	wantNodes(t, Entitled(st, dir, "conv-3"), []string{nodeA})
	if EntitledTo(st, dir, "conv-3", nodeD) {
		t.Fatalf("the agent host node must not pull in another node")
	}
}

func TestG3ConvSync_NonEntitledRefused(t *testing.T) {
	registerKeys(t)
	st := buildState(t)
	dir := testDirectory()
	store := NewMemoryStore()
	srv := newServer(t, st, dir, store, nodeA, nil)

	w := doRequest(t, srv.Handler(), nodeC, Prefix+testConv+"/heads")
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusForbidden)
	}
	if w.Body.String() != Refusal {
		t.Fatalf("body is not the one refusal answer")
	}

	w = doRequest(t, srv.Handler(), nodeC, Prefix+testConv+"/entries?after=0")
	if w.Code != http.StatusForbidden || w.Body.String() != Refusal {
		t.Fatalf("entries request from a non-entitled node was not refused the same way")
	}
}

func TestG3ConvSync_ServerRefusesUnknownCaller(t *testing.T) {
	registerKeys(t)
	st := buildState(t)
	dir := testDirectory()
	srv := newServer(t, st, dir, NewMemoryStore(), nodeA, nil)

	w := doRequest(t, srv.Handler(), "", Prefix+testConv+"/heads")
	if w.Code != http.StatusForbidden || w.Body.String() != Refusal {
		t.Fatalf("a request with no identified node must be refused")
	}
}

func TestG3ConvSync_ServerRefusesBadPath(t *testing.T) {
	registerKeys(t)
	st := buildState(t)
	dir := testDirectory()
	srv := newServer(t, st, dir, NewMemoryStore(), nodeA, nil)

	for _, path := range []string{"/sync/v1/conv/", "/sync/v1/conv//heads", "/elsewhere/" + testConv} {
		w := doRequest(t, srv.Handler(), nodeA, path)
		if w.Code != http.StatusForbidden || w.Body.String() != Refusal {
			t.Fatalf("path %q was not refused with the one refusal answer", path)
		}
	}
}

func TestG3ConvSync_ServerRefusesWrongMethod(t *testing.T) {
	registerKeys(t)
	st := buildState(t)
	dir := testDirectory()
	srv := newServer(t, st, dir, NewMemoryStore(), nodeA, nil)

	r := httptest.NewRequest(http.MethodPost, Prefix+testConv+"/heads", nil)
	r.Header.Set(HeaderNode, nodeA)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || w.Body.String() != Refusal {
		t.Fatalf("a write to the read-only sync API must be refused")
	}
}

func TestG3ConvSync_ServerRefusesSpentBudget(t *testing.T) {
	registerKeys(t)
	st := buildState(t)
	dir := testDirectory()
	store := NewMemoryStore()
	if err := store.Append(testConv, chain(t, nodeA, seedKey(t, 1), 1)); err != nil {
		t.Fatalf("seed store: %v", err)
	}
	srv := newServer(t, st, dir, store, nodeA, NewBudget(1, true))

	first := doRequest(t, srv.Handler(), nodeA, Prefix+testConv+"/heads")
	if first.Code != http.StatusOK {
		t.Fatalf("first request status = %d, want %d", first.Code, http.StatusOK)
	}
	second := doRequest(t, srv.Handler(), nodeA, Prefix+testConv+"/heads")
	if second.Code != http.StatusForbidden || second.Body.String() != Refusal {
		t.Fatalf("a spent budget must refuse with the one refusal answer")
	}
}

func TestG3ConvSync_NoExistenceOracle(t *testing.T) {
	registerKeys(t)
	st := buildState(t)
	dir := testDirectory()
	store := NewMemoryStore()
	srv := newServer(t, st, dir, store, nodeA, nil)

	unknown := doRequest(t, srv.Handler(), nodeA, Prefix+"conv-unknown/heads")
	refused := doRequest(t, srv.Handler(), nodeC, Prefix+testConv+"/heads")
	both := doRequest(t, srv.Handler(), nodeC, Prefix+"conv-unknown/heads")

	for _, w := range []*httptest.ResponseRecorder{refused, both} {
		if w.Code != unknown.Code || w.Body.String() != unknown.Body.String() {
			t.Fatalf("an unknown conversation and a refused conversation answer differently")
		}
	}
	if unknown.Code != http.StatusForbidden || unknown.Body.String() != Refusal {
		t.Fatalf("an unknown conversation must be refused with the one refusal answer")
	}
}

func TestG3ConvSync_GuardiansTrustedNodesReceiveMinorConversation(t *testing.T) {
	registerKeys(t)
	st := buildState(t)
	enableHousehold(t, st)
	dir := testDirectory()

	wantNodes(t, Entitled(st, dir, "conv-2"), []string{nodeA, nodeB, nodeC})

	store := NewMemoryStore()
	peer := newFakePeer(t, map[string][]Record{"conv-2": chain(t, nodeB, seedKey(t, 2), 1)})
	p := newPuller(t, st, dir, store, nodeC, []string{nodeB}, peer)
	if err := p.Pull(context.Background()); err != nil {
		t.Fatalf("pull: %v", err)
	}
	if got := store.Count("conv-2"); got != 1 {
		t.Fatalf("guardian node stored %d records, want 1", got)
	}
}

func TestG3ConvSync_GuardianNodesNotEntitledOutsideHousehold(t *testing.T) {
	registerKeys(t)
	st := buildState(t)
	dir := testDirectory()
	if fold.Household(st) {
		t.Fatalf("this test needs a state that is not in household mode")
	}
	wantNodes(t, Entitled(st, dir, "conv-2"), []string{nodeA, nodeB})
	if EntitledTo(st, dir, "conv-2", nodeC) {
		t.Fatalf("a guardian's trusted node is not entitled outside household mode")
	}
}

func TestG3ConvSync_NoEntitlementByRankAlone(t *testing.T) {
	registerKeys(t)
	st := buildState(t)
	enableHousehold(t, st)
	dir := testDirectory()
	if EntitledTo(st, dir, testConv, nodeD) {
		t.Fatalf("the owner's node must not be entitled by rank alone")
	}
	if EntitledTo(st, dir, "conv-2", nodeD) {
		t.Fatalf("the owner's node must not be entitled to a minor's conversation by rank alone")
	}
}

func TestG3ConvSync_RetiredNodeNotEntitled(t *testing.T) {
	registerKeys(t)
	st := buildState(t)
	st.Nodes[nodeB].Status = fold.NodeRetired
	dir := testDirectory()
	wantNodes(t, Entitled(st, dir, testConv), []string{nodeA})
}

func TestG3ConvSync_ParentsFirstVerifyBeforeStore(t *testing.T) {
	keys := registerKeys(t)
	st := buildState(t)
	dir := testDirectory()
	recs := chain(t, nodeB, keys[nodeB], 3)

	shuffled := []Record{recs[2], recs[0], recs[1]}
	store := NewMemoryStore()
	peer := newFakePeer(t, map[string][]Record{testConv: shuffled})
	p := newPuller(t, st, dir, store, nodeA, []string{nodeB}, peer)
	if err := p.Pull(context.Background()); err != nil {
		t.Fatalf("pull of a shuffled arrival: %v", err)
	}
	got, err := store.Since(testConv, 0)
	if err != nil {
		t.Fatalf("read store: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("stored %d records, want 3", len(got))
	}
	for i, r := range got {
		if r.Seq != int64(i+1) {
			t.Fatalf("record %d has sequence %d: records were not stored parents first", i, r.Seq)
		}
	}
}

func TestG3ConvSync_BrokenParentStoresNothing(t *testing.T) {
	keys := registerKeys(t)
	st := buildState(t)
	dir := testDirectory()
	recs := chain(t, nodeB, keys[nodeB], 2)
	broken := []Record{recs[0], recs[1]}
	broken[1].Prev = strings.Repeat("00", 32)

	store := NewMemoryStore()
	peer := newFakePeer(t, map[string][]Record{testConv: broken})
	p := newPuller(t, st, dir, store, nodeA, []string{nodeB}, peer)
	err := p.Pull(context.Background())
	if !errors.Is(err, ErrParentMissing) {
		t.Fatalf("pull error = %v, want a missing parent", err)
	}
	if got := store.Count(testConv); got != 0 {
		t.Fatalf("stored %d records after a broken parent, want 0", got)
	}
}

func TestG3ConvSync_BadSignatureStoresNothing(t *testing.T) {
	keys := registerKeys(t)
	st := buildState(t)
	dir := testDirectory()
	recs := chain(t, nodeB, keys[nodeB], 2)
	tampered := []Record{recs[0], recs[1]}
	tampered[1].Body = []byte{0x0F, 0x0F, 0x0F}

	store := NewMemoryStore()
	peer := newFakePeer(t, map[string][]Record{testConv: tampered})
	p := newPuller(t, st, dir, store, nodeA, []string{nodeB}, peer)
	err := p.Pull(context.Background())
	if !errors.Is(err, ErrBadRecord) {
		t.Fatalf("pull error = %v, want a bad record", err)
	}
	if got := store.Count(testConv); got != 0 {
		t.Fatalf("stored %d records after a bad signature, want 0", got)
	}
	if !errors.Is(p.Dropped()[nodeB], ErrBadRecord) {
		t.Fatalf("the peer was not recorded as dropped for a bad record")
	}
}

func TestG3ConvSync_UnknownWriterNodeStoresNothing(t *testing.T) {
	keys := registerKeys(t)
	st := buildState(t)
	dir := testDirectory()
	recs := chain(t, nodeB, keys[nodeB], 1)
	forged := []Record{recs[0]}
	forged[0].Node = "node-unknown"
	if err := SignRecord(&forged[0], keys[nodeB]); err != nil {
		t.Fatalf("sign record: %v", err)
	}

	store := NewMemoryStore()
	peer := newFakePeer(t, map[string][]Record{testConv: forged})
	p := newPuller(t, st, dir, store, nodeA, []string{nodeB}, peer)
	err := p.Pull(context.Background())
	if !errors.Is(err, ErrBadRecord) {
		t.Fatalf("pull error = %v, want a bad record", err)
	}
	if got := store.Count(testConv); got != 0 {
		t.Fatalf("stored %d records from an unknown writer, want 0", got)
	}
}

func TestG3ConvSync_PullerRefusesNonEntitledPeer(t *testing.T) {
	keys := registerKeys(t)
	st := buildState(t)
	dir := testDirectory()
	store := NewMemoryStore()
	peer := newFakePeer(t, map[string][]Record{testConv: chain(t, nodeC, keys[nodeC], 1)})
	p := newPuller(t, st, dir, store, nodeA, []string{nodeC}, peer)
	if err := p.Pull(context.Background()); err != nil {
		t.Fatalf("pull: %v", err)
	}
	if !errors.Is(p.Dropped()[nodeC], ErrNotEntitled) {
		t.Fatalf("the non-entitled peer was not dropped for entitlement")
	}
	if got := store.Count(testConv); got != 0 {
		t.Fatalf("stored %d records from a non-entitled peer, want 0", got)
	}
	if len(peer.asks) != 0 {
		t.Fatalf("asked a non-entitled peer %d times, want 0", len(peer.asks))
	}
}

func TestG3ConvSync_PullerStopsAtSpentBudget(t *testing.T) {
	keys := registerKeys(t)
	st := buildState(t)
	dir := testDirectory()
	store := NewMemoryStore()
	peer := newFakePeer(t, map[string][]Record{testConv: chain(t, nodeB, keys[nodeB], 1)})
	p, err := NewPuller(PullerConfig{
		Node:      nodeA,
		State:     func() *fold.State { return st },
		Directory: dir,
		Store:     store,
		Peers:     []string{nodeB},
		Peer:      func(string) (Peer, error) { return peer, nil },
		Verify:    ChainVerifier{Keys: FoldKeys{}},
		Rate:      NewBudget(0, true),
	})
	if err != nil {
		t.Fatalf("new puller: %v", err)
	}
	if err := p.Pull(context.Background()); !errors.Is(err, ErrBudget) {
		t.Fatalf("pull error = %v, want a spent budget", err)
	}
	if got := store.Count(testConv); got != 0 {
		t.Fatalf("stored %d records with no budget, want 0", got)
	}
}

func TestG3ConvSync_ThreeNodeNoContentOnNonEntitled(t *testing.T) {
	keys := registerKeys(t)
	st := buildState(t)
	dir := testDirectory()
	all := []string{nodeA, nodeB, nodeC}
	stores := map[string]*MemoryStore{}
	peers := map[string]*fakePeer{}

	for _, n := range all {
		stores[n] = NewMemoryStore()
		recs := map[string][]Record{}
		for _, other := range all {
			if other == n {
				continue
			}
			recs[testConv] = chain(t, other, keys[other], 1)
		}
		peers[n] = newFakePeer(t, recs)
	}

	for _, n := range all {
		p := newPuller(t, st, dir, stores[n], n, all, peers[n])
		if err := p.Pull(context.Background()); err != nil {
			t.Fatalf("pull on %s: %v", n, err)
		}
	}

	if got := stores[nodeC].Count(testConv); got != 0 {
		t.Fatalf("node-c holds %d records, want 0: content reached a non-entitled node", got)
	}
	// node-c is entitled to nothing, so it skips the conversation and never
	// asks a peer for it.
	if EntitledTo(st, dir, testConv, nodeC) {
		t.Fatalf("node-c is entitled to the conversation, want not")
	}
	if got := stores[nodeA].Count(testConv); got == 0 {
		t.Fatalf("node-a holds no content: an entitled node stopped receiving")
	}
	if got := stores[nodeB].Count(testConv); got == 0 {
		t.Fatalf("node-b holds no content: an entitled node stopped receiving")
	}
}

func TestG3ConvSync_EntriesEndpointServesEntitledNodeOnly(t *testing.T) {
	keys := registerKeys(t)
	st := buildState(t)
	dir := testDirectory()
	store := NewMemoryStore()
	if err := store.Append(testConv, chain(t, nodeA, keys[nodeA], 2)); err != nil {
		t.Fatalf("seed store: %v", err)
	}
	srv := newServer(t, st, dir, store, nodeA, nil)

	w := doRequest(t, srv.Handler(), nodeB, Prefix+testConv+"/entries?after=1")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}
	var out EntriesResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode entries: %v", err)
	}
	if len(out.Records) != 1 || out.Records[0].Seq != 2 {
		t.Fatalf("entries response does not hold exactly the record after the cursor")
	}

	refused := doRequest(t, srv.Handler(), nodeC, Prefix+testConv+"/entries?after=1")
	if refused.Code != http.StatusForbidden || refused.Body.String() != Refusal {
		t.Fatalf("a non-entitled node got something other than the one refusal answer")
	}
}

// TestG3ConvSync_NoClockOrSleepInSource keeps the package free of wall-clock
// reads and sleeps: every cadence is injected, nothing here measures time.
func TestG3ConvSync_NoClockOrSleepInSource(t *testing.T) {
	raw, err := os.ReadFile("convsync.go")
	if err != nil {
		t.Fatalf("read package source: %v", err)
	}
	src := string(raw)
	for _, bad := range []string{"time.Now", "time.Sleep", "time.After", "time.Tick", "time.NewTimer", "time.NewTicker", "time.Until", "\"time\""} {
		if strings.Contains(src, bad) {
			t.Fatalf("package source contains %q: no clock or sleep belongs here", bad)
		}
	}
}
