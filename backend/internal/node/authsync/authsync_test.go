package authsync

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
)

// memStore is an in-memory Store and Source for the tests.
type memStore struct {
	entries map[string]entry.Entry
	order   []string
	cps     []authlog.Checkpoint
	seq     int64
}

func newMemStore() *memStore {
	return &memStore{entries: map[string]entry.Entry{}, cps: []authlog.Checkpoint{}}
}

func (m *memStore) Get(hash string) (entry.Entry, error) {
	e, ok := m.entries[hash]
	if !ok {
		return entry.Entry{}, authlog.ErrNotFound
	}
	return e, nil
}

func (m *memStore) Append(e entry.Entry) (int64, error) {
	h, err := entry.Hash(e)
	if err != nil {
		return 0, err
	}
	if _, ok := m.entries[h]; ok {
		return m.seq, nil
	}
	m.seq++
	m.entries[h] = e
	m.order = append(m.order, h)
	return m.seq, nil
}

func (m *memStore) Heads() ([]string, error) {
	cited := map[string]bool{}
	for _, e := range m.entries {
		for _, p := range e.Parents {
			cited[p] = true
		}
		if e.Admission != nil {
			for _, p := range e.Admission.Parents {
				cited[p] = true
			}
		}
	}
	out := []string{}
	for _, h := range m.order {
		if !cited[h] {
			out = append(out, h)
		}
	}
	return out, nil
}

func (m *memStore) Checkpoints() ([]authlog.Checkpoint, error) {
	return append([]authlog.Checkpoint(nil), m.cps...), nil
}

func (m *memStore) All() ([]entry.Entry, error) {
	out := []entry.Entry{}
	for _, h := range m.order {
		out = append(out, m.entries[h])
	}
	return out, nil
}

func (m *memStore) SignerSeq(kind, id string) (uint64, error) {
	var max uint64
	for _, e := range m.entries {
		if e.Signer.Kind == kind && e.Signer.ID == id && e.SignerSeq > max {
			max = e.SignerSeq
		}
	}
	return max, nil
}

type testKey struct {
	id   string
	priv ed25519.PrivateKey
}

func newTestKeys(t *testing.T, ids ...string) map[string]testKey {
	t.Helper()
	out := map[string]testKey{}
	for _, id := range ids {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("key: %v", err)
		}
		fold.RegisterNodeKey(id, pub)
		out[id] = testKey{id: id, priv: priv}
	}
	return out
}

func makeEntry(t *testing.T, k testKey, kind string, seq uint64, prev string, parents []string) entry.Entry {
	t.Helper()
	e := entry.Entry{
		V:              1,
		Kind:           kind,
		Household:      "household-1",
		Signer:         entry.Signer{Kind: entry.SignerNode, ID: k.id},
		SignerSeq:      seq,
		PrevSignerHash: prev,
		Parents:        parents,
		Body:           json.RawMessage(`{}`),
	}
	if err := entry.SignEd25519(&e, entry.Signer{Kind: entry.SignerNode, ID: k.id}, k.priv); err != nil {
		t.Fatalf("sign: %v", err)
	}
	return e
}

func hashOf(t *testing.T, e entry.Entry) string {
	t.Helper()
	h, err := entry.Hash(e)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	return h
}

// router dispatches an in-process request to the server of one node.
type router struct{ nodes map[string]http.Handler }

func (rt *router) RoundTrip(req *http.Request) (*http.Response, error) {
	h, ok := rt.nodes[req.URL.Hostname()]
	if !ok {
		return nil, errors.New("authsync test: no server for the peer")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func serveNode(t *testing.T, rt *router, id string, src Source) *Client {
	t.Helper()
	srv, err := NewServer(ServerConfig{Source: src, Node: id, Household: "household-1", Quorum: []string{"node-a", "node-b", "node-c"}})
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	rt.nodes[id+".example"] = srv
	c, err := NewClient(Config{BaseURL: "https://" + id + ".example", RT: rt})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	return c
}

func TestG3AuthSync_PullConvergesThreeNodes(t *testing.T) {
	keys := newTestKeys(t, "node-a", "node-b", "node-c")
	a, b, c := newMemStore(), newMemStore(), newMemStore()
	gen := makeEntry(t, keys["node-a"], "principal.create", 1, "", nil)
	gh := hashOf(t, gen)
	child := makeEntry(t, keys["node-a"], "credential.add", 2, gh, []string{gh})
	ch := hashOf(t, child)
	if _, err := a.Append(gen); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := a.Append(child); err != nil {
		t.Fatalf("append: %v", err)
	}
	rt := &router{nodes: map[string]http.Handler{}}
	ca := serveNode(t, rt, "node-a", a)
	cb := serveNode(t, rt, "node-b", b)
	_ = serveNode(t, rt, "node-c", c)
	pb, err := NewPuller(PullerConfig{Store: b})
	if err != nil {
		t.Fatalf("puller: %v", err)
	}
	if err := pb.Pull(context.Background(), ca); err != nil {
		t.Fatalf("pull: %v", err)
	}
	// node-c pulls from node-b, which now holds the log: sync is transitive.
	pc, err := NewPuller(PullerConfig{Store: c})
	if err != nil {
		t.Fatalf("puller: %v", err)
	}
	if err := pc.Pull(context.Background(), cb); err != nil {
		t.Fatalf("pull: %v", err)
	}
	if len(b.order) != 2 || len(c.order) != 2 {
		t.Fatalf("expected both peers to hold two entries, got %d and %d", len(b.order), len(c.order))
	}
	if b.order[0] != gh || c.order[0] != gh {
		t.Fatalf("the parent was not stored before the child")
	}
	hb, _ := b.Heads()
	hc, _ := c.Heads()
	if len(hb) != 1 || hb[0] != ch || len(hc) != 1 || hc[0] != ch {
		t.Fatalf("heads did not converge on %s: %v %v", ch, hb, hc)
	}
}

func TestG3AuthSync_ParentsBeforeChildren(t *testing.T) {
	keys := newTestKeys(t, "node-a", "node-b")
	peer := newMemStore()
	parent := makeEntry(t, keys["node-a"], "principal.create", 1, "", nil)
	ph := hashOf(t, parent)
	child := makeEntry(t, keys["node-a"], "credential.add", 2, ph, []string{ph})
	peer.entries[ph] = parent
	peer.order = append(peer.order, ph)
	peer.entries[hashOf(t, child)] = child
	peer.order = append(peer.order, hashOf(t, child))
	local := newMemStore()
	rt := &router{nodes: map[string]http.Handler{}}
	client := serveNode(t, rt, "node-a", peer)
	p, err := NewPuller(PullerConfig{Store: local})
	if err != nil {
		t.Fatalf("puller: %v", err)
	}
	if err := p.Pull(context.Background(), client); err != nil {
		t.Fatalf("pull: %v", err)
	}
	if len(local.order) != 2 || local.order[0] != ph {
		t.Fatalf("the child was stored before its parent: %v", local.order)
	}
}

func TestG3AuthSync_BadSignatureNotStored(t *testing.T) {
	keys := newTestKeys(t, "node-a", "node-b")
	peer := newMemStore()
	good := makeEntry(t, keys["node-a"], "principal.create", 1, "", nil)
	bad := makeEntry(t, keys["node-a"], "principal.create", 1, "", nil)
	bad.Body = json.RawMessage(`{"tampered":true}`)
	goodHash := hashOf(t, good)
	badHash := hashOf(t, bad)
	peer.entries[goodHash] = good
	peer.order = append(peer.order, goodHash)
	peer.entries[badHash] = bad
	peer.order = append(peer.order, badHash)
	local := newMemStore()
	rt := &router{nodes: map[string]http.Handler{}}
	client := serveNode(t, rt, "node-a", peer)
	p, err := NewPuller(PullerConfig{Store: local})
	if err != nil {
		t.Fatalf("puller: %v", err)
	}
	if err := p.Pull(context.Background(), client); err != nil {
		t.Fatalf("pull: %v", err)
	}
	if _, err := local.Get(badHash); !errors.Is(err, authlog.ErrNotFound) {
		t.Fatalf("a tampered entry was stored")
	}
	if _, err := local.Get(goodHash); err != nil {
		t.Fatalf("the valid entry was not stored: %v", err)
	}
	if _, ok := p.Dropped()[badHash]; !ok {
		t.Fatalf("the drop was not recorded for this pull")
	}
}

func TestG3AuthSync_ValidEntryNeverPermanentlyRejected(t *testing.T) {
	keys := newTestKeys(t, "node-a", "node-b")
	peer := newMemStore()
	good := makeEntry(t, keys["node-a"], "principal.create", 1, "", nil)
	bad := makeEntry(t, keys["node-a"], "principal.create", 1, "", nil)
	bad.Body = json.RawMessage(`{"tampered":true}`)
	badHash := hashOf(t, bad)
	peer.entries[badHash] = bad
	peer.order = append(peer.order, badHash)
	local := newMemStore()
	rt := &router{nodes: map[string]http.Handler{}}
	client := serveNode(t, rt, "node-a", peer)
	p, err := NewPuller(PullerConfig{Store: local})
	if err != nil {
		t.Fatalf("puller: %v", err)
	}
	if err := p.Pull(context.Background(), client); err != nil {
		t.Fatalf("pull: %v", err)
	}
	if len(local.order) != 0 {
		t.Fatalf("nothing may be stored after a dropped entry")
	}
	// The peer now serves the correctly signed copy under the same hash slot.
	peer.entries = map[string]entry.Entry{hashOf(t, good): good}
	peer.order = []string{hashOf(t, good)}
	p2, err := NewPuller(PullerConfig{Store: local})
	if err != nil {
		t.Fatalf("puller: %v", err)
	}
	if err := p2.Pull(context.Background(), client); err != nil {
		t.Fatalf("a later correct copy must be accepted: %v", err)
	}
	if _, err := local.Get(hashOf(t, good)); err != nil {
		t.Fatalf("the valid entry was refused permanently: %v", err)
	}
}

func TestG3AuthSync_CitedCheckpointFetchedFirst(t *testing.T) {
	keys := newTestKeys(t, "node-a", "node-b")
	peer := newMemStore()
	cb := checkpoint(t, keys["node-b"], "node-b", 1, "", nil)
	ca := checkpoint(t, keys["node-a"], "node-a", 1, "", map[string]string{"node-b": hashOfCheckpoint(t, cb)})
	peer.cps = []authlog.Checkpoint{cb, ca}
	local := newMemStore()
	var order []string
	rt := &router{nodes: map[string]http.Handler{}}
	client := serveNode(t, rt, "node-a", peer)
	p, err := NewPuller(PullerConfig{Store: local, CheckpointSink: func(c authlog.Checkpoint) { order = append(order, c.Node) }})
	if err != nil {
		t.Fatalf("puller: %v", err)
	}
	if err := p.Pull(context.Background(), client); err != nil {
		t.Fatalf("pull: %v", err)
	}
	if len(order) != 2 || order[0] != "node-b" || order[1] != "node-a" {
		t.Fatalf("a cited checkpoint was not fetched first: %v", order)
	}
}

func checkpoint(t *testing.T, k testKey, node string, seq uint64, prev string, cites map[string]string) authlog.Checkpoint {
	t.Helper()
	c := authlog.Checkpoint{Household: "household-1", Node: node, Seq: seq, PrevHash: prev, Heads: []string{}, NodeTimeMs: int64(1000 * seq), Nonce: "nonce-" + node, Citations: map[string]string{}}
	for key, v := range cites {
		c.Citations[key] = v
	}
	hb, err := c.Hash()
	if err != nil {
		t.Fatalf("checkpoint hash: %v", err)
	}
	raw, err := hex.DecodeString(hb)
	if err != nil {
		t.Fatalf("checkpoint hash: %v", err)
	}
	c.Sig = ed25519.Sign(k.priv, raw)
	return c
}

func hashOfCheckpoint(t *testing.T, c authlog.Checkpoint) string {
	t.Helper()
	h, err := c.Hash()
	if err != nil {
		t.Fatalf("checkpoint hash: %v", err)
	}
	return h
}

func TestG3AuthSync_FetchBudgetEndsPullWithoutRejecting(t *testing.T) {
	keys := newTestKeys(t, "node-a", "node-b")
	peer := newMemStore()
	var hashes []string
	for i := uint64(1); i <= 5; i++ {
		e := makeEntry(t, keys["node-a"], "principal.create", i, "", nil)
		h := hashOf(t, e)
		peer.entries[h] = e
		peer.order = append(peer.order, h)
		hashes = append(hashes, h)
	}
	local := newMemStore()
	rt := &router{nodes: map[string]http.Handler{}}
	client := serveNode(t, rt, "node-a", peer)
	p, err := NewPuller(PullerConfig{Store: local, Budget: 2})
	if err != nil {
		t.Fatalf("puller: %v", err)
	}
	err = p.Pull(context.Background(), client)
	if !errors.Is(err, ErrBudget) {
		t.Fatalf("expected ErrBudget, got %v", err)
	}
	if len(local.order) > 2 {
		t.Fatalf("the budget was exceeded: %d entries stored", len(local.order))
	}
	if len(p.Dropped()) != 0 {
		t.Fatalf("a budget stop must never reject an entry")
	}
	stored := 0
	for _, h := range hashes {
		if _, err := local.Get(h); err == nil {
			stored++
		}
	}
	if stored != len(local.order) {
		t.Fatalf("the store holds entries this pull never fetched")
	}
}

func TestG3AuthSync_StrictDecoding(t *testing.T) {
	src := newMemStore()
	srv, err := NewServer(ServerConfig{Source: src, Node: "node-a", Household: "household-1", MaxBody: 64})
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	unknown := httptest.NewRequest(http.MethodPost, PathHeads, strings.NewReader(`{"extra":true}`))
	unknown.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, unknown)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("an unknown field must be refused, got status %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), ErrBadJSON.Error()) {
		t.Fatalf("the refusal did not name the rule: %s", rec.Body.String())
	}
	big := httptest.NewRequest(http.MethodPost, PathHeads, strings.NewReader(`{"pad":"`+strings.Repeat("x", 200)+`"}`))
	big.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, big)
	if rec2.Code != http.StatusRequestEntityTooLarge && rec2.Code != http.StatusBadRequest {
		t.Fatalf("an oversized body must be refused, got status %d", rec2.Code)
	}
	rec3 := httptest.NewRecorder()
	srv.ServeHTTP(rec3, httptest.NewRequest(http.MethodDelete, PathHeads, nil))
	if rec3.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec3.Code)
	}
	rec4 := httptest.NewRecorder()
	srv.ServeHTTP(rec4, httptest.NewRequest(http.MethodGet, "/sync/v1/nope", nil))
	if rec4.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec4.Code)
	}
	c, err := NewClient(Config{BaseURL: "https://node-a.example", RT: &router{nodes: map[string]http.Handler{"node-a.example": srv}}})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	if _, err := c.Heads(context.Background()); err != nil {
		t.Fatalf("heads: %v", err)
	}
}

func TestG3AuthSync_CopyPolicyHookCalled(t *testing.T) {
	keys := newTestKeys(t, "node-a", "node-b")
	peer := newMemStore()
	e := makeEntry(t, keys["node-a"], "principal.create", 1, "", nil)
	h := hashOf(t, e)
	peer.entries[h] = e
	peer.order = []string{h}
	local := newMemStore()
	rt := &router{nodes: map[string]http.Handler{}}
	client := serveNode(t, rt, "node-a", peer)
	var seen []string
	SetCopyPolicy(CopyPolicyFunc(func(in entry.Entry) error {
		hh, _ := entry.Hash(in)
		seen = append(seen, hh)
		return nil
	}))
	defer SetCopyPolicy(nil)
	if CopyPolicyInstalled() == nil {
		t.Fatal("the installed policy was not readable")
	}
	p, err := NewPuller(PullerConfig{Store: local})
	if err != nil {
		t.Fatalf("puller: %v", err)
	}
	if err := p.Pull(context.Background(), client); err != nil {
		t.Fatalf("pull: %v", err)
	}
	if len(seen) == 0 {
		t.Fatal("the copy policy was not called for the received entry")
	}
	if _, err := local.Get(h); err != nil {
		t.Fatalf("the default policy must keep everything: %v", err)
	}
	SetCopyPolicy(CopyPolicyFunc(func(entry.Entry) error { return errors.New("authsync test: copy refused") }))
	local2 := newMemStore()
	p2, err := NewPuller(PullerConfig{Store: local2})
	if err != nil {
		t.Fatalf("puller: %v", err)
	}
	if err := p2.Pull(context.Background(), client); err != nil {
		t.Fatalf("pull: %v", err)
	}
	if len(local2.order) != 0 {
		t.Fatal("a refusing copy policy must stop the entry from being stored")
	}
	if len(p2.Dropped()) == 0 {
		t.Fatal("the refusal was not recorded for this pull")
	}
}
