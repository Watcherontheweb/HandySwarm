package convsync

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/fold"
)

// g727Key returns a fresh synthetic signing key. No real key material is used.
func g727Key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	return priv
}

// g727Register registers a node key in the fold registry under a synthetic id.
func g727Register(t *testing.T, node string, priv ed25519.PrivateKey) {
	t.Helper()
	fold.RegisterNodeKey(node, priv.Public().(ed25519.PublicKey))
}

// g727State returns a state with one adult participant on node-a.
func g727State(t *testing.T) *fold.State {
	t.Helper()
	st := fold.NewState()
	st.Principals = map[string]*fold.Principal{}
	st.Devices = map[string]*fold.Device{}
	st.Nodes = map[string]*fold.Node{}
	st.AgentHosts = map[string]*fold.AgentHostRecord{}
	st.GuardianLinks = map[string][]string{}
	st.Ranks = map[string]string{}
	st.Principals["owner-1"] = &fold.Principal{}
	st.Devices["dev-owner-1-a"] = &fold.Device{Principal: "owner-1", Node: "node-a"}
	st.Nodes["node-a"] = &fold.Node{}
	return st
}

// g727Chain builds n signed records linked by prev, starting at seq 1.
func g727Chain(t *testing.T, node string, priv ed25519.PrivateKey, n int) []Record {
	t.Helper()
	var prev string
	out := []Record{}
	for i := 1; i <= n; i++ {
		rec := Record{Seq: int64(i), Prev: prev, Node: node, Body: []byte{byte('a' + i)}}
		if err := SignRecord(&rec, priv); err != nil {
			t.Fatalf("SignRecord: %v", err)
		}
		h, err := rec.Hash()
		if err != nil {
			t.Fatalf("Hash: %v", err)
		}
		prev = h
		out = append(out, rec)
	}
	return out
}

func g727Do(t *testing.T, h http.Handler, method, path, node string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, nil)
	if node != "" {
		r.Header.Set(HeaderNode, node)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func g727WantRefused(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusForbidden)
	}
	if w.Body.String() != Refusal {
		t.Fatalf("body = %q, want the single refusal %q", w.Body.String(), Refusal)
	}
}

func g727Server(t *testing.T, st *fold.State, dir Directory, store Store, rate RateLimiter) *Server {
	t.Helper()
	srv, err := NewServer(ServerConfig{
		Node:      "node-a",
		State:     func() *fold.State { return st },
		Directory: dir,
		Store:     store,
		Verify:    ChainVerifier{Keys: FoldKeys{}},
		Rate:      rate,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv
}

type g727FailStore struct {
	headsErr error
	sinceErr error
}

func (s g727FailStore) Heads(string) (string, int64, error) { return "", 0, s.headsErr }
func (s g727FailStore) Since(string, int64) ([]Record, error) {
	return nil, s.sinceErr
}
func (s g727FailStore) Append(string, []Record) error { return nil }

type g727AppendFailStore struct{ *MemoryStore }

func (s g727AppendFailStore) Append(string, []Record) error { return errors.New("append failed") }

type g727FakePeer struct {
	heads      HeadsResponse
	headsErr   error
	recs       []Record
	sinceErr   error
	headsCalls int
	sinceCalls int
	lastAfter  int64
}

func (p *g727FakePeer) Heads(context.Context, string) (HeadsResponse, error) {
	p.headsCalls++
	return p.heads, p.headsErr
}

func (p *g727FakePeer) Since(_ context.Context, _ string, after int64) ([]Record, error) {
	p.sinceCalls++
	p.lastAfter = after
	return p.recs, p.sinceErr
}

type g727RoundTripper struct {
	err  error
	code int
	body string
	seen string
}

func (rt *g727RoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	rt.seen = r.Header.Get(HeaderNode)
	if rt.err != nil {
		return nil, rt.err
	}
	return &http.Response{
		StatusCode: rt.code,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(rt.body)),
	}, nil
}

func TestG3ConvSync_MemoryDirectoryRoundTrip(t *testing.T) {
	d := NewMemoryDirectory()
	if got := d.Conversations(); len(got) != 0 {
		t.Fatalf("empty directory listed %v", got)
	}
	d.Set(Conversation{ID: "conv-b", Participants: []string{"owner-1"}})
	d.Set(Conversation{ID: "conv-a", Participants: []string{"owner-1", "agent-1"}})
	got := d.Conversations()
	if len(got) != 2 || got[0] != "conv-a" || got[1] != "conv-b" {
		t.Fatalf("Conversations() = %v, want sorted [conv-a conv-b]", got)
	}
	c, ok := d.Conversation("conv-a")
	if !ok || c.ID != "conv-a" || len(c.Participants) != 2 {
		t.Fatalf("Conversation(conv-a) = %+v, %v", c, ok)
	}
	c.Participants[0] = "changed"
	again, _ := d.Conversation("conv-a")
	if again.Participants[0] != "owner-1" {
		t.Fatalf("directory did not copy participants: %v", again.Participants)
	}
}

func TestG3ConvSync_MemoryDirectoryUnknown(t *testing.T) {
	d := NewMemoryDirectory()
	c, ok := d.Conversation("conv-missing")
	if ok {
		t.Fatalf("unknown conversation reported known: %+v", c)
	}
	if c.ID != "" || len(c.Participants) != 0 {
		t.Fatalf("unknown conversation returned content: %+v", c)
	}
}

func TestG3ConvSync_RecordSigningAndHash(t *testing.T) {
	priv := g727Key(t)
	rec := Record{Seq: 1, Prev: "", Node: "node-a", Body: []byte{1, 2, 3}}
	raw, err := rec.SigningBytes()
	if err != nil {
		t.Fatalf("SigningBytes: %v", err)
	}
	if len(raw) == 0 {
		t.Fatal("SigningBytes returned no bytes")
	}
	if err := SignRecord(&rec, priv); err != nil {
		t.Fatalf("SignRecord: %v", err)
	}
	if len(rec.Sig) != ed25519.SignatureSize {
		t.Fatalf("signature length = %d", len(rec.Sig))
	}
	h1, err := rec.Hash()
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	h2, err := rec.Hash()
	if err != nil || h1 != h2 || h1 == "" {
		t.Fatalf("Hash not stable: %q %q %v", h1, h2, err)
	}
	if !ed25519.Verify(priv.Public().(ed25519.PublicKey), raw, rec.Sig) {
		t.Fatal("signature does not verify over SigningBytes")
	}
}

func TestG3ConvSync_SignRecordNil(t *testing.T) {
	priv := g727Key(t)
	err := SignRecord(nil, priv)
	if err == nil || err.Error() != "convsync: nil record" {
		t.Fatalf("SignRecord(nil) = %v, want the nil record error", err)
	}
}

func TestG3ConvSync_FoldKeys(t *testing.T) {
	priv := g727Key(t)
	g727Register(t, "node-a", priv)
	keys := FoldKeys{}
	pub, ok := keys.NodeKey("node-a")
	if !ok || !pub.Equal(priv.Public().(ed25519.PublicKey)) {
		t.Fatalf("NodeKey(node-a) = %v, %v", pub, ok)
	}
	if _, ok := keys.NodeKey("node-not-registered"); ok {
		t.Fatal("unknown node reported as registered")
	}
}

func TestG3ConvSync_ChainVerifierErrors(t *testing.T) {
	priv := g727Key(t)
	other := g727Key(t)
	g727Register(t, "node-a", priv)
	g727Register(t, "node-b", other)

	good := Record{Seq: 1, Prev: "", Node: "node-a", Body: []byte{7}}
	if err := SignRecord(&good, priv); err != nil {
		t.Fatalf("SignRecord: %v", err)
	}

	cases := []struct {
		name string
		rec  Record
		prev string
		keys Verifier
		want error
		text string
	}{
		{"zero sequence", Record{Seq: 0, Node: "node-a", Body: []byte{1}, Sig: good.Sig}, "", ChainVerifier{Keys: FoldKeys{}}, ErrBadRecord, "sequence must be positive"},
		{"negative sequence", Record{Seq: -1, Node: "node-a", Body: []byte{1}, Sig: good.Sig}, "", ChainVerifier{Keys: FoldKeys{}}, ErrBadRecord, "sequence must be positive"},
		{"parent mismatch", Record{Seq: 1, Prev: "wrong", Node: "node-a", Body: []byte{1}, Sig: good.Sig}, "", ChainVerifier{Keys: FoldKeys{}}, ErrParentMissing, "parent does not match the stored head"},
		{"empty body", Record{Seq: 1, Node: "node-a", Sig: good.Sig}, "", ChainVerifier{Keys: FoldKeys{}}, ErrBadRecord, "record carries no content"},
		{"unsigned", Record{Seq: 1, Node: "node-a", Body: []byte{1}}, "", ChainVerifier{Keys: FoldKeys{}}, ErrBadRecord, "record is not signed"},
		{"no key source", good, "", ChainVerifier{}, ErrBadRecord, "no key source"},
		{"unknown writer", Record{Seq: 1, Node: "node-unknown", Body: good.Body, Sig: good.Sig}, "", ChainVerifier{Keys: FoldKeys{}}, ErrBadRecord, "unknown writer node"},
		{"bad signature", Record{Seq: 1, Node: "node-b", Body: good.Body, Sig: good.Sig}, "", ChainVerifier{Keys: FoldKeys{}}, ErrBadRecord, "bad signature"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.keys.Verify(tc.rec, tc.prev)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Verify() = %v, want %v", err, tc.want)
			}
			if !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("Verify() = %q, want it to contain %q", err.Error(), tc.text)
			}
		})
	}
}

func TestG3ConvSync_ChainVerifierAccepts(t *testing.T) {
	priv := g727Key(t)
	g727Register(t, "node-a", priv)
	recs := g727Chain(t, "node-a", priv, 2)
	v := ChainVerifier{Keys: FoldKeys{}}
	if err := v.Verify(recs[0], ""); err != nil {
		t.Fatalf("first record refused: %v", err)
	}
	h, err := recs[0].Hash()
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if err := v.Verify(recs[1], h); err != nil {
		t.Fatalf("second record refused: %v", err)
	}
}

func TestG3ConvSync_BudgetPerPeer(t *testing.T) {
	b := NewBudget(2, false)
	if !b.Allow("node-a") || !b.Allow("node-a") {
		t.Fatal("budget refused inside the limit")
	}
	if b.Allow("node-a") {
		t.Fatal("budget overspent for node-a")
	}
	if !b.Allow("node-b") {
		t.Fatal("node-b drew from node-a's budget")
	}
}

func TestG3ConvSync_BudgetShared(t *testing.T) {
	b := NewBudget(1, true)
	if !b.Allow("node-a") {
		t.Fatal("shared budget refused the first peer")
	}
	if b.Allow("node-b") {
		t.Fatal("shared budget let a second peer draw")
	}
}

func TestG3ConvSync_BudgetZeroAndNil(t *testing.T) {
	zero := NewBudget(0, false)
	if zero.Allow("node-a") {
		t.Fatal("a zero budget spent a request")
	}
	var nilBudget *Budget
	if !nilBudget.Allow("node-a") {
		t.Fatal("a nil budget refused a request")
	}
	lazy := &Budget{limit: 1}
	if !lazy.Allow("node-a") {
		t.Fatal("a budget with no map refused a request")
	}
	if lazy.Allow("node-a") {
		t.Fatal("a budget with no map overspent")
	}
}

func TestG3ConvSync_MemoryStore(t *testing.T) {
	priv := g727Key(t)
	g727Register(t, "node-a", priv)
	s := NewMemoryStore()
	head, count, err := s.Heads("conv-1")
	if err != nil || head != "" || count != 0 {
		t.Fatalf("Heads on empty store = %q, %d, %v", head, count, err)
	}
	if got, err := s.Since("conv-1", 0); err != nil || len(got) != 0 {
		t.Fatalf("Since on empty store returned %d records", len(got))
	}
	if err := s.Append("conv-1", nil); err != nil {
		t.Fatalf("Append(nil): %v", err)
	}
	recs := g727Chain(t, "node-a", priv, 2)
	if err := s.Append("conv-1", recs); err != nil {
		t.Fatalf("Append: %v", err)
	}
	if got := s.Count("conv-1"); got != 2 {
		t.Fatalf("Count = %d, want 2", got)
	}
	head, count, err = s.Heads("conv-1")
	if err != nil || count != 2 {
		t.Fatalf("Heads = %q, %d, %v", head, count, err)
	}
	last, err := recs[1].Hash()
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if head != last {
		t.Fatalf("head = %q, want %q", head, last)
	}
	got, err := s.Since("conv-1", 1)
	if err != nil || len(got) != 1 || got[0].Seq != 2 {
		t.Fatalf("Since(1) = %+v, %v", got, err)
	}
}

func TestG3ConvSync_MemoryStoreRefusesReplay(t *testing.T) {
	priv := g727Key(t)
	g727Register(t, "node-a", priv)
	s := NewMemoryStore()
	recs := g727Chain(t, "node-a", priv, 2)
	if err := s.Append("conv-1", recs); err != nil {
		t.Fatalf("Append: %v", err)
	}
	err := s.Append("conv-1", []Record{recs[0]})
	if !errors.Is(err, ErrBadRecord) {
		t.Fatalf("Append of an old record = %v, want %v", err, ErrBadRecord)
	}
	if got := s.Count("conv-1"); got != 2 {
		t.Fatalf("Count after refusal = %d, want 2", got)
	}
}

func TestG3ConvSync_EntitledNilInputs(t *testing.T) {
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"owner-1"}})
	if got := Entitled(nil, dir, "conv-1"); len(got) != 0 {
		t.Fatalf("Entitled(nil state) = %v", got)
	}
	if got := Entitled(g727State(t), nil, "conv-1"); len(got) != 0 {
		t.Fatalf("Entitled(nil directory) = %v", got)
	}
}

func TestG3ConvSync_EntitledUnknownConversation(t *testing.T) {
	st := g727State(t)
	dir := NewMemoryDirectory()
	if got := Entitled(st, dir, "conv-missing"); len(got) != 0 {
		t.Fatalf("Entitled on an unknown conversation = %v", got)
	}
	if EntitledTo(st, dir, "conv-missing", "node-a") {
		t.Fatal("a node is entitled to an unknown conversation")
	}
}

func TestG3ConvSync_EntitledParticipantAndAgentNodes(t *testing.T) {
	st := g727State(t)
	st.Principals["agent-1"] = &fold.Principal{AccountType: fold.AccountAgent}
	st.AgentHosts["agent-1"] = &fold.AgentHostRecord{Host: "node-b"}
	st.Nodes["node-b"] = &fold.Node{}
	st.Principals["agent-2"] = &fold.Principal{AccountType: fold.AccountAgent}
	st.Principals["ghost-1"] = nil
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"owner-1", "agent-1", "agent-2", "ghost-1"}})
	got := Entitled(st, dir, "conv-1")
	if len(got) != 2 || got[0] != "node-a" || got[1] != "node-b" {
		t.Fatalf("Entitled = %v, want [node-a node-b]", got)
	}
	if !EntitledTo(st, dir, "conv-1", "node-b") {
		t.Fatal("node-b is not entitled")
	}
	if EntitledTo(st, dir, "conv-1", "node-z") {
		t.Fatal("node-z is entitled")
	}
}

func TestG3ConvSync_EntitledSkipsInactiveNodes(t *testing.T) {
	st := g727State(t)
	st.Nodes["node-a"] = &fold.Node{Status: "retired"}
	st.Devices["dev-owner-1-b"] = &fold.Device{Principal: "owner-1", Node: "node-b", Status: "retired"}
	st.Devices["dev-owner-1-c"] = &fold.Device{Principal: "owner-1", Node: ""}
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"owner-1"}})
	if got := Entitled(st, dir, "conv-1"); len(got) != 0 {
		t.Fatalf("Entitled with only inactive nodes = %v", got)
	}
}

func TestG3ConvSync_EntitledGuardianNodesOnlyInHouseholdMode(t *testing.T) {
	build := func(household bool) *fold.State {
		st := g727State(t)
		st.Principals["minor-1"] = &fold.Principal{Rank: fold.RankMinor}
		st.Ranks["minor-1"] = fold.RankMinor
		st.Principals["adult-1"] = &fold.Principal{}
		st.Devices["dev-minor-1-c"] = &fold.Device{Principal: "minor-1", Node: "node-c"}
		st.Devices["dev-adult-1-d"] = &fold.Device{Principal: "adult-1", Node: "node-d", Tier: fold.TierTrusted}
		st.Devices["dev-adult-1-e"] = &fold.Device{Principal: "adult-1", Node: "node-e", Tier: fold.TierTrusted, Status: "retired"}
		st.Nodes["node-c"] = &fold.Node{}
		st.Nodes["node-d"] = &fold.Node{}
		st.Nodes["node-e"] = &fold.Node{Status: "retired"}
		st.GuardianLinks["minor-1"] = []string{"adult-1"}
		if household {
			st.Mode = fold.ModeMulti + "/" + fold.TemplateHousehold
		}
		return st
	}
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"minor-1"}})

	household := Entitled(build(true), dir, "conv-1")
	if len(household) != 2 || household[0] != "node-c" || household[1] != "node-d" {
		t.Fatalf("household Entitled = %v, want [node-c node-d]", household)
	}
	solo := Entitled(build(false), dir, "conv-1")
	if len(solo) != 1 || solo[0] != "node-c" {
		t.Fatalf("non-household Entitled = %v, want [node-c]", solo)
	}
}

func TestG3ConvSync_NewServerRefusesIncompleteConfig(t *testing.T) {
	st := g727State(t)
	dir := NewMemoryDirectory()
	store := NewMemoryStore()
	cases := []struct {
		name string
		cfg  ServerConfig
	}{
		{"no state", ServerConfig{Directory: dir, Store: store}},
		{"no directory", ServerConfig{State: func() *fold.State { return st }, Store: store}},
		{"no store", ServerConfig{State: func() *fold.State { return st }, Directory: dir}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewServer(tc.cfg)
			if !errors.Is(err, ErrBadConfig) {
				t.Fatalf("NewServer = %v, want %v", err, ErrBadConfig)
			}
		})
	}
}

func TestG3ConvSync_ServerRefusals(t *testing.T) {
	priv := g727Key(t)
	g727Register(t, "node-a", priv)
	st := g727State(t)
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"owner-1"}})
	store := NewMemoryStore()
	srv := g727Server(t, st, dir, store, nil)

	cases := []struct {
		name   string
		method string
		path   string
		node   string
	}{
		{"no caller", http.MethodGet, Prefix + "conv-1/heads", ""},
		{"empty caller", http.MethodGet, Prefix + "conv-1/heads", ""},
		{"outside prefix", http.MethodGet, "/other/conv-1/heads", "node-a"},
		{"prefix only", http.MethodGet, Prefix, "node-a"},
		{"empty conversation", http.MethodGet, Prefix + "/heads", "node-a"},
		{"unknown sub", http.MethodGet, Prefix + "conv-1/other", "node-a"},
		{"wrong method", http.MethodPost, Prefix + "conv-1/heads", "node-a"},
		{"wrong method entries", http.MethodDelete, Prefix + "conv-1/entries", "node-a"},
		{"not entitled", http.MethodGet, Prefix + "conv-1/heads", "node-z"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g727WantRefused(t, g727Do(t, srv.Handler(), tc.method, tc.path, tc.node))
		})
	}
}

func TestG3ConvSync_ServerNoState(t *testing.T) {
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"owner-1"}})
	srv, err := NewServer(ServerConfig{
		Node:      "node-a",
		State:     func() *fold.State { return nil },
		Directory: dir,
		Store:     NewMemoryStore(),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	g727WantRefused(t, g727Do(t, srv.Handler(), http.MethodGet, Prefix+"conv-1/heads", "node-a"))
}

func TestG3ConvSync_ServerRateLimitRefusesBeforeAnything(t *testing.T) {
	st := g727State(t)
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"owner-1"}})
	srv := g727Server(t, st, dir, NewMemoryStore(), NewBudget(0, false))
	g727WantRefused(t, g727Do(t, srv.Handler(), http.MethodGet, Prefix+"conv-1/heads", "node-a"))
	g727WantRefused(t, g727Do(t, srv.Handler(), http.MethodGet, Prefix+"conv-unknown/heads", "node-a"))
}

func TestG3ConvSync_ServerCustomCaller(t *testing.T) {
	st := g727State(t)
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"owner-1"}})
	srv, err := NewServer(ServerConfig{
		Node:      "node-a",
		State:     func() *fold.State { return st },
		Directory: dir,
		Store:     NewMemoryStore(),
		Caller:    func(*http.Request) (string, bool) { return "", false },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	g727WantRefused(t, g727Do(t, srv.Handler(), http.MethodGet, Prefix+"conv-1/heads", "node-a"))
}

func TestG3ConvSync_ServerHeads(t *testing.T) {
	priv := g727Key(t)
	g727Register(t, "node-a", priv)
	st := g727State(t)
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"owner-1"}})
	store := NewMemoryStore()
	recs := g727Chain(t, "node-a", priv, 2)
	if err := store.Append("conv-1", recs); err != nil {
		t.Fatalf("Append: %v", err)
	}
	srv := g727Server(t, st, dir, store, nil)
	w := g727Do(t, srv.Handler(), http.MethodGet, Prefix+"conv-1/heads", "node-a")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var out HeadsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	want, err := recs[1].Hash()
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if out.Head != want || out.Count != 2 {
		t.Fatalf("heads = %+v, want head %q count 2", out, want)
	}
}

func TestG3ConvSync_ServerEntries(t *testing.T) {
	priv := g727Key(t)
	g727Register(t, "node-a", priv)
	st := g727State(t)
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"owner-1"}})
	store := NewMemoryStore()
	recs := g727Chain(t, "node-a", priv, 3)
	if err := store.Append("conv-1", recs); err != nil {
		t.Fatalf("Append: %v", err)
	}
	srv := g727Server(t, st, dir, store, nil)

	w := g727Do(t, srv.Handler(), http.MethodGet, Prefix+"conv-1/entries?after=1", "node-a")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var out EntriesResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(out.Records) != 2 || out.Records[0].Seq != 2 || out.Records[1].Seq != 3 {
		t.Fatalf("entries = %+v, want seq 2 and 3", out.Records)
	}

	w = g727Do(t, srv.Handler(), http.MethodGet, Prefix+"conv-1/entries?after=0&limit=1", "node-a")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	out = EntriesResponse{}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(out.Records) != 1 || out.Records[0].Seq != 1 {
		t.Fatalf("limited entries = %+v, want one record at seq 1", out.Records)
	}
}

func TestG3ConvSync_ServerEntriesBadQuery(t *testing.T) {
	st := g727State(t)
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"owner-1"}})
	srv := g727Server(t, st, dir, NewMemoryStore(), nil)
	for _, q := range []string{"after=-1", "after=abc", "after=0&limit=0", "after=0&limit=-2", "after=0&limit=abc"} {
		g727WantRefused(t, g727Do(t, srv.Handler(), http.MethodGet, Prefix+"conv-1/entries?"+q, "node-a"))
	}
}

func TestG3ConvSync_ServerStoreErrors(t *testing.T) {
	st := g727State(t)
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"owner-1"}})
	boom := errors.New("store failed")
	srv := g727Server(t, st, dir, g727FailStore{headsErr: boom, sinceErr: boom}, nil)
	g727WantRefused(t, g727Do(t, srv.Handler(), http.MethodGet, Prefix+"conv-1/heads", "node-a"))
	g727WantRefused(t, g727Do(t, srv.Handler(), http.MethodGet, Prefix+"conv-1/entries?after=0", "node-a"))
}

func TestG3ConvSync_NewClientRefusesIncompleteConfig(t *testing.T) {
	if _, err := NewClient(ClientConfig{BaseURL: "https://node-b.example"}); !errors.Is(err, ErrBadConfig) {
		t.Fatalf("NewClient without a round tripper = %v, want %v", err, ErrBadConfig)
	}
	if _, err := NewClient(ClientConfig{RT: http.DefaultTransport}); !errors.Is(err, ErrBadConfig) {
		t.Fatalf("NewClient without a base url = %v, want %v", err, ErrBadConfig)
	}
}

func TestG3ConvSync_ClientOverServer(t *testing.T) {
	priv := g727Key(t)
	g727Register(t, "node-a", priv)
	st := g727State(t)
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"owner-1"}})
	store := NewMemoryStore()
	recs := g727Chain(t, "node-a", priv, 2)
	if err := store.Append("conv-1", recs); err != nil {
		t.Fatalf("Append: %v", err)
	}
	srv := g727Server(t, st, dir, store, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	c, err := NewClient(ClientConfig{Node: "node-a", BaseURL: ts.URL + "/", RT: http.DefaultTransport})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx := context.Background()
	h, err := c.Heads(ctx, "conv-1")
	if err != nil {
		t.Fatalf("Heads: %v", err)
	}
	want, err := recs[1].Hash()
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if h.Head != want || h.Count != 2 {
		t.Fatalf("heads = %+v, want head %q count 2", h, want)
	}
	got, err := c.Since(ctx, "conv-1", 1)
	if err != nil {
		t.Fatalf("Since: %v", err)
	}
	if len(got) != 1 || got[0].Seq != 2 {
		t.Fatalf("Since = %+v, want one record at seq 2", got)
	}
	if _, err := c.Since(ctx, "conv-unknown", 0); !errors.Is(err, ErrRefused) {
		t.Fatalf("Since on an unknown conversation = %v, want %v", err, ErrRefused)
	}
}

func TestG3ConvSync_ClientSendsNodeHeader(t *testing.T) {
	rt := &g727RoundTripper{code: http.StatusOK, body: `{"head":"","count":0}`}
	c, err := NewClient(ClientConfig{Node: "node-a", BaseURL: "https://node-b.example", RT: rt})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := c.Heads(context.Background(), "conv-1"); err != nil {
		t.Fatalf("Heads: %v", err)
	}
	if rt.seen != "node-a" {
		t.Fatalf("header %s = %q, want node-a", HeaderNode, rt.seen)
	}
}

func TestG3ConvSync_ClientRefusedAndTransportErrors(t *testing.T) {
	c, err := NewClient(ClientConfig{BaseURL: "https://node-b.example", RT: &g727RoundTripper{code: http.StatusForbidden, body: Refusal}})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := c.Heads(context.Background(), "conv-1"); !errors.Is(err, ErrRefused) {
		t.Fatalf("Heads on a refusal = %v, want %v", err, ErrRefused)
	}

	boom := errors.New("transport failed")
	c2, err := NewClient(ClientConfig{BaseURL: "https://node-b.example", RT: &g727RoundTripper{err: boom}})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := c2.Since(context.Background(), "conv-1", 0); !errors.Is(err, boom) {
		t.Fatalf("Since on a transport error = %v, want %v", err, boom)
	}

	c3, err := NewClient(ClientConfig{BaseURL: "https://node-b.example", RT: &g727RoundTripper{code: http.StatusOK, body: "not json"}})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := c3.Heads(context.Background(), "conv-1"); err == nil {
		t.Fatal("Heads accepted a body that is not json")
	}
}

func TestG3ConvSync_NewPullerRefusesIncompleteConfig(t *testing.T) {
	st := g727State(t)
	dir := NewMemoryDirectory()
	store := NewMemoryStore()
	peer := func(string) (Peer, error) { return nil, nil }
	cases := []struct {
		name string
		cfg  PullerConfig
	}{
		{"no state", PullerConfig{Directory: dir, Store: store, Peer: peer}},
		{"no directory", PullerConfig{State: func() *fold.State { return st }, Store: store, Peer: peer}},
		{"no store", PullerConfig{State: func() *fold.State { return st }, Directory: dir, Peer: peer}},
		{"no peer", PullerConfig{State: func() *fold.State { return st }, Directory: dir, Store: store}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewPuller(tc.cfg)
			if !errors.Is(err, ErrBadConfig) {
				t.Fatalf("NewPuller = %v, want %v", err, ErrBadConfig)
			}
		})
	}
}

func TestG3ConvSync_PullerNoState(t *testing.T) {
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"owner-1"}})
	p, err := NewPuller(PullerConfig{
		Node:      "node-a",
		State:     func() *fold.State { return nil },
		Directory: dir,
		Store:     NewMemoryStore(),
		Peer:      func(string) (Peer, error) { return nil, nil },
	})
	if err != nil {
		t.Fatalf("NewPuller: %v", err)
	}
	if err := p.Pull(context.Background()); !errors.Is(err, ErrNoState) {
		t.Fatalf("Pull without state = %v, want %v", err, ErrNoState)
	}
}

func TestG3ConvSync_PullerSkipsConversationItIsNotEntitledTo(t *testing.T) {
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"owner-1"}})
	asked := false
	p, err := NewPuller(PullerConfig{
		Node:      "node-z",
		State:     func() *fold.State { return g727State(t) },
		Directory: dir,
		Store:     NewMemoryStore(),
		Peers:     []string{"node-a"},
		Peer:      func(string) (Peer, error) { asked = true; return &g727FakePeer{}, nil },
	})
	if err != nil {
		t.Fatalf("NewPuller: %v", err)
	}
	if err := p.Pull(context.Background()); err != nil {
		t.Fatalf("Pull: %v", err)
	}
	if asked {
		t.Fatal("a peer was asked for a conversation this node is not entitled to")
	}
	if len(p.Fetched()) != 0 || len(p.Dropped()) != 0 {
		t.Fatalf("fetched=%v dropped=%v", p.Fetched(), p.Dropped())
	}
}

func TestG3ConvSync_PullerPullsFromEntitledPeer(t *testing.T) {
	priv := g727Key(t)
	g727Register(t, "node-b", priv)
	st := g727State(t)
	st.Principals["agent-1"] = &fold.Principal{AccountType: fold.AccountAgent}
	st.AgentHosts["agent-1"] = &fold.AgentHostRecord{Host: "node-b"}
	st.Nodes["node-b"] = &fold.Node{}
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"owner-1", "agent-1"}})
	store := NewMemoryStore()
	recs := g727Chain(t, "node-b", priv, 2)
	fp := &g727FakePeer{heads: HeadsResponse{Count: 2}, recs: recs}
	p, err := NewPuller(PullerConfig{
		Node:      "node-a",
		State:     func() *fold.State { return st },
		Directory: dir,
		Store:     store,
		Peers:     []string{"node-b", "node-c"},
		Peer:      func(string) (Peer, error) { return fp, nil },
		Verify:    ChainVerifier{Keys: FoldKeys{}},
	})
	if err != nil {
		t.Fatalf("NewPuller: %v", err)
	}
	if err := p.Pull(context.Background()); err != nil {
		t.Fatalf("Pull: %v", err)
	}
	if got := store.Count("conv-1"); got != 2 {
		t.Fatalf("stored %d records, want 2", got)
	}
	if fp.sinceCalls != 1 || fp.lastAfter != 0 {
		t.Fatalf("Since called %d times with after=%d", fp.sinceCalls, fp.lastAfter)
	}
	if got := p.Fetched(); len(got) != 1 || got[0] != "conv-1" {
		t.Fatalf("Fetched = %v, want [conv-1]", got)
	}
	dropped := p.Dropped()
	if !errors.Is(dropped["node-c"], ErrNotEntitled) {
		t.Fatalf("dropped[node-c] = %v, want %v", dropped["node-c"], ErrNotEntitled)
	}
	dropped["node-c"] = nil
	if !errors.Is(p.Dropped()["node-c"], ErrNotEntitled) {
		t.Fatal("Dropped did not return a copy")
	}
}

func TestG3ConvSync_PullerStopsWhenUpToDate(t *testing.T) {
	priv := g727Key(t)
	g727Register(t, "node-b", priv)
	st := g727State(t)
	st.Principals["agent-1"] = &fold.Principal{AccountType: fold.AccountAgent}
	st.AgentHosts["agent-1"] = &fold.AgentHostRecord{Host: "node-b"}
	st.Nodes["node-b"] = &fold.Node{}
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"owner-1", "agent-1"}})
	store := NewMemoryStore()
	recs := g727Chain(t, "node-b", priv, 2)
	if err := store.Append("conv-1", recs); err != nil {
		t.Fatalf("Append: %v", err)
	}
	fp := &g727FakePeer{heads: HeadsResponse{Count: 2}, recs: recs}
	p, err := NewPuller(PullerConfig{
		Node:      "node-a",
		State:     func() *fold.State { return st },
		Directory: dir,
		Store:     store,
		Peers:     []string{"node-b"},
		Peer:      func(string) (Peer, error) { return fp, nil },
		Verify:    ChainVerifier{Keys: FoldKeys{}},
	})
	if err != nil {
		t.Fatalf("NewPuller: %v", err)
	}
	if err := p.Pull(context.Background()); err != nil {
		t.Fatalf("Pull: %v", err)
	}
	if fp.sinceCalls != 0 {
		t.Fatalf("Since was called %d times for an up-to-date conversation", fp.sinceCalls)
	}
	if len(p.Fetched()) != 0 {
		t.Fatalf("Fetched = %v, want nothing", p.Fetched())
	}
}

func TestG3ConvSync_PullerSkipsRecordsAtOrBeforeTheStoredCount(t *testing.T) {
	priv := g727Key(t)
	g727Register(t, "node-b", priv)
	st := g727State(t)
	st.Principals["agent-1"] = &fold.Principal{AccountType: fold.AccountAgent}
	st.AgentHosts["agent-1"] = &fold.AgentHostRecord{Host: "node-b"}
	st.Nodes["node-b"] = &fold.Node{}
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"owner-1", "agent-1"}})
	store := NewMemoryStore()
	recs := g727Chain(t, "node-b", priv, 2)
	if err := store.Append("conv-1", recs[:1]); err != nil {
		t.Fatalf("Append: %v", err)
	}
	fp := &g727FakePeer{heads: HeadsResponse{Count: 2}, recs: recs}
	p, err := NewPuller(PullerConfig{
		Node:      "node-a",
		State:     func() *fold.State { return st },
		Directory: dir,
		Store:     store,
		Peers:     []string{"node-b"},
		Peer:      func(string) (Peer, error) { return fp, nil },
		Verify:    ChainVerifier{Keys: FoldKeys{}},
	})
	if err != nil {
		t.Fatalf("NewPuller: %v", err)
	}
	if err := p.Pull(context.Background()); err != nil {
		t.Fatalf("Pull: %v", err)
	}
	if got := store.Count("conv-1"); got != 2 {
		t.Fatalf("stored %d records, want 2", got)
	}
	if fp.lastAfter != 1 {
		t.Fatalf("Since after = %d, want 1", fp.lastAfter)
	}
}

func TestG3ConvSync_PullerHonoursMaxBatch(t *testing.T) {
	priv := g727Key(t)
	g727Register(t, "node-b", priv)
	st := g727State(t)
	st.Principals["agent-1"] = &fold.Principal{AccountType: fold.AccountAgent}
	st.AgentHosts["agent-1"] = &fold.AgentHostRecord{Host: "node-b"}
	st.Nodes["node-b"] = &fold.Node{}
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"owner-1", "agent-1"}})
	store := NewMemoryStore()
	recs := g727Chain(t, "node-b", priv, 3)
	fp := &g727FakePeer{heads: HeadsResponse{Count: 3}, recs: recs}
	p, err := NewPuller(PullerConfig{
		Node:      "node-a",
		State:     func() *fold.State { return st },
		Directory: dir,
		Store:     store,
		Peers:     []string{"node-b"},
		Peer:      func(string) (Peer, error) { return fp, nil },
		Verify:    ChainVerifier{Keys: FoldKeys{}},
		MaxBatch:  1,
	})
	if err != nil {
		t.Fatalf("NewPuller: %v", err)
	}
	if err := p.Pull(context.Background()); err != nil {
		t.Fatalf("Pull: %v", err)
	}
	if got := store.Count("conv-1"); got != 1 {
		t.Fatalf("stored %d records, want 1", got)
	}
}

func TestG3ConvSync_PullerRefusalPaths(t *testing.T) {
	priv := g727Key(t)
	g727Register(t, "node-b", priv)
	st := g727State(t)
	st.Principals["agent-1"] = &fold.Principal{AccountType: fold.AccountAgent}
	st.AgentHosts["agent-1"] = &fold.AgentHostRecord{Host: "node-b"}
	st.Nodes["node-b"] = &fold.Node{}
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"owner-1", "agent-1"}})
	recs := g727Chain(t, "node-b", priv, 1)
	boom := errors.New("peer failed")

	cases := []struct {
		name  string
		rate  RateLimiter
		peer  func(string) (Peer, error)
		store Store
		want  error
	}{
		{"budget spent", NewBudget(0, false), func(string) (Peer, error) { return &g727FakePeer{}, nil }, NewMemoryStore(), ErrBudget},
		{"peer lookup", nil, func(string) (Peer, error) { return nil, boom }, NewMemoryStore(), boom},
		{"heads error", nil, func(string) (Peer, error) { return &g727FakePeer{headsErr: boom}, nil }, NewMemoryStore(), boom},
		{"store heads error", nil, func(string) (Peer, error) { return &g727FakePeer{heads: HeadsResponse{Count: 1}}, nil }, g727FailStore{headsErr: boom}, boom},
		{"since error", nil, func(string) (Peer, error) { return &g727FakePeer{heads: HeadsResponse{Count: 1}, sinceErr: boom}, nil }, NewMemoryStore(), boom},
		{"append error", nil, func(string) (Peer, error) { return &g727FakePeer{heads: HeadsResponse{Count: 1}, recs: recs}, nil }, g727AppendFailStore{MemoryStore: NewMemoryStore()}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := NewPuller(PullerConfig{
				Node:      "node-a",
				State:     func() *fold.State { return st },
				Directory: dir,
				Store:     tc.store,
				Peers:     []string{"node-b"},
				Peer:      tc.peer,
				Verify:    ChainVerifier{Keys: FoldKeys{}},
				Rate:      tc.rate,
			})
			if err != nil {
				t.Fatalf("NewPuller: %v", err)
			}
			err = p.Pull(context.Background())
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("Pull = %v, want %v", err, tc.want)
			}
			if tc.name == "append error" {
				if err == nil || !strings.Contains(err.Error(), "append failed") {
					t.Fatalf("Pull = %v, want the append failure", err)
				}
			}
			dropped := p.Dropped()
			if tc.name == "budget spent" {
				if !errors.Is(dropped["node-b"], ErrBudget) {
					t.Fatalf("dropped[node-b] = %v, want %v", dropped["node-b"], ErrBudget)
				}
				return
			}
			if len(dropped) == 0 {
				t.Fatal("no peer was recorded as dropped")
			}
		})
	}
}

func TestG3ConvSync_PullerRefusesABrokenChain(t *testing.T) {
	priv := g727Key(t)
	other := g727Key(t)
	g727Register(t, "node-b", priv)
	st := g727State(t)
	st.Principals["agent-1"] = &fold.Principal{AccountType: fold.AccountAgent}
	st.AgentHosts["agent-1"] = &fold.AgentHostRecord{Host: "node-b"}
	st.Nodes["node-b"] = &fold.Node{}
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"owner-1", "agent-1"}})
	bad := Record{Seq: 1, Prev: "not-the-parent", Node: "node-b", Body: []byte{9}}
	if err := SignRecord(&bad, other); err != nil {
		t.Fatalf("SignRecord: %v", err)
	}
	fp := &g727FakePeer{heads: HeadsResponse{Count: 1}, recs: []Record{bad}}
	p, err := NewPuller(PullerConfig{
		Node:      "node-a",
		State:     func() *fold.State { return st },
		Directory: dir,
		Store:     NewMemoryStore(),
		Peers:     []string{"node-b"},
		Peer:      func(string) (Peer, error) { return fp, nil },
		Verify:    ChainVerifier{Keys: FoldKeys{}},
	})
	if err != nil {
		t.Fatalf("NewPuller: %v", err)
	}
	if err := p.Pull(context.Background()); !errors.Is(err, ErrParentMissing) {
		t.Fatalf("Pull = %v, want %v", err, ErrParentMissing)
	}
	if !errors.Is(p.Dropped()["node-b"], ErrParentMissing) {
		t.Fatalf("dropped[node-b] = %v, want %v", p.Dropped()["node-b"], ErrParentMissing)

	}
}
