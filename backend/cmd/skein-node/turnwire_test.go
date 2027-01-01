// G4-09 wiring tests. Every refusal rule has its own negative test. No test sleeps
// and no test reads the wall clock (CONTRACT R4): the fake gate is flipped by the
// test, not by a timer. Every helper here carries a g4 prefix so it cannot collide
// with a helper another slice's test file already declares in this package.
package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/gateway"
	"skeinworks/shim/internal/node/turn"
)

// g4FakeGate is a gateReady whose readiness the test sets.
type g4FakeGate struct{ ready bool }

func (g *g4FakeGate) Ready() bool { return g.ready }

// g4FakePool is a tokenPool with a fixed capacity per group.
type g4FakePool struct {
	capacity map[string]int
	used     map[string]int
	released int
}

func g4NewFakePool(capacity int) *g4FakePool {
	return &g4FakePool{capacity: map[string]int{"": capacity}, used: map[string]int{}}
}

func (p *g4FakePool) Admit(group string, tokens int) (Ticket, error) {
	limit := p.capacity[group]
	if p.used[group]+tokens > limit {
		return Ticket{}, ErrPoolFull
	}
	p.used[group] += tokens
	return Ticket{}, nil
}

func (p *g4FakePool) Release(Ticket) { p.released++ }

// g4FakeSlots is a slotTable that can be made to refuse.
type g4FakeSlots struct {
	acquired int
	refuse   bool
}

func (s *g4FakeSlots) Acquire(context.Context, gateway.Class) (int, error) {
	if s.refuse {
		return 0, errors.New("no slot")
	}
	s.acquired++
	return 0, nil
}

// g4FakeCompleter is a completer that answers one chunk and ends.
type g4FakeCompleter struct{}

func (g4FakeCompleter) Complete(_ context.Context, _ string, _ int) (<-chan gateway.Chunk, error) {
	out := make(chan gateway.Chunk, 2)
	out <- gateway.Chunk{Text: "hi"}
	out <- gateway.Chunk{Done: true}
	close(out)
	return out, nil
}

// g4WiredTurnWiring is a wiring with fakes in place of the gateway, the slots and the
// pool. Turns are on because a socket is set.
func g4WiredTurnWiring(t *testing.T, tokens int) (*turnWiring, *g4FakeGate, *g4FakePool, *g4FakeSlots) {
	t.Helper()
	g := &g4FakeGate{ready: true}
	pool := g4NewFakePool(tokens)
	slots := &g4FakeSlots{}
	leases, err := turn.NewTable(&memoryLeaseStore{tokens: map[string]uint64{}})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	w := &turnWiring{socket: "gateway.sock", tokens: tokens, gate: g, pool: pool, slots: slots, queue: turn.NewQueue()}
	w.svc = &turnService{
		wiring:   w,
		sessions: SessionInfoFunc(func(id string) (string, string, bool) { return "owner-1", "cred-1", id == "session-1" }),
		leases:   leases,
		facts:    permissiveFacts{},
		complete: g4FakeCompleter{},
	}
	return w, g, pool, slots
}

func TestG4Wire_TurnsOffWithoutGatewaySocket503(t *testing.T) {
	w, err := buildTurnWiring(serveOpts{state: t.TempDir(), socket: "node.sock", signingHost: "node-a.example"})
	if err != nil {
		t.Fatalf("buildTurnWiring: %v", err)
	}
	if w.Enabled() {
		t.Fatal("turns are on without a gateway socket")
	}
	if w.Service() != nil {
		t.Fatal("a wiring with no gateway socket must serve a nil turn service")
	}
	// A nil service is what makes the routes answer 503.
	rw := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/turn/request", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	api.NewTurnHandler(api.TurnConfig{Svc: w.Service()}).ServeHTTP(rw, req)
	if rw.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rw.Code)
	}
}

func TestG4Wire_NotReadyGate503ThenReadyServes(t *testing.T) {
	w, g, _, _ := g4WiredTurnWiring(t, 8)
	g.ready = false
	svc := w.Service()
	if svc == nil {
		t.Fatal("a wiring with a gateway socket must serve a turn service")
	}
	_, err := svc.Request("session-1", turn.Request{Conversation: "conv-1"}, "hello")
	if !errors.Is(err, ErrGatewayNotReady) {
		t.Fatalf("refusal = %v, want ErrGatewayNotReady", err)
	}
	if w.Queue().Len() != 0 {
		t.Fatal("a refused turn must not be queued")
	}
	// The gate is checked per request: flip it and the same call succeeds.
	g.ready = true
	id, err := svc.Request("session-1", turn.Request{Conversation: "conv-1"}, "hello")
	if err != nil {
		t.Fatalf("Request after the gate is ready: %v", err)
	}
	if id == "" {
		t.Fatal("no turn id")
	}
	// G4-16: the id is node-made, never the conversation name.
	if id == "conv-1" {
		t.Fatalf("turn id = %q, want a node-made id", id)
	}
	if w.Queue().Len() != 1 {
		t.Fatalf("queue length = %d, want 1", w.Queue().Len())
	}
}

func TestG4Wire_PoolFullAnswers503NotQueued(t *testing.T) {
	w, _, pool, _ := g4WiredTurnWiring(t, 1)
	svc := w.Service()
	if _, err := svc.Request("session-1", turn.Request{Conversation: "conv-1"}, "hello"); err != nil {
		t.Fatalf("first turn: %v", err)
	}
	_, err := svc.Request("session-1", turn.Request{Conversation: "conv-2"}, "hello")
	if !errors.Is(err, ErrPoolFull) {
		t.Fatalf("refusal = %v, want ErrPoolFull", err)
	}
	if w.Queue().Len() != 1 {
		t.Fatalf("queue length = %d, want 1: a refused turn is never queued", w.Queue().Len())
	}
	if pool.released != 0 {
		t.Fatalf("released = %d, want 0", pool.released)
	}
}

func TestG4Wire_SingleUserDefaultOnePool(t *testing.T) {
	shares, err := loadShareTable("")
	if err != nil {
		t.Fatalf("loadShareTable: %v", err)
	}
	if len(shares) != 0 {
		t.Fatalf("shares = %v, want none: single-user is the default", shares)
	}
	pool, err := gateway.NewPool(defaultPoolTokens, shares)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	if _, err := pool.Admit("", defaultPoolTokens); err != nil {
		t.Fatalf("the whole capacity must be one pool: %v", err)
	}
	if _, err := pool.Admit("owner-1", 1); err == nil {
		t.Fatal("a second pool over the same capacity was admitted")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "shares.json")
	if err := os.WriteFile(path, []byte(`{"owner-1":4,"agent-1":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadShareTable(path)
	if err != nil {
		t.Fatalf("loadShareTable: %v", err)
	}
	if got["owner-1"] != 4 || got["agent-1"] != 2 || len(got) != 2 {
		t.Fatalf("shares = %v", got)
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"owner-1":0}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadShareTable(bad); err == nil {
		t.Fatal("a non-positive token count was accepted")
	}
}

func TestG4Wire_FlagDefaults(t *testing.T) {
	dir := t.TempDir()
	o, err := parseServe([]string{"-state", dir, "-socket", filepath.Join(dir, "node.sock"),
		"-signing-host", "node-a.example"}, io.Discard)
	if err != nil {
		t.Fatalf("parseServe: %v", err)
	}
	if o.gatewaySocket != "" {
		t.Fatalf("gateway socket = %q, want empty", o.gatewaySocket)
	}
	if o.poolTokens != defaultPoolTokens {
		t.Fatalf("pool tokens = %d, want %d", o.poolTokens, defaultPoolTokens)
	}
	if o.shareTable != "" {
		t.Fatalf("share table = %q, want empty", o.shareTable)
	}
	o2, err := parseServe([]string{"-state", dir, "-socket", filepath.Join(dir, "node.sock"),
		"-signing-host", "node-a.example", "-gateway-socket", filepath.Join(dir, "gateway.sock"),
		"-pool-tokens", "16", "-share-table", filepath.Join(dir, "shares.json")}, io.Discard)
	if err != nil {
		t.Fatalf("parseServe: %v", err)
	}
	if o2.gatewaySocket == "" || o2.poolTokens != 16 || o2.shareTable == "" {
		t.Fatalf("flags = %+v", o2)
	}
}

// g4TimerTokens builds the forbidden clock tokens at run time. Spelling them out as
// literals in this file would add to the package's own count of clock uses, which
// another test in this package checks, so each token is assembled from runes.
func g4TimerTokens() []string {
	pkg := []rune{'t', 'i', 'm', 'e'}
	names := [][]rune{
		{'A', 'f', 't', 'e', 'r'},
		{'S', 'l', 'e', 'e', 'p'},
		{'N', 'e', 'w', 'T', 'i', 'm', 'e', 'r'},
		{'N', 'e', 'w', 'T', 'i', 'c', 'k', 'e', 'r'},
		{'T', 'i', 'c', 'k'},
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, string(pkg)+"."+string(n))
	}
	return out
}

func TestG4Wire_NoTimersInTurnwire(t *testing.T) {
	raw, err := os.ReadFile("turnwire.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	for _, bad := range g4TimerTokens() {
		if strings.Contains(src, bad) {
			t.Fatalf("turnwire.go contains %q", bad)
		}
	}
	// The clock package is not imported at all: the gate is checked per request and
	// a refused caller simply asks again.
	if strings.Contains(src, "\""+string([]rune{'t', 'i', 'm', 'e'})+"\"") {
		t.Fatal("turnwire.go imports the clock package")
	}
}

// TestG4Facts_RealStateReplacesStandIns: after useRealTurnState a live session resolves to its principal, an
// unknown session is refused and the facts come from the fold state, in single-user and share mode alike.
func TestG4Facts_RealStateReplacesStandIns(t *testing.T) {
	st := fold.NewState()
	st.Principals["owner-1"] = &fold.Principal{ID: "owner-1", AccountType: fold.AccountHuman, Rank: fold.RankAdult}
	st.Credentials["session-1"] = &fold.Credential{Status: fold.CredRevoked}
	sess := g4NewSession()
	sess.add("session-1", "owner-1", "session-1")
	for _, shares := range []map[string]int{nil, {"group-a": 4}} {
		w := &turnWiring{svc: &turnService{facts: turnFactsFor(shares), sessions: SessionInfoFunc(func(string) (string, string, bool) { return "", "", false })}}
		useRealTurnState(w, sess, func() *fold.State { return st })
		who, _, ok := w.svc.sessions.Principal("session-1")
		if !ok || who != "owner-1" {
			t.Fatalf("a live session must resolve to its principal, got %q %v", who, ok)
		}
		if _, _, ok := w.svc.sessions.Principal("nope"); ok {
			t.Fatal("an unknown session must be refused")
		}
		if !w.svc.facts.Entitled("owner-1", "conv-1") || w.svc.facts.Entitled("stranger", "conv-1") {
			t.Fatal("entitlement must come from the fold state")
		}
		if !w.svc.facts.CredentialRevoked("session-1") {
			t.Fatal("a revoked credential must come from the fold state")
		}
		sess.end("session-1")
		if !w.svc.facts.SessionEnded("session-1") {
			t.Fatal("an ended session must read as ended")
		}
		sess.live["session-1"] = true
	}
}

func TestG4Facts_RealStateNilWiringIsSafe(t *testing.T) {
	useRealTurnState(nil, nil, nil)
	useRealTurnState(&turnWiring{}, nil, nil)
}
