package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/toolpolicy"
)

// G5-18 wire tests. Synthetic ids only (CONTRACT 6, 11). No clock, no sleep, no
// network beyond loopback and in-process fakes.

type ed25519Key struct {
	priv   ed25519.PrivateKey
	pubHex string
}

func newEd25519Key(t *testing.T) ed25519Key {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return ed25519Key{priv: priv, pubHex: hex.EncodeToString(pub)}
}

// addAgentToRoom records that an adult admin added the agent to the channel.
// The key encoding of SetBTables.ChannelAgents belongs to the fold, not to this
// slice, so the fixture writes both argument orders and every test reads the
// fact back through fold.AgentInChannel only.
func addAgentToRoom(st *fold.State, channel, agent string) {
	st.SetB.ChannelAgents[channel+":"+agent] = map[string]string{"channel": channel, "agent": agent}
	if !fold.AgentInChannel(st, channel, agent) {
		delete(st.SetB.ChannelAgents, channel+":"+agent)
		st.SetB.ChannelAgents[agent+":"+channel] = map[string]string{"channel": channel, "agent": agent}
	}
}

func agentWireState(t *testing.T) (*fold.State, map[string]ed25519Key) {
	t.Helper()
	st := fold.NewState()
	keys := map[string]ed25519Key{}
	for _, agent := range []string{"agent-1", "agent-2", "agent-3"} {
		k := newEd25519Key(t)
		keys[agent] = k
		st.Principals[agent] = &fold.Principal{ID: agent, AccountType: fold.AccountAgent}
		if st.SetB == nil {
			st.SetB = &fold.SetBTables{}
		}
		if st.SetB.AgentKeys == nil {
			st.SetB.AgentKeys = map[string]map[string]string{}
		}
		st.SetB.AgentKeys[k.pubHex] = map[string]string{"agent": agent, "key": k.pubHex, "status": "active"}
	}
	if st.SetB.ChannelAgents == nil {
		st.SetB.ChannelAgents = map[string]map[string]string{}
	}
	for _, pair := range [][2]string{{"room-a", "agent-1"}, {"room-a", "agent-2"}, {"room-b", "agent-2"}, {"room-b", "agent-3"}} {
		addAgentToRoom(st, pair[0], pair[1])
	}
	return st, keys
}

func agentWireBody(t *testing.T, k ed25519Key, agent, nonce, channel string) []byte {
	t.Helper()
	sig := ed25519.Sign(k.priv, session.PopPreimage(nonce, http.MethodPost, agentToolPath))
	b, err := json.Marshal(agentCheckRequest{Agent: agent, Nonce: nonce, Sig: hex.EncodeToString(sig), Channel: channel, Tool: "read", Argv: []string{"read"}, Root: "/tmp/agent-wire"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func agentWireHandler(st *fold.State, decide func(toolpolicy.Request, toolpolicy.ToolSet, []toolpolicy.Grant) toolpolicy.Outcome) http.Handler {
	return NewAgentCheckHandler(agentCheckConfig{
		State:  func() *fold.State { return st },
		Auth:   api.NewAgentAuth(func() *fold.State { return st }),
		Decide: decide,
	})
}

func TestG518AgentWire_OwnKeyInOwnRoom(t *testing.T) {
	st, keys := agentWireState(t)
	var gotAgent string
	h := agentWireHandler(st, func(in toolpolicy.Request, ts toolpolicy.ToolSet, _ []toolpolicy.Grant) toolpolicy.Outcome {
		gotAgent = in.Agent
		if _, ok := ts.ByAgent[in.Agent]; !ok {
			t.Fatal("tool set is not keyed by the calling agent")
		}
		return toolpolicy.Outcome{Verdict: toolpolicy.VerdictRefuse, Class: toolpolicy.VerdictRefuse, Reasons: []string{"tool_not_in_effective_set"}}
	})
	body := agentWireBody(t, keys["agent-1"], "agent-1", "nonce-1", "room-a")
	r := httptest.NewRequest(http.MethodPost, agentToolPath, bytes.NewReader(body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	if gotAgent != "agent-1" {
		t.Fatalf("decide saw agent %q", gotAgent)
	}
}

func TestG518AgentWire_BadSignatureRefused(t *testing.T) {
	st, keys := agentWireState(t)
	h := agentWireHandler(st, toolpolicy.Decide)
	body := agentWireBody(t, keys["agent-2"], "agent-1", "nonce-2", "room-a")
	r := httptest.NewRequest(http.MethodPost, agentToolPath, bytes.NewReader(body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("agent-2 signature naming agent-1 was accepted: %d", w.Code)
	}
}

func TestG518AgentWire_NotInRoomRefused(t *testing.T) {
	st, keys := agentWireState(t)
	h := agentWireHandler(st, toolpolicy.Decide)
	body := agentWireBody(t, keys["agent-1"], "agent-1", "nonce-3", "room-b")
	r := httptest.NewRequest(http.MethodPost, agentToolPath, bytes.NewReader(body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var out map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out["error"] != "agent_not_in_room" {
		t.Fatalf("refusal code %q", out["error"])
	}
}

func TestG518AgentWire_ReplayedNonceRefused(t *testing.T) {
	st, keys := agentWireState(t)
	h := agentWireHandler(st, toolpolicy.Decide)
	body := agentWireBody(t, keys["agent-1"], "agent-1", "nonce-4", "room-a")
	for i := 0; i < 2; i++ {
		r := httptest.NewRequest(http.MethodPost, agentToolPath, bytes.NewReader(body))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if i == 0 && w.Code != http.StatusOK {
			t.Fatalf("first use refused: %d", w.Code)
		}
		if i == 1 && w.Code != http.StatusUnauthorized {
			t.Fatal("replayed nonce was accepted")
		}
	}
}

func TestG518AgentWire_Socket(t *testing.T) {
	st, keys := agentWireState(t)
	h := agentWireHandler(st, toolpolicy.Decide)
	dir := t.TempDir()
	sock := dir + "/node.sock"
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(l) }()
	defer srv.Shutdown(context.Background())

	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return net.Dial("unix", sock)
		},
	}}
	body := agentWireBody(t, keys["agent-1"], "agent-1", "nonce-5", "room-a")
	resp, err := client.Post("http://node.example"+agentToolPath, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestG518AgentWire_Mount(t *testing.T) {
	st, keys := agentWireState(t)
	h := agentWireHandler(st, toolpolicy.Decide)
	dir := t.TempDir()
	s, err := api.New(api.Config{StateDir: dir, Socket: filepath.Join(dir, "api.sock")})
	if err != nil {
		t.Fatalf("api server: %v", err)
	}
	if err := api.Mount(s, agentToolPrefix, h); err != nil {
		t.Fatalf("the node route table refused the agent tool family: %v", err)
	}
	ts := httptest.NewServer(h)
	defer ts.Close()
	body := agentWireBody(t, keys["agent-1"], "agent-1", "nonce-6", "room-a")
	resp, err := http.Post(ts.URL+agentToolPath, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

// G5-26: the agent route offers the built-in tools and reads workspace trust
// from the fold: the same call is a high card in an untrusted root and a
// medium card in a trusted one; a tool outside the set is refused.
func g526AgentCall(t *testing.T, st *fold.State, k ed25519Key, nonce, tool, root string) agentCheckAnswer {
	t.Helper()
	h := NewAgentCheckHandler(agentCheckConfig{
		State:      func() *fold.State { return st },
		Auth:       api.NewAgentAuth(func() *fold.State { return st }),
		ContextFor: workspaceContext(func() *fold.State { return st }),
	})
	sig := ed25519.Sign(k.priv, session.PopPreimage(nonce, http.MethodPost, agentToolPath))
	b, _ := json.Marshal(agentCheckRequest{Agent: "agent-1", Nonce: nonce, Sig: hex.EncodeToString(sig), Channel: "room-a", Tool: tool, Argv: []string{"notes.txt"}, Root: root})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, agentToolPath, bytes.NewReader(b)))
	var ans agentCheckAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &ans); err != nil {
		t.Fatalf("answer: %v %s", err, w.Body.String())
	}
	return ans
}

func TestG526AgentWire_TrustMakesMedium(t *testing.T) {
	st, keys := agentWireState(t)
	if a := g526AgentCall(t, st, keys["agent-1"], "n-g526-1", "cat", "/srv/ws-a"); a.Verdict != toolpolicy.VerdictCard || a.Class != "high" {
		t.Fatalf("untrusted root: %+v, want a high card", a)
	}
	st.SetB.WorkspaceRoots = map[string]map[string]string{"/srv/ws-a": {"root": "/srv/ws-a", "trusted": "true"}}
	if a := g526AgentCall(t, st, keys["agent-1"], "n-g526-2", "cat", "/srv/ws-a"); a.Verdict != toolpolicy.VerdictCard || a.Class != "medium" {
		t.Fatalf("trusted root: %+v, want a medium card", a)
	}
	if a := g526AgentCall(t, st, keys["agent-1"], "n-g526-3", "rm", "/srv/ws-a"); a.Verdict != toolpolicy.VerdictRefuse {
		t.Fatalf("rm: %+v, want refuse", a)
	}
}

func TestG526PersonSet_BuiltinUnderEmptyAgent(t *testing.T) {
	st := fold.NewState()
	st.SetB = &fold.SetBTables{WorkspaceRoots: map[string]map[string]string{"/srv/ws-a": {"root": "/srv/ws-a", "trusted": "true"}}}
	ctx := workspaceContext(func() *fold.State { return st })
	set := toolpolicy.ToolSet{ByAgent: map[string]map[string]toolpolicy.ToolEntry{"": toolpolicy.BuiltinTools()}}
	req := toolpolicy.Request{Raw: []string{"notes.txt"}, Tool: "cat", Root: "/srv/ws-a", Fresh: true, Context: ctx("/srv/ws-a")}
	if out := toolpolicy.Decide(req, set, nil); out.Verdict != toolpolicy.VerdictCard || out.Class != "medium" {
		t.Fatalf("trusted person call: %+v", out)
	}
	req.Root, req.Context = "/srv/ws-b", ctx("/srv/ws-b")
	if out := toolpolicy.Decide(req, set, nil); out.Class != "high" {
		t.Fatalf("untrusted person call: %+v", out)
	}
}
