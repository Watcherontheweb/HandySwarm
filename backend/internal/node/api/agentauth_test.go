package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/toolpolicy"
)

// G5-18 tests. Synthetic ids only (CONTRACT 6, 11). No clock, no sleep, no
// network. Every refusal rule has its own negative test.

const agentTestPath = "/v1/tool/agent/check"

type agentTestKey struct {
	agent string
	priv  ed25519.PrivateKey
	hex   string
}

func newAgentTestKey(t *testing.T, agent string) agentTestKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return agentTestKey{agent: agent, priv: priv, hex: hex.EncodeToString(pub)}
}

func signAgent(t *testing.T, k agentTestKey, nonce, method, path string) string {
	t.Helper()
	sig := ed25519.Sign(k.priv, session.PopPreimage(nonce, method, path))
	return hex.EncodeToString(sig)
}

// addAgentToRoom records that an adult admin added the agent to the channel
// with channel.agent_add. The key encoding of SetBTables.ChannelAgents belongs
// to the fold, not to this slice, so the fixture writes both argument orders
// and every test reads the fact back through fold.AgentInChannel only.
func addAgentToRoom(st *fold.State, channel, agent string) {
	st.SetB.ChannelAgents[channel+":"+agent] = map[string]string{"channel": channel, "agent": agent}
	if !fold.AgentInChannel(st, channel, agent) {
		delete(st.SetB.ChannelAgents, channel+":"+agent)
		st.SetB.ChannelAgents[agent+":"+channel] = map[string]string{"channel": channel, "agent": agent}
	}
}

// agentTestState builds three agents with three keys in two rooms. agent-1 and
// agent-2 are in room-a; agent-2 and agent-3 are in room-b. Each agent is
// allowed only in its own rooms.
func agentTestState(t *testing.T) (*fold.State, map[string]agentTestKey) {
	t.Helper()
	st := fold.NewState()
	keys := map[string]agentTestKey{}
	for _, agent := range []string{"agent-1", "agent-2", "agent-3"} {
		k := newAgentTestKey(t, agent)
		keys[agent] = k
		st.Principals[agent] = &fold.Principal{ID: agent, AccountType: fold.AccountAgent}
		if st.SetB == nil {
			st.SetB = &fold.SetBTables{}
		}
		if st.SetB.AgentKeys == nil {
			st.SetB.AgentKeys = map[string]map[string]string{}
		}
		st.SetB.AgentKeys[k.hex] = map[string]string{
			"agent":  agent,
			"key":    k.hex,
			"status": "active",
		}
	}
	if st.SetB.ChannelAgents == nil {
		st.SetB.ChannelAgents = map[string]map[string]string{}
	}
	for _, pair := range [][2]string{{"room-a", "agent-1"}, {"room-a", "agent-2"}, {"room-b", "agent-2"}, {"room-b", "agent-3"}} {
		addAgentToRoom(st, pair[0], pair[1])
	}
	return st, keys
}

func agentTestAuth(st *fold.State) *AgentAuth {
	return NewAgentAuth(func() *fold.State { return st })
}

func TestG518AgentAuth_OwnKeyAccepted(t *testing.T) {
	st, keys := agentTestState(t)
	auth := agentTestAuth(st)
	for _, agent := range []string{"agent-1", "agent-2", "agent-3"} {
		sig := signAgent(t, keys[agent], "nonce-"+agent, "POST", agentTestPath)
		if err := auth.VerifyAgent(agent, "nonce-"+agent, "POST", agentTestPath, sig); err != nil {
			t.Fatalf("%s: own key refused: %v", agent, err)
		}
	}
}

func TestG518AgentAuth_OtherAgentKeyRefused(t *testing.T) {
	st, keys := agentTestState(t)
	auth := agentTestAuth(st)
	// agent-1 signs but names agent-2: the signature is checked against
	// agent-2's key and must fail.
	sig := signAgent(t, keys["agent-1"], "nonce-x", "POST", agentTestPath)
	if err := auth.VerifyAgent("agent-2", "nonce-x", "POST", agentTestPath, sig); err == nil {
		t.Fatal("agent-1 signature naming agent-2 was accepted")
	}
}

func TestG518AgentAuth_NodeKeyRefused(t *testing.T) {
	st, _ := agentTestState(t)
	nodePub, nodePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate node key: %v", err)
	}
	nodeHex := hex.EncodeToString(nodePub)
	st.Nodes["node-a"] = &fold.Node{Key: nodeHex}
	auth := agentTestAuth(st)
	// A signature by the node key is never an agent identity.
	sig := hex.EncodeToString(ed25519.Sign(nodePriv, session.PopPreimage("nonce-n", "POST", agentTestPath)))
	if err := auth.VerifyAgent("agent-1", "nonce-n", "POST", agentTestPath, sig); err == nil {
		t.Fatal("node key signature was accepted as an agent identity")
	}
	// Even an agent whose one active key is a node key is refused, even when
	// the signature itself checks against that key. The node key is enrolled as
	// a node, which is the only way it can be a node key.
	st2, keys2 := agentTestState(t)
	st2.Nodes["node-b"] = &fold.Node{Key: nodeHex}
	delete(st2.SetB.AgentKeys, keys2["agent-1"].hex)
	st2.SetB.AgentKeys[nodeHex] = map[string]string{"agent": "agent-1", "key": nodeHex, "status": "active"}
	auth2 := agentTestAuth(st2)
	sig2 := hex.EncodeToString(ed25519.Sign(nodePriv, session.PopPreimage("nonce-m", "POST", agentTestPath)))
	if err := auth2.VerifyAgent("agent-1", "nonce-m", "POST", agentTestPath, sig2); err == nil {
		t.Fatal("agent key that is a node key was accepted")
	}
}

func TestG518AgentAuth_ReplayedNonceRefused(t *testing.T) {
	st, keys := agentTestState(t)
	auth := agentTestAuth(st)
	sig := signAgent(t, keys["agent-1"], "nonce-r", "POST", agentTestPath)
	if err := auth.VerifyAgent("agent-1", "nonce-r", "POST", agentTestPath, sig); err != nil {
		t.Fatalf("first use refused: %v", err)
	}
	if err := auth.VerifyAgent("agent-1", "nonce-r", "POST", agentTestPath, sig); err == nil {
		t.Fatal("replayed nonce was accepted")
	}
}

func TestG518AgentAuth_RotatedKeyRefused(t *testing.T) {
	st, keys := agentTestState(t)
	old := keys["agent-1"]
	fresh := newAgentTestKey(t, "agent-1")
	// Rotating away: the old key row is gone and the new key is active.
	delete(st.SetB.AgentKeys, old.hex)
	st.SetB.AgentKeys[fresh.hex] = map[string]string{"agent": "agent-1", "key": fresh.hex, "status": "active"}
	auth := agentTestAuth(st)
	oldSig := signAgent(t, old, "nonce-old", "POST", agentTestPath)
	if err := auth.VerifyAgent("agent-1", "nonce-old", "POST", agentTestPath, oldSig); err == nil {
		t.Fatal("rotated-away key was accepted")
	}
	newSig := signAgent(t, fresh, "nonce-new", "POST", agentTestPath)
	if err := auth.VerifyAgent("agent-1", "nonce-new", "POST", agentTestPath, newSig); err != nil {
		t.Fatalf("new key refused after rotation: %v", err)
	}
}

func TestG518AgentAuth_RevokedKeyRefused(t *testing.T) {
	st, keys := agentTestState(t)
	st.SetB.AgentKeys[keys["agent-1"].hex]["status"] = "revoked"
	auth := agentTestAuth(st)
	sig := signAgent(t, keys["agent-1"], "nonce-v", "POST", agentTestPath)
	if err := auth.VerifyAgent("agent-1", "nonce-v", "POST", agentTestPath, sig); err == nil {
		t.Fatal("revoked key was accepted")
	}
}

func TestG518AgentAuth_RetiredAgentRefused(t *testing.T) {
	st, keys := agentTestState(t)
	st.SetB.AgentProfiles = map[string]map[string]string{
		"agent-1": {"principal": "agent-1", "status": "retired"},
	}
	auth := agentTestAuth(st)
	sig := signAgent(t, keys["agent-1"], "nonce-ret", "POST", agentTestPath)
	if err := auth.VerifyAgent("agent-1", "nonce-ret", "POST", agentTestPath, sig); err == nil {
		t.Fatal("retired agent was accepted")
	}
}

func TestG518AgentAuth_UnknownAgentRefused(t *testing.T) {
	st, keys := agentTestState(t)
	auth := agentTestAuth(st)
	sig := signAgent(t, keys["agent-1"], "nonce-u", "POST", agentTestPath)
	if err := auth.VerifyAgent("agent-9", "nonce-u", "POST", agentTestPath, sig); err == nil {
		t.Fatal("unknown agent was accepted")
	}
}

func TestG518AgentAuth_PersonSessionRefused(t *testing.T) {
	st, keys := agentTestState(t)
	// A person is not an agent member: no agent key is ever active for them.
	st.Principals["owner-1"] = &fold.Principal{ID: "owner-1", AccountType: "person"}
	auth := agentTestAuth(st)
	sig := signAgent(t, keys["agent-1"], "nonce-p", "POST", agentTestPath)
	if err := auth.VerifyAgent("owner-1", "nonce-p", "POST", agentTestPath, sig); err == nil {
		t.Fatal("a person's session was accepted as an agent identity")
	}
}

func TestG518AgentAuth_BadSignatureRefused(t *testing.T) {
	st, keys := agentTestState(t)
	auth := agentTestAuth(st)
	// A signature over a different path is refused: the preimage binds method
	// and path.
	sig := signAgent(t, keys["agent-1"], "nonce-b", "POST", "/v1/tool/check")
	if err := auth.VerifyAgent("agent-1", "nonce-b", "POST", agentTestPath, sig); err == nil {
		t.Fatal("signature over another path was accepted")
	}
}

func TestG518AgentRoom_OwnRoomAllowed(t *testing.T) {
	st, _ := agentTestState(t)
	for _, pair := range [][2]string{{"room-a", "agent-1"}, {"room-a", "agent-2"}, {"room-b", "agent-2"}, {"room-b", "agent-3"}} {
		if !AgentRoomAllowed(st, pair[0], pair[1]) {
			t.Fatalf("%s not allowed in %s", pair[1], pair[0])
		}
	}
}

func TestG518AgentRoom_OtherRoomRefused(t *testing.T) {
	st, _ := agentTestState(t)
	if AgentRoomAllowed(st, "room-b", "agent-1") {
		t.Fatal("agent-1 was allowed in room-b")
	}
	if AgentRoomAllowed(st, "room-a", "agent-3") {
		t.Fatal("agent-3 was allowed in room-a")
	}
	if AgentRoomAllowed(st, "room-c", "agent-1") {
		t.Fatal("agent-1 was allowed in an unknown room")
	}
}

func TestG518AgentToolSet_KeyedByAgent(t *testing.T) {
	st, _ := agentTestState(t)
	ts := AgentToolSet(st, "agent-1", "room-a")
	if ts.Room != "room-a" {
		t.Fatalf("room not carried: %q", ts.Room)
	}
	if _, ok := ts.ByAgent["agent-1"]; !ok {
		t.Fatal("tool set is not keyed by the agent id")
	}
	if _, ok := ts.ByAgent["agent-2"]; ok {
		t.Fatal("tool set leaks another agent's key")
	}
	// G5-26 (D127): the built-in read-only tools, nothing else.
	eff := ts.Effective("agent-1")
	if len(eff) != len(toolpolicy.BuiltinTools()) || !eff["cat"].Allowed {
		t.Fatalf("agent tool set is not the built-in set: %v", eff)
	}
	if _, ok := eff["rm"]; ok {
		t.Fatal("rm offered to an agent")
	}
}
