package api

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"sync"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/toolpolicy"
)

// G5-18 (the project owner's ruling D121): an agent member reaches the node only with its own
// key. Every agent request carries {agent, nonce, sig}; sig is an Ed25519
// signature by the key fold.ActiveAgentKey(st, agent) returns over the same
// skein-pop-v1 preimage the session proof uses (nonce, method, path). The
// node's key, a host's key and any person's session are never accepted as an
// agent's identity. Nonces are single use per agent, held in an in-memory set
// with no timer (CONTRACT R5). Default deny: an unknown agent, a revoked or
// rotated-away key, a retired agent, a replayed nonce and a signature by the
// wrong key all refuse, and only a signed action lifts a restriction.
//
// Room gate: an agent call naming a conversation or channel is refused
// "agent_not_in_room" unless fold.AgentInChannel(st, channel, agent) is true.
// Being added to one room gives nothing in another.
//
// No secret, nonce or key ever reaches an error string, a log line or a test
// fixture beyond synthetic ids (CONTRACT 6, 11).

// Refusals of agent authentication. Compare with errors.Is. The messages are
// fixed codes and carry no argument, path, agent name or secret.
var (
	ErrAgentAuth      = errors.New("agent_auth_refused")
	ErrAgentNotInRoom = errors.New("agent_not_in_room")
	ErrAgentNonceUsed = errors.New("agent_nonce_used")
)

// AgentAuth authenticates one agent request against the fold and spends its
// nonce. It holds only the in-memory nonce set: no timer, no clock, no disk
// (CONTRACT R5). A node restart simply starts with nothing spent.
type AgentAuth struct {
	mu    sync.Mutex
	state func() *fold.State
	used  map[string]map[string]bool
}

// NewAgentAuth builds an authenticator over a fold state accessor.
func NewAgentAuth(state func() *fold.State) *AgentAuth {
	return &AgentAuth{state: state, used: map[string]map[string]bool{}}
}

// nodeKeyRefused reports whether keyHex is any enrolled node's key, active or
// retired. An agent key is never a node key (fold refuses to set one), so a
// match here means the caller is trying to pass a node key as an agent's.
func nodeKeyRefused(st *fold.State, keyHex string) bool {
	if st == nil {
		return false
	}
	for _, n := range st.Nodes {
		if n != nil && n.Key == keyHex {
			return true
		}
	}
	return false
}

// VerifyAgent checks one agent request. The signature must be by the agent's
// one active key over session.PopPreimage(nonce, method, path). The nonce is
// spent by the first attempt once the agent is known, whether or not the
// signature checks, so a proof can never be replayed and a bad signature cannot
// be retried against the same nonce.
func (a *AgentAuth) VerifyAgent(agent, nonce, method, path, sigHex string) error {
	if a == nil || a.state == nil {
		return ErrAgentAuth
	}
	if agent == "" || nonce == "" || sigHex == "" {
		return ErrAgentAuth
	}
	st := a.state()
	keyHex, ok := fold.ActiveAgentKey(st, agent)
	if !ok {
		// Unknown agent, not an agent member, revoked, rotated away or retired.
		return ErrAgentAuth
	}
	if nodeKeyRefused(st, keyHex) {
		return ErrAgentAuth
	}
	a.mu.Lock()
	set := a.used[agent]
	if set == nil {
		set = map[string]bool{}
		a.used[agent] = set
	}
	if set[nonce] {
		a.mu.Unlock()
		return ErrAgentNonceUsed
	}
	set[nonce] = true
	a.mu.Unlock()

	pub, err := hex.DecodeString(keyHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return ErrAgentAuth
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return ErrAgentAuth
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), session.PopPreimage(nonce, method, path), sig) {
		return ErrAgentAuth
	}
	return nil
}

// AgentRoomAllowed reports whether an agent call naming a room may proceed. A
// call that names no room is not room-gated here; a call that names one is
// allowed only when an admin added the agent to it with channel.agent_add. With
// no fold state there is no membership fact, so the call refuses: default deny.
func AgentRoomAllowed(st *fold.State, channel, agent string) bool {
	if channel == "" {
		return true
	}
	if st == nil {
		return false
	}
	return fold.AgentInChannel(st, channel, agent)
}

// AgentToolSet builds the effective ToolSet for one agent in one room. The set
// is keyed by agent id, so G5-04 Decide sees exactly this agent's tools and
// nothing another agent holds. Gate 5 dispatch has not landed the room tool
// table yet, so the set is empty and every call refuses: default deny. The next
// slice that lands the room table replaces the set builder and nothing else
// changes.
func AgentToolSet(st *fold.State, agent, room string) toolpolicy.ToolSet {
	return toolpolicy.ToolSet{
		Room: room,
		// G5-26 (D127): the built-in read-only tools; the route has already
		// checked the agent is in the room.
		ByAgent: map[string]map[string]toolpolicy.ToolEntry{agent: toolpolicy.BuiltinTools()},
	}
}
