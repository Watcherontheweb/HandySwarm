package fold

import (
	"encoding/hex"
	"fmt"

	"skeinworks/shim/internal/node/entry"
)

// Agent keys (G5-17, the project owner's ruling D121): every agent member has its own
// Ed25519 key, set by an adult admin with a signed entry. An agent never acts
// with a node's (the computer's) key, and a key is never reused: not another
// agent's, not a node's, not one that was ever set before. Setting a new key
// for an agent revokes its previous one in the same entry; revoking only takes
// power away. A key is 64 lowercase hex characters (32 bytes), as node keys are.
const (
	KindAgentKeySet    = "agent_key.set"
	KindAgentKeyRevoke = "agent_key.revoke"

	agentKeyActive  = "active"
	agentKeyRevoked = "revoked"
)

// ErrAgentKeyReused refuses a key that is a node's key or was ever set before.
var ErrAgentKeyReused = fmt.Errorf("%w: key_reused", ErrConflict)

// AgentKeySetBody is the body of agent_key.set.
type AgentKeySetBody struct {
	Agent string `json:"agent"`
	Key   string `json:"key"`
}

// AgentKeyRevokeBody is the body of agent_key.revoke.
type AgentKeyRevokeBody struct {
	Agent string `json:"agent"`
	Key   string `json:"key"`
}

func init() {
	registerKind(KindAgentKeySet, applyAgentKeySet)
	registerKind(KindAgentKeyRevoke, applyAgentKeyRevoke)
}

// validAgentKey reports whether k is 64 lowercase hex characters.
func validAgentKey(k string) bool {
	if len(k) != 64 {
		return false
	}
	for _, c := range k {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	b, err := hex.DecodeString(k)
	return err == nil && len(b) == 32
}

func (tb *SetBTables) agentKeys() map[string]map[string]string {
	if tb.AgentKeys == nil {
		tb.AgentKeys = map[string]map[string]string{}
	}
	return tb.AgentKeys
}

// isNodeKey reports whether k is any enrolled node's key, active or retired.
func isNodeKey(st *State, k string) bool {
	if _, ok := st.Nodes[k]; ok {
		return true
	}
	for _, n := range st.Nodes {
		if n != nil && n.Key == k {
			return true
		}
	}
	return false
}

func applyAgentKeySet(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b AgentKeySetBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.Agent == "" || !validAgentKey(b.Key) {
		return nil, fmt.Errorf("%w: agent and a 32-byte hex key are required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	if err := setBPrincipal(st, e, b.Agent, true); err != nil {
		return nil, err
	}
	if isNodeKey(st, b.Key) {
		return nil, ErrAgentKeyReused
	}
	tb := st.setBTables()
	return setBCommit(st, e, hash, author, true, "agent-key:"+b.Agent, func() error {
		keys := tb.agentKeys()
		if _, used := keys[b.Key]; used {
			return ErrAgentKeyReused
		}
		for _, row := range keys {
			if row["agent"] == b.Agent && row["status"] == agentKeyActive {
				row["status"] = agentKeyRevoked
				row["revoked_in"] = hash
			}
		}
		keys[b.Key] = map[string]string{"agent": b.Agent, "key": b.Key, "set_in": hash, "status": agentKeyActive}
		return nil
	})
}

func applyAgentKeyRevoke(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b AgentKeyRevokeBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.Agent == "" || !validAgentKey(b.Key) {
		return nil, fmt.Errorf("%w: agent and a 32-byte hex key are required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	tb := st.setBTables()
	return setBCommit(st, e, hash, author, false, "agent-key:"+b.Agent, func() error {
		row := tb.agentKeys()[b.Key]
		if row == nil || row["agent"] != b.Agent {
			return fmt.Errorf("%w: unknown agent key", ErrNotAuthorized)
		}
		if row["status"] != agentKeyActive {
			return fmt.Errorf("%w: agent key already revoked", ErrConflict)
		}
		row["status"] = agentKeyRevoked
		row["revoked_in"] = hash
		return nil
	})
}

// ActiveAgentKey returns the agent's one active key. It answers false when the
// principal is not an agent, when the key was revoked or replaced, or when the
// agent has agent profiles and none of them is active (a retired agent).
func ActiveAgentKey(st *State, agent string) (string, bool) {
	p := st.Principals[agent]
	if p == nil || p.AccountType != AccountAgent || st.SetB == nil {
		return "", false
	}
	profiles, active := 0, 0
	for _, prof := range st.SetB.AgentProfiles {
		if prof["principal"] == agent {
			profiles++
			if prof["status"] == setBStatusActive {
				active++
			}
		}
	}
	if profiles > 0 && active == 0 {
		return "", false
	}
	for k, row := range st.SetB.AgentKeys {
		if row["agent"] == agent && row["status"] == agentKeyActive {
			return k, true
		}
	}
	return "", false
}

// AgentInChannel reports whether an admin added the agent to the channel with
// channel.agent_add. Creating an agent or its profile adds it to no channel.
func AgentInChannel(st *State, channel, agent string) bool {
	if st.SetB == nil {
		return false
	}
	_, ok := st.SetB.ChannelAgents[setBAgentID(channel, agent)]
	return ok
}
