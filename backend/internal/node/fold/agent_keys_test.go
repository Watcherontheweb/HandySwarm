package fold

import (
	"errors"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// akState is the set B test state with three agents (the project owner's ruling D121: many
// agent members, each its own principal) and a minor with a credential.
func akState(t *testing.T) *State {
	t.Helper()
	st := setBTestState(t)
	for _, id := range []string{"agent-2", "agent-3"} {
		st.Principals[id] = &Principal{ID: id, AccountType: AccountAgent, Rank: RankAgent, CreatedIn: st.Genesis}
	}
	st.Principals["minor-1"] = &Principal{ID: "minor-1", AccountType: AccountHuman, Rank: RankMinor, CreatedIn: st.Genesis}
	st.Credentials["cred-minor-1"] = &Credential{ID: "cred-minor-1", Principal: "minor-1", Status: CredActive, ActivatedBy: st.Genesis}
	return st
}

func akKey(c string) string { return strings.Repeat(c, 64) }

func akSet(t *testing.T, st *State, agent, key, hash string) error {
	t.Helper()
	_, err := setBApply(t, st, setBEntry(t, KindAgentKeySet, AgentKeySetBody{Agent: agent, Key: key}), hash)
	return err
}

func TestG5AgentKey_SetGivesTheAgentItsOwnKey(t *testing.T) {
	st := akState(t)
	if err := akSet(t, st, "agent-1", akKey("1"), "h1"); err != nil {
		t.Fatalf("agent_key.set: %v", err)
	}
	if k, ok := ActiveAgentKey(st, "agent-1"); !ok || k != akKey("1") {
		t.Fatalf("active key: %q %v", k, ok)
	}
	if _, ok := ActiveAgentKey(st, "agent-2"); ok {
		t.Fatal("another agent got a key it was never given")
	}
}

func TestG5AgentKey_ThreeAgentsThreeKeys(t *testing.T) {
	st := akState(t)
	for i, a := range []string{"agent-1", "agent-2", "agent-3"} {
		if err := akSet(t, st, a, akKey(string(rune('1'+i))), fmtHash(i+1)); err != nil {
			t.Fatalf("%s: %v", a, err)
		}
	}
	seen := map[string]bool{}
	for _, a := range []string{"agent-1", "agent-2", "agent-3"} {
		k, ok := ActiveAgentKey(st, a)
		if !ok || seen[k] {
			t.Fatalf("%s: key %q ok=%v (keys must be distinct)", a, k, ok)
		}
		seen[k] = true
	}
}

func TestG5AgentKey_RotateRevokesTheOldKey(t *testing.T) {
	st := akState(t)
	if err := akSet(t, st, "agent-1", akKey("1"), "h1"); err != nil {
		t.Fatal(err)
	}
	if err := akSet(t, st, "agent-1", akKey("2"), "h2"); err != nil {
		t.Fatal(err)
	}
	if k, _ := ActiveAgentKey(st, "agent-1"); k != akKey("2") {
		t.Fatalf("active key after rotation: %q", k)
	}
	if row := st.SetB.AgentKeys[akKey("1")]; row["status"] != agentKeyRevoked || row["revoked_in"] != "h2" {
		t.Fatalf("old key not revoked by the rotation: %v", row)
	}
	if err := akSet(t, st, "agent-1", akKey("1"), "h3"); !errors.Is(err, ErrAgentKeyReused) {
		t.Fatalf("a revoked key was set again: %v", err)
	}
}

func TestG5AgentKey_RevokeTakesPowerAway(t *testing.T) {
	st := akState(t)
	if err := akSet(t, st, "agent-1", akKey("1"), "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindAgentKeyRevoke, AgentKeyRevokeBody{Agent: "agent-1", Key: akKey("1")}), "h2"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, ok := ActiveAgentKey(st, "agent-1"); ok {
		t.Fatal("a revoked key is still active")
	}
	if _, err := setBApply(t, st, setBEntry(t, KindAgentKeyRevoke, AgentKeyRevokeBody{Agent: "agent-2", Key: akKey("1")}), "h3"); err == nil {
		t.Fatal("a key was revoked under the wrong agent")
	}
}

func TestG5AgentKey_MinorMayNotSet(t *testing.T) {
	st := akState(t)
	e := setBEntry(t, KindAgentKeySet, AgentKeySetBody{Agent: "agent-1", Key: akKey("1")})
	e.Signer = entry.Signer{Kind: entry.SignerCredential, ID: "cred-minor-1"}
	if _, err := setBApply(t, st, e, "h1"); err == nil {
		t.Fatal("a minor set an agent key")
	}
}

func TestG5AgentKey_OnlyForAgents(t *testing.T) {
	st := akState(t)
	if err := akSet(t, st, "coowner-1", akKey("1"), "h1"); err == nil {
		t.Fatal("a person was given an agent key")
	}
	if err := akSet(t, st, "nobody", akKey("1"), "h1"); err == nil {
		t.Fatal("an unknown principal was given an agent key")
	}
}

func TestG5AgentKey_MalformedKeyRefused(t *testing.T) {
	st := akState(t)
	for _, k := range []string{"", akKey("1")[:62], akKey("A"), akKey("g"), akKey("1") + "00"} {
		if err := akSet(t, st, "agent-1", k, "h1"); !errors.Is(err, ErrInvalidBody) {
			t.Fatalf("key %q: %v", k, err)
		}
	}
}

func TestG5AgentKey_NeverTheComputersKey(t *testing.T) {
	st := akState(t)
	if err := akSet(t, st, "agent-1", akKey("a"), "h1"); !errors.Is(err, ErrAgentKeyReused) {
		t.Fatalf("an agent was given the node's key: %v", err)
	}
}

func TestG5AgentKey_AnotherAgentsKeyRefused(t *testing.T) {
	st := akState(t)
	if err := akSet(t, st, "agent-1", akKey("1"), "h1"); err != nil {
		t.Fatal(err)
	}
	if err := akSet(t, st, "agent-2", akKey("1"), "h2"); !errors.Is(err, ErrAgentKeyReused) {
		t.Fatalf("one agent was given another agent's key: %v", err)
	}
}

func TestG5AgentKey_RetiredAgentHasNoActiveKey(t *testing.T) {
	st := akState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindAgentProfileCreate, AgentProfileCreateBody{ID: "ap-1", Principal: "agent-1", Name: "Steward"}), "h1"); err != nil {
		t.Fatal(err)
	}
	if err := akSet(t, st, "agent-1", akKey("1"), "h2"); err != nil {
		t.Fatal(err)
	}
	if _, ok := ActiveAgentKey(st, "agent-1"); !ok {
		t.Fatal("an active agent lost its key")
	}
	if _, err := setBApply(t, st, setBEntry(t, KindAgentProfileRetire, AgentProfileRetireBody{ID: "ap-1"}), "h3"); err != nil {
		t.Fatal(err)
	}
	if _, ok := ActiveAgentKey(st, "agent-1"); ok {
		t.Fatal("a retired agent still has an active key")
	}
}

// Agents join a room only when an admin adds them: creating three agents and
// their profiles puts none of them in any channel.
func TestG5AgentKey_RoomsOnlyByAdminAdd(t *testing.T) {
	st := akState(t)
	steps := []struct {
		kind string
		body any
	}{
		{KindChannelCreate, ChannelCreateBody{ID: "ch-1", Name: "Kitchen"}},
		{KindChannelCreate, ChannelCreateBody{ID: "ch-2", Name: "Workshop"}},
		{KindAgentProfileCreate, AgentProfileCreateBody{ID: "ap-1", Principal: "agent-1", Name: "Steward"}},
		{KindAgentProfileCreate, AgentProfileCreateBody{ID: "ap-2", Principal: "agent-2", Name: "Clerk"}},
		{KindAgentProfileCreate, AgentProfileCreateBody{ID: "ap-3", Principal: "agent-3", Name: "Porter"}},
	}
	for i, s := range steps {
		if _, err := setBApply(t, st, setBEntry(t, s.kind, s.body), fmtHash(i+1)); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
	}
	for _, a := range []string{"agent-1", "agent-2", "agent-3"} {
		for _, ch := range []string{"ch-1", "ch-2"} {
			if AgentInChannel(st, ch, a) {
				t.Fatalf("%s joined %s without an admin adding it", a, ch)
			}
		}
	}
	adds := []ChannelAgentAddBody{{Channel: "ch-1", Agent: "agent-1"}, {Channel: "ch-1", Agent: "agent-2"}, {Channel: "ch-2", Agent: "agent-3"}}
	for i, b := range adds {
		if _, err := setBApply(t, st, setBEntry(t, KindChannelAgentAdd, b), fmtHash(10+i)); err != nil {
			t.Fatalf("add %v: %v", b, err)
		}
	}
	want := map[string]bool{"ch-1/agent-1": true, "ch-1/agent-2": true, "ch-2/agent-3": true}
	for _, a := range []string{"agent-1", "agent-2", "agent-3"} {
		for _, ch := range []string{"ch-1", "ch-2"} {
			if got := AgentInChannel(st, ch, a); got != want[ch+"/"+a] {
				t.Fatalf("%s in %s = %v, want %v", a, ch, got, want[ch+"/"+a])
			}
		}
	}
}

func TestG5AgentKey_ShuffledArrivalSameState(t *testing.T) {
	build := func(seq []int) string {
		st := akState(t)
		ops := []AgentKeySetBody{{Agent: "agent-1", Key: akKey("1")}, {Agent: "agent-2", Key: akKey("2")}, {Agent: "agent-3", Key: akKey("3")}}
		for i, idx := range seq {
			if _, err := setBApply(t, st, setBEntry(t, KindAgentKeySet, ops[idx]), "set-"+itoa(idx)); err != nil {
				t.Fatalf("order %v step %d: %v", seq, i, err)
			}
		}
		h, err := st.Hash()
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	a, b, c := build([]int{0, 1, 2}), build([]int{2, 0, 1}), build([]int{1, 2, 0})
	if a != b || a != c {
		t.Fatalf("state differs across arrival orders: %s %s %s", a, b, c)
	}
}
