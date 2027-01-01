package fold

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/genesis"
)

// setBTestState returns a solo-mode state with an owner principal, an active
// owner credential and a couple of other principals, ready for set B fold
// rules. It is built by hand so the tests exercise the fold rules directly
// without needing a full genesis log.
func setBTestState(t *testing.T) *State {
	t.Helper()
	st := NewState()
	st.Household = "household-1"
	st.Genesis = "genesis-hash"
	st.Owner = "owner-1"
	st.Mode = genesis.ModeSolo
	st.Principals["owner-1"] = &Principal{ID: "owner-1", AccountType: AccountHuman, Rank: RankOwner, CreatedIn: st.Genesis}
	st.Principals["coowner-1"] = &Principal{ID: "coowner-1", AccountType: AccountHuman, Rank: RankCoOwner, CreatedIn: st.Genesis}
	st.Principals["agent-1"] = &Principal{ID: "agent-1", AccountType: AccountAgent, Rank: RankAgent, CreatedIn: st.Genesis}
	st.Credentials["cred-owner-1"] = &Credential{ID: "cred-owner-1", Principal: "owner-1", Status: CredActive, ActivatedBy: st.Genesis}
	st.Nodes[strings.Repeat("a", 64)] = &Node{Key: strings.Repeat("a", 64), Tier: TierTrusted, EnrolledIn: st.Genesis}
	return st
}

// setBEntry builds an owner-credential-signed entry with the given kind and
// body. The body is marshalled strictly; a body with an unknown field (such as
// a message field) is refused by the fold rule, not here.
func setBEntry(t *testing.T, kind string, body any) entry.Entry {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	return entry.Entry{
		V:         1,
		Kind:      kind,
		Household: "household-1",
		Signer:    entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner-1"},
		SignerSeq: 1,
		Parents:   []string{"genesis-hash"},
		Body:      raw,
	}
}

func setBApply(t *testing.T, st *State, e entry.Entry, hash string) ([]Event, error) {
	t.Helper()
	f, ok := kinds[e.Kind]
	if !ok {
		t.Fatalf("kind %q is not registered", e.Kind)
	}
	return f(st, e, hash)
}

func TestG3FoldSetB_WorkspaceCreateApplies(t *testing.T) {
	st := setBTestState(t)
	e := setBEntry(t, KindWorkspaceCreate, WorkspaceCreateBody{ID: "ws-1", Name: "Home"})
	if _, err := setBApply(t, st, e, "h1"); err != nil {
		t.Fatalf("workspace.create: %v", err)
	}
	w := st.SetB.Workspaces["ws-1"]
	if w == nil || w["name"] != "Home" || w["status"] != setBStatusActive {
		t.Fatalf("workspace row wrong: %#v", w)
	}
}

func TestG3FoldSetB_WorkspaceRenameApplies(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindWorkspaceCreate, WorkspaceCreateBody{ID: "ws-1", Name: "Home"}), "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindWorkspaceRename, WorkspaceRenameBody{ID: "ws-1", Name: "Cabin"}), "h2"); err != nil {
		t.Fatalf("workspace.rename: %v", err)
	}
	if st.SetB.Workspaces["ws-1"]["name"] != "Cabin" {
		t.Fatalf("rename did not apply: %#v", st.SetB.Workspaces["ws-1"])
	}
}

func TestG3FoldSetB_WorkspaceArchiveApplies(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindWorkspaceCreate, WorkspaceCreateBody{ID: "ws-1", Name: "Home"}), "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindWorkspaceArchive, WorkspaceArchiveBody{ID: "ws-1"}), "h2"); err != nil {
		t.Fatalf("workspace.archive: %v", err)
	}
	if st.SetB.Workspaces["ws-1"]["status"] != setBStatusArchived {
		t.Fatalf("archive did not apply: %#v", st.SetB.Workspaces["ws-1"])
	}
}

func TestG3FoldSetB_MemberAddApplies(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindWorkspaceCreate, WorkspaceCreateBody{ID: "ws-1", Name: "Home"}), "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindMemberAdd, MemberAddBody{Workspace: "ws-1", Principal: "coowner-1"}), "h2"); err != nil {
		t.Fatalf("member.add: %v", err)
	}
	id := SetBMemberID("ws-1", "coowner-1")
	if st.SetB.Members[id] == nil {
		t.Fatalf("member row missing: %s", id)
	}
}

func TestG3FoldSetB_MemberRemoveApplies(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindWorkspaceCreate, WorkspaceCreateBody{ID: "ws-1", Name: "Home"}), "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindMemberAdd, MemberAddBody{Workspace: "ws-1", Principal: "coowner-1"}), "h2"); err != nil {
		t.Fatal(err)
	}
	id := SetBMemberID("ws-1", "coowner-1")
	if _, err := setBApply(t, st, setBEntry(t, KindMemberRemove, MemberRemoveBody{Workspace: "ws-1", Principal: "coowner-1"}), "h3"); err != nil {
		t.Fatalf("member.remove: %v", err)
	}
	if st.SetB.Members[id]["status"] != setBStatusDeleted {
		t.Fatalf("remove did not apply: %#v", st.SetB.Members[id])
	}
}

func TestG3FoldSetB_RoleCreateApplies(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindRoleCreate, RoleCreateBody{ID: "role-1", Name: "Reader"}), "h1"); err != nil {
		t.Fatalf("role.create: %v", err)
	}
	if st.SetB.Roles["role-1"] == nil {
		t.Fatal("role row missing")
	}
}

func TestG3FoldSetB_RoleEditApplies(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindRoleCreate, RoleCreateBody{ID: "role-1", Name: "Reader"}), "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindRoleEdit, RoleEditBody{ID: "role-1", Name: "Viewer"}), "h2"); err != nil {
		t.Fatalf("role.edit: %v", err)
	}
	if st.SetB.Roles["role-1"]["name"] != "Viewer" {
		t.Fatalf("edit did not apply: %#v", st.SetB.Roles["role-1"])
	}
}

func TestG3FoldSetB_RoleDeleteApplies(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindRoleCreate, RoleCreateBody{ID: "role-1", Name: "Reader"}), "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindRoleDelete, RoleDeleteBody{ID: "role-1"}), "h2"); err != nil {
		t.Fatalf("role.delete: %v", err)
	}
	if st.SetB.Roles["role-1"]["status"] != setBStatusDeleted {
		t.Fatalf("delete did not apply: %#v", st.SetB.Roles["role-1"])
	}
}

func TestG3FoldSetB_RolePermissionSetApplies(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindRoleCreate, RoleCreateBody{ID: "role-1", Name: "Reader"}), "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindRolePermissionSet, RolePermissionSetBody{Role: "role-1", Permission: "read"}), "h2"); err != nil {
		t.Fatalf("role_permission.set: %v", err)
	}
	if !setBRoleHasPermission(st.SetB, "role-1", "read") {
		t.Fatal("permission not set")
	}
}

func TestG3FoldSetB_RolePermissionUnsetApplies(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindRoleCreate, RoleCreateBody{ID: "role-1", Name: "Reader"}), "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindRolePermissionSet, RolePermissionSetBody{Role: "role-1", Permission: "read"}), "h2"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindRolePermissionUnset, RolePermissionUnsetBody{Role: "role-1", Permission: "read"}), "h3"); err != nil {
		t.Fatalf("role_permission.unset: %v", err)
	}
	if setBRoleHasPermission(st.SetB, "role-1", "read") {
		t.Fatal("permission not unset")
	}
}

func TestG3FoldSetB_MemberRoleAssignApplies(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindWorkspaceCreate, WorkspaceCreateBody{ID: "ws-1", Name: "Home"}), "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindMemberAdd, MemberAddBody{Workspace: "ws-1", Principal: "coowner-1"}), "h2"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindRoleCreate, RoleCreateBody{ID: "role-1", Name: "Reader"}), "h3"); err != nil {
		t.Fatal(err)
	}
	member := SetBMemberID("ws-1", "coowner-1")
	if _, err := setBApply(t, st, setBEntry(t, KindMemberRoleAssign, MemberRoleAssignBody{Member: member, Role: "role-1"}), "h4"); err != nil {
		t.Fatalf("member_role.assign: %v", err)
	}
	if st.SetB.MemberRoles[setBMemberRoleID(member, "role-1")] == nil {
		t.Fatal("member role not assigned")
	}
}

func TestG3FoldSetB_MemberRoleUnassignApplies(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindWorkspaceCreate, WorkspaceCreateBody{ID: "ws-1", Name: "Home"}), "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindMemberAdd, MemberAddBody{Workspace: "ws-1", Principal: "coowner-1"}), "h2"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindRoleCreate, RoleCreateBody{ID: "role-1", Name: "Reader"}), "h3"); err != nil {
		t.Fatal(err)
	}
	member := SetBMemberID("ws-1", "coowner-1")
	if _, err := setBApply(t, st, setBEntry(t, KindMemberRoleAssign, MemberRoleAssignBody{Member: member, Role: "role-1"}), "h4"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindMemberRoleUnassign, MemberRoleUnassignBody{Member: member, Role: "role-1"}), "h5"); err != nil {
		t.Fatalf("member_role.unassign: %v", err)
	}
	if _, exists := st.SetB.MemberRoles[setBMemberRoleID(member, "role-1")]; exists {
		t.Fatal("member role not unassigned")
	}
}

func TestG3FoldSetB_ChannelCreateApplies(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindChannelCreate, ChannelCreateBody{ID: "ch-1", Name: "General"}), "h1"); err != nil {
		t.Fatalf("channel.create: %v", err)
	}
	if st.SetB.Channels["ch-1"] == nil {
		t.Fatal("channel row missing")
	}
}

func TestG3FoldSetB_ChannelArchiveApplies(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindChannelCreate, ChannelCreateBody{ID: "ch-1", Name: "General"}), "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindChannelArchive, ChannelArchiveBody{ID: "ch-1"}), "h2"); err != nil {
		t.Fatalf("channel.archive: %v", err)
	}
	if st.SetB.Channels["ch-1"]["status"] != setBStatusArchived {
		t.Fatalf("archive did not apply: %#v", st.SetB.Channels["ch-1"])
	}
}

func TestG3FoldSetB_ChannelRecipientAddApplies(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindChannelCreate, ChannelCreateBody{ID: "ch-1", Name: "General"}), "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindChannelRecipientAdd, ChannelRecipientAddBody{Channel: "ch-1", Principal: "coowner-1"}), "h2"); err != nil {
		t.Fatalf("channel_recipient.add: %v", err)
	}
	if st.SetB.ChannelRecipients[setBRecipientID("ch-1", "coowner-1")] == nil {
		t.Fatal("recipient missing")
	}
}

func TestG3FoldSetB_ChannelRecipientRemoveApplies(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindChannelCreate, ChannelCreateBody{ID: "ch-1", Name: "General"}), "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindChannelRecipientAdd, ChannelRecipientAddBody{Channel: "ch-1", Principal: "coowner-1"}), "h2"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindChannelRecipientRemove, ChannelRecipientRemoveBody{Channel: "ch-1", Principal: "coowner-1"}), "h3"); err != nil {
		t.Fatalf("channel_recipient.remove: %v", err)
	}
	if _, exists := st.SetB.ChannelRecipients[setBRecipientID("ch-1", "coowner-1")]; exists {
		t.Fatal("recipient not removed")
	}
}

func TestG3FoldSetB_ChannelAgentAddApplies(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindChannelCreate, ChannelCreateBody{ID: "ch-1", Name: "General"}), "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindChannelAgentAdd, ChannelAgentAddBody{Channel: "ch-1", Agent: "agent-1"}), "h2"); err != nil {
		t.Fatalf("channel_agent.add: %v", err)
	}
	if st.SetB.ChannelAgents[setBAgentID("ch-1", "agent-1")] == nil {
		t.Fatal("channel agent missing")
	}
}

func TestG3FoldSetB_ChannelAgentRemoveApplies(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindChannelCreate, ChannelCreateBody{ID: "ch-1", Name: "General"}), "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindChannelAgentAdd, ChannelAgentAddBody{Channel: "ch-1", Agent: "agent-1"}), "h2"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindChannelAgentRemove, ChannelAgentRemoveBody{Channel: "ch-1", Agent: "agent-1"}), "h3"); err != nil {
		t.Fatalf("channel_agent.remove: %v", err)
	}
	if _, exists := st.SetB.ChannelAgents[setBAgentID("ch-1", "agent-1")]; exists {
		t.Fatal("channel agent not removed")
	}
}

func TestG3FoldSetB_AgentProfileCreateApplies(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindAgentProfileCreate, AgentProfileCreateBody{ID: "ap-1", Principal: "agent-1", Name: "Helper"}), "h1"); err != nil {
		t.Fatalf("agent_profile.create: %v", err)
	}
	if st.SetB.AgentProfiles["ap-1"] == nil {
		t.Fatal("agent profile missing")
	}
}

func TestG3FoldSetB_AgentProfileEditApplies(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindAgentProfileCreate, AgentProfileCreateBody{ID: "ap-1", Principal: "agent-1", Name: "Helper"}), "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindAgentProfileEdit, AgentProfileEditBody{ID: "ap-1", Name: "Assistant"}), "h2"); err != nil {
		t.Fatalf("agent_profile.edit: %v", err)
	}
	if st.SetB.AgentProfiles["ap-1"]["name"] != "Assistant" {
		t.Fatalf("edit did not apply: %#v", st.SetB.AgentProfiles["ap-1"])
	}
}

func TestG3FoldSetB_AgentProfileRetireApplies(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindAgentProfileCreate, AgentProfileCreateBody{ID: "ap-1", Principal: "agent-1", Name: "Helper"}), "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindAgentProfileRetire, AgentProfileRetireBody{ID: "ap-1"}), "h2"); err != nil {
		t.Fatalf("agent_profile.retire: %v", err)
	}
	if st.SetB.AgentProfiles["ap-1"]["status"] != setBStatusRetired {
		t.Fatalf("retire did not apply: %#v", st.SetB.AgentProfiles["ap-1"])
	}
}

// TestG3FoldSetB_RaisingEditIsPendingInMulti checks plan 3.4: in multi-user
// mode an edit that raises anyone's powers is a pending change, not applied at
// once. The multi-user approval flow itself lands in G3-28; until then this
// test only checks the pending record is written and the change is not applied.
func TestG3FoldSetB_RaisingEditIsPendingInMulti(t *testing.T) {
	st := setBTestState(t)
	st.Mode = "multi"
	if _, err := setBApply(t, st, setBEntry(t, KindWorkspaceCreate, WorkspaceCreateBody{ID: "ws-1", Name: "Home"}), "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindMemberAdd, MemberAddBody{Workspace: "ws-1", Principal: "coowner-1"}), "h2"); err != nil {
		t.Fatalf("member.add: %v", err)
	}
	id := SetBMemberID("ws-1", "coowner-1")
	if st.SetB != nil {
		if _, exists := st.SetB.Members[id]; exists {
			t.Fatalf("raising change applied at once in multi mode: %#v", st.SetB.Members[id])
		}
	}
	p := st.Pending["h2"]
	if p == nil || p.Status != PendingOpen || p.Kind != KindMemberAdd {
		t.Fatalf("pending change not recorded: %#v", p)
	}
}

// TestG3FoldSetB_ReductionAppliesAtOnce checks that removing power is not
// pending even in multi-user mode.
func TestG3FoldSetB_ReductionAppliesAtOnce(t *testing.T) {
	st := setBTestState(t)
	st.Mode = "multi"
	if _, err := setBApply(t, st, setBEntry(t, KindWorkspaceCreate, WorkspaceCreateBody{ID: "ws-1", Name: "Home"}), "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindMemberAdd, MemberAddBody{Workspace: "ws-1", Principal: "coowner-1"}), "h2"); err != nil {
		t.Fatal(err)
	}
	// Approve the pending member.add by hand so there is a member to remove.
	id := SetBMemberID("ws-1", "coowner-1")
	if st.SetB == nil {
		st.SetB = &SetBTables{Members: map[string]map[string]string{}}
	}
	if st.SetB.Members == nil {
		st.SetB.Members = map[string]map[string]string{}
	}
	st.SetB.Members[id] = map[string]string{"id": id, "workspace": "ws-1", "principal": "coowner-1", "status": setBStatusActive}
	delete(st.Pending, "h2")
	if _, err := setBApply(t, st, setBEntry(t, KindMemberRemove, MemberRemoveBody{Workspace: "ws-1", Principal: "coowner-1"}), "h3"); err != nil {
		t.Fatalf("member.remove: %v", err)
	}
	if st.SetB.Members[id]["status"] != setBStatusDeleted {
		t.Fatalf("reduction did not apply at once: %#v", st.SetB.Members[id])
	}
	if _, exists := st.Pending["h3"]; exists {
		t.Fatal("reduction was made pending")
	}
}

// TestG3FoldSetB_UnknownPrincipalRefused checks that a principal reference
// must name an existing principal.
func TestG3FoldSetB_UnknownPrincipalRefused(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindWorkspaceCreate, WorkspaceCreateBody{ID: "ws-1", Name: "Home"}), "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindMemberAdd, MemberAddBody{Workspace: "ws-1", Principal: "nobody"}), "h2"); err == nil {
		t.Fatal("unknown principal was accepted")
	}
}

// TestG3FoldSetB_AgentOnlyAsAgent checks that agents are referenced only as
// agents: a person field refuses an agent and an agent field refuses a person.
func TestG3FoldSetB_AgentOnlyAsAgent(t *testing.T) {
	st := setBTestState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindChannelCreate, ChannelCreateBody{ID: "ch-1", Name: "General"}), "h1"); err != nil {
		t.Fatal(err)
	}
	// An agent in a person field is refused.
	if _, err := setBApply(t, st, setBEntry(t, KindChannelRecipientAdd, ChannelRecipientAddBody{Channel: "ch-1", Principal: "agent-1"}), "h2"); err == nil {
		t.Fatal("agent accepted in a person field")
	}
	// A person in an agent field is refused.
	if _, err := setBApply(t, st, setBEntry(t, KindChannelAgentAdd, ChannelAgentAddBody{Channel: "ch-1", Agent: "coowner-1"}), "h3"); err == nil {
		t.Fatal("person accepted in an agent field")
	}
}

// TestG3FoldSetB_NoContentInBodies checks the ruled rule that no set B body
// carries message content: a body with a message, body or text field is
// refused and leaves the state unchanged.
func TestG3FoldSetB_NoContentInBodies(t *testing.T) {
	for _, field := range forbiddenBodyFields {
		st := setBTestState(t)
		before, err := st.Hash()
		if err != nil {
			t.Fatal(err)
		}
		raw := json.RawMessage(`{"id":"ws-1","name":"Home","` + field + `":"not content here"}`)
		e := entry.Entry{
			V: 1, Kind: KindWorkspaceCreate, Household: "household-1",
			Signer:  entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner-1"},
			Parents: []string{"genesis-hash"}, Body: raw,
		}
		if _, err := setBApply(t, st, e, "h1"); err == nil {
			t.Fatalf("body with a %q field was accepted", field)
		}
		if st.SetB != nil {
			if _, ok := st.SetB.Workspaces["ws-1"]; ok {
				t.Fatalf("refused body still changed the state (%q field)", field)
			}
		}
		after, err := st.Hash()
		if err != nil {
			t.Fatal(err)
		}
		if before != after {
			t.Fatalf("refused body still changed the state hash (%q field)", field)
		}
	}
	if f, bad := SetBForbiddenField([]string{"id", "message"}); !bad || f != "message" {
		t.Fatalf("SetBForbiddenField wrong: %q %v", f, bad)
	}
	if _, bad := SetBForbiddenField([]string{"id", "name"}); bad {
		t.Fatal("SetBForbiddenField refused a non-content field")
	}
}

// TestG3FoldSetB_ThreeNode is a local determinism check: the same set B
// operations applied in different orders to three states give the same fold
// state hash. The full netsim.ThreeNode run lands with the shared three-node
// harness; this test keeps the rule executable inside the fold package, which
// may not import netsim.
func TestG3FoldSetB_ThreeNode(t *testing.T) {
	build := func(order int) *State {
		st := setBTestState(t)
		ops := []struct {
			kind string
			body any
		}{
			{KindWorkspaceCreate, WorkspaceCreateBody{ID: "ws-1", Name: "Home"}},
			{KindRoleCreate, RoleCreateBody{ID: "role-1", Name: "Reader"}},
			{KindMemberAdd, MemberAddBody{Workspace: "ws-1", Principal: "coowner-1"}},
			{KindChannelCreate, ChannelCreateBody{ID: "ch-1", Name: "General"}},
		}
		// order 0: as listed; order 1: roles and channels before the workspace;
		// order 2: workspace, channel, role, member. All orders respect the
		// dependencies (workspace before member).
		var seq []int
		switch order {
		case 0:
			seq = []int{0, 1, 2, 3}
		case 1:
			seq = []int{1, 3, 0, 2}
		default:
			seq = []int{0, 3, 1, 2}
		}
		for i, idx := range seq {
			op := ops[idx]
			if _, err := setBApply(t, st, setBEntry(t, op.kind, op.body), fmtHash(i+1)); err != nil {
				t.Fatalf("order %d op %d: %v", order, idx, err)
			}
		}
		return st
	}
	h0, err := build(0).Hash()
	if err != nil {
		t.Fatal(err)
	}
	h1, err := build(1).Hash()
	if err != nil {
		t.Fatal(err)
	}
	h2, err := build(2).Hash()
	if err != nil {
		t.Fatal(err)
	}
	if h0 != h1 || h0 != h2 {
		t.Fatalf("fold state hash differs across orders: %s %s %s", h0, h1, h2)
	}
}

// TestG3FoldSetB_StateG3NoBehaviourConflict checks that the set B kinds are
// registered by their owning slice (G3-17). The skip that used to sit here
// named internal/node/fold/state_g3_test.go (owned by G3-01), whose
// TestG3FoldStateG3_NoBehaviour wanted the set B kinds unregistered. That test
// no longer asserts it: since G3-FX1 it skips any kind that is already
// registered and only requires ErrUnknownKind for the kinds no slice has
// registered yet, so the two agree and the registration check is the true one.
func TestG3FoldSetB_StateG3NoBehaviourConflict(t *testing.T) {
	for _, k := range []string{
		KindWorkspaceCreate, KindMemberRemove, KindRoleCreate, KindRoleDelete,
		KindRolePermissionSet, KindChannelCreate, KindChannelRecipientRemove, KindChannelAgentRemove,
	} {
		if _, ok := kinds[k]; !ok {
			t.Errorf("kind %q is not registered by G3-17", k)
		}
	}
}

func fmtHash(n int) string {
	return "h" + itoa(n)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// G3-54 (D54): the serving node may sign the flag-1 kinds (channel create,
// recipient add and remove without a role) for a live session it serves,
// when the session's person may make the write; nothing else.

var setBNodeKey = strings.Repeat("a", 64)

func setBNodeEntry(t *testing.T, kind string, body any) entry.Entry {
	t.Helper()
	e := setBEntry(t, kind, body)
	e.Signer = entry.Signer{Kind: entry.SignerNode, ID: setBNodeKey}
	return e
}

func setBSess() *SetBSession {
	return &SetBSession{ID: "sess-1", Principal: "owner-1", Node: setBNodeKey, CertPos: 0}
}

// setBNodeState has channel ch-1 with the owner as a recipient, and an active
// credential for the co-owner who is not a recipient.
func setBNodeState(t *testing.T) *State {
	t.Helper()
	st := setBTestState(t)
	st.Credentials["cred-co-1"] = &Credential{ID: "cred-co-1", Principal: "coowner-1", Status: CredActive, ActivatedBy: st.Genesis}
	for i, e := range []entry.Entry{
		setBEntry(t, KindChannelCreate, ChannelCreateBody{ID: "ch-1", Name: "General"}),
		setBEntry(t, KindChannelRecipientAdd, ChannelRecipientAddBody{Channel: "ch-1", Principal: "owner-1"}),
	} {
		if _, err := setBApply(t, st, e, "seed-"+string(rune('a'+i))); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

func TestG3FoldSetB_NodeSignedFlagOneApplies(t *testing.T) {
	st := setBNodeState(t)
	create := setBNodeEntry(t, KindChannelCreate, ChannelCreateBody{ID: "ch-2", Name: "Chat", Session: setBSess()})
	if _, err := setBApply(t, st, create, "n1"); err != nil || st.SetB.Channels["ch-2"] == nil {
		t.Fatalf("node-signed channel.create: %v", err)
	}
	var got ChannelCreateBody
	if err := json.Unmarshal(create.Body, &got); err != nil || got.Session == nil || got.Session.ID != "sess-1" {
		t.Fatalf("the entry does not record the session: %+v", got.Session)
	}
	add := setBNodeEntry(t, KindChannelRecipientAdd, ChannelRecipientAddBody{Channel: "ch-1", Principal: "coowner-1", Session: setBSess()})
	if _, err := setBApply(t, st, add, "n2"); err != nil {
		t.Fatalf("node-signed recipient add: %v", err)
	}
	rm := setBNodeEntry(t, KindChannelRecipientRemove, ChannelRecipientRemoveBody{Channel: "ch-1", Principal: "coowner-1", Session: setBSess()})
	if _, err := setBApply(t, st, rm, "n3"); err != nil {
		t.Fatalf("node-signed recipient remove: %v", err)
	}
}

func TestG3FoldSetB_NodeSignedRefusals(t *testing.T) {
	sess := func(f func(*SetBSession)) *SetBSession { s := setBSess(); f(s); return s }
	cases := map[string]struct {
		prep func(*State)
		e    func(t *testing.T) entry.Entry
	}{
		"inactive node": {func(st *State) { st.Nodes[setBNodeKey].Status = NodeRetired }, func(t *testing.T) entry.Entry {
			return setBNodeEntry(t, KindChannelCreate, ChannelCreateBody{ID: "ch-2", Name: "x", Session: setBSess()})
		}},
		"no session recorded": {nil, func(t *testing.T) entry.Entry {
			return setBNodeEntry(t, KindChannelCreate, ChannelCreateBody{ID: "ch-2", Name: "x"})
		}},
		"revoked session": {func(st *State) { st.RevokedSessions["sess-1"] = "r" }, func(t *testing.T) entry.Entry {
			return setBNodeEntry(t, KindChannelCreate, ChannelCreateBody{ID: "ch-2", Name: "x", Session: setBSess()})
		}},
		"session ended by revoke_all": {func(st *State) { st.SessionsRevokedAt["owner-1"] = 0 }, func(t *testing.T) entry.Entry {
			return setBNodeEntry(t, KindChannelCreate, ChannelCreateBody{ID: "ch-2", Name: "x", Session: setBSess()})
		}},
		"unknown session (certified past the fold)": {nil, func(t *testing.T) entry.Entry {
			return setBNodeEntry(t, KindChannelCreate, ChannelCreateBody{ID: "ch-2", Name: "x", Session: sess(func(s *SetBSession) { s.CertPos = 99 })})
		}},
		"session served by another node": {nil, func(t *testing.T) entry.Entry {
			return setBNodeEntry(t, KindChannelCreate, ChannelCreateBody{ID: "ch-2", Name: "x", Session: sess(func(s *SetBSession) { s.Node = strings.Repeat("b", 64) })})
		}},
		"agent principal": {nil, func(t *testing.T) entry.Entry {
			return setBNodeEntry(t, KindChannelCreate, ChannelCreateBody{ID: "ch-2", Name: "x", Session: sess(func(s *SetBSession) { s.Principal = "agent-1" })})
		}},
		"principal without an active passkey": {func(st *State) { st.Credentials["cred-owner-1"].Status = CredRevoked }, func(t *testing.T) entry.Entry {
			return setBNodeEntry(t, KindChannelCreate, ChannelCreateBody{ID: "ch-2", Name: "x", Session: setBSess()})
		}},
		"principal not in the conversation": {nil, func(t *testing.T) entry.Entry {
			return setBNodeEntry(t, KindChannelRecipientAdd, ChannelRecipientAddBody{Channel: "ch-1", Principal: "owner-1",
				Session: sess(func(s *SetBSession) { s.Principal = "coowner-1" })})
		}},
		"role granted": {nil, func(t *testing.T) entry.Entry {
			return setBNodeEntry(t, KindChannelRecipientAdd, ChannelRecipientAddBody{Channel: "ch-1", Principal: "coowner-1", Role: "role-1", Session: setBSess()})
		}},
		"non-flag-1 kind": {nil, func(t *testing.T) entry.Entry {
			return setBNodeEntry(t, KindWorkspaceCreate, WorkspaceCreateBody{ID: "ws-9", Name: "x"})
		}},
	}
	for name, c := range cases {
		st := setBNodeState(t)
		if c.prep != nil {
			c.prep(st)
		}
		if _, err := setBApply(t, st, c.e(t), "n1"); !errors.Is(err, ErrNotAuthorized) && !errors.Is(err, ErrInvalidBody) {
			t.Errorf("%s: want a refusal, got %v", name, err)
		}
	}
	// A passkey-signed write carries no session.
	st := setBNodeState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindChannelCreate, ChannelCreateBody{ID: "ch-2", Name: "x", Session: setBSess()}), "n1"); !errors.Is(err, ErrInvalidBody) {
		t.Errorf("passkey write with a session: %v", err)
	}
}
