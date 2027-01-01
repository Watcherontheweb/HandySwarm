package fold

import (
	"fmt"
	"sort"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/genesis"
)

// Set B authority kinds (G3-17, plan 2, 3.4, 4.1). These kinds move the set B
// authority tables (workspaces, members, roles, role permissions, member
// roles, channels, channel recipients, channel agents and agent profiles) to
// the node. Bodies carry ids and non-secret columns only; a body with a
// message, body or text field is refused (ruled: messages live only in
// encrypted conversation logs, never in the authority log).
//
// The kind constants that already exist in kinds_g3.go are reused, not
// redeclared here.
const (
	KindWorkspaceRename        = "workspace.rename"
	KindWorkspaceArchive       = "workspace.archive"
	KindMemberAdd              = "member.add"
	KindRoleEdit               = "role.edit"
	KindRolePermissionUnset    = "role_permission.unset"
	KindMemberRoleAssign       = "member_role.assign"
	KindMemberRoleUnassign     = "member_role.unassign"
	KindChannelArchive         = "channel.archive"
	KindChannelRecipientAdd    = "channel_recipient.add"
	KindChannelRecipientRemove = "channel_recipient.remove"
	KindChannelAgentAdd        = "channel_agent.add"
	KindChannelAgentRemove     = "channel_agent.remove"
	KindAgentProfileCreate     = "agent_profile.create"
	KindAgentProfileEdit       = "agent_profile.edit"
	KindAgentProfileRetire     = "agent_profile.retire"
)

// EventSetBChange is raised when a set B authority change takes effect.
const EventSetBChange = "setb.change"

// Set B row statuses.
const (
	setBStatusActive   = "active"
	setBStatusArchived = "archived"
	setBStatusDeleted  = "deleted"
	setBStatusRetired  = "retired"
)

// forbiddenBodyFields are refused in every set B body: the authority log never
// carries message content (ruled, G3-17 flag 1).
var forbiddenBodyFields = []string{"message", "body", "text"}

// set B bodies. Every body carries ids and non-secret columns only.
type WorkspaceCreateBody struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type WorkspaceRenameBody struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type WorkspaceArchiveBody struct {
	ID string `json:"id"`
}

type MemberAddBody struct {
	Workspace string `json:"workspace"`
	Principal string `json:"principal"`
}

type MemberRemoveBody struct {
	Workspace string `json:"workspace"`
	Principal string `json:"principal"`
}

type RoleCreateBody struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Workspace string `json:"workspace,omitempty"`
}

type RoleEditBody struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type RoleDeleteBody struct {
	ID string `json:"id"`
}

type RolePermissionSetBody struct {
	Role       string `json:"role"`
	Permission string `json:"permission"`
}

type RolePermissionUnsetBody struct {
	Role       string `json:"role"`
	Permission string `json:"permission"`
}

type MemberRoleAssignBody struct {
	Member string `json:"member"`
	Role   string `json:"role"`
}

type MemberRoleUnassignBody struct {
	Member string `json:"member"`
	Role   string `json:"role"`
}

// SetBSession is the session a node-signed flag-1 write was made for (G3-54,
// D54): its id, its person, the node that serves it and the fold position
// of its certificate. The entry records it.
type SetBSession struct {
	ID        string `json:"id"`
	Principal string `json:"principal"`
	Node      string `json:"node"`
	CertPos   uint64 `json:"cert_pos"`
}

type ChannelCreateBody struct {
	ID        string       `json:"id"`
	Name      string       `json:"name"`
	Workspace string       `json:"workspace,omitempty"`
	Session   *SetBSession `json:"session,omitempty"`
}

type ChannelArchiveBody struct {
	ID string `json:"id"`
}

type ChannelRecipientAddBody struct {
	Channel   string       `json:"channel"`
	Principal string       `json:"principal"`
	Role      string       `json:"role,omitempty"`
	Session   *SetBSession `json:"session,omitempty"`
}

type ChannelRecipientRemoveBody struct {
	Channel   string       `json:"channel"`
	Principal string       `json:"principal"`
	Session   *SetBSession `json:"session,omitempty"`
}

type ChannelAgentAddBody struct {
	Channel string `json:"channel"`
	Agent   string `json:"agent"`
}

type ChannelAgentRemoveBody struct {
	Channel string `json:"channel"`
	Agent   string `json:"agent"`
}

type AgentProfileCreateBody struct {
	ID        string `json:"id"`
	Principal string `json:"principal"`
	Name      string `json:"name"`
}

type AgentProfileEditBody struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type AgentProfileRetireBody struct {
	ID string `json:"id"`
}

func init() {
	registerKind(KindWorkspaceCreate, applyWorkspaceCreate)
	registerKind(KindWorkspaceRename, applyWorkspaceRename)
	registerKind(KindWorkspaceArchive, applyWorkspaceArchive)
	registerKind(KindMemberAdd, applyMemberAdd)
	registerKind(KindMemberRemove, applyMemberRemove)
	registerKind(KindRoleCreate, applyRoleCreate)
	registerKind(KindRoleEdit, applyRoleEdit)
	registerKind(KindRoleDelete, applyRoleDelete)
	registerKind(KindRolePermissionSet, applyRolePermissionSet)
	registerKind(KindRolePermissionUnset, applyRolePermissionUnset)
	registerKind(KindMemberRoleAssign, applyMemberRoleAssign)
	registerKind(KindMemberRoleUnassign, applyMemberRoleUnassign)
	registerKind(KindChannelCreate, applyChannelCreate)
	registerKind(KindChannelArchive, applyChannelArchive)
	registerKind(KindChannelRecipientAdd, applyChannelRecipientAdd)
	registerKind(KindChannelRecipientRemove, applyChannelRecipientRemove)
	registerKind(KindChannelAgentAdd, applyChannelAgentAdd)
	registerKind(KindChannelAgentRemove, applyChannelAgentRemove)
	registerKind(KindAgentProfileCreate, applyAgentProfileCreate)
	registerKind(KindAgentProfileEdit, applyAgentProfileEdit)
	registerKind(KindAgentProfileRetire, applyAgentProfileRetire)
}

// SetBMemberID is the deterministic member row id of a (workspace, principal)
// membership.
func SetBMemberID(workspace, principal string) string { return workspace + ":" + principal }

func setBMemberRoleID(member, role string) string { return member + ":" + role }

func setBPermID(role, permission string) string { return role + ":" + permission }

func setBRecipientID(channel, principal string) string { return channel + ":" + principal }

func setBAgentID(channel, agent string) string { return channel + ":" + agent }

// setBTables returns the set B mirror, creating it on first use.
func (st *State) setBTables() *SetBTables {
	if st.SetB == nil {
		st.SetB = &SetBTables{
			Workspaces:        map[string]map[string]string{},
			Members:           map[string]map[string]string{},
			Roles:             map[string]map[string]string{},
			RolePermissions:   map[string]map[string]string{},
			MemberRoles:       map[string]map[string]string{},
			Channels:          map[string]map[string]string{},
			ChannelRecipients: map[string]map[string]string{},
			ChannelAgents:     map[string]map[string]string{},
			AgentProfiles:     map[string]map[string]string{},
		}
	}
	return st.SetB
}

// setBAuthor resolves the entry's signer to an adult human principal: only an
// adult human may manage the set B authority tables.
func setBAuthor(st *State, e entry.Entry) (*Principal, error) {
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if author.AccountType != AccountHuman || !RankAtLeast(author.Rank, RankAdult) {
		return nil, fmt.Errorf("%w: only an adult human may manage set B", ErrNotAuthorized)
	}
	return author, nil
}

// setBFlagOneAuthor resolves the author of a flag-1 write (channel create,
// recipient add or remove): a passkey, as for every set B kind, or (G3-54,
// D54) the serving node for a session it serves. The node must be active;
// the session recorded, served by that node, certified at or before this
// position and not revoked; its person an adult human with an active passkey
// who belongs to the conversation (channel, when set) and grants no role.
// The fold cannot see a session's expiry; the API checks that before the
// node signs.
func setBFlagOneAuthor(st *State, e entry.Entry, s *SetBSession, channel, role string) (*Principal, error) {
	if e.Signer.Kind != entry.SignerNode {
		if s != nil {
			return nil, fmt.Errorf("%w: a passkey-signed write records no session", ErrInvalidBody)
		}
		return setBAuthor(st, e)
	}
	if _, err := st.hostNode(e); err != nil {
		return nil, err
	}
	if s == nil || s.ID == "" || s.Principal == "" {
		return nil, fmt.Errorf("%w: a node-signed write records its session", ErrInvalidBody)
	}
	if s.Node != e.Signer.ID {
		return nil, fmt.Errorf("%w: the session is served by another node", ErrNotAuthorized)
	}
	if s.CertPos > st.Applied || SessionRevoked(st, s.Principal, s.ID, s.CertPos) {
		return nil, fmt.Errorf("%w: the session is not live", ErrNotAuthorized)
	}
	p := st.Principals[s.Principal]
	if p == nil || p.AccountType != AccountHuman || !RankAtLeast(p.Rank, RankAdult) ||
		(p.CreatedIn != st.Genesis && !st.isAncestor(p.CreatedIn, depsOf(e))) {
		return nil, fmt.Errorf("%w: only an adult human may manage set B", ErrNotAuthorized)
	}
	active := false
	for _, c := range st.Credentials {
		if c.Principal == p.ID && c.Status == CredActive && (c.ActivatedBy == st.Genesis || st.isAncestor(c.ActivatedBy, depsOf(e))) {
			active = true
		}
	}
	if !active {
		return nil, fmt.Errorf("%w: the session's person has no active passkey", ErrNotAuthorized)
	}
	if role != "" {
		return nil, fmt.Errorf("%w: granting a role needs a passkey", ErrNotAuthorized)
	}
	if channel != "" {
		if _, ok := st.setBTables().ChannelRecipients[setBRecipientID(channel, p.ID)]; !ok {
			return nil, fmt.Errorf("%w: the node signs only in a conversation the person belongs to", ErrNotAuthorized)
		}
	}
	return p, nil
}

// setBPrincipal checks that id names an existing principal in the entry's
// causal past. wantAgent selects the agent account type; a person field refuses
// an agent and an agent field refuses a person (agents are referenced only as
// agents).
func setBPrincipal(st *State, e entry.Entry, id string, wantAgent bool) error {
	if id == "" {
		return fmt.Errorf("%w: principal is required", ErrInvalidBody)
	}
	p := st.Principals[id]
	if p == nil {
		return fmt.Errorf("%w: unknown principal", ErrNotAuthorized)
	}
	if p.CreatedIn != st.Genesis && !st.isAncestor(p.CreatedIn, depsOf(e)) {
		return fmt.Errorf("%w: principal is not in the entry's causal past", ErrNotAuthorized)
	}
	if wantAgent && p.AccountType != AccountAgent {
		return fmt.Errorf("%w: agents are referenced only as agents", ErrInvalidBody)
	}
	if !wantAgent && p.AccountType == AccountAgent {
		return fmt.Errorf("%w: a person is referenced only as a person", ErrInvalidBody)
	}
	return nil
}

// setBWorkspace checks that a workspace row exists and is active.
func setBWorkspace(tb *SetBTables, id string) error {
	if id == "" {
		return fmt.Errorf("%w: workspace is required", ErrInvalidBody)
	}
	w := tb.Workspaces[id]
	if w == nil {
		return fmt.Errorf("%w: no such workspace", ErrConflict)
	}
	if w["status"] != setBStatusActive {
		return fmt.Errorf("%w: workspace is %s", ErrConflict, w["status"])
	}
	return nil
}

func setBRole(tb *SetBTables, id string) error {
	if id == "" {
		return fmt.Errorf("%w: role is required", ErrInvalidBody)
	}
	r := tb.Roles[id]
	if r == nil {
		return fmt.Errorf("%w: no such role", ErrConflict)
	}
	if r["status"] != setBStatusActive {
		return fmt.Errorf("%w: role is %s", ErrConflict, r["status"])
	}
	return nil
}

func setBChannel(tb *SetBTables, id string) error {
	if id == "" {
		return fmt.Errorf("%w: channel is required", ErrInvalidBody)
	}
	c := tb.Channels[id]
	if c == nil {
		return fmt.Errorf("%w: no such channel", ErrConflict)
	}
	if c["status"] != setBStatusActive {
		return fmt.Errorf("%w: channel is %s", ErrConflict, c["status"])
	}
	return nil
}

// setBRoleHasPermission reports whether a role carries a permission.
func setBRoleHasPermission(tb *SetBTables, role, permission string) bool {
	_, ok := tb.RolePermissions[setBPermID(role, permission)]
	return ok
}

// setBRolePermissionCount counts the permissions a role carries.
func setBRolePermissionCount(tb *SetBTables, role string) int {
	n := 0
	for _, r := range tb.RolePermissions {
		if r["role"] == role {
			n++
		}
	}
	return n
}

// setBCommit runs a set B change. A change that raises anyone's powers is a
// pending change under plan 3.4 in multi-user mode; reductions and neutral
// changes apply at once, and in solo mode the owner applies everything at once
// (R2). mutate must check everything before changing anything.
func setBCommit(st *State, e entry.Entry, hash string, author *Principal, raising bool, subject string, mutate func() error) ([]Event, error) {
	if raising && st.Mode != genesis.ModeSolo && !st.soloTop(author) {
		st.Pending[hash] = &PendingChange{
			Entry: hash, Kind: e.Kind, Author: author.ID, AuthorCredential: e.Signer.ID,
			Subject: subject, Status: PendingOpen,
		}
		return []Event{{Kind: EventChangePending, Principal: author.ID, Subject: subject}}, nil
	}
	if err := mutate(); err != nil {
		return nil, err
	}
	return []Event{{Kind: EventSetBChange, Principal: author.ID, Subject: subject}}, nil
}

func applyWorkspaceCreate(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b WorkspaceCreateBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.ID == "" || b.Name == "" {
		return nil, fmt.Errorf("%w: id and name are required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	tb := st.setBTables()
	return setBCommit(st, e, hash, author, false, b.ID, func() error {
		if _, exists := tb.Workspaces[b.ID]; exists {
			return fmt.Errorf("%w: workspace already exists", ErrConflict)
		}
		tb.Workspaces[b.ID] = map[string]string{"id": b.ID, "name": b.Name, "status": setBStatusActive}
		return nil
	})
}

func applyWorkspaceRename(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b WorkspaceRenameBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.ID == "" || b.Name == "" {
		return nil, fmt.Errorf("%w: id and name are required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	tb := st.setBTables()
	return setBCommit(st, e, hash, author, false, b.ID, func() error {
		if err := setBWorkspace(tb, b.ID); err != nil {
			return err
		}
		tb.Workspaces[b.ID]["name"] = b.Name
		return nil
	})
}

func applyWorkspaceArchive(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b WorkspaceArchiveBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.ID == "" {
		return nil, fmt.Errorf("%w: id is required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	tb := st.setBTables()
	return setBCommit(st, e, hash, author, false, b.ID, func() error {
		if err := setBWorkspace(tb, b.ID); err != nil {
			return err
		}
		tb.Workspaces[b.ID]["status"] = setBStatusArchived
		return nil
	})
}

func applyMemberAdd(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b MemberAddBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.Workspace == "" || b.Principal == "" {
		return nil, fmt.Errorf("%w: workspace and principal are required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	if err := setBPrincipal(st, e, b.Principal, false); err != nil {
		return nil, err
	}
	tb := st.setBTables()
	id := SetBMemberID(b.Workspace, b.Principal)
	return setBCommit(st, e, hash, author, true, id, func() error {
		if err := setBWorkspace(tb, b.Workspace); err != nil {
			return err
		}
		if _, exists := tb.Members[id]; exists {
			return fmt.Errorf("%w: member already exists", ErrConflict)
		}
		tb.Members[id] = map[string]string{"id": id, "workspace": b.Workspace, "principal": b.Principal, "status": setBStatusActive}
		return nil
	})
}

func applyMemberRemove(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b MemberRemoveBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.Workspace == "" || b.Principal == "" {
		return nil, fmt.Errorf("%w: workspace and principal are required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	if err := setBPrincipal(st, e, b.Principal, false); err != nil {
		return nil, err
	}
	tb := st.setBTables()
	id := SetBMemberID(b.Workspace, b.Principal)
	return setBCommit(st, e, hash, author, false, id, func() error {
		m := tb.Members[id]
		if m == nil {
			return fmt.Errorf("%w: no such member", ErrConflict)
		}
		if m["status"] != setBStatusActive {
			return fmt.Errorf("%w: member is %s", ErrConflict, m["status"])
		}
		m["status"] = setBStatusDeleted
		return nil
	})
}

func applyRoleCreate(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b RoleCreateBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.ID == "" || b.Name == "" {
		return nil, fmt.Errorf("%w: id and name are required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	tb := st.setBTables()
	return setBCommit(st, e, hash, author, false, b.ID, func() error {
		if b.Workspace != "" {
			// G3-FX3: the workspace is a workspace row, not a principal.
			if err := setBWorkspace(tb, b.Workspace); err != nil {
				return err
			}
		}
		if _, exists := tb.Roles[b.ID]; exists {
			return fmt.Errorf("%w: role already exists", ErrConflict)
		}
		tb.Roles[b.ID] = map[string]string{"id": b.ID, "name": b.Name, "workspace": b.Workspace, "status": setBStatusActive}
		return nil
	})
}

func applyRoleEdit(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b RoleEditBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.ID == "" || b.Name == "" {
		return nil, fmt.Errorf("%w: id and name are required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	tb := st.setBTables()
	return setBCommit(st, e, hash, author, false, b.ID, func() error {
		if err := setBRole(tb, b.ID); err != nil {
			return err
		}
		tb.Roles[b.ID]["name"] = b.Name
		return nil
	})
}

func applyRoleDelete(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b RoleDeleteBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.ID == "" {
		return nil, fmt.Errorf("%w: id is required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	tb := st.setBTables()
	return setBCommit(st, e, hash, author, false, b.ID, func() error {
		if err := setBRole(tb, b.ID); err != nil {
			return err
		}
		tb.Roles[b.ID]["status"] = setBStatusDeleted
		return nil
	})
}

func applyRolePermissionSet(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b RolePermissionSetBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.Role == "" || b.Permission == "" {
		return nil, fmt.Errorf("%w: role and permission are required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	tb := st.setBTables()
	id := setBPermID(b.Role, b.Permission)
	return setBCommit(st, e, hash, author, true, id, func() error {
		if err := setBRole(tb, b.Role); err != nil {
			return err
		}
		if _, exists := tb.RolePermissions[id]; exists {
			return fmt.Errorf("%w: role already carries the permission", ErrConflict)
		}
		tb.RolePermissions[id] = map[string]string{"id": id, "role": b.Role, "permission": b.Permission}
		return nil
	})
}

func applyRolePermissionUnset(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b RolePermissionUnsetBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.Role == "" || b.Permission == "" {
		return nil, fmt.Errorf("%w: role and permission are required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	tb := st.setBTables()
	id := setBPermID(b.Role, b.Permission)
	return setBCommit(st, e, hash, author, false, id, func() error {
		if err := setBRole(tb, b.Role); err != nil {
			return err
		}
		if _, exists := tb.RolePermissions[id]; !exists {
			return fmt.Errorf("%w: role does not carry the permission", ErrConflict)
		}
		delete(tb.RolePermissions, id)
		return nil
	})
}

func applyMemberRoleAssign(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b MemberRoleAssignBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.Member == "" || b.Role == "" {
		return nil, fmt.Errorf("%w: member and role are required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	tb := st.setBTables()
	id := setBMemberRoleID(b.Member, b.Role)
	raising := setBRolePermissionCount(tb, b.Role) > 0
	return setBCommit(st, e, hash, author, raising, id, func() error {
		m := tb.Members[b.Member]
		if m == nil || m["status"] != setBStatusActive {
			return fmt.Errorf("%w: no such active member", ErrConflict)
		}
		if err := setBRole(tb, b.Role); err != nil {
			return err
		}
		if _, exists := tb.MemberRoles[id]; exists {
			return fmt.Errorf("%w: member already carries the role", ErrConflict)
		}
		tb.MemberRoles[id] = map[string]string{"id": id, "member": b.Member, "role": b.Role}
		return nil
	})
}

func applyMemberRoleUnassign(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b MemberRoleUnassignBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.Member == "" || b.Role == "" {
		return nil, fmt.Errorf("%w: member and role are required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	tb := st.setBTables()
	id := setBMemberRoleID(b.Member, b.Role)
	return setBCommit(st, e, hash, author, false, id, func() error {
		if err := setBRole(tb, b.Role); err != nil {
			return err
		}
		if _, exists := tb.MemberRoles[id]; !exists {
			return fmt.Errorf("%w: member does not carry the role", ErrConflict)
		}
		delete(tb.MemberRoles, id)
		return nil
	})
}

func applyChannelCreate(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b ChannelCreateBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.ID == "" || b.Name == "" {
		return nil, fmt.Errorf("%w: id and name are required", ErrInvalidBody)
	}
	author, err := setBFlagOneAuthor(st, e, b.Session, "", "")
	if err != nil {
		return nil, err
	}
	tb := st.setBTables()
	return setBCommit(st, e, hash, author, false, b.ID, func() error {
		if b.Workspace != "" {
			// G3-FX3: the workspace is a workspace row, not a principal.
			if err := setBWorkspace(tb, b.Workspace); err != nil {
				return err
			}
		}
		if _, exists := tb.Channels[b.ID]; exists {
			return fmt.Errorf("%w: channel already exists", ErrConflict)
		}
		tb.Channels[b.ID] = map[string]string{"id": b.ID, "name": b.Name, "workspace": b.Workspace, "status": setBStatusActive}
		return nil
	})
}

func applyChannelArchive(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b ChannelArchiveBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.ID == "" {
		return nil, fmt.Errorf("%w: id is required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	tb := st.setBTables()
	return setBCommit(st, e, hash, author, false, b.ID, func() error {
		if err := setBChannel(tb, b.ID); err != nil {
			return err
		}
		tb.Channels[b.ID]["status"] = setBStatusArchived
		return nil
	})
}

func applyChannelRecipientAdd(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b ChannelRecipientAddBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.Channel == "" || b.Principal == "" {
		return nil, fmt.Errorf("%w: channel and principal are required", ErrInvalidBody)
	}
	author, err := setBFlagOneAuthor(st, e, b.Session, b.Channel, b.Role)
	if err != nil {
		return nil, err
	}
	if err := setBPrincipal(st, e, b.Principal, false); err != nil {
		return nil, err
	}
	tb := st.setBTables()
	id := setBRecipientID(b.Channel, b.Principal)
	// Membership alone is not a pending change; granting a role is (plan 3.4).
	raising := b.Role != ""
	return setBCommit(st, e, hash, author, raising, id, func() error {
		if err := setBChannel(tb, b.Channel); err != nil {
			return err
		}
		if b.Role != "" {
			if err := setBRole(tb, b.Role); err != nil {
				return err
			}
		}
		if _, exists := tb.ChannelRecipients[id]; exists {
			return fmt.Errorf("%w: recipient already exists", ErrConflict)
		}
		tb.ChannelRecipients[id] = map[string]string{"id": id, "channel": b.Channel, "principal": b.Principal, "role": b.Role}
		return nil
	})
}

func applyChannelRecipientRemove(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b ChannelRecipientRemoveBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.Channel == "" || b.Principal == "" {
		return nil, fmt.Errorf("%w: channel and principal are required", ErrInvalidBody)
	}
	author, err := setBFlagOneAuthor(st, e, b.Session, b.Channel, "")
	if err != nil {
		return nil, err
	}
	if err := setBPrincipal(st, e, b.Principal, false); err != nil {
		return nil, err
	}
	tb := st.setBTables()
	id := setBRecipientID(b.Channel, b.Principal)
	return setBCommit(st, e, hash, author, false, id, func() error {
		if err := setBChannel(tb, b.Channel); err != nil {
			return err
		}
		if _, exists := tb.ChannelRecipients[id]; !exists {
			return fmt.Errorf("%w: no such recipient", ErrConflict)
		}
		delete(tb.ChannelRecipients, id)
		return nil
	})
}

func applyChannelAgentAdd(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b ChannelAgentAddBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.Channel == "" || b.Agent == "" {
		return nil, fmt.Errorf("%w: channel and agent are required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	if err := setBPrincipal(st, e, b.Agent, true); err != nil {
		return nil, err
	}
	tb := st.setBTables()
	id := setBAgentID(b.Channel, b.Agent)
	return setBCommit(st, e, hash, author, true, id, func() error {
		if err := setBChannel(tb, b.Channel); err != nil {
			return err
		}
		if _, exists := tb.ChannelAgents[id]; exists {
			return fmt.Errorf("%w: agent already in the channel", ErrConflict)
		}
		tb.ChannelAgents[id] = map[string]string{"id": id, "channel": b.Channel, "agent": b.Agent}
		return nil
	})
}

func applyChannelAgentRemove(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b ChannelAgentRemoveBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.Channel == "" || b.Agent == "" {
		return nil, fmt.Errorf("%w: channel and agent are required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	if err := setBPrincipal(st, e, b.Agent, true); err != nil {
		return nil, err
	}
	tb := st.setBTables()
	id := setBAgentID(b.Channel, b.Agent)
	return setBCommit(st, e, hash, author, false, id, func() error {
		if err := setBChannel(tb, b.Channel); err != nil {
			return err
		}
		if _, exists := tb.ChannelAgents[id]; !exists {
			return fmt.Errorf("%w: no such agent in the channel", ErrConflict)
		}
		delete(tb.ChannelAgents, id)
		return nil
	})
}

func applyAgentProfileCreate(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b AgentProfileCreateBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.ID == "" || b.Principal == "" || b.Name == "" {
		return nil, fmt.Errorf("%w: id, principal and name are required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	if err := setBPrincipal(st, e, b.Principal, true); err != nil {
		return nil, err
	}
	tb := st.setBTables()
	return setBCommit(st, e, hash, author, false, b.ID, func() error {
		if _, exists := tb.AgentProfiles[b.ID]; exists {
			return fmt.Errorf("%w: agent profile already exists", ErrConflict)
		}
		tb.AgentProfiles[b.ID] = map[string]string{"id": b.ID, "principal": b.Principal, "name": b.Name, "status": setBStatusActive}
		return nil
	})
}

func applyAgentProfileEdit(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b AgentProfileEditBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.ID == "" || b.Name == "" {
		return nil, fmt.Errorf("%w: id and name are required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	tb := st.setBTables()
	return setBCommit(st, e, hash, author, false, b.ID, func() error {
		p := tb.AgentProfiles[b.ID]
		if p == nil {
			return fmt.Errorf("%w: no such agent profile", ErrConflict)
		}
		if p["status"] != setBStatusActive {
			return fmt.Errorf("%w: agent profile is %s", ErrConflict, p["status"])
		}
		p["name"] = b.Name
		return nil
	})
}

func applyAgentProfileRetire(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b AgentProfileRetireBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.ID == "" {
		return nil, fmt.Errorf("%w: id is required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	tb := st.setBTables()
	return setBCommit(st, e, hash, author, false, b.ID, func() error {
		p := tb.AgentProfiles[b.ID]
		if p == nil {
			return fmt.Errorf("%w: no such agent profile", ErrConflict)
		}
		if p["status"] != setBStatusActive {
			return fmt.Errorf("%w: agent profile is %s", ErrConflict, p["status"])
		}
		p["status"] = setBStatusRetired
		return nil
	})
}

// SetBForbiddenField reports whether a set B body carries a forbidden content
// field. It is exported for the privacy scan and the no-content test.
func SetBForbiddenField(fields []string) (string, bool) {
	for _, f := range fields {
		for _, bad := range forbiddenBodyFields {
			if f == bad {
				return bad, true
			}
		}
	}
	return "", false
}

// SetBKindList is the fixed list of set B authority kinds, sorted.
func SetBKindList() []string {
	out := make([]string, 0, len(kinds))
	for k := range kinds {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
