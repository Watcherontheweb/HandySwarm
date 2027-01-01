// Package perms defines the workspace permission catalogue and the rules that
// combine role bits for one member.
package perms

import (
	"math"
	"sort"

	"skeinworks/shim/internal/model"
)

const (
	ViewRooms            uint64 = 1 << 0
	SendMessages         uint64 = 1 << 1
	ReadHistory          uint64 = 1 << 2
	AttachFiles          uint64 = 1 << 3
	MentionEveryone      uint64 = 1 << 4
	ManageMessages       uint64 = 1 << 5
	ManageRooms          uint64 = 1 << 6
	ManageRoles          uint64 = 1 << 7
	ManageWorkspace      uint64 = 1 << 8
	ViewAuditLog         uint64 = 1 << 9
	InviteMembers        uint64 = 1 << 10
	RemoveMembers        uint64 = 1 << 11
	AddAgents            uint64 = 1 << 12
	DirectAgents         uint64 = 1 << 13
	QueueJobs            uint64 = 1 << 14
	ApproveJobs          uint64 = 1 << 15
	UseTools             uint64 = 1 << 16
	WebAccess            uint64 = 1 << 17
	SpendCredits         uint64 = 1 << 18
	ApproveChildRequests uint64 = 1 << 19
	Administrator        uint64 = 1 << 20
)

// Info is one catalogue entry.
type Info struct {
	Key       string
	Bit       uint64
	Label     string
	HumanOnly bool
}

// Catalogue lists permissions in display order.
var Catalogue = []Info{
	{Key: "ADMINISTRATOR", Bit: Administrator, Label: "Administrator", HumanOnly: true},
	{Key: "MANAGE_WORKSPACE", Bit: ManageWorkspace, Label: "Manage Workspace"},
	{Key: "MANAGE_ROLES", Bit: ManageRoles, Label: "Manage Roles", HumanOnly: true},
	{Key: "VIEW_AUDIT_LOG", Bit: ViewAuditLog, Label: "View Audit Log"},
	{Key: "INVITE_MEMBERS", Bit: InviteMembers, Label: "Invite Members"},
	{Key: "REMOVE_MEMBERS", Bit: RemoveMembers, Label: "Remove Members"},
	{Key: "VIEW_ROOMS", Bit: ViewRooms, Label: "View Rooms"},
	{Key: "SEND_MESSAGES", Bit: SendMessages, Label: "Send Messages"},
	{Key: "READ_HISTORY", Bit: ReadHistory, Label: "Read History"},
	{Key: "ATTACH_FILES", Bit: AttachFiles, Label: "Attach Files"},
	{Key: "MENTION_EVERYONE", Bit: MentionEveryone, Label: "Mention Everyone"},
	{Key: "MANAGE_MESSAGES", Bit: ManageMessages, Label: "Manage Messages"},
	{Key: "MANAGE_ROOMS", Bit: ManageRooms, Label: "Manage Rooms"},
	{Key: "ADD_AGENTS", Bit: AddAgents, Label: "Add Agents to Rooms"},
	{Key: "DIRECT_AGENTS", Bit: DirectAgents, Label: "Direct Agents"},
	{Key: "QUEUE_JOBS", Bit: QueueJobs, Label: "Queue Jobs"},
	{Key: "APPROVE_JOBS", Bit: ApproveJobs, Label: "Approve Jobs"},
	{Key: "USE_TOOLS", Bit: UseTools, Label: "Use Tools"},
	{Key: "WEB_ACCESS", Bit: WebAccess, Label: "Web Access"},
	{Key: "SPEND_CREDITS", Bit: SpendCredits, Label: "Spend Credits"},
	{Key: "APPROVE_CHILD_REQUESTS", Bit: ApproveChildRequests, Label: "Approve Child Requests", HumanOnly: true},
}

// All is the union of catalogue bits. HumanOnly is the subset agents cannot hold.
var All, HumanOnly = catalogueMasks()

func catalogueMasks() (uint64, uint64) {
	var all, human uint64
	for _, item := range Catalogue {
		all |= item.Bit
		if item.HumanOnly {
			human |= item.Bit
		}
	}
	return all, human
}

func Has(perms, bit uint64) bool {
	return perms&bit == bit
}

// Names returns labels for the bits that are set, in catalogue order.
func Names(bits uint64) []string {
	labels := make([]string, 0)
	for _, item := range Catalogue {
		if Has(bits, item.Bit) {
			labels = append(labels, item.Label)
		}
	}
	return labels
}

// Ctx is the workspace data needed to fold one member's permissions.
type Ctx struct {
	Guild  *model.Guild
	Roles  map[string]*model.Role
	Member *model.Member
}

// GuildPerms returns the permissions a member holds in the workspace.
// The owner receives every catalogue bit. A member with no assigned role
// receives the everyone role. Administrator expands to every bit.
// Agent limits are applied later by guardrails.
func GuildPerms(c Ctx, userID string) uint64 {
	if c.Guild != nil && c.Guild.OwnerID == userID {
		return All
	}
	if c.Member == nil || c.Guild == nil {
		return 0
	}
	var combined uint64
	assigned := false
	for _, roleID := range c.Member.Roles {
		if roleID == c.Guild.ID {
			continue
		}
		role := c.Roles[roleID]
		if role == nil {
			continue
		}
		combined |= role.Permissions
		assigned = true
	}
	if !assigned {
		if everyone := c.Roles[c.Guild.ID]; everyone != nil {
			combined = everyone.Permissions
		}
	}
	if Has(combined, Administrator) {
		return All
	}
	return combined
}

// OwnerRank is higher than any stored role position.
const OwnerRank = math.MaxInt32

// HighestPosition returns the highest role position held by the member.
// The owner outranks every role.
func HighestPosition(c Ctx, userID string) int {
	if c.Guild != nil && c.Guild.OwnerID == userID {
		return OwnerRank
	}
	highest := 0
	if c.Member == nil {
		return highest
	}
	for _, roleID := range c.Member.Roles {
		role := c.Roles[roleID]
		if role != nil && role.Position > highest {
			highest = role.Position
		}
	}
	return highest
}

// CanManageRole reports whether actorID may edit or assign role.
// Only the owner, or a member whose highest role is strictly above role, may do so.
func CanManageRole(c Ctx, actorID string, role *model.Role) bool {
	if c.Guild != nil && c.Guild.OwnerID == actorID {
		return true
	}
	if role == nil {
		return false
	}
	return role.Position < HighestPosition(c, actorID)
}

// Sorted returns roles from highest position to lowest. Equal positions are
// ordered by name.
func Sorted(roles map[string]*model.Role) []*model.Role {
	out := make([]*model.Role, 0, len(roles))
	for _, role := range roles {
		out = append(out, role)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Position != out[j].Position {
			return out[i].Position > out[j].Position
		}
		return out[i].Name < out[j].Name
	})
	return out
}
