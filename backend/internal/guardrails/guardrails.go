// Package guardrails enforces the SkeinWorks M6 rules server-side. It is a line-for-line port of
// frontend/src/lib/guardrails.ts; the UI only uses its copy to explain and disable controls.
//
//  1. Account type is fixed. Agents never hold human-only bits (Administrator, Manage Roles, Approve Child Requests).
//  2. An agent's effective permissions are capped at its owner's effective permissions (bitwise AND), and its rank is
//     capped below its owner's rank.
//  3. Nobody grants, edits or assigns a role at or above their own highest role, and nobody grants a bit they lack.
//  4. Human-only roles cannot be given to agents (and agent-only roles not to people).
//  5. Approvals for a minor, or an agent acting for a minor, route to that minor's guardian and nobody else.
//  6. Every attempted change is audited, including blocked ones (done by the caller, see server.guard).
package guardrails

import (
	"fmt"
	"strings"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
)

// World is one workspace plus every user.
type World struct {
	Guild   *model.Guild
	Roles   map[string]*model.Role
	Members map[string]*model.Member // by user id
	Users   map[string]*model.User
}

func (w World) ctx(userID string) perms.Ctx {
	return perms.Ctx{Guild: w.Guild, Roles: w.Roles, Member: w.Members[userID]}
}

type Effective struct {
	Own, Effective, Clipped uint64
	Ceiling                 *uint64
	Owner                   *model.User
}

// EffectivePerms applies the M6 caps.
func EffectivePerms(w World, userID string) Effective { return effective(w, userID, 0) }

func effective(w World, userID string, depth int) Effective {
	user := w.Users[userID]
	own := perms.GuildPerms(w.ctx(userID), userID)
	if user == nil || user.AccountType == model.Human {
		return Effective{Own: own, Effective: own}
	}
	var owner *model.User
	if user.OwnerID != nil {
		owner = w.Users[*user.OwnerID]
	}
	var ceiling uint64
	if owner != nil && depth < 3 {
		ceiling = effective(w, owner.ID, depth+1).Effective
	} else {
		// An agent with no owning human gets nothing beyond reading.
		ceiling = own & (perms.ViewRooms | perms.ReadHistory)
	}
	capped := (own & ceiling) &^ perms.HumanOnly
	return Effective{Own: own, Ceiling: &ceiling, Effective: capped, Clipped: own &^ capped, Owner: owner}
}

// EffectiveRank is the rank used for "outranks" checks: an agent never outranks its owner.
func EffectiveRank(w World, userID string) int {
	user := w.Users[userID]
	own := perms.HighestPosition(w.ctx(userID), userID)
	if user != nil && user.AccountType == model.Agent {
		ownerRank := 0
		if user.OwnerID != nil {
			ownerRank = EffectiveRank(w, *user.OwnerID)
		}
		return min(own, max(0, ownerRank-1))
	}
	return own
}

// Verdict is nil when allowed; otherwise it carries the reason shown to the user.
type Verdict error

type denied string

func (d denied) Error() string { return string(d) }

func no(reason string) Verdict { return denied(reason) }

// CanEditRole: may actor edit this role at all (rename, recolour, move, change bits)?
func CanEditRole(w World, actorID string, role *model.Role) Verdict {
	actor := w.Users[actorID]
	if actor == nil {
		return no("Unknown account")
	}
	if actor.AccountType == model.Agent {
		return no("Agents cannot manage roles")
	}
	if !perms.Has(EffectivePerms(w, actorID).Effective, perms.ManageRoles) {
		return no("You need Manage Roles")
	}
	if role.ID == w.Guild.ID {
		return nil
	}
	if !perms.CanManageRole(w.ctx(actorID), actorID, role) {
		return no("This role is at or above your highest role")
	}
	return nil
}

// CanGrantBit: may actor switch this bit on for a role? (Switching off only needs CanEditRole.)
func CanGrantBit(w World, actorID string, role *model.Role, bit uint64) Verdict {
	if v := CanEditRole(w, actorID, role); v != nil {
		return v
	}
	if role.Scope == "agent" && perms.Has(perms.HumanOnly, bit) {
		return no("Human-only permission: agent roles can never hold it")
	}
	if !perms.Has(EffectivePerms(w, actorID).Effective, bit) {
		return no("You can't grant a permission you don't hold")
	}
	return nil
}

// CanMoveRole: may actor move role to position pos?
func CanMoveRole(w World, actorID string, role *model.Role, pos int) Verdict {
	if v := CanEditRole(w, actorID, role); v != nil {
		return v
	}
	if role.ID == w.Guild.ID {
		return no("@everyone always sits at the bottom")
	}
	if w.Guild.OwnerID != actorID && pos >= EffectiveRank(w, actorID) {
		return no("A role cannot be moved to or above your own highest role")
	}
	if pos < 1 {
		return no("Only @everyone sits at position 0")
	}
	return nil
}

// CanAssignRole: may actor give role to target (or take it away)?
func CanAssignRole(w World, actorID, targetID string, role *model.Role, give bool) Verdict {
	if v := CanEditRole(w, actorID, role); v != nil {
		return v
	}
	if role.ID == w.Guild.ID {
		return no("Everyone has @everyone")
	}
	target := w.Users[targetID]
	if target == nil {
		return no("Unknown account")
	}
	if give && target.AccountType == model.Agent && role.Scope == "human" {
		return no("Human-only role: cannot be given to an agent")
	}
	if give && target.AccountType == model.Human && role.Scope == "agent" {
		return no("Agent-only role: cannot be given to a person")
	}
	if w.Guild.OwnerID == targetID && actorID != targetID {
		return no("The workspace owner cannot be re-roled")
	}
	if w.Guild.OwnerID != actorID && targetID != actorID && EffectiveRank(w, actorID) <= EffectiveRank(w, targetID) {
		return no("You can only change roles for members ranked below you")
	}
	return nil
}

// RouteApproval: who must approve a request from requester. Always a human; for minors, only their guardian.
func RouteApproval(w World, requesterID string) (*model.User, string) {
	r := w.Users[requesterID]
	if r == nil {
		return nil, "Unknown requester"
	}
	human := r
	if r.AccountType == model.Agent {
		human = nil
		if r.OwnerID != nil {
			human = w.Users[*r.OwnerID]
		}
	}
	if human == nil {
		return nil, "Agent has no owning human: request blocked"
	}
	if human.IsMinor {
		var g *model.User
		if human.GuardianID != nil {
			g = w.Users[*human.GuardianID]
		}
		if g == nil || g.AccountType != model.Human {
			return nil, "Minor has no guardian on file: request blocked"
		}
		if r.AccountType == model.Agent {
			return g, fmt.Sprintf("%s acts for %s (a minor), so only their guardian may approve", r.DisplayName, human.DisplayName)
		}
		return g, fmt.Sprintf("%s is a minor, so only their guardian may approve", human.DisplayName)
	}
	if r.AccountType == model.Agent {
		return human, fmt.Sprintf("%s acts for %s", r.DisplayName, human.DisplayName)
	}
	return human, "Adults approve their own requests"
}

// CanDecideApproval: may actor decide an approval routed to approverID?
func CanDecideApproval(w World, actorID, approverID string) Verdict {
	a := w.Users[actorID]
	if a == nil || a.AccountType != model.Human {
		return no("Only people decide approvals")
	}
	if actorID != approverID {
		return no("This request was routed to someone else")
	}
	return nil
}

// ---------------------------------------------------------------- agent jobs

// JobDecision is the outcome of CheckAgentJob: allowed, held for one person's approval, or refused.
type JobDecision struct {
	Verdict  Verdict     // non-nil: refused, with the reason
	Approver *model.User // non-nil: held until this person approves
	Why      string      // routing reason (held) or a note (allowed)
	World    *World      // the workspace the decision was made in (audit, approval)
}

// Held reports whether the job must wait for an approval.
func (d JobDecision) Held() bool { return d.Verdict == nil && d.Approver != nil }

// CheckAgentJob decides whether a person may set an agent to work on a job that needs the permission bits need.
// worlds are the workspaces the decision is made in: the room's workspace, or every workspace a DM's two parties
// share. The MOST RESTRICTIVE verdict wins (refuse > hold for a guardian > allow), so a permissive second workspace
// cannot be used to get around a stricter one.
//
//   - Only people direct agents; the agent must be an agent and share the workspace.
//   - Talking to an agent (mention, DM) needs Direct Agents unless it's your own agent; an explicit job needs Queue
//     Jobs too.
//   - A job may use a bit only if the agent's own role grants it at all; otherwise it is refused.
//   - Beyond that, the bit must be inside both the agent's capped permissions and the requester's. If it isn't and a
//     minor is involved (the requester, or the agent's owner), the job is held for that minor's guardian
//     (RouteApproval); for adults it is refused.
func CheckAgentJob(worlds []World, requesterID, agentID string, need uint64, explicit bool) JobDecision {
	if len(worlds) == 0 {
		return JobDecision{Verdict: no("You share no workspace with this agent")}
	}
	// Most restrictive wins: every shared workspace is judged, and one that refuses beats one that holds, which beats
	// one that allows. Within a tier the first workspace (sorted by id) decides, so the outcome is deterministic and a
	// looser second workspace can never be used to get around a stricter one.
	var refused, held, allowed *JobDecision
	for i := range worlds {
		d := checkAgentJob(worlds[i], requesterID, agentID, need, explicit)
		w := worlds[i]
		d.World = &w
		switch {
		case d.Verdict != nil:
			if refused == nil {
				refused = &d
			}
		case d.Approver != nil:
			if held == nil {
				held = &d
			}
		default:
			if allowed == nil {
				allowed = &d
			}
		}
	}
	switch {
	case refused != nil:
		return *refused
	case held != nil:
		return *held
	default:
		return *allowed
	}
}

func checkAgentJob(w World, requesterID, agentID string, need uint64, explicit bool) JobDecision {
	r, a := w.Users[requesterID], w.Users[agentID]
	if r == nil || r.AccountType != model.Human {
		return JobDecision{Verdict: no("Only people direct agents")}
	}
	if a == nil || a.AccountType != model.Agent {
		return JobDecision{Verdict: no("Jobs go to agents")}
	}
	if w.Members[requesterID] == nil || w.Members[agentID] == nil {
		return JobDecision{Verdict: no(fmt.Sprintf("%s is not in this workspace", a.DisplayName))}
	}
	req, ag := EffectivePerms(w, requesterID), EffectivePerms(w, agentID)
	own := a.OwnerID != nil && *a.OwnerID == requesterID
	if !own && req.Effective&perms.DirectAgents == 0 {
		return JobDecision{Verdict: no("You need Direct Agents to give this agent work")}
	}
	if explicit && req.Effective&perms.QueueJobs == 0 {
		return JobDecision{Verdict: no("You need Queue Jobs")}
	}
	if beyond := need &^ ag.Own; beyond != 0 {
		return JobDecision{Verdict: no(fmt.Sprintf("%s's role does not allow %s", a.DisplayName, labels(beyond)))}
	}
	missing := need &^ (ag.Effective & req.Effective)
	if missing == 0 {
		return JobDecision{Why: "Within the agent's and the requester's permissions"}
	}
	var owner *model.User
	if a.OwnerID != nil {
		owner = w.Users[*a.OwnerID]
	}
	switch {
	case r.IsMinor:
		g, why := RouteApproval(w, requesterID)
		if g == nil {
			return JobDecision{Verdict: no(why)}
		}
		return JobDecision{Approver: g, Why: fmt.Sprintf("%s is outside %s's permissions. %s", labels(missing), r.DisplayName, why)}
	case owner != nil && owner.IsMinor:
		g, why := RouteApproval(w, agentID)
		if g == nil {
			return JobDecision{Verdict: no(why)}
		}
		return JobDecision{Approver: g, Why: fmt.Sprintf("%s is outside %s's permissions. %s", labels(missing), owner.DisplayName, why)}
	case missing&^req.Effective != 0:
		return JobDecision{Verdict: no(fmt.Sprintf("You need %s for this", labels(missing&^req.Effective)))}
	default:
		return JobDecision{Verdict: no(fmt.Sprintf("%s is capped: it lacks %s", a.DisplayName, labels(missing)))}
	}
}

func labels(bits uint64) string {
	var out []string
	for _, p := range perms.Catalogue {
		if bits&p.Bit != 0 {
			out = append(out, p.Label)
		}
	}
	return strings.Join(out, ", ")
}

// Labels names the permission bits (job notes, audit).
func Labels(bits uint64) string { return labels(bits) }
