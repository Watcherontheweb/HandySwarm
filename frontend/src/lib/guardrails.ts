import type { Guild, Member, Role, User } from './types'
import { ALL, HUMAN_ONLY, P, band, bclear, canManageRole, guildPerms, has, highestPosition, type Ctx } from './perms'

/**
 * SkeinWorks M6 guardrails, as pure functions shared by the UI (to explain and disable) and the mock server (to
 * enforce). The Go backend must implement the same rules server-side; the UI checks are only explanations.
 *
 *  1. Account type is fixed. Agents never hold human-only bits (Administrator, Manage Roles, Approve Child Requests).
 *  2. An agent's effective permissions are capped at its owner's effective permissions (bitwise AND), and its rank is
 *     capped at its owner's rank.
 *  3. Nobody grants, edits or assigns a role at or above their own highest role (rank rule), and nobody grants a
 *     permission bit they don't hold themselves.
 *  4. Human-only roles cannot be given to agents.
 *  5. Approvals for a minor, or for an agent acting for a minor, route to that minor's guardian, a human, and nobody
 *     else. Approvals for an adult's agent route to the owning adult.
 *  6. Every attempted change is audited, including blocked ones.
 */
export interface World { guild: Guild; roles: Record<string, Role>; members: Record<string, Member>; users: Record<string, User> }

const ctxFor = (w: World, userId: string): Ctx => ({ guild: w.guild, roles: w.roles, member: w.members[userId] })

export interface EffectivePerms { own: number; ceiling: number | null; effective: number; clipped: number; owner: User | null }

/** Effective workspace permissions after M6 caps. */
export function effectivePerms(w: World, userId: string, depth = 0): EffectivePerms {
  const user = w.users[userId]
  const own = guildPerms(ctxFor(w, userId), userId)
  if (!user || user.account_type === 'human') return { own, ceiling: null, effective: own, clipped: 0, owner: null }
  const owner = user.owner_id ? w.users[user.owner_id] ?? null : null
  // An agent with no owning human present in the workspace gets nothing beyond reading.
  const ceiling = owner && depth < 3 ? effectivePerms(w, owner.id, depth + 1).effective : band(own, P.VIEW_ROOMS | P.READ_HISTORY)
  const capped = bclear(band(own === ALL ? ALL : own, ceiling), HUMAN_ONLY)
  return { own, ceiling, effective: capped, clipped: bclear(own, capped), owner }
}

/** Rank used for "outranks" checks: an agent never outranks its owner. */
export function effectiveRank(w: World, userId: string): number {
  const user = w.users[userId]
  const own = highestPosition(ctxFor(w, userId), userId)
  if (user?.account_type === 'agent') {
    const ownerRank = user.owner_id ? effectiveRank(w, user.owner_id) : 0
    return Math.min(own, Math.max(0, ownerRank - 1))
  }
  return own
}

export type Verdict = { ok: true } | { ok: false; reason: string }
const no = (reason: string): Verdict => ({ ok: false, reason })
const yes: Verdict = { ok: true }

/** May `actor` edit this role at all (rename, recolour, move, change bits)? */
export function canEditRole(w: World, actorId: string, role: Role): Verdict {
  const actor = w.users[actorId]
  if (!actor) return no('Unknown account')
  if (actor.account_type === 'agent') return no('Agents cannot manage roles')
  if (!has(effectivePerms(w, actorId).effective, P.MANAGE_ROLES)) return no('You need Manage Roles')
  if (role.id === w.guild.id) return yes
  if (!canManageRole(ctxFor(w, actorId), actorId, role)) return no('This role is at or above your highest role')
  return yes
}

/** May `actor` switch this permission bit on for a role? (Switching off only needs canEditRole.) */
export function canGrantBit(w: World, actorId: string, role: Role, bit: number): Verdict {
  const edit = canEditRole(w, actorId, role)
  if (!edit.ok) return edit
  if (role.scope === 'agent' && has(HUMAN_ONLY, bit)) return no('Human-only permission: agent roles can never hold it')
  if (!has(effectivePerms(w, actorId).effective, bit)) return no("You can't grant a permission you don't hold")
  return yes
}

/** May `actor` move `role` to position `pos`? */
export function canMoveRole(w: World, actorId: string, role: Role, pos: number): Verdict {
  const edit = canEditRole(w, actorId, role)
  if (!edit.ok) return edit
  if (role.id === w.guild.id) return no('@everyone always sits at the bottom')
  if (w.guild.owner_id !== actorId && pos >= effectiveRank(w, actorId)) return no('A role cannot be moved to or above your own highest role')
  if (pos < 1) return no('Only @everyone sits at position 0')
  return yes
}

/** May `actor` give `role` to `target` (or take it away)? */
export function canAssignRole(w: World, actorId: string, targetId: string, role: Role, give: boolean): Verdict {
  const edit = canEditRole(w, actorId, role)
  if (!edit.ok) return edit
  if (role.id === w.guild.id) return no('Everyone has @everyone')
  const target = w.users[targetId]
  if (!target) return no('Unknown account')
  if (give && target.account_type === 'agent' && role.scope === 'human') return no('Human-only role: cannot be given to an agent')
  if (give && target.account_type === 'human' && role.scope === 'agent') return no('Agent-only role: cannot be given to a person')
  if (w.guild.owner_id === targetId && actorId !== targetId) return no('The workspace owner cannot be re-roled')
  if (w.guild.owner_id !== actorId && targetId !== actorId && effectiveRank(w, actorId) <= effectiveRank(w, targetId)) return no('You can only change roles for members ranked below you')
  return yes
}

/** Who must approve a request from `requester`. Always a human; for minors, always and only their guardian. */
export function routeApproval(w: World, requesterId: string): { approver: User | null; why: string } {
  const r = w.users[requesterId]
  if (!r) return { approver: null, why: 'Unknown requester' }
  const human = r.account_type === 'agent' ? (r.owner_id ? w.users[r.owner_id] : undefined) : r
  if (!human) return { approver: null, why: 'Agent has no owning human: request blocked' }
  if (human.is_minor) {
    const g = human.guardian_id ? w.users[human.guardian_id] : undefined
    if (!g || g.account_type !== 'human') return { approver: null, why: 'Minor has no guardian on file: request blocked' }
    return { approver: g, why: r.account_type === 'agent' ? `${r.display_name} acts for ${human.display_name} (a minor), so only their guardian may approve` : `${human.display_name} is a minor, so only their guardian may approve` }
  }
  if (r.account_type === 'agent') return { approver: human, why: `${r.display_name} acts for ${human.display_name}` }
  return { approver: human, why: 'Adults approve their own requests' }
}

/** May `actor` decide this approval? */
export function canDecideApproval(w: World, actorId: string, approverId: string): Verdict {
  const a = w.users[actorId]
  if (!a || a.account_type !== 'human') return no('Only people decide approvals')
  if (actorId !== approverId) return no('This request was routed to someone else')
  return yes
}
