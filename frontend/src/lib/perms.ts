import type { Guild, Member, Role } from './types'

/** Permission bits used by the web client. These numbers match the Go catalogue. */
export const P = {
  VIEW_ROOMS: 1 << 0,
  SEND_MESSAGES: 1 << 1,
  READ_HISTORY: 1 << 2,
  ATTACH_FILES: 1 << 3,
  MENTION_EVERYONE: 1 << 4,
  MANAGE_MESSAGES: 1 << 5,
  MANAGE_ROOMS: 1 << 6,
  MANAGE_ROLES: 1 << 7,
  MANAGE_WORKSPACE: 1 << 8,
  VIEW_AUDIT_LOG: 1 << 9,
  INVITE_MEMBERS: 1 << 10,
  REMOVE_MEMBERS: 1 << 11,
  ADD_AGENTS: 1 << 12,
  DIRECT_AGENTS: 1 << 13,
  QUEUE_JOBS: 1 << 14,
  APPROVE_JOBS: 1 << 15,
  USE_TOOLS: 1 << 16,
  WEB_ACCESS: 1 << 17,
  SPEND_CREDITS: 1 << 18,
  APPROVE_CHILD_REQUESTS: 1 << 19,
  ADMINISTRATOR: 1 << 20,
} as const

const WORD = 0x100000000

function splitWord(value: number): [number, number] {
  const unsigned = value < 0 ? value + WORD : value
  return [Math.floor(unsigned / WORD), unsigned % WORD]
}

function joinWord(high: number, low: number): number {
  return (high >>> 0) * WORD + (low >>> 0)
}

/** Combine permission sets without JavaScript's 32-bit bitwise limit. */
export function bor(...values: number[]): number {
  let high = 0
  let low = 0
  for (const value of values) {
    const [h, l] = splitWord(value)
    high = high | h
    low = low | l
  }
  return joinWord(high, low)
}

export function band(left: number, right: number): number {
  const [lh, ll] = splitWord(left)
  const [rh, rl] = splitWord(right)
  return joinWord(lh & rh, ll & rl)
}

export function bclear(left: number, right: number): number {
  const [lh, ll] = splitWord(left)
  const [rh, rl] = splitWord(right)
  return joinWord(lh & ~rh, ll & ~rl)
}

export function has(perms: number, bit: number): boolean {
  return band(perms, bit) === bit
}

export type PermKey = keyof typeof P
export const ALL = bor(...Object.values(P))

export type PermGroup = 'Workspace' | 'Rooms' | 'Agents & jobs' | 'Family & safety'
export interface PermInfo { key: PermKey; label: string; desc: string; group: PermGroup; humanOnly?: boolean }

export const PERMS: PermInfo[] = [
  { key: 'ADMINISTRATOR', label: 'Administrator', desc: 'Every permission. Human accounts only.', group: 'Workspace', humanOnly: true },
  { key: 'MANAGE_WORKSPACE', label: 'Manage Workspace', desc: 'Rename the workspace and change its settings.', group: 'Workspace' },
  { key: 'MANAGE_ROLES', label: 'Manage Roles', desc: 'Create and edit roles below your own highest role, and assign them. Human accounts only.', group: 'Workspace', humanOnly: true },
  { key: 'VIEW_AUDIT_LOG', label: 'View Audit Log', desc: 'Read the record of role, permission and approval changes.', group: 'Workspace' },
  { key: 'INVITE_MEMBERS', label: 'Invite Members', desc: 'Invite people into this workspace.', group: 'Workspace' },
  { key: 'REMOVE_MEMBERS', label: 'Remove Members', desc: 'Remove members ranked below you.', group: 'Workspace' },
  { key: 'VIEW_ROOMS', label: 'View Rooms', desc: 'See rooms and read new messages.', group: 'Rooms' },
  { key: 'SEND_MESSAGES', label: 'Send Messages', desc: 'Post in rooms.', group: 'Rooms' },
  { key: 'READ_HISTORY', label: 'Read History', desc: 'Read messages sent before joining a room.', group: 'Rooms' },
  { key: 'ATTACH_FILES', label: 'Attach Files', desc: 'Upload files and images.', group: 'Rooms' },
  { key: 'MENTION_EVERYONE', label: 'Mention Everyone', desc: 'Ping the whole room at once.', group: 'Rooms' },
  { key: 'MANAGE_MESSAGES', label: 'Manage Messages', desc: "Delete or pin other members' messages.", group: 'Rooms' },
  { key: 'MANAGE_ROOMS', label: 'Manage Rooms', desc: 'Create, rename and arrange rooms and folders.', group: 'Rooms' },
  { key: 'ADD_AGENTS', label: 'Add Agents to Rooms', desc: 'Bring agents into a topic room.', group: 'Agents & jobs' },
  { key: 'DIRECT_AGENTS', label: 'Direct Agents', desc: 'Give agents instructions and start agent chats.', group: 'Agents & jobs' },
  { key: 'QUEUE_JOBS', label: 'Queue Jobs', desc: 'Put work in the job queue.', group: 'Agents & jobs' },
  { key: 'APPROVE_JOBS', label: 'Approve Jobs', desc: 'Accept or reject finished work.', group: 'Agents & jobs' },
  { key: 'USE_TOOLS', label: 'Use Tools', desc: 'Run tools (files, code, shell) on the household machines.', group: 'Agents & jobs' },
  { key: 'WEB_ACCESS', label: 'Web Access', desc: 'Browse and fetch public web pages.', group: 'Agents & jobs' },
  { key: 'SPEND_CREDITS', label: 'Spend Credits', desc: 'Use paid model credits or make purchases.', group: 'Agents & jobs' },
  { key: 'APPROVE_CHILD_REQUESTS', label: 'Approve Child Requests', desc: "Approve requests from a minor you are guardian of. Only ever the child's own guardian. Human accounts only.", group: 'Family & safety', humanOnly: true },
]

/** Bits an agent can never hold, whatever its roles say. */
export const HUMAN_ONLY = bor(...PERMS.filter((item) => item.humanOnly).map((item) => P[item.key]))

/** Stable empty map so zustand selectors never return a fresh object (which re-renders forever). */
export const EMPTY_ROLES: Record<string, Role> = {}

export interface Ctx { guild: Guild; roles: Record<string, Role>; member: Member | undefined }

/** Role permissions folded for one member. The owner receives every bit. Agent caps are applied elsewhere. */
export function guildPerms({ guild, roles, member }: Ctx, userId: string): number {
  if (guild.owner_id === userId) return ALL
  if (!member) return 0
  let combined = 0
  let assigned = false
  for (const roleId of member.roles) {
    if (roleId === guild.id) continue
    const role = roles[roleId]
    if (!role) continue
    combined = bor(combined, role.permissions)
    assigned = true
  }
  if (!assigned) combined = roles[guild.id]?.permissions ?? 0
  if (has(combined, P.ADMINISTRATOR)) return ALL
  return combined
}

/** Highest role position a member holds. The owner outranks every role. */
export function highestPosition(ctx: Ctx, userId: string): number {
  if (ctx.guild.owner_id === userId) return Number.MAX_SAFE_INTEGER
  let highest = 0
  for (const roleId of ctx.member?.roles ?? []) {
    const position = ctx.roles[roleId]?.position ?? 0
    if (position > highest) highest = position
  }
  return highest
}

/** A role may be edited or assigned only when it sits strictly below the actor's highest role. */
export function canManageRole(ctx: Ctx, actorId: string, role: Role): boolean {
  if (ctx.guild.owner_id === actorId) return true
  return role.position < highestPosition(ctx, actorId)
}

/** Highest position first. Equal positions are ordered by name. */
export function sortedRoles(roles: Record<string, Role>): Role[] {
  return Object.values(roles).sort((a, b) => {
    if (b.position !== a.position) return b.position - a.position
    return a.name.localeCompare(b.name)
  })
}

function bestRole(roles: Record<string, Role>, member: Member | undefined, accept: (role: Role) => boolean): Role | null {
  let best: Role | null = null
  for (const roleId of member?.roles ?? []) {
    const role = roles[roleId]
    if (!role || !accept(role)) continue
    if (!best || role.position > best.position) best = role
  }
  return best
}

export function memberColor(roles: Record<string, Role>, member: Member | undefined): string | null {
  if (!member) return null
  return bestRole(roles, member, (role) => Boolean(role.color))?.color ?? null
}

/** Darkens bright role colors (such as yellow) in light theme so names stay legible on light backgrounds. */
export function readableRoleColor(hex: string | null | undefined, theme: 'dark' | 'light'): string | undefined {
  if (!hex) return undefined
  if (theme !== 'light') return hex
  const m = /^#([0-9a-f]{6})$/i.exec(hex.trim())
  if (!m) return hex
  const n = parseInt(m[1], 16)
  let r = (n >> 16) & 255
  let g = (n >> 8) & 255
  let b = n & 255
  const lum = (c: number) => {
    const s = c / 255
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4)
  }
  const relLum = () => 0.2126 * lum(r) + 0.7152 * lum(g) + 0.0722 * lum(b)
  while (relLum() > 0.22 && (r > 16 || g > 16 || b > 16)) {
    r = Math.max(0, Math.round(r * 0.82))
    g = Math.max(0, Math.round(g * 0.82))
    b = Math.max(0, Math.round(b * 0.82))
  }
  return '#' + [r, g, b].map((c) => c.toString(16).padStart(2, '0')).join('')
}

export function hoistRole(roles: Record<string, Role>, member: Member): Role | null {
  return bestRole(roles, member, (role) => role.hoist)
}

export function highestRole(roles: Record<string, Role>, member: Member | undefined): Role | null {
  return bestRole(roles, member, () => true)
}

export function permNames(bits: number): string[] {
  return PERMS.filter((item) => has(bits, P[item.key])).map((item) => item.label)
}

export const ROLE_COLORS = ['#1abc9c', '#2ecc71', '#3498db', '#9b59b6', '#e91e63', '#f1c40f', '#e67e22', '#e74c3c', '#95a5a6', '#607d8b']
