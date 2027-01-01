import { ApiError } from '../lib/apiError'
import { mockNodeRequest } from './nodeRoutes'
import type { Approval, AuditEntry, Channel, Guild, Job, LayoutItem, Member, Message, ReadyPayload, Role, TemplateId, ToolCall, User } from '../lib/types'
import { HUMAN_ONLY, P, bclear, has } from '../lib/perms'
import { canAssignRole, canDecideApproval, canEditRole, canGrantBit, canMoveRole, effectivePerms, routeApproval, type World } from '../lib/guardrails'
import { templateById } from '../lib/templates'
import { DM_SEEDS, GUILDS, JOBS, LAYOUT, ROLE_OVERRIDES, SEED_MESSAGES, USERS } from './data'
import { emit } from './bus'

/**
 * In-page mock of the SkeinWorks API. It enforces the M6 guardrails exactly as the Go shim must, so it doubles as an
 * executable spec: every route here is a route the Go server needs (see README "Go shim contract").
 * No network, no storage: state lives in this module and resets on reload.
 */
interface Db {
  users: Record<string, User>
  guilds: Record<string, Guild>
  channels: Record<string, Channel>
  roles: Record<string, Role>
  members: Record<string, Member>
  messages: Record<string, Message[]>
  approvals: Record<string, Approval>
  audit: AuditEntry[]
  jobs: Record<string, Job>
  layout: LayoutItem[]
}
const db: Db = { users: {}, guilds: {}, channels: {}, roles: {}, members: {}, messages: {}, approvals: {}, audit: [], jobs: {}, layout: LAYOUT }
/** MOCK SESSION: just a variable. The Go server identifies the user from its HttpOnly session cookie. */
const session = { userId: 'u-owner' }

let seq = 1000
const id = (p: string) => `${p}-${(seq++).toString(36)}`
const now = () => new Date().toISOString()
const iso = (minAgo: number) => new Date(Date.now() - minAgo * 60_000).toISOString()
const mkey = (g: string, u: string) => `${g}:${u}`

// ---------------------------------------------------------------- world helpers
export function world(guildId: string): World {
  const guild = db.guilds[guildId]
  if (!guild) throw new ApiError(404, 'Unknown workspace')
  const roles: Record<string, Role> = {}
  for (const r of Object.values(db.roles)) if (r.guild_id === guildId) roles[r.id] = r
  const members: Record<string, Member> = {}
  for (const m of Object.values(db.members)) if (m.guild_id === guildId) members[m.user_id] = m
  return { guild, roles, members, users: db.users }
}
const rolesOf = (g: string) => Object.values(db.roles).filter((r) => r.guild_id === g)
const deny = (status: number, reason: string): never => { throw new ApiError(status, reason) }

function audit(guildId: string, action: string, target: string, detail: string, outcome: 'allowed' | 'blocked') {
  const e: AuditEntry = { id: id('au'), guild_id: guildId, actor_id: session.userId, action, target, detail, outcome, created_at: now() }
  db.audit.unshift(e)
  emit({ t: 'AUDIT_ENTRY', d: e })
}
/** Run a guardrail check; a refusal is audited, then thrown as 403. */
function guard(guildId: string, action: string, target: string, v: { ok: true } | { ok: false; reason: string }) {
  if (!v.ok) { audit(guildId, action, target, v.reason, 'blocked'); deny(403, v.reason) }
}

// ---------------------------------------------------------------- templates
function applyTemplate(guildId: string, tid: TemplateId, opts: { seed?: boolean } = {}) {
  const tpl = templateById(tid)
  if (!tpl) deny(404, 'Unknown template')
  const t = tpl!
  const guild = db.guilds[guildId]
  for (const r of rolesOf(guildId)) if (r.id !== guildId) delete db.roles[r.id]
  db.roles[guildId] = { id: guildId, guild_id: guildId, name: '@everyone', color: null, position: 0, permissions: t.everyone, hoist: false, scope: 'any' }
  const byKey: Record<string, string> = {}
  for (const tr of t.roles) {
    const rid = `${guildId}-r-${tr.key}`
    byKey[tr.key] = rid
    db.roles[rid] = { id: rid, guild_id: guildId, name: tr.name, color: tr.color, position: tr.position, permissions: tr.permissions, hoist: tr.hoist, scope: tr.scope }
  }
  // Rooms: one category per template folder; rooms that already exist by name are kept, not duplicated.
  const existing = Object.values(db.channels).filter((c) => c.guild_id === guildId)
  let pos = existing.length
  for (const f of t.folders) {
    let cat = existing.find((c) => c.kind === 'category' && c.name.toLowerCase() === f.name.toLowerCase())
    if (!cat) { cat = { id: id('c'), guild_id: guildId, name: f.name, kind: 'category', parent_id: null, position: pos++ }; db.channels[cat.id] = cat; if (!opts.seed) emit({ t: 'CHANNEL_CREATE', d: cat }) }
    for (const room of f.rooms) {
      if (Object.values(db.channels).some((c) => c.guild_id === guildId && c.kind === 'text' && c.name === room.name)) continue
      const ch: Channel = { id: id('c'), guild_id: guildId, name: room.name, kind: 'text', parent_id: cat.id, position: pos++, topic: room.topic }
      db.channels[ch.id] = ch
      db.messages[ch.id] = []
      if (!opts.seed) emit({ t: 'CHANNEL_CREATE', d: ch })
    }
  }
  // Members get the template role their account kind maps to.
  for (const m of Object.values(db.members)) {
    if (m.guild_id !== guildId) continue
    const u = db.users[m.user_id]
    const k = guild.owner_id === u.id ? t.assign.owner : u.account_type === 'agent' ? t.assign.agent : u.is_minor ? t.assign.minor : t.assign.adult
    m.roles = [byKey[k]]
    if (!opts.seed) emit({ t: 'GUILD_MEMBER_UPDATE', d: m })
  }
  guild.template = tid
  if (!opts.seed) { emit({ t: 'ROLES_SYNC', d: { guild_id: guildId, roles: rolesOf(guildId) } }); emit({ t: 'GUILD_UPDATE', d: guild }) }
  return byKey
}

function templatePreview(guildId: string, tid: TemplateId) {
  const t = templateById(tid)
  if (!t) return deny(404, 'Unknown template')
  const w = world(guildId)
  const names = new Set(Object.values(db.channels).filter((c) => c.guild_id === guildId).map((c) => c.name.toLowerCase()))
  const rooms = t.folders.flatMap((f) => f.rooms.map((r) => ({ folder: f.name, name: r.name, exists: names.has(r.name) })))
  const assignments = Object.values(w.members).map((m) => {
    const u = db.users[m.user_id]
    const k = w.guild.owner_id === u.id ? t.assign.owner : u.account_type === 'agent' ? t.assign.agent : u.is_minor ? t.assign.minor : t.assign.adult
    return { user_id: u.id, role: t.roles.find((r) => r.key === k)?.name ?? '?' }
  })
  return { template: t.id, removes: rolesOf(guildId).filter((r) => r.id !== guildId).map((r) => r.name), roles: t.roles.map((r) => ({ name: r.name, color: r.color, position: r.position, scope: r.scope, note: r.note ?? null })), rooms, assignments }
}

// ---------------------------------------------------------------- seed
function seed() {
  for (const u of USERS) db.users[u.id] = structuredClone(u)
  for (const j of JOBS) db.jobs[j.id] = structuredClone(j)
  for (const g of GUILDS) {
    db.guilds[g.id] = { id: g.id, name: g.name, icon_color: g.icon_color, owner_id: g.owner_id, template: null }
    for (const u of g.members) db.members[mkey(g.id, u)] = { guild_id: g.id, user_id: u, roles: [], joined_at: iso(10_000) }
    const byKey = applyTemplate(g.id, g.template, { seed: true })
    for (const [u, k] of Object.entries(ROLE_OVERRIDES[g.id] ?? {})) db.members[mkey(g.id, u)].roles = [byKey[k]]
  }
  // An extra multi-agent topic room in SkeinWorks.
  const delivery = Object.values(db.channels).find((c) => c.guild_id === 'g-skein' && c.name === 'Delivery')
  const spike: Channel = { id: 'c-m6-spike', guild_id: 'g-skein', name: 'm6-gui-spike', kind: 'text', parent_id: delivery?.id ?? null, position: 99, topic: 'Topic room: Aide, Coordinator, Coder One and Checker working the M6 spike' }
  db.channels[spike.id] = spike
  db.messages[spike.id] = []
  for (const [gid, list] of Object.entries(SEED_MESSAGES)) {
    for (const s of list) {
      const ch = Object.values(db.channels).find((c) => c.guild_id === gid && c.name === s.channel)
      if (!ch) continue
      const tool_calls: ToolCall[] | undefined = s.tools?.map((t) => ({ id: id('tc'), name: t.name, args: t.args, status: t.status, result: t.result, duration_ms: t.ms }))
      db.messages[ch.id].push({ id: id('m'), channel_id: ch.id, author_id: s.author, content: s.content, created_at: iso(s.minAgo), tool_calls })
    }
  }
  // The child-approval example: Miss's agent wants web access; it routes to Miss's guardian.
  const homework = Object.values(db.channels).find((c) => c.guild_id === 'g-home' && c.name === 'homework')!
  const route = routeApproval(world('g-home'), 'a-homework')
  const ap: Approval = { id: 'ap-1', guild_id: 'g-home', channel_id: homework.id, requester_id: 'a-homework', approver_id: route.approver!.id, summary: 'Web Access for one search: "volcano pictures for a school report"', reason: route.why, status: 'pending', created_at: iso(8) }
  db.approvals[ap.id] = ap
  db.messages[homework.id].push({ id: id('m'), channel_id: homework.id, author_id: 'a-homework', created_at: iso(8), kind: 'approval', approval_id: ap.id,
    content: 'I can help with that, but searching the web needs permission. Because I act for Miss, I have asked her guardian.',
    tool_calls: [{ id: id('tc'), name: 'search_web', args: '"volcano pictures for kids"', status: 'blocked', result: 'Blocked: Web Access is outside Miss\'s permissions. Approval requested.', duration_ms: 3 }] })
  for (const d of DM_SEEDS) {
    const ch: Channel = { id: `dm-${d.agent}`, guild_id: null, name: '', kind: 'dm', parent_id: null, position: 0, recipients: ['u-owner', d.agent] }
    db.channels[ch.id] = ch
    db.messages[ch.id] = d.messages.map((m) => ({ id: id('m'), channel_id: ch.id, author_id: m.author, content: m.content, created_at: iso(m.minAgo) }))
  }
  // Seed S5 chat-tool showcase in dm-a-aide so every tool state can be exercised against the mock.
  const longLines = Array.from({ length: 18 }, (_, i) => 'Line ' + (i + 1) + ': workspace inventory item #' + (i + 100) + ' verified ok').join('\n')
  if (db.users['a-aide']?.agent) {
    db.users['a-aide'].agent.tools_enabled = false
  }
  if (db.users['a-coder-1']?.agent) {
    db.users['a-coder-1'].agent.tools_enabled = true
    db.users['a-coder-1'].agent.paused = true
    db.users['a-coder-1'].agent.paused_reason = 'auto_pause_tainted_limit'
  }
  if (db.users['a-coder-1']?.agent) {
    db.users['a-coder-1'].agent.tools_unsupported = true
  }
  const liveJob: Job = {
    id: 'job-mock-live',
    title: 'Check workspace files',
    project: 'Bot Tools',
    status: 'running',
    worker_id: 'a-aide',
    requested_by: 'u-owner',
    agent_id: 'a-aide',
    channel_id: 'dm-a-aide',
    kind: 'dm',
    phase: 'running',
    progress: 0.4,
    tokens_in: 120,
    tokens_out: 45,
    created_at: iso(1),
    updated_at: iso(1),
  }
  db.jobs[liveJob.id] = liveJob
  if (db.messages['dm-a-aide']) {
    db.messages['dm-a-aide'].push({
      id: 'm-tools-showcase',
      channel_id: 'dm-a-aide',
      author_id: 'a-aide',
      job_id: liveJob.id,
      created_at: iso(1),
      content: 'Here is a summary of the workspace steps for this turn.',
      tool_calls: [
        { id: 'tc-running', name: 'search_files', args: '{"query":"schedule"}', status: 'running', job_id: liveJob.id },
        { id: 'tc-waiting', name: 'write_file', args: '{"path":"report.md"}', status: 'waiting', job_id: liveJob.id, for_minor: true, requester_id: 'u-miss', agent_id: 'a-aide', guardian_id: 'u-madam', action_preview: 'Save report.md (1.2 KB) inside this bot workspace folder.' },
        { id: 'tc-finished-long', name: 'read_file', args: '{"path":"notes/inventory.txt"}', status: 'finished', duration_ms: 42, result: longLines, truncated: true },
        { id: 'tc-binary', name: 'read_file', args: '{"path":"preview.png"}', status: 'finished', duration_ms: 18, is_binary: true, binary_bytes: 14820 },
        { id: 'tc-approved', name: 'write_file', args: '{"path":"notes/summary.txt"}', status: 'approved', duration_ms: 35, result: 'Saved notes/summary.txt (412 bytes).' },
        { id: 'tc-denied', name: 'run_command', args: '{"argv":["cat","/etc/hosts"]}', status: 'denied', duration_ms: 4, result: 'Denied by approver.' },
        { id: 'tc-expired', name: 'write_file', args: '{"path":"draft.txt"}', status: 'expired', duration_ms: 900000, result: 'Approval request timed out after 15 minutes.' },
        { id: 'tc-failed', name: 'read_file', args: '{"path":"missing.txt"}', status: 'failed', duration_ms: 9, result: 'File was not found in the workspace.' },
        { id: 'tc-cancelled', name: 'search_files', args: '{"query":"old"}', status: 'cancelled', duration_ms: 120, result: 'Stopped by user.' },
      ],
    })
  }
  for (const list of Object.values(db.messages)) list.sort((a, b) => a.created_at.localeCompare(b.created_at))
  for (const ch of Object.values(db.channels)) {
    if (ch.kind !== 'text') continue
    ch.agent_ids = [...new Set((db.messages[ch.id] ?? []).map((m) => m.author_id).filter((a) => db.users[a]?.account_type === 'agent'))]
  }
  db.channels['c-m6-spike'].agent_ids = ['a-coordinator', 'a-coder-1', 'a-checker', 'a-aide']
  // A little audit history so the log isn't empty.
  db.audit.push(
    { id: id('au'), guild_id: 'g-home', actor_id: 'u-madam', action: 'role.update', target: 'Head of Household', detail: 'Tried to add Spend Credits: role is at or above her highest role', outcome: 'blocked', created_at: iso(60) },
    { id: id('au'), guild_id: 'g-home', actor_id: 'u-owner', action: 'template.apply', target: 'Family', detail: '6 roles, 4 rooms', outcome: 'allowed', created_at: iso(9_000) },
    { id: id('au'), guild_id: 'g-skein', actor_id: 'u-owner', action: 'template.apply', target: 'Corporate', detail: '6 roles, 5 rooms', outcome: 'allowed', created_at: iso(9_000) },
  )
}
seed()

// ---------------------------------------------------------------- read model
export function ready(): ReadyPayload {
  const me = session.userId
  const myGuilds = Object.values(db.guilds).filter((g) => db.members[mkey(g.id, me)])
  const gids = new Set(myGuilds.map((g) => g.id))
  const channels = Object.values(db.channels).filter((c) => (c.guild_id && gids.has(c.guild_id)) || (c.kind === 'dm' && c.recipients?.includes(me)))
  return {
    user_id: me,
    users: Object.values(db.users),
    guilds: myGuilds,
    channels,
    roles: Object.values(db.roles).filter((r) => gids.has(r.guild_id)),
    members: Object.values(db.members).filter((m) => gids.has(m.guild_id)),
    layout: db.layout.map((l) => (l.kind === 'folder' ? { ...l, guilds: l.guilds.filter((g) => gids.has(g)) } : l)).filter((l) => l.kind === 'folder' ? l.guilds.length > 0 : gids.has(l.id)),
    approvals: Object.values(db.approvals).filter((a) => gids.has(a.guild_id)),
    jobs: Object.values(db.jobs),
  }
}

// ---------------------------------------------------------------- agent replies (streamed)
export function agentSay(channelId: string, agentId: string, text: string, tools: Omit<ToolCall, 'id'>[] = [], delayMs = 700): Promise<void> {
  return new Promise((resolve) => {
    emit({ t: 'TYPING_START', d: { channel_id: channelId, user_id: agentId } })
    setTimeout(() => {
      const msg: Message = { id: id('m'), channel_id: channelId, author_id: agentId, content: '', created_at: now(), streaming: true, tool_calls: tools.length ? tools.map((t) => ({ ...t, id: id('tc'), status: 'running' as const })) : undefined }
      ;(db.messages[channelId] ??= []).push(msg)
      emit({ t: 'MESSAGE_CREATE', d: structuredClone(msg) })
      const words = text.split(/(\s+)/)
      let i = 0
      const tick = () => {
        i = Math.min(words.length, i + 3)
        msg.content = words.slice(0, i).join('')
        const done = i >= words.length
        if (done) { msg.streaming = false; if (msg.tool_calls) msg.tool_calls = msg.tool_calls.map((t, k) => ({ ...t, status: tools[k].status, result: tools[k].result, duration_ms: tools[k].duration_ms })) }
        emit({ t: 'MESSAGE_UPDATE', d: structuredClone(msg) })
        if (done) resolve(); else setTimeout(tick, 45)
      }
      setTimeout(tick, 120)
    }, delayMs)
  })
}

function replyFor(agent: User, content: string, inDm: boolean): { text: string; tools: Omit<ToolCall, 'id'>[] } {
  const short = content.length > 60 ? `${content.slice(0, 57)}…` : content
  const coder = agent.agent?.tools.includes('run_tests')
  if (coder) return { text: `On it. I read the relevant files for "${short}" and queued the change behind my current job. I'll post the diff for Checker when it's ready.`, tools: [{ name: 'read_file', args: 'frontend/src/lib/guardrails.ts', status: 'ok', result: '182 lines', duration_ms: 40 }] }
  if (agent.id === 'a-coordinator') return { text: `Logged "${short}" as a queue item. Free coder: Coder Two after SW-217. I'll include it in the next digest.`, tools: [{ name: 'queue_job', args: `"${short}"`, status: 'ok', result: 'queued as SW-219', duration_ms: 12 }] }
  if (agent.id === 'a-checker') return { text: `I'll check that once there is a diff. Nothing to lint yet.`, tools: [] }
  if (agent.id === 'a-homework') return { text: `I can explain that without the web. Ask me anything about it!`, tools: [] }
  return { text: inDm ? `Understood, Sir. "${short}" — I'll handle it and report back here.` : `Noted. I'll pick up "${short}" and report back in this room.`, tools: [] }
}

function maybeAgentsRespond(ch: Channel, msg: Message) {
  const author = db.users[msg.author_id]
  if (author?.account_type !== 'human') return
  let agents: User[] = []
  if (ch.kind === 'dm') agents = (ch.recipients ?? []).map((u) => db.users[u]).filter((u) => u?.account_type === 'agent')
  else agents = Object.values(db.users).filter((u) => u.account_type === 'agent' && db.members[mkey(ch.guild_id!, u.id)] && msg.content.includes(`@${u.display_name}`))
  agents.forEach((a, i) => { const r = replyFor(a, msg.content, ch.kind === 'dm'); void agentSay(ch.id, a.id, r.text, r.tools, 700 + i * 900) })
}

// ---------------------------------------------------------------- routes
type Handler = (m: RegExpMatchArray, body: Record<string, unknown>) => unknown
const routes: [string, RegExp, Handler][] = []
const on = (method: string, path: string, h: Handler) => routes.push([method, new RegExp(`^${path.replace(/:[a-z_]+/g, '([^/]+)')}$`), h])

on('GET', '/gateway/ready', () => ready())

on('GET', '/channels/:id/messages', (m) => {
  const ch = db.channels[m[1]] ?? deny(404, 'Unknown room')
  if (ch.guild_id) { const w = world(ch.guild_id); if (!has(effectivePerms(w, session.userId).effective, P.VIEW_ROOMS)) deny(403, 'You cannot view this room') }
  return db.messages[ch.id] ?? []
})

on('POST', '/channels/:id/messages', (m, body) => {
  const ch = db.channels[m[1]] ?? deny(404, 'Unknown room')
  const content = String(body.content ?? '').trim().slice(0, 4000)
  if (!content) deny(400, 'Empty message')
  if (ch.guild_id && !has(effectivePerms(world(ch.guild_id), session.userId).effective, P.SEND_MESSAGES)) deny(403, 'You cannot send messages here')
  const msg: Message = { id: id('m'), channel_id: ch.id, author_id: session.userId, content, created_at: now() }
  ;(db.messages[ch.id] ??= []).push(msg)
  emit({ t: 'MESSAGE_CREATE', d: msg })
  maybeAgentsRespond(ch, msg)
  return msg
})

on('POST', '/users/@me/channels', (_m, body) => {
  const rid = String(body.recipient_id ?? '')
  const agent = db.users[rid]
  if (!agent || (agent.account_type !== 'agent' && agent.account_type !== 'human')) deny(400, 'Unknown contact')
  if (rid === session.userId) deny(400, 'Choose another person or a bot')
  const existing = Object.values(db.channels).find((c) => c.kind === 'dm' && c.recipients?.includes(session.userId) && c.recipients.includes(rid))
  if (existing) return existing
  const ch: Channel = { id: id('dm'), guild_id: null, name: '', kind: 'dm', parent_id: null, position: 0, recipients: [session.userId, rid] }
  db.channels[ch.id] = ch
  db.messages[ch.id] = []
  emit({ t: 'CHANNEL_CREATE', d: ch })
  if (agent.account_type === 'agent') void agentSay(ch.id, rid, `Hello. I'm ${agent.display_name} (${agent.agent?.title}). What would you like me to work on?`, [], 500)
  return ch
})

on('GET', '/guilds/:id/audit-log', (m) => {
  const w = world(m[1])
  if (!has(effectivePerms(w, session.userId).effective, P.VIEW_AUDIT_LOG)) deny(403, 'You need View Audit Log')
  return db.audit.filter((a) => a.guild_id === m[1])
})

on('POST', '/guilds/:id/roles', (m, body) => {
  const w = world(m[1])
  const name = String(body.name ?? 'new role').slice(0, 64)
  const probe: Role = { id: 'new', guild_id: m[1], name, color: null, position: 1, permissions: 0, hoist: false, scope: 'any' }
  guard(m[1], 'role.create', name, canEditRole(w, session.userId, probe))
  for (const r of rolesOf(m[1])) if (r.position >= 1) r.position++
  const role: Role = { ...probe, id: id('r') }
  db.roles[role.id] = role
  audit(m[1], 'role.create', name, 'Created at the bottom of the ladder', 'allowed')
  emit({ t: 'ROLES_SYNC', d: { guild_id: m[1], roles: rolesOf(m[1]) } })
  return role
})

on('PATCH', '/guilds/:id/roles/:rid', (m, body) => {
  const w = world(m[1])
  const role = db.roles[m[2]] ?? deny(404, 'Unknown role')
  guard(m[1], 'role.update', role.name, canEditRole(w, session.userId, role))
  const changes: string[] = []
  if (typeof body.permissions === 'number') {
    const added = bclear(body.permissions, role.permissions)
    for (let bit = 1; bit <= added; bit *= 2) if (has(added, bit)) guard(m[1], 'role.update', role.name, canGrantBit(w, session.userId, role, bit))
    if (body.permissions !== role.permissions) changes.push('permissions')
  }
  if (typeof body.position === 'number' && body.position !== role.position) {
    guard(m[1], 'role.move', role.name, canMoveRole(w, session.userId, role, body.position))
    const other = rolesOf(m[1]).find((r) => r.position === body.position)
    if (other) other.position = role.position
    role.position = body.position
    changes.push(`position → ${body.position}`)
  }
  if (typeof body.permissions === 'number') role.permissions = body.permissions
  if (typeof body.name === 'string' && role.id !== m[1] && body.name !== role.name) { changes.push(`name → ${body.name}`); role.name = body.name.slice(0, 64) }
  if (typeof body.color === 'string' && body.color !== role.color) { role.color = body.color; changes.push('color') }
  if (typeof body.hoist === 'boolean' && body.hoist !== role.hoist) { role.hoist = body.hoist; changes.push(body.hoist ? 'hoisted' : 'unhoisted') }
  if ((body.scope === 'any' || body.scope === 'human' || body.scope === 'agent') && body.scope !== role.scope) {
    const holders = Object.values(w.members).filter((mm) => mm.roles.includes(role.id)).map((mm) => db.users[mm.user_id])
    if (body.scope === 'human' && holders.some((u) => u.account_type === 'agent')) guard(m[1], 'role.update', role.name, { ok: false, reason: 'An agent holds this role: remove it before making the role human-only' })
    if (body.scope === 'agent' && holders.some((u) => u.account_type === 'human')) guard(m[1], 'role.update', role.name, { ok: false, reason: 'A person holds this role: remove it before making the role agent-only' })
    if (body.scope === 'agent') role.permissions = bclear(role.permissions, HUMAN_ONLY)
    role.scope = body.scope; changes.push(`scope → ${body.scope}`)
  }
  audit(m[1], 'role.update', role.name, changes.join(', ') || 'no change', 'allowed')
  emit({ t: 'ROLES_SYNC', d: { guild_id: m[1], roles: rolesOf(m[1]) } })
  return role
})

const assign = (give: boolean): Handler => (m) => {
  const w = world(m[1])
  const target = db.members[mkey(m[1], m[2])] ?? deny(404, 'Not a member')
  const role = db.roles[m[3]] ?? deny(404, 'Unknown role')
  const who = db.users[m[2]].display_name
  guard(m[1], give ? 'member.role_add' : 'member.role_remove', `${role.name} → ${who}`, canAssignRole(w, session.userId, m[2], role, give))
  target.roles = give ? [...new Set([...target.roles, role.id])] : target.roles.filter((r) => r !== role.id)
  audit(m[1], give ? 'member.role_add' : 'member.role_remove', `${role.name} → ${who}`, give ? 'Role given' : 'Role removed', 'allowed')
  emit({ t: 'GUILD_MEMBER_UPDATE', d: target })
  return target
}
on('PUT', '/guilds/:id/members/:uid/roles/:rid', assign(true))
on('DELETE', '/guilds/:id/members/:uid/roles/:rid', assign(false))

on('GET', '/guilds/:id/templates/:tid/preview', (m) => templatePreview(m[1], m[2] as TemplateId))
on('POST', '/guilds/:id/templates/:tid/apply', (m) => {
  const w = world(m[1])
  const t = templateById(m[2]) ?? deny(404, 'Unknown template')
  // Replacing the whole ladder outranks everyone, so only the workspace owner may do it.
  guard(m[1], 'template.apply', t.name, w.guild.owner_id === session.userId ? { ok: true } : { ok: false, reason: 'Only the workspace owner can replace the role ladder' })
  applyTemplate(m[1], t.id)
  audit(m[1], 'template.apply', t.name, `${t.roles.length} roles, ${t.folders.reduce((n, f) => n + f.rooms.length, 0)} rooms`, 'allowed')
  return { ok: true }
})

on('POST', '/approvals/:id', (m, body) => {
  const ap = db.approvals[m[1]] ?? deny(404, 'Unknown approval')
  const w = world(ap.guild_id)
  guard(ap.guild_id, 'approval.decide', ap.summary, canDecideApproval(w, session.userId, ap.approver_id))
  if (ap.status !== 'pending') deny(409, 'Already decided')
  ap.status = body.decision === 'approve' ? 'approved' : 'denied'
  ap.decided_at = now()
  audit(ap.guild_id, 'approval.decide', ap.summary, ap.status, 'allowed')
  emit({ t: 'APPROVAL_UPDATE', d: ap })
  const approver = db.users[session.userId].display_name
  if (ap.status === 'approved') void agentSay(ap.channel_id, ap.requester_id, `Thank you, ${approver}. Here are three kid-safe volcano photos with captions for the report.`, [{ name: 'search_web', args: '"volcano pictures for kids" safe=strict', status: 'ok', result: '3 results from approved sources', duration_ms: 640 }])
  else void agentSay(ap.channel_id, ap.requester_id, `Understood, ${approver}. I'll help Miss from what I already know instead.`)
  return ap
})

on('GET', '/jobs', () => Object.values(db.jobs))
let mockToolCaps = { workspace_files: true, commands_available: true, commands_reason: '', commands_detail: '', blockers: [] as string[] }
on('GET', '/tools/capabilities', () => mockToolCaps)
on('POST', '/dev/tools-capabilities', (_m, body) => { mockToolCaps = { ...mockToolCaps, ...body }; return mockToolCaps })
const mockAnswers: Record<string, { main: string; tasks: Record<string, string> }> = {}
on('GET', '/answer-options', () => ({
  options: [
    { id: 'local:coder', group: 'local', label: 'coder-model-a' },
    { id: 'local:writer', group: 'local', label: 'writer-model-b' },
    { id: 'peer:peer-1/coder', group: 'paired', label: 'coder-model-a (Office computer)' },
    { id: 'api:custom', group: 'api', label: 'My bridge' },
    { id: 'web:helper', group: 'web', label: 'Web helper' },
  ],
  classes: [],
}))
on('GET', '/agents/:id/answers', (m) => mockAnswers[m[1]] ?? { main: '', tasks: {} })
on('PATCH', '/agents/:id', (m, body) => {
  if (body.answers && typeof body.answers === 'object') {
    const a = body.answers as { main?: string; tasks?: Record<string, string> }
    mockAnswers[m[1]] = { main: a.main?.startsWith('agent:') ? '' : (a.main ?? ''), tasks: { ...(a.tasks ?? {}) } }
  }
  const u = db.users[m[1]] ?? deny(404, 'Unknown bot')
  const ag = u.agent
  if (u.account_type !== 'agent' || !ag) return deny(400, 'Not a bot')
  const me = db.users[session.userId]
  if (typeof body.tools_enabled === 'boolean') {
    if (me?.is_minor || me?.account_profile === 'kid') deny(403, 'Only an adult administrator or bot owner can change tools')
    ag.tools_enabled = body.tools_enabled
  }
  if (typeof body.display_name === 'string' && body.display_name.trim()) u.display_name = body.display_name.trim()
  if (typeof body.title === 'string') ag.title = body.title
  if (typeof body.directives === 'string') ag.directives = body.directives
  if (typeof body.soul_file === 'string') ag.soul_file = body.soul_file
  if (typeof body.voice === 'string') ag.voice = body.voice
  if (typeof body.model === 'string') ag.model = body.model
  if (typeof body.avatar_color === 'string') u.avatar_color = body.avatar_color
  if (typeof body.avatar_icon === 'string') ag.avatar_icon = body.avatar_icon
  if (typeof body.archived === 'boolean') ag.archived = body.archived
  emit({ t: 'USER_UPDATE', d: u })
  return u
})
const mockSchedules: Record<string, Array<{
  id: string; bot_id: string; created_by: string; title: string;
  kind: 'once' | 'daily' | 'weekly' | 'interval';
  run_at?: string; time_of_day?: string; weekday: number; interval_minutes?: number;
  timezone: string; enabled: boolean; cancelled_at?: string; next_run_at?: string;
  last_run_at?: string; last_run_status?: string; last_run_summary?: string;
  created_at: string; updated_at: string;
}>> = {}

function mockNextRun(body: { kind?: string; run_at?: string; interval_minutes?: number }): string {
  const now = Date.now()
  if (body.kind === 'once' && body.run_at) {
    const t = Date.parse(body.run_at)
    if (Number.isNaN(t) || t <= now) deny(400, 'Scheduled time must be in the future')
    return new Date(t).toISOString()
  }
  const mins = body.kind === 'interval' ? Math.max(1, Number(body.interval_minutes) || 60) : 60
  return new Date(now + mins * 60_000).toISOString()
}

const mockSwarmJobs: Record<string, Record<string, unknown>> = {
  'job-demo-1': {
    job_id: 'job-demo-1',
    status: 'completed',
    phase: 'completed',
    objective: 'Add unit tests for package parser',
    pass_condition: 'All unit tests pass with zero warnings',
    task_class: 'code',
    units: [
      {
        unit_id: 'u1', title: 'Parser edge cases', status: 'completed',
        machine_id: 'node-local', model_id: 'coder-model-a', model_family: 'family-alpha',
        allowed_paths: ['pkg/parser.go', 'pkg/parser_test.go'], modified_paths: ['pkg/parser_test.go'],
        attempts: 1, prompt_tokens: 1100, completion_tokens: 420, duration_ms: 4200,
        verification: [{ check_name: 'unit_tests', command: 'go test ./pkg/...', exit_code: 0, output_summary: 'ok pkg 0.14s', recorded_at: new Date().toISOString() }],
      },
      {
        unit_id: 'u2', title: 'Error path tests', status: 'completed',
        machine_id: 'node-peer-1', model_id: 'coder-model-b', model_family: 'family-alpha',
        allowed_paths: ['pkg/errors.go', 'pkg/errors_test.go'], modified_paths: ['pkg/errors_test.go'],
        attempts: 2, failure_history: ['First attempt missed nil-input case; retried with focused prompt'],
        verification: [{ check_name: 'unit_tests', command: 'go test ./pkg/...', exit_code: 0, output_summary: 'ok pkg 0.16s', recorded_at: new Date().toISOString() }],
      },
    ],
    active_swaps: [
      { machine_id: 'node-peer-1', profile_name: 'coder-profile', status: 'ready', reason: 'Loaded coding profile for unit u2' },
    ],
    recombine: {
      status: 'completed', merged_branch: 'swarm/job-demo-1/recombine',
      combined_verification: { check_name: 'combined_tests', command: 'go test ./pkg/...', exit_code: 0, output_summary: 'ok pkg 0.28s', recorded_at: new Date().toISOString() },
    },
    checker: {
      status: 'approved', machine_id: 'node-peer-2', model_id: 'checker-model-c', model_family: 'family-beta',
      worker_families: ['family-alpha'], summary: 'VERDICT: APPROVED — all edge cases covered with clean assertions.',
    },
    created_at: new Date(Date.now() - 120_000).toISOString(),
    updated_at: new Date().toISOString(),
    finished_at: new Date().toISOString(),
  },
}
on('GET', '/node/v1/swarm/overview', () => ({
  generated_at_ms: Date.now(),
  summary: { machines: 3, online: 2, offline: 1, unknown: 0, busy: 0, benchmarking: 0, training: 0, idle: 2, queued_items: 0 },
  machines: [
    { node_id: 'node-local', label: 'Primary Desktop', local: true, sources: ['local'], connection: 'online', workload: 'idle', last_seen_ms: Date.now(), model: { kind: 'model', name: 'coder-model-a', models: ['coder-model-a'], source: 'local' }, activity: 'Idle', queue: { known: true, count: 0, items: [] }, registered_peer: true, accepts_remote_jobs: true },
    { node_id: 'node-peer-1', label: 'Paired Workstation', local: false, sources: ['peer'], connection: 'online', workload: 'idle', last_seen_ms: Date.now(), model: { kind: 'model', name: 'checker-model-c', models: ['checker-model-c'], source: 'peer' }, activity: 'Idle', queue: { known: true, count: 0, items: [] }, registered_peer: true, accepts_remote_jobs: true },
    { node_id: 'node-peer-2', label: 'Offline Laptop', local: false, sources: ['peer'], connection: 'offline', workload: 'unknown', last_seen_ms: null, model: { kind: 'none', models: [], source: 'peer' }, activity: 'Offline', queue: { known: false, count: 0, items: [] }, registered_peer: true, accepts_remote_jobs: true },
  ],
  notes: [],
}))
on('GET', '/node/v1/swarm/jobs/workspaces', () => ({
  projects: [
    { id: 'proj-sample', name: 'Sample Workspace Project', repo_dir: 'workspace://proj-sample', files: ['pkg/parser.go', 'pkg/errors.go', 'pkg/parser_test.go'] },
  ],
}))
on('GET', '/node/v1/swarm/jobs', () => ({
  jobs: Object.values(mockSwarmJobs).map((j) => {
    const units = (j.units as Array<{ status: string }>) ?? []
    return {
      job_id: j.job_id, status: j.status, phase: j.phase, objective: j.objective,
      total_units: units.length, completed_units: units.filter((u) => u.status === 'completed').length,
      failed_units: units.filter((u) => u.status === 'failed').length,
      created_at: j.created_at, updated_at: j.updated_at, finished_at: j.finished_at ?? null, error: j.error ?? '',
    }
  }),
}))
on('GET', '/node/v1/swarm/jobs/:id', (m) => {
  const j = mockSwarmJobs[m[1]] ?? deny(404, 'Unknown job')
  return { job: j }
})
on('POST', '/node/v1/swarm/jobs/start', (_m, body) => {
  const me = db.users[session.userId]
  if (me?.is_minor || me?.account_profile === 'kid') deny(403, 'Only adult members can start cross-machine jobs')
  const spec = (body.job as Record<string, unknown>) ?? {}
  const jid = id('sjob')
  const nowIso = new Date().toISOString()
  const j = {
    job_id: jid, status: 'running', phase: 'executing_units',
    objective: String(spec.objective ?? ''), pass_condition: String(spec.pass_condition ?? ''),
    units: [
      { unit_id: 'u1', title: 'Part 1', status: 'running', machine_id: 'node-local', model_id: 'coder-model-a', model_family: 'family-alpha', allowed_paths: (spec.files as string[]) ?? [], attempts: 1 },
    ],
    active_swaps: [], recombine: null,
    checker: { status: 'skipped', reason: 'Single model family in stub pool' },
    created_at: nowIso, updated_at: nowIso,
  }
  mockSwarmJobs[jid] = j
  return { job: j }
})
on('POST', '/node/v1/swarm/jobs/:id/cancel', (m) => {
  const j = mockSwarmJobs[m[1]] ?? deny(404, 'Unknown job')
  j.status = 'canceled'
  j.phase = 'canceled'
  j.updated_at = new Date().toISOString()
  return { job: j }
})
on('GET', '/node/v1/swarm/jobs/:id/diff', (m) => {
  const j = mockSwarmJobs[m[1]] ?? deny(404, 'Unknown job')
  return { job_id: m[1], base_ref: 'HEAD', merged_branch: 'swarm/' + m[1] + '/recombine', diff: '+// sample diff', files: [{ path: 'pkg/parser_test.go', status: 'modified', additions: 12, deletions: 0 }], can_apply: j.status === 'completed' }
})
on('POST', '/node/v1/swarm/jobs/:id/recheck', (m) => {
  const j = mockSwarmJobs[m[1]] ?? deny(404, 'Unknown job')
  j.status = 'completed'
  j.checker = { status: 'approved', model_id: 'checker-model-c', model_family: 'family-beta', summary: 'VERDICT: APPROVED' }
  return { job: j }
})

on('POST', '/node/v1/swarm/jobs/:id/apply', (m) => {
  if (!mockSwarmJobs[m[1]]) deny(404, 'Unknown job')
  return { applied: true, message: 'Changes applied to your project.' }
})
on('POST', '/agents/:id/pause', (m) => {
  const u = db.users[m[1]] ?? deny(404, 'Unknown bot')
  const ag = u.agent
  if (u.account_type !== 'agent' || !ag) return deny(400, 'Not a bot')
  const me = db.users[session.userId]
  if (me?.is_minor || me?.account_profile === 'kid') deny(403, 'Only an adult administrator or bot owner can pause a bot')
  ag.paused = true
  ag.paused_reason = 'manual'
  emit({ t: 'USER_UPDATE', d: u })
  return u
})
on('GET', '/agents/:id/schedules', (m) => {
  const u = db.users[m[1]] ?? deny(404, 'Unknown bot')
  if (u.account_type !== 'agent') return deny(404, 'Unknown bot')
  return { schedules: mockSchedules[u.id] ?? [] }
})
on('POST', '/agents/:id/schedules', (m, body) => {
  const u = db.users[m[1]] ?? deny(404, 'Unknown bot')
  if (u.account_type !== 'agent') return deny(404, 'Unknown bot')
  const me = db.users[session.userId]
  if (me?.is_minor || me?.account_profile === 'kid') deny(403, 'Only adult members can manage scheduled tasks for a bot')
  const title = typeof body.title === 'string' ? body.title.trim() : ''
  if (!title) deny(400, 'Describe what the bot should do')
  const nowIso = new Date().toISOString()
  const item = {
    id: id('sch'),
    bot_id: u.id,
    created_by: session.userId,
    title,
    kind: (body.kind as 'once' | 'daily' | 'weekly' | 'interval') || 'once',
    run_at: typeof body.run_at === 'string' ? body.run_at : '',
    time_of_day: typeof body.time_of_day === 'string' ? body.time_of_day : '',
    weekday: typeof body.weekday === 'number' ? body.weekday : 0,
    interval_minutes: typeof body.interval_minutes === 'number' ? body.interval_minutes : 0,
    timezone: typeof body.timezone === 'string' && body.timezone ? body.timezone : 'UTC',
    enabled: true,
    next_run_at: mockNextRun(body),
    created_at: nowIso,
    updated_at: nowIso,
  }
  mockSchedules[u.id] = [item, ...(mockSchedules[u.id] ?? [])]
  return item
})
on('PATCH', '/agents/:id/schedules/:sid', (m, body) => {
  const list = mockSchedules[m[1]] ?? []
  const item = list.find((x) => x.id === m[2]) ?? deny(404, 'Scheduled task not found')
  if (item.cancelled_at) deny(400, 'Cancelled tasks cannot be edited')
  if (typeof body.title === 'string' && body.title.trim()) item.title = body.title.trim()
  if (typeof body.kind === 'string') item.kind = body.kind as 'once' | 'daily' | 'weekly' | 'interval'
  if (typeof body.run_at === 'string') item.run_at = body.run_at
  if (typeof body.time_of_day === 'string') item.time_of_day = body.time_of_day
  if (typeof body.weekday === 'number') item.weekday = body.weekday
  if (typeof body.interval_minutes === 'number') item.interval_minutes = body.interval_minutes
  if (typeof body.timezone === 'string' && body.timezone) item.timezone = body.timezone
  if (typeof body.enabled === 'boolean') item.enabled = body.enabled
  item.next_run_at = item.enabled ? mockNextRun(item) : ''
  item.updated_at = new Date().toISOString()
  return item
})
on('POST', '/agents/:id/schedules/:sid/cancel', (m) => {
  const list = mockSchedules[m[1]] ?? []
  const item = list.find((x) => x.id === m[2]) ?? deny(404, 'Scheduled task not found')
  const nowIso = new Date().toISOString()
  item.enabled = false
  item.next_run_at = ''
  item.cancelled_at = item.cancelled_at || nowIso
  item.updated_at = nowIso
  return item
})
on('POST', '/agents/:id/unpause', (m) => {
  const u = db.users[m[1]] ?? deny(404, 'Unknown bot')
  const ag = u.agent
  if (u.account_type !== 'agent' || !ag) return deny(400, 'Not a bot')
  const me = db.users[session.userId]
  if (me?.is_minor || me?.account_profile === 'kid') deny(403, 'Only an adult administrator or bot owner can resume a bot')
  ag.paused = false
  ag.paused_reason = undefined
  emit({ t: 'USER_UPDATE', d: u })
  return u
})
on('POST', '/jobs/:id/cancel', (m) => {
  const j = db.jobs[m[1]] ?? deny(404, 'Unknown job')
  if (j.status !== 'running' && j.status !== 'queued' && j.status !== 'awaiting_approval') {
    return deny(409, j.id + ' is not running')
  }
  j.status = 'canceled'
  j.updated_at = now()
  emit({ t: 'JOB_UPDATE', d: j })
  for (const list of Object.values(db.messages)) {
    for (const msg of list) {
      if (msg.job_id !== j.id || !msg.tool_calls) continue
      let changed = false
      msg.tool_calls = msg.tool_calls.map((tc) => {
        if (tc.status === 'running' || tc.status === 'waiting') {
          changed = true
          return { ...tc, status: 'cancelled' as const, result: 'Stopped by user.' }
        }
        return tc
      })
      if (changed) emit({ t: 'MESSAGE_UPDATE', d: structuredClone(msg) })
    }
  }
  return j
})
on('GET', '/workers/health', () => ({ adapter: 'mock', ok: true, workers: 0, queue: 0, detail: 'in-page mock' }))

/** Same rules as the Go server's POST /api/guilds/{id}/invites. MOCKED: the "token" is a placeholder, nothing redeems it. */
on('POST', '/guilds/:id/invites', (m, body) => {
  const w = world(m[1])
  const minor = body.minor === true
  const gid = typeof body.guardian_id === 'string' ? body.guardian_id : ''
  const ttl = typeof body.ttl_hours === 'number' ? body.ttl_hours : 72
  if (ttl < 1 || ttl > 168) deny(400, 'Invites last between 1 and 168 hours')
  if (!minor && gid) deny(400, "Only a minor's invite names a guardian")
  const g = w.users[gid]
  let kind = minor ? 'Minor invite' : 'Adult invite'
  if (minor && g) kind += ` (guardian ${g.display_name})`
  const verdict = (): { ok: true } | { ok: false; reason: string } => {
    if (!has(effectivePerms(w, session.userId).effective, P.INVITE_MEMBERS)) return { ok: false, reason: 'You need Invite Members' }
    if (!minor) return { ok: true }
    if (!gid) return { ok: false, reason: "A minor's invite must name a human guardian" }
    if (!g || !w.members[gid]) return { ok: false, reason: 'The guardian must be a member of this workspace' }
    if (g.account_type !== 'human') return { ok: false, reason: 'A guardian must be a person, never an agent' }
    if (g.is_minor) return { ok: false, reason: 'A minor cannot be a guardian' }
    if (gid !== session.userId && w.guild.owner_id !== session.userId) return { ok: false, reason: 'Only the workspace owner can name someone else as guardian' }
    return { ok: true }
  }
  guard(m[1], 'invite.create', kind, verdict())
  const inv = { id: id('inv'), guild_id: m[1], minor, guardian_id: gid, expires_at: new Date(Date.now() + ttl * 3600e3).toISOString(), token: `mock-invite-${id('t')}` }
  audit(m[1], 'invite.create', kind, `${inv.id}, single use, expires in ${ttl}h`, 'allowed')
  return inv
})

/** MOCK ONLY: switch which persona the mock session is. Lets a reviewer see the guardrails from each seat. */
on('POST', '/dev/act-as', (_m, body) => {
  const uid = String(body.user_id ?? '')
  const u = db.users[uid]
  if (!u || u.account_type !== 'human') deny(400, 'Act as a person')
  session.userId = uid
  emit({ t: 'READY', d: ready() })
  return { ok: true }
})

export async function mockRequest<T>(method: string, path: string, body?: unknown): Promise<T> {
  await new Promise((r) => setTimeout(r, 40))
  if (path.startsWith('/node/v1/')) {
    return structuredClone(mockNodeRequest(method, path, (body ?? {}) as Record<string, unknown>)) as T
  }
  const p = path.split('?')[0]
  for (const [meth, re, h] of routes) {
    if (meth !== method) continue
    const mm = p.match(re)
    if (mm) return structuredClone(h(mm, (body ?? {}) as Record<string, unknown>)) as T
  }
  throw new ApiError(404, `Mock: no route for ${method} ${p}`)
}
