import { createStore as create } from './lib/createStore'
import { useMemo } from 'react'
import { api } from './lib/api'
import type { World } from './lib/guardrails'
import type { Approval, AuditEntry, Channel, GatewayEvent, Guild, Job, LayoutItem, Member, Message, Role, User } from './lib/types'
import { STORAGE_PREFIX } from './lib/brand'
import { chatAccessFromReady, OPEN_ACCESS, type ChatAccess } from './lib/chatOnly'

/**
 * App state held in zustand. The gateway
 * feeds `applyEvent`, REST fills history.
 */
export interface Toast { id: number; text: string; kind: 'info' | 'error' }

interface State {
  ready: boolean
  meId: string | null
  /** Chat-only access for people who are not administrators (lib/chatOnly.ts). */
  chatAccess: ChatAccess
  users: Record<string, User>
  guilds: Record<string, Guild>
  channels: Record<string, Channel>
  roles: Record<string, Record<string, Role>>
  members: Record<string, Record<string, Member>>
  layout: LayoutItem[]
  approvals: Record<string, Approval>
  jobs: Record<string, Job>
  messages: Record<string, Message[]>
  typing: Record<string, Record<string, number>>
  audit: Record<string, AuditEntry[]>
  toasts: Toast[]
  membersOpen: boolean
  collapsed: Record<string, boolean>
  applyEvent: (ev: GatewayEvent) => void
  loadMessages: (channelId: string) => Promise<void>
  loadAudit: (guildId: string) => Promise<void>
  send: (channelId: string, content: string, attachmentIds?: string[], intakeRaw?: boolean) => Promise<void>
  replaceMessage: (m: Message) => void
  pushToast: (text: string, kind?: Toast['kind']) => void
  setMembersOpen: (v: boolean) => void
  toggleCollapsed: (id: string) => void
}

const COLLAPSE_KEY = `${STORAGE_PREFIX}collapsed`
const loadCollapsed = (): Record<string, boolean> => { try { return JSON.parse(localStorage.getItem(COLLAPSE_KEY) ?? '{}') as Record<string, boolean> } catch { return {} } }
const byId = <T extends { id: string }>(xs: T[]) => Object.fromEntries(xs.map((x) => [x.id, x])) as Record<string, T>
let toastSeq = 1

export const useStore = create<State>((set, get) => ({
  ready: false,
  meId: null,
  chatAccess: OPEN_ACCESS,
  users: {}, guilds: {}, channels: {}, roles: {}, members: {}, layout: [], approvals: {}, jobs: {},
  messages: {}, typing: {}, audit: {}, toasts: [],
  membersOpen: true,
  collapsed: loadCollapsed(),

  applyEvent: (ev) => {
    switch (ev.t) {
      case 'READY': {
        const d = ev.d
        const roles: State['roles'] = {}
        for (const r of d.roles) (roles[r.guild_id] ??= {})[r.id] = r
        const members: State['members'] = {}
        for (const m of d.members) (members[m.guild_id] ??= {})[m.user_id] = m
        set({ ready: true, chatAccess: chatAccessFromReady(d), meId: d.user_id, users: byId(d.users), guilds: byId(d.guilds), channels: byId(d.channels), roles, members, layout: d.layout, approvals: byId(d.approvals), jobs: byId(d.jobs), messages: {}, audit: {} })
        return
      }
      case 'MESSAGE_CREATE':
      case 'MESSAGE_UPDATE': {
        const m = ev.d
        set((s) => {
          const list = s.messages[m.channel_id]
          const typing = { ...s.typing, [m.channel_id]: { ...s.typing[m.channel_id] } }
          delete typing[m.channel_id][m.author_id]
          if (!list) return { typing }
          const i = list.findIndex((x) => x.id === m.id)
          const next = i >= 0 ? list.map((x, k) => (k === i ? { ...m, intake: m.intake ?? x.intake } : x)) : [...list, m]
          return { messages: { ...s.messages, [m.channel_id]: next }, typing }
        })
        return
      }
      case 'TYPING_START': {
        const { channel_id, user_id } = ev.d
        set((s) => ({ typing: { ...s.typing, [channel_id]: { ...s.typing[channel_id], [user_id]: Date.now() + 8000 } } }))
        return
      }
      case 'PRESENCE_UPDATE': {
        const u = get().users[ev.d.user_id]
        if (u) set((s) => ({ users: { ...s.users, [u.id]: { ...u, status: ev.d.status, activity: ev.d.activity ?? u.activity } } }))
        return
      }
      case 'USER_UPDATE': set((s) => ({ users: { ...s.users, [ev.d.id]: ev.d } })); return
      case 'USER_DELETE': set((s) => {
        const users = { ...s.users }
        delete users[ev.d.id]
        return { users }
      }); return
      case 'CHANNEL_CREATE':
      case 'CHANNEL_UPDATE': set((s) => ({ channels: { ...s.channels, [ev.d.id]: ev.d } })); return
      case 'WORKSPACE_ARCHIVE': location.reload(); return
      case 'CHANNEL_DELETE': set((s) => { const c = { ...s.channels }; delete c[ev.d.id]; return { channels: c } }); return
      case 'MESSAGE_DELETE': {
        const { id, channel_id } = ev.d as { id: string; channel_id: string }
        set((s) => {
          const list = s.messages[channel_id]
          if (!list) return {}
          return { messages: { ...s.messages, [channel_id]: list.map((m) => (m.id === id ? { ...m, deleted: true, content: '', reactions: [], attachments: [] } : m)) } }
        })
        return
      }
      case 'MESSAGE_REACTION_ADD':
      case 'MESSAGE_REACTION_REMOVE': {
        const d = ev.d as { channel_id: string; message_id: string; user_id: string; emoji: string }
        const add = ev.t === 'MESSAGE_REACTION_ADD'
        const me = get().meId
        set((s) => {
          const list = s.messages[d.channel_id]
          if (!list) return {}
          return { messages: { ...s.messages, [d.channel_id]: list.map((m) => {
            if (m.id !== d.message_id) return m
            const rs = (m.reactions ?? []).map((r) => ({ ...r, users: [...r.users] }))
            const i = rs.findIndex((r) => r.emoji === d.emoji)
            if (add) {
              if (i < 0) rs.push({ emoji: d.emoji, count: 1, me: d.user_id === me, users: [d.user_id] })
              else if (!rs[i].users.includes(d.user_id)) { rs[i].users.push(d.user_id); rs[i].count++; if (d.user_id === me) rs[i].me = true }
            } else if (i >= 0) {
              rs[i].users = rs[i].users.filter((u) => u !== d.user_id)
              rs[i].count = rs[i].users.length
              if (d.user_id === me) rs[i].me = false
              if (rs[i].count === 0) rs.splice(i, 1)
            }
            return { ...m, reactions: rs }
          }) } }
        })
        return
      }
      case 'GUILD_MEMBER_REMOVE': {
        const d = ev.d as { guild_id: string; user_id: string }
        set((s) => {
          const g = { ...(s.members[d.guild_id] ?? {}) }
          delete g[d.user_id]
          return { members: { ...s.members, [d.guild_id]: g } }
        })
        return
      }
      case 'ROLES_SYNC': set((s) => ({ roles: { ...s.roles, [ev.d.guild_id]: byId(ev.d.roles) } })); return
      case 'GUILD_MEMBER_UPDATE': set((s) => ({ members: { ...s.members, [ev.d.guild_id]: { ...s.members[ev.d.guild_id], [ev.d.user_id]: ev.d } } })); return
      case 'GUILD_UPDATE': set((s) => ({ guilds: { ...s.guilds, [ev.d.id]: ev.d } })); return
      case 'AUDIT_ENTRY': set((s) => (s.audit[ev.d.guild_id] ? { audit: { ...s.audit, [ev.d.guild_id]: [ev.d, ...s.audit[ev.d.guild_id]] } } : {})); return
      case 'APPROVAL_UPDATE': set((s) => ({ approvals: { ...s.approvals, [ev.d.id]: ev.d } })); return
      case 'JOB_UPDATE': set((s) => ({ jobs: { ...s.jobs, [ev.d.id]: ev.d } })); return
    }
  },

  loadMessages: async (channelId) => {
    if (get().messages[channelId]) return
    try {
      const list = await api.get<Message[]>(`/channels/${channelId}/messages`)
      set((s) => ({ messages: { ...s.messages, [channelId]: s.messages[channelId] ?? list } }))
    } catch (e) { get().pushToast((e as Error).message, 'error') }
  },
  loadAudit: async (guildId) => {
    try { const list = await api.get<AuditEntry[]>(`/guilds/${guildId}/audit-log`); set((s) => ({ audit: { ...s.audit, [guildId]: list } })) }
    catch (e) { set((s) => ({ audit: { ...s.audit, [guildId]: [] } })); get().pushToast((e as Error).message, 'error') }
  },
  send: async (channelId, content, attachmentIds, intakeRaw) => {
    try {
      const posted = await api.post<Message>(`/channels/${channelId}/messages`, { content, ...(attachmentIds?.length ? { attachment_ids: attachmentIds } : {}), ...(intakeRaw ? { intake_raw: true } : {}) })
      if (posted?.id) {
        set((s) => {
          const list = s.messages[channelId] ?? []
          const i = list.findIndex((x) => x.id === posted.id)
          const next = i >= 0 ? list.map((x, k) => (k === i ? { ...x, ...posted } : x)) : [...list, posted]
          return { messages: { ...s.messages, [channelId]: next } }
        })
      }
    } catch (e) { get().pushToast((e as Error).message, 'error') }
  },
  replaceMessage: (m) => set((s) => {
    const list = s.messages[m.channel_id]
    if (!list) return {}
    return { messages: { ...s.messages, [m.channel_id]: list.map((x) => (x.id === m.id ? { ...x, ...m } : x)) } }
  }),
  pushToast: (text, kind = 'info') => {
    const id = toastSeq++
    set((s) => ({ toasts: [...s.toasts, { id, text, kind }] }))
    setTimeout(() => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })), 4200)
  },
  setMembersOpen: (v) => set({ membersOpen: v }),
  toggleCollapsed: (id) => set((s) => {
    const collapsed = { ...s.collapsed, [id]: !s.collapsed[id] }
    try { localStorage.setItem(COLLAPSE_KEY, JSON.stringify(collapsed)) } catch { /* ignore */ }
    return { collapsed }
  }),
}))

const NO_ROLES: Record<string, Role> = {}
const NO_MEMBERS: Record<string, Member> = {}

/** The guardrail World for a workspace, memoised on stable store slices (never build objects inside a selector). */
export function useWorld(guildId: string | null | undefined): World | null {
  const guild = useStore((s) => (guildId ? s.guilds[guildId] : undefined))
  const roles = useStore((s) => (guildId ? s.roles[guildId] ?? NO_ROLES : NO_ROLES))
  const members = useStore((s) => (guildId ? s.members[guildId] ?? NO_MEMBERS : NO_MEMBERS))
  const users = useStore((s) => s.users)
  return useMemo(() => (guild ? { guild, roles, members, users } : null), [guild, roles, members, users])
}

export const dmPartner = (c: Channel, meId: string | null) => c.recipients?.find((r) => r !== meId) ?? null
