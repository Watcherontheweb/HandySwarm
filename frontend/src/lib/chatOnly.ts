import type { Channel, Guild, Member, ReadyPayload, Role, User } from './types'
import { effectivePerms } from './guardrails'
import { P, has } from './perms'

/**
 * Chat-only access: people who are not administrators see only chat, meaning the rooms they are allowed into and
 * direct chats with the bots they may talk with. The server decides who is chat-only and sends chat_only in READY;
 * it also refuses admin pages and admin API calls. These helpers only decide what the page shows.
 */
export interface ChatAccess {
  chatOnly: boolean
  botsLimited: boolean
  allowedBots: string[]
}

export const OPEN_ACCESS: ChatAccess = { chatOnly: false, botsLimited: false, allowedBots: [] }

export function chatAccessFromReady(d: Pick<ReadyPayload, 'chat_only' | 'bots_limited' | 'allowed_bots'>): ChatAccess {
  return { chatOnly: !!d.chat_only, botsLimited: !!d.bots_limited, allowedBots: d.allowed_bots ?? [] }
}

/** Workspace settings tabs a non-admin may open based on their granted role permissions. */
export function delegatedSettingsTabAllowed(tab: string, eff: number): boolean {
  if (tab === 'roles') return has(eff, P.MANAGE_ROLES)
  if (tab === 'members') return has(eff, P.MANAGE_ROLES) || has(eff, P.INVITE_MEMBERS) || has(eff, P.ADD_AGENTS) || has(eff, P.MANAGE_WORKSPACE)
  if (tab === 'audit') return has(eff, P.VIEW_AUDIT_LOG)
  return false
}

/** Pages a chat-only person may open. Everything else is an admin, settings or model page. */
export function chatOnlyPathAllowed(
  pathname: string,
  ctx?: { meId: string | null; guilds: Record<string, Guild>; roles: Record<string, Record<string, Role>>; members: Record<string, Record<string, Member>>; users: Record<string, User> },
): boolean {
  if (pathname === '/' || pathname === '/channels' || pathname.startsWith('/channels/')) return true
  if (ctx?.meId && pathname.startsWith('/settings/')) {
    const parts = pathname.slice('/settings/'.length).split('/')
    if (parts.length === 2 && parts[0] && parts[1]) {
      const [gid, tab] = parts
      const guild = ctx.guilds[gid]
      const gMembers = ctx.members[gid]
      if (guild && gMembers?.[ctx.meId]) {
        const eff = effectivePerms({ guild, roles: ctx.roles[gid] ?? {}, members: gMembers, users: ctx.users }, ctx.meId).effective
        return delegatedSettingsTabAllowed(tab, eff)
      }
    }
  }
  return false
}

/** Where a chat-only person lands: their first allowed room, else the bot chats. */
export function chatOnlyHome(channels: Record<string, Channel>, guilds: Record<string, unknown>): string {
  const rooms = Object.values(channels)
    .filter((c) => c.kind === 'text' && c.guild_id && guilds[c.guild_id])
    .sort((a, b) => a.position - b.position)
  return rooms[0] ? `/channels/${rooms[0].guild_id}/${rooms[0].id}` : '/channels/@me'
}

/** Bots a person may open a direct chat with. */
export function botPermitted(access: ChatAccess, bot: Pick<User, 'id'>): boolean {
  return !access.chatOnly || !access.botsLimited || access.allowedBots.includes(bot.id)
}
