import { api } from './api'
import { effectivePerms } from './guardrails'
import { P, has } from './perms'
import type { Guild, Member, Role, ToolCall, ToolCallStatus, ToolCapabilities, User } from './types'

export type NormalizedToolStatus =
  | 'running'
  | 'waiting'
  | 'approved'
  | 'denied'
  | 'expired'
  | 'failed'
  | 'cancelled'
  | 'finished'
  | 'blocked'

/** Maps legacy and current status names into the 9 display states. */
export function normalizeToolStatus(status: ToolCallStatus | string): NormalizedToolStatus {
  switch (status) {
    case 'running':
      return 'running'
    case 'waiting':
      return 'waiting'
    case 'approved':
      return 'approved'
    case 'denied':
      return 'denied'
    case 'expired':
      return 'expired'
    case 'failed':
    case 'error':
      return 'failed'
    case 'cancelled':
    case 'canceled':
      return 'cancelled'
    case 'blocked':
      return 'blocked'
    case 'ok':
    case 'finished':
    default:
      return 'finished'
  }
}

/** Fetches honest tool capabilities reported by the server. Never guesses by OS. */
export async function fetchToolCapabilities(): Promise<ToolCapabilities> {
  try {
    const res = await api.get<Partial<ToolCapabilities>>('/tools/capabilities')
    return {
      workspace_files: res.workspace_files !== false,
      commands_available: res.commands_available === true,
      commands_reason: typeof res.commands_reason === 'string' ? res.commands_reason : undefined,
      commands_detail: typeof res.commands_detail === 'string' ? res.commands_detail : undefined,
      blockers: Array.isArray(res.blockers) ? res.blockers.map(String) : undefined,
    }
  } catch {
    return {
      workspace_files: true,
      commands_available: false,
      commands_reason: 'capabilities_unavailable',
    }
  }
}

/**
 * Only an adult administrator or the bot's adult owner (holding UseTools when
 * scoped to a workspace) may change whether a bot can use tools.
 */
export function canToggleBotTools(
  viewer: User | undefined,
  bot: User | undefined,
  guilds: Record<string, Guild>,
  roles: Record<string, Record<string, Role>>,
  members: Record<string, Record<string, Member>>,
  users: Record<string, User>,
): boolean {
  if (!viewer || !bot || viewer.account_type !== 'human' || viewer.is_minor) return false
  if (viewer.account_profile === 'kid') return false
  if (viewer.account_profile === 'administrator') return true
  if (bot.owner_id && bot.owner_id === viewer.id) return true
  for (const g of Object.values(guilds)) {
    if (g.owner_id === viewer.id) return true
    if (!members[g.id]?.[viewer.id]) continue
    const eff = effectivePerms(
      { guild: g, roles: roles[g.id] ?? {}, members: members[g.id] ?? {}, users },
      viewer.id,
    ).effective
    if (has(eff, P.ADMINISTRATOR) || (has(eff, P.MANAGE_ROLES) && has(eff, P.USE_TOOLS))) {
      return true
    }
  }
  return false
}

/** Only the bot's adult owner or an adult administrator may resume a safety-paused bot. */
export function canResumePausedBot(
  viewer: User | undefined,
  bot: User | undefined,
  guilds: Record<string, Guild>,
  roles: Record<string, Record<string, Role>>,
  members: Record<string, Record<string, Member>>,
  users: Record<string, User>,
): boolean {
  if (!viewer || !bot || viewer.account_type !== 'human' || viewer.is_minor) return false
  if (viewer.account_profile === 'kid') return false
  if (viewer.account_profile === 'administrator') return true
  if (bot.owner_id && bot.owner_id === viewer.id) return true
  for (const g of Object.values(guilds)) {
    if (g.owner_id === viewer.id) return true
    if (!members[g.id]?.[viewer.id]) continue
    const eff = effectivePerms(
      { guild: g, roles: roles[g.id] ?? {}, members: members[g.id] ?? {}, users },
      viewer.id,
    ).effective
    if (has(eff, P.ADMINISTRATOR)) return true
  }
  return false
}

type Translate = (key: string, vars?: Record<string, string | number>) => string

/** Plain-language reason when commands are unavailable, derived only from server fields. */
export function commandUnavailableReason(caps: ToolCapabilities, t: Translate): string {
  const blockers = new Set(caps.blockers ?? [])
  if (caps.commands_reason === 'resource_limits_unavailable' || blockers.has('no_prlimit')) {
    return t('Process and memory limits are not available on this computer, so commands stay turned off.')
  }
  if (caps.commands_reason === 'platform_unsupported') {
    return t('Command isolation is not ready on this computer yet, so only workspace file tools can run.')
  }
  if (caps.commands_reason === 'sandbox_unavailable' || blockers.size > 0) {
    return t('This computer is missing a required isolation safeguard, so commands stay turned off.')
  }
  if (caps.commands_reason === 'capabilities_unavailable') {
    return t('Could not confirm command safety on this computer, so commands stay turned off.')
  }
  return t('Commands are currently turned off on this computer.')
}

/** One-line non-technical summary of what a tool call is doing or did. */
export function toolActionSummary(call: ToolCall, t: Translate): string {
  if (call.summary && call.summary.trim() !== '') return call.summary.trim()
  const target = compactArg(call.args)
  switch (call.name) {
    case 'read_file':
      return target ? t('Read file {target}', { target }) : t('Read a workspace file')
    case 'write_file':
      return target ? t('Save file {target}', { target }) : t('Save a workspace file')
    case 'list_dir':
      return target && target !== '.' ? t('List folder {target}', { target }) : t('List workspace folder')
    case 'search_files':
      return target ? t('Search workspace for {target}', { target }) : t('Search workspace files')
    case 'run_command':
      return target ? t('Run command {target}', { target }) : t('Run a workspace command')
    default:
      return target ? call.name + ' · ' + target : call.name
  }
}

function compactArg(raw: string): string {
  const s = (raw ?? '').trim()
  if (!s) return ''
  if (s.startsWith('{') && s.endsWith('}')) {
    try {
      const obj = JSON.parse(s) as Record<string, unknown>
      if (typeof obj.path === 'string' && obj.path) return obj.path
      if (typeof obj.query === 'string' && obj.query) return '"' + obj.query + '"'
      if (Array.isArray(obj.argv) && obj.argv.length > 0) return obj.argv.map(String).join(' ')
    } catch { /* fall through */ }
  }
  return s.length > 64 ? s.slice(0, 61) + '…' : s
}

/** Detects whether text output looks binary (NUL bytes or high control-char ratio). */
export function looksBinaryText(text: string | undefined): boolean {
  if (!text) return false
  if (text.includes('\u0000')) return true
  const sample = text.slice(0, 512)
  let ctrl = 0
  for (let i = 0; i < sample.length; i++) {
    const code = sample.charCodeAt(i)
    if (code < 9 || (code > 13 && code < 32)) ctrl++
  }
  return sample.length > 0 && ctrl / sample.length > 0.15
}
