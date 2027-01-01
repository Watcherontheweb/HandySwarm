import { readableValue } from '../lib/displayLabels'
import { t, useT } from '../lib/i18n'
import { Bot } from '../lib/icons'
import type { AgentInfo, Presence, User } from '../lib/types'
import { useBotRuntime } from '../lib/botRuntime'
import { initials } from '../lib/format'

const PRESENCE_CLASS: Record<Presence, string> = {
  online: 'bg-success',
  idle: 'bg-warn',
  busy: 'bg-danger',
  offline: 'bg-text-2',
}

/** Account picture. People are circles. Agents are rounded squares with a bot badge. */
export default function Avatar({ user, size = 32, presence = false }: {
  user: Pick<User, 'display_name' | 'avatar_color' | 'account_type'> & { status?: Presence; agent?: Pick<AgentInfo, 'host'> }
  size?: number
  presence?: boolean
}) {
  const t = useT()
  const agent = user.account_type === 'agent'
  const runtime = useBotRuntime(user, presence)
  const status = runtime?.badgeKey === 'no_model' || runtime?.badgeKey === 'unknown' ? 'offline' : user.status
  const statusTitle = runtime?.badgeKey === 'no_model' ? t('No model loaded') : runtime?.badgeKey === 'unknown' ? t('Unknown') : readableValue(user.status)
  const dot = Math.max(10, Math.round(size * 0.32))
  const shape = agent ? 'rounded-[28%]' : 'rounded-full'
  return (
    <span className="relative inline-flex shrink-0" style={{ width: size, height: size }} data-avatar={user.account_type}>
      <span
        className={'flex h-full w-full items-center justify-center font-bold text-white select-none ' + shape}
        style={{ background: user.avatar_color, fontSize: Math.round(size * 0.38) }}
        aria-hidden
      >
        {initials(user.display_name)}
      </span>
      {agent && (
        <span className="absolute -bottom-1 -left-1 flex items-center justify-center rounded-md bg-agent text-black ring-2 ring-bg-1" style={{ width: dot + 2, height: dot + 2 }} title={t('Bot')}>
          <Bot size={Math.round(dot * 0.8)} />
        </span>
      )}
      {presence && status && (
        <span className={'absolute -bottom-0.5 -right-0.5 rounded-full ring-[3px] ring-bg-1 ' + PRESENCE_CLASS[status]} style={{ width: dot, height: dot }} title={statusTitle} />
      )}
    </span>
  )
}

export function AgentBadge({ small = false }: { small?: boolean }) {
  const t = useT()
  const sizeClass = small ? 'px-1 text-[9px]' : 'px-1.5 py-px text-[10px]'
  return (
    <span className={'inline-flex items-center gap-0.5 rounded bg-agent/15 text-agent font-bold uppercase tracking-wide ' + sizeClass} data-agent-badge>
      <Bot size={small ? 9 : 11} />{t('Bot')}
    </span>
  )
}

export function MinorBadge() {
  return (
    <span className="inline-flex items-center rounded bg-human/15 text-human px-1 text-[9px] font-bold uppercase tracking-wide" title={t('Minor: approvals go to their guardian')}>
      {t('Minor')}
    </span>
  )
}
