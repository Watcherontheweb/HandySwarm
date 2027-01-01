import { Crown, Link2 } from '../lib/icons'
import { Link } from '../lib/router'
import { useStore, useWorld } from '../store'
import type { Member, Role, User } from '../lib/types'
import { highestRole, readableRoleColor, sortedRoles } from '../lib/perms'
import { useTheme } from '../lib/theme'
import { effectivePerms } from '../lib/guardrails'
import type { World } from '../lib/guardrails'
import Avatar, { AgentBadge, MinorBadge } from './Avatar'
import { useT } from '../lib/i18n'
import { useBotRuntime } from '../lib/botRuntime'

/**
 * Member panel for one workspace.
 * People and agents are always listed in separate sections. Role order only
 * applies inside one section.
 */

type SleepPhase = 'sleeping' | 'waking' | 'awake'

function sleepPhase(user: User, recorded: Record<string, SleepPhase> | undefined): SleepPhase {
  const known = recorded?.[user.id]
  if (known === 'sleeping' || known === 'waking' || known === 'awake') return known
  return user.status === 'offline' ? 'sleeping' : 'awake'
}

function SleepLabel({ phase, noModel = false }: { phase: SleepPhase; noModel?: boolean }) {
  const t = useT()
  const tone = phase === 'awake' ? 'text-agent' : phase === 'waking' ? 'text-warn' : 'text-text-2'
  if (noModel) {
    return <span data-agent-state="no_model" className="text-text-2">{t('No model loaded')}</span>
  }
  return (
    <span data-agent-state={phase} className={'inline-flex items-center gap-0.5 text-[10px] font-bold uppercase tracking-wider ' + tone} title={t(phase)}>
      {t(phase)}
    </span>
  )
}

function byRankThenName(world: World, users: Record<string, User>) {
  return (left: Member, right: Member) => {
    const leftRank = highestRole(world.roles, left)?.position ?? 0
    const rightRank = highestRole(world.roles, right)?.position ?? 0
    if (leftRank !== rightRank) return rightRank - leftRank
    return users[left.user_id].display_name.localeCompare(users[right.user_id].display_name)
  }
}

function MemberRow({ world, member, users, sleep }: { world: World; member: Member; users: Record<string, User>; sleep: Record<string, SleepPhase> | undefined }) {
  const t = useT()
  const theme = useTheme()
  const user = users[member.user_id]
  const role = highestRole(world.roles, member)
  const agent = user.account_type === 'agent'
  const phase = sleepPhase(user, sleep)
  const runtime = useBotRuntime(user)
  const noModel = runtime?.badgeKey === 'no_model'
  const owner = user.owner_id ? users[user.owner_id] : undefined
  const clipped = agent ? effectivePerms(world, user.id).clipped : 0
  const rowClass = 'w-full flex items-center gap-3 rounded-md px-2 py-1.5 hover:bg-bg-3 text-left' + (user.status === 'offline' ? ' opacity-50' : '')
  const body = (
    <>
      <Avatar user={user} size={32} presence />
      <span className="min-w-0 flex-1 leading-tight">
        <span className="flex items-center gap-1">
          <span className="truncate text-[15px] font-medium" style={{ color: readableRoleColor(role?.color, theme) }}>{user.display_name}</span>
          {world.guild.owner_id === user.id && <Crown size={13} className="text-warn shrink-0" aria-label={t('Workspace owner')} />}
          {user.is_minor && <MinorBadge />}
        </span>
        <span className={'block text-xs text-text-2 ' + (agent ? 'whitespace-normal break-words' : 'truncate')}>
          {agent ? (
            <span>
              <Link2 size={10} className="mr-1 inline align-middle" />
              {owner ? t('for {name}', { name: owner.display_name }) : t('Agent')}
              {clipped ? <span className="text-warn" title={t('Capped at its owner: some role permissions are inactive')}> · {t('capped')}</span> : null}
              {role?.name ? ' · ' + t(role.name) : ''}
              {' · '}
              <SleepLabel phase={phase} noModel={noModel} />
            </span>
          ) : (
            <>{(role?.name ? t(role.name) : t('Member')) + (user.activity ? ' · ' + user.activity : '')}</>
          )}
        </span>
      </span>
    </>
  )
  if (agent) {
    return <Link to={'/agents/' + user.id} className={rowClass} data-member-row={user.id} data-member-type="agent" data-agent-state={noModel ? 'no_model' : phase}>{body}</Link>
  }
  return <div className={rowClass} data-member-row={user.id} data-member-type="human">{body}</div>
}

function Section({ world, users, label, members, kind, hoisted, sleep }: {
  world: World
  users: Record<string, User>
  label: string
  members: Member[]
  kind: 'human' | 'agent'
  hoisted: Role[]
  sleep: Record<string, SleepPhase> | undefined
}) {
  const t = useT()
  const grouped = hoisted
    .map((role) => ({ role, members: members.filter((member) => highestRole(world.roles, member)?.id === role.id) }))
    .filter((group) => group.members.length > 0)
  const groupedIds = new Set(grouped.flatMap((group) => group.members.map((member) => member.user_id)))
  const rest = members.filter((member) => !groupedIds.has(member.user_id))
  const headingTone = kind === 'agent' ? 'text-agent' : 'text-human'
  return (
    <div data-member-section={kind}>
      <h3 className={'px-2 mb-1.5 flex items-center gap-1.5 text-[12px] font-extrabold uppercase tracking-wider ' + headingTone}>{label} — {members.length}</h3>
      {grouped.map((group) => (
        <div key={group.role.id} className="mb-2">
          <div className="px-2 mb-0.5 text-[10px] font-bold uppercase tracking-wider text-text-2">{t(group.role.name)}</div>
          <div className="space-y-0.5">
            {group.members.map((member) => <MemberRow key={member.user_id} world={world} member={member} users={users} sleep={sleep} />)}
          </div>
        </div>
      ))}
      {rest.length > 0 && (
        <div className="space-y-0.5">
          {rest.map((member) => <MemberRow key={member.user_id} world={world} member={member} users={users} sleep={sleep} />)}
        </div>
      )}
    </div>
  )
}

export default function MemberList({ guildId }: { guildId: string }) {
  const t = useT()
  const world = useWorld(guildId)
  const users = useStore((state) => state.users)
  if (!world) return null
  const members = Object.values(world.members)
  const compare = byRankThenName(world, users)
  const people = members.filter((member) => users[member.user_id]?.account_type === 'human').slice().sort(compare)
  const bots = members.filter((member) => users[member.user_id]?.account_type === 'agent').slice().sort(compare)
  const hoisted = sortedRoles(world.roles).filter((role) => role.hoist)
  const sleep = (world as World & { agent_sleep?: Record<string, SleepPhase> }).agent_sleep

  return (
    <aside aria-label={t('Members')} className="w-[272px] shrink-0 bg-bg-1 overflow-y-auto max-md:hidden px-3 pt-4 pb-6 flex flex-col" data-member-list>
      <Section world={world} users={users} label={t('Humans')} members={people} kind="human" hoisted={hoisted} sleep={sleep} />
      <div className="my-4 flex items-center gap-2" role="separator" aria-label={t('People above, agents below')} data-member-divider>
        <span className="h-px flex-1 bg-gradient-to-r from-transparent via-text-2/60 to-text-2/60" />
        <span className="rounded-full border border-line bg-bg-0 px-2 py-0.5 text-[10px] font-bold uppercase tracking-widest text-text-2 flex items-center gap-1"><AgentBadge small /></span>
        <span className="h-px flex-1 bg-gradient-to-l from-transparent via-text-2/60 to-text-2/60" />
      </div>
      <div className="rounded-xl bg-agent/[0.04] ring-1 ring-agent/15 p-1.5">
        <Section world={world} users={users} label={t('Agents')} members={bots} kind="agent" hoisted={hoisted} sleep={sleep} />
      </div>
    </aside>
  )
}
