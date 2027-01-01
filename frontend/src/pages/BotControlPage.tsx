import { useEffect, useMemo, useState, type ReactNode } from 'react'
import { Link, useNavigate, useParams } from '../lib/router'
import {
  BookOpen,
  Bot,
  ChevronLeft,
  Clock,
  Coffee,
  Compass,
  Cpu,
  MessageSquare,
  Plus,
  Radio,
  ScrollText,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  Wrench,
} from '../lib/icons'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { useStore } from '../store'
import type { Approval, Channel, Guild, Job, Member, Role, ToolCapabilities, User } from '../lib/types'
import { botPermitted } from '../lib/chatOnly'
import {
  canResumePausedBot,
  canToggleBotTools,
  commandUnavailableReason,
  fetchToolCapabilities,
} from '../lib/chatTools'
import { effectivePerms, type World } from '../lib/guardrails'
import { has, P, permNames } from '../lib/perms'
import { fetchSwarmOverview } from '../lib/nodeSwarmOverviewApi'
import type { AgentChoiceId } from '../lib/agentLinksApi'
import Avatar, { AgentBadge } from '../components/Avatar'
import { BotAvatarBadge } from '../components/BotSettingsModal'
import VoicePreferenceSelect from '../components/VoicePreferenceSelect'
import AgentChoiceFields from '../components/AgentChoiceFields'
import { useBotAnswers } from '../lib/botAnswers'
import NewAgentChat from '../components/NewAgentChat'
import Toggle from '../components/Toggle'
import BotScheduledTasksSection from '../components/BotScheduledTasksSection'

const AVATAR_COLORS = [
  '#14b8a6', '#2563eb', '#7c3aed', '#d97706',
  '#059669', '#dc2626', '#475569', '#18181b',
]

const AVATAR_ICONS = [
  { id: 'sparkles', label: 'Sparkles', Icon: Sparkles },
  { id: 'cpu', label: 'Processor', Icon: Cpu },
  { id: 'wrench', label: 'Wrench', Icon: Wrench },
  { id: 'book', label: 'Book', Icon: BookOpen },
  { id: 'shield', label: 'Shield', Icon: Shield },
  { id: 'compass', label: 'Compass', Icon: Compass },
  { id: 'terminal', label: 'Terminal', Icon: Terminal },
  { id: 'coffee', label: 'Coffee', Icon: Coffee },
] as const

export type BotControlTab = 'personality' | 'model' | 'rules' | 'permissions' | 'schedules'

export function formatBotModel(model: string | undefined, t: ReturnType<typeof useT>): string {
  const v = (model ?? '').trim()
  if (!v || v === 'auto' || v === 'local-default' || v === 'party-line') {
    return t('Party line (auto)')
  }
  return v
}

export function describeBotActivity(
  bot: User,
  jobs: Record<string, Job>,
  t: ReturnType<typeof useT>,
): string {
  if (bot.agent?.paused) {
    return bot.agent.paused_reason === 'tainted_blocks' ? t('Paused for safety') : t('Paused')
  }
  const directJob = bot.agent?.current_job_id ? jobs[bot.agent.current_job_id] : undefined
  const activeJob =
    directJob ??
    Object.values(jobs).find(
      (j) =>
        j.agent_id === bot.id &&
        (j.status === 'active' || j.status === 'running' || j.status === 'awaiting_approval'),
    )
  if (activeJob) {
    if (activeJob.status === 'awaiting_approval') {
      return activeJob.title ? t('Waiting on: {title}', { title: activeJob.title }) : t('Waiting for approval')
    }
    return activeJob.title || t('Working')
  }
  if (bot.activity && bot.activity.trim()) {
    return bot.activity.trim()
  }
  if (bot.status === 'offline') {
    return t('Offline')
  }
  return t('Idle')
}

export function pendingApprovalsForBot(
  botId: string,
  approvals: Record<string, Approval>,
  jobs: Record<string, Job> = {},
): number {
  let count = 0
  for (const a of Object.values(approvals)) {
    if (a.status === 'pending' && a.requester_id === botId) count++
  }
  for (const j of Object.values(jobs)) {
    if (j.status === 'awaiting_approval' && (j.agent_id === botId || j.worker_id === botId)) count++
  }
  return count
}

export interface WorkspaceBotGroup {
  guild: Guild | null
  bots: User[]
}

export function groupVisibleBotsByWorkspace(
  users: Record<string, User>,
  guilds: Record<string, Guild>,
  members: Record<string, Record<string, Member>>,
  chatAccess: { chatOnly: boolean; botsLimited: boolean; allowedBots: string[] },
): { groups: WorkspaceBotGroup[]; totalVisible: number } {
  const visibleBots = Object.values(users)
    .filter((u) => u.account_type === 'agent' && !u.agent?.archived && botPermitted(chatAccess, u))
    .sort((a, b) => a.display_name.localeCompare(b.display_name))

  const workspaceList = Object.values(guilds).sort((a, b) => a.name.localeCompare(b.name))
  const assigned = new Set<string>()
  const groups: WorkspaceBotGroup[] = workspaceList.map((g) => {
    const gMembers = members[g.id] ?? {}
    const bots = visibleBots.filter((b) => Boolean(gMembers[b.id]))
    for (const b of bots) assigned.add(b.id)
    return { guild: g, bots }
  })

  const unassigned = visibleBots.filter((b) => !assigned.has(b.id))
  if (unassigned.length > 0) {
    groups.push({ guild: null, bots: unassigned })
  }

  return { groups, totalVisible: visibleBots.length }
}

function BotPicture({ bot, size = 40 }: { bot: User; size?: number }) {
  if (bot.agent?.avatar_icon) {
    return <BotAvatarBadge icon={bot.agent.avatar_icon} color={bot.avatar_color} size={size} />
  }
  return <Avatar user={bot} size={size} presence />
}

function BotListCard({
  bot,
  jobs,
  approvals,
}: {
  bot: User
  jobs: Record<string, Job>
  approvals: Record<string, Approval>
}) {
  const t = useT()
  const activity = describeBotActivity(bot, jobs, t)
  const pendingCount = pendingApprovalsForBot(bot.id, approvals, jobs)
  const host = bot.agent?.host?.trim() || t('Computer not reported')
  const model = formatBotModel(bot.agent?.model, t)

  return (
    <Link
      to={'/bots/' + bot.id}
      data-bot-card={bot.id}
      aria-label={t('{name} — {activity}', { name: bot.display_name, activity })}
      className="group flex flex-col gap-3 rounded-xl border border-line bg-bg-1 p-3.5 hover:border-text-2 hover:bg-bg-2 focus:outline-none focus:ring-2 focus:ring-accent/60 transition"
    >
      <div className="flex items-start gap-3">
        <BotPicture bot={bot} size={42} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-semibold text-text-0 truncate">{bot.display_name}</span>
            <AgentBadge small />
            {bot.agent?.paused && (
              <span className="inline-flex items-center gap-1 rounded-full border border-warn/40 bg-warn/15 px-2 py-0.5 text-[10px] font-semibold text-warn">
                <ShieldAlert size={11} aria-hidden="true" />
                {t('Paused')}
              </span>
            )}
          </div>
          {bot.agent?.title && (
            <p className="text-xs text-text-2 truncate mt-0.5">{bot.agent.title}</p>
          )}
        </div>
      </div>

      <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-3 gap-y-1.5 text-xs">
        <div className="flex items-center gap-1.5 min-w-0 text-text-1">
          <Server size={13} className="text-text-2 shrink-0" aria-hidden="true" />
          <dt className="sr-only">{t('Computer')}</dt>
          <dd className="truncate">{host}</dd>
        </div>
        <div className="flex items-center gap-1.5 min-w-0 text-text-1">
          <Cpu size={13} className="text-text-2 shrink-0" aria-hidden="true" />
          <dt className="sr-only">{t('Model')}</dt>
          <dd className="truncate">{model}</dd>
        </div>
      </dl>

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line/60 pt-2 text-xs">
        <span className="min-w-0 truncate text-text-1" data-bot-activity={bot.id}>
          {activity}
        </span>
        <div className="flex flex-wrap items-center gap-1.5">
          {pendingCount > 0 && (
            <span
              className="inline-flex items-center gap-1 rounded-full border border-warn/40 bg-warn/15 px-2 py-0.5 text-[11px] font-medium text-warn"
              data-bot-approval-badge={bot.id}
            >
              <Clock size={11} aria-hidden="true" />
              {pendingCount === 1
                ? t('Waiting for approval')
                : t('{n} approvals waiting', { n: pendingCount })}
            </span>
          )}
          {bot.agent?.tools_enabled && (
            <span className="inline-flex items-center gap-1 rounded-full border border-line bg-bg-3 px-2 py-0.5 text-[10px] font-medium text-text-1">
              <Wrench size={10} aria-hidden="true" />
              {t('Tools on')}
            </span>
          )}
        </div>
      </div>
    </Link>
  )
}

function BotDetailView({ bot }: { bot: User }) {
  const t = useT()
  const navigate = useNavigate()
  const pushToast = useStore((s) => s.pushToast)
  const applyEvent = useStore((s) => s.applyEvent)
  const meId = useStore((s) => s.meId)
  const users = useStore((s) => s.users)
  const guilds = useStore((s) => s.guilds)
  const roles = useStore((s) => s.roles)
  const members = useStore((s) => s.members)
  const jobs = useStore((s) => s.jobs)
  const approvals = useStore((s) => s.approvals)

  const me = meId ? users[meId] : undefined
  const isMinor = Boolean(me?.is_minor || me?.account_profile === 'kid')
  const canEditBot = Boolean(me && me.account_type === 'human' && !isMinor)
  const allowToolsEdit = canToggleBotTools(me, bot, guilds, roles, members, users)
  const allowResume = canResumePausedBot(me, bot, guilds, roles, members, users)

  const [tab, setTab] = useState<BotControlTab>('personality')
  const [openingChat, setOpeningChat] = useState(false)
  const [resuming, setResuming] = useState(false)
  const [pausing, setPausing] = useState(false)
  const [savingModel, setSavingModel] = useState(false)

  // Personality state
  const isDynamic = !bot.agent?.model || ['auto', 'local-default', 'party-line'].includes(bot.agent.model)
  const [name, setName] = useState(bot.display_name)
  const [title, setTitle] = useState(bot.agent?.title ?? 'Personal Assistant')
  const [avatarColor, setAvatarColor] = useState(bot.avatar_color || '#14b8a6')
  const [avatarIcon, setAvatarIcon] = useState(bot.agent?.avatar_icon || 'sparkles')
  const [soulFile, setSoulFile] = useState(bot.agent?.soul_file ?? '')
  const [voice, setVoice] = useState(bot.agent?.voice ?? '')
  const [routingMode, setRoutingMode] = useState<'auto' | 'pinned'>(isDynamic ? 'auto' : 'pinned')
  const [pinnedModel, setPinnedModel] = useState(isDynamic ? '' : (bot.agent?.model ?? ''))
  const [agentSoftware, setAgentSoftware] = useState<AgentChoiceId>(
    (bot.agent?.agent_software || 'direct') as AgentChoiceId,
  )
  const [ownLine, setOwnLine] = useState(Boolean(bot.agent?.own_line))
  const [swarmModels, setSwarmModels] = useState<string[]>([])
  const [savingPersonality, setSavingPersonality] = useState(false)

  // Rules state
  const [directives, setDirectives] = useState(bot.agent?.directives ?? '')
  const [approvalLevel, setApprovalLevel] = useState<'ask' | 'auto-safe' | 'strict'>(
    (bot.agent?.approval_level as 'ask' | 'auto-safe' | 'strict') || 'ask',
  )
  const [savingRules, setSavingRules] = useState(false)

  // Permissions state
  const answers = useBotAnswers(bot.id)
  const [toolCaps, setToolCaps] = useState<ToolCapabilities | null>(null)
  const [savingTools, setSavingTools] = useState(false)
  const [savingApproval, setSavingApproval] = useState(false)
  const [roleBusy, setRoleBusy] = useState<string | null>(null)
  const [roleDraft, setRoleDraft] = useState<Record<string, string>>({})

  // Keep local form fields synced when switching bots or when store updates from another screen
  useEffect(() => {
    const dyn = !bot.agent?.model || ['auto', 'local-default', 'party-line'].includes(bot.agent.model)
    setName(bot.display_name)
    setTitle(bot.agent?.title ?? 'Personal Assistant')
    setAvatarColor(bot.avatar_color || '#14b8a6')
    setAvatarIcon(bot.agent?.avatar_icon || 'sparkles')
    setSoulFile(bot.agent?.soul_file ?? '')
    setVoice(bot.agent?.voice ?? '')
    setRoutingMode(dyn ? 'auto' : 'pinned')
    setPinnedModel(dyn ? '' : (bot.agent?.model ?? ''))
    setAgentSoftware((bot.agent?.agent_software || 'direct') as AgentChoiceId)
    setOwnLine(Boolean(bot.agent?.own_line))
    setDirectives(bot.agent?.directives ?? '')
    setApprovalLevel((bot.agent?.approval_level as 'ask' | 'auto-safe' | 'strict') || 'ask')
  }, [bot])

  useEffect(() => {
    let alive = true
    void fetchSwarmOverview()
      .then((ov) => {
        if (!alive) return
        const models = new Set<string>()
        for (const m of ov.machines ?? []) {
          if (m.model?.name) models.add(m.model.name)
          for (const mn of m.model?.models ?? []) models.add(mn)
        }
        setSwarmModels(Array.from(models))
      })
      .catch(() => { /* ignore */ })
    void fetchToolCapabilities().then((caps) => {
      if (alive) setToolCaps(caps)
    })
    return () => { alive = false }
  }, [])

  const botWorkspaces = useMemo(
    () =>
      Object.values(guilds)
        .filter((g) => Boolean(members[g.id]?.[bot.id]))
        .sort((a, b) => a.name.localeCompare(b.name)),
    [guilds, members, bot.id],
  )

  const activity = describeBotActivity(bot, jobs, t)
  const pendingCount = pendingApprovalsForBot(bot.id, approvals, jobs)
  const host = bot.agent?.host?.trim() || t('Computer not reported')
  const modelText = formatBotModel(bot.agent?.model, t)
  const toolsEnabled = bot.agent?.tools_enabled === true

  const applyUpdatedBot = (updated: User) => {
    if (updated?.id) {
      applyEvent({ t: 'USER_UPDATE', d: updated })
      useStore.setState((st) => ({ users: { ...st.users, [updated.id]: updated } }))
    }
  }

  const openChat = async () => {
    setOpeningChat(true)
    try {
      const ch = await api.post<Channel>('/users/@me/channels', { recipient_id: bot.id })
      useStore.setState((st) => ({ channels: { ...st.channels, [ch.id]: ch } }))
      navigate('/channels/@me/' + ch.id)
    } catch (ex) {
      pushToast((ex as Error).message, 'error')
    } finally {
      setOpeningChat(false)
    }
  }

  const pauseBot = async () => {
    setPausing(true)
    try {
      const updated = await api.post<User>('/agents/' + bot.id + '/pause')
      applyUpdatedBot(updated)
      pushToast(t('{name} has been paused.', { name: bot.display_name }))
    } catch (ex) {
      pushToast((ex as Error).message, 'error')
    } finally {
      setPausing(false)
    }
  }

  const saveModel = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!canEditBot) return
    setSavingModel(true)
    try {
      const updated = await api.patch<User>('/agents/' + bot.id, {
        model: routingMode === 'auto' ? 'auto' : (pinnedModel.trim() || 'auto'),
        agent_software: agentSoftware,
        own_line: ownLine,
        ...answers.payload(agentSoftware),
      })
      answers.markSaved()
      applyUpdatedBot(updated)
      pushToast(t('Model settings saved'))
    } catch (ex) {
      pushToast((ex as Error).message, 'error')
    } finally {
      setSavingModel(false)
    }
  }

  const resumeBot = async () => {
    setResuming(true)
    try {
      const updated = await api.post<User>('/agents/' + bot.id + '/unpause')
      applyUpdatedBot(updated)
      pushToast(t('{name} has been resumed.', { name: bot.display_name }))
    } catch (ex) {
      pushToast((ex as Error).message, 'error')
    } finally {
      setResuming(false)
    }
  }

  const savePersonality = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!canEditBot) return
    if (!name.trim()) {
      pushToast(t('Please give your bot a name.'), 'error')
      return
    }
    setSavingPersonality(true)
    try {
      const updated = await api.patch<User>('/agents/' + bot.id, {
        display_name: name.trim(),
        title: title.trim() || 'Personal Assistant',
        avatar_color: avatarColor,
        avatar_icon: avatarIcon,
        soul_file: soulFile,
        voice,

      })
      applyUpdatedBot(updated)
      pushToast(t('Personality saved'))
    } catch (ex) {
      pushToast((ex as Error).message, 'error')
    } finally {
      setSavingPersonality(false)
    }
  }

  const saveRules = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!canEditBot) return
    setSavingRules(true)
    try {
      const updated = await api.patch<User>('/agents/' + bot.id, {
        directives,
        approval_level: approvalLevel,
      })
      applyUpdatedBot(updated)
      pushToast(t('Rules saved'))
    } catch (ex) {
      pushToast((ex as Error).message, 'error')
    } finally {
      setSavingRules(false)
    }
  }

  const toggleTools = async (next: boolean) => {
    if (!allowToolsEdit) return
    setSavingTools(true)
    try {
      const updated = await api.patch<User>('/agents/' + bot.id, { tools_enabled: next })
      applyUpdatedBot(updated)
      pushToast(next ? t('Workspace tools turned on') : t('Workspace tools turned off'))
    } catch (ex) {
      pushToast((ex as Error).message, 'error')
    } finally {
      setSavingTools(false)
    }
  }

  const changeApprovalLevel = async (next: 'ask' | 'auto-safe' | 'strict') => {
    if (!canEditBot) return
    setApprovalLevel(next)
    setSavingApproval(true)
    try {
      const updated = await api.patch<User>('/agents/' + bot.id, { approval_level: next })
      applyUpdatedBot(updated)
      pushToast(t('Permissions saved'))
    } catch (ex) {
      pushToast((ex as Error).message, 'error')
    } finally {
      setSavingApproval(false)
    }
  }

  const setWorkspaceRole = async (guildId: string, roleId: string, give: boolean) => {
    if (!roleId || isMinor) return
    const key = guildId + ':' + roleId
    setRoleBusy(key)
    try {
      await (give
        ? api.put('/guilds/' + guildId + '/members/' + bot.id + '/roles/' + roleId)
        : api.delete('/guilds/' + guildId + '/members/' + bot.id + '/roles/' + roleId))
      useStore.setState((st) => {
        const cur = st.members[guildId]?.[bot.id]
        if (!cur) return st
        const nextRoles = give
          ? (cur.roles.includes(roleId) ? cur.roles : [...cur.roles, roleId])
          : cur.roles.filter((r) => r !== roleId)
        return {
          members: {
            ...st.members,
            [guildId]: {
              ...st.members[guildId],
              [bot.id]: { ...cur, roles: nextRoles },
            },
          },
        }
      })
      setRoleDraft((d) => ({ ...d, [guildId]: '' }))
      pushToast(give ? t('Role added') : t('Role removed'))
    } catch (ex) {
      pushToast((ex as Error).message, 'error')
    } finally {
      setRoleBusy(null)
    }
  }

  const tabs: { id: BotControlTab; label: string; icon: ReactNode }[] = [
    { id: 'personality', label: t('Personality'), icon: <Sparkles size={15} aria-hidden="true" /> },
    { id: 'model', label: t('Model'), icon: <Cpu size={15} aria-hidden="true" /> },
    { id: 'rules', label: t('Rules'), icon: <ScrollText size={15} aria-hidden="true" /> },
    { id: 'permissions', label: t('Permissions'), icon: <ShieldCheck size={15} aria-hidden="true" /> },
    { id: 'schedules', label: t('Scheduled Tasks'), icon: <Clock size={15} aria-hidden="true" /> },
  ]

  const onTabKeyDown = (e: React.KeyboardEvent, idx: number) => {
    if (e.key === 'ArrowRight') {
      e.preventDefault()
      setTab(tabs[(idx + 1) % tabs.length].id)
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault()
      setTab(tabs[(idx - 1 + tabs.length) % tabs.length].id)
    }
  }

  return (
    <div className="flex-1 overflow-y-auto bg-bg-0 p-4 sm:p-6" data-bot-detail-page={bot.id}>
      <div className="mx-auto max-w-4xl space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <Link
            to="/bots"
            className="inline-flex items-center gap-1 text-xs font-medium text-text-2 hover:text-text-0 focus:outline-none focus:ring-2 focus:ring-accent/60 rounded px-1.5 py-1"
            data-back-to-bots
          >
            <ChevronLeft size={14} aria-hidden="true" />
            <span>{t('Bot Control')}</span>
          </Link>
          <div className="flex flex-wrap items-center gap-2">
            {allowResume && (
              bot.agent?.paused ? (
                <button
                  type="button"
                  disabled={resuming}
                  onClick={() => void resumeBot()}
                  data-bc-resume-bot
                  className="inline-flex items-center gap-1.5 rounded-lg border border-warn/50 bg-warn/15 px-3 py-2 text-xs font-semibold text-warn hover:opacity-90 disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-accent/60"
                >
                  <span>{resuming ? t('Resuming…') : t('Resume bot')}</span>
                </button>
              ) : (
                <button
                  type="button"
                  disabled={pausing}
                  onClick={() => void pauseBot()}
                  data-bc-pause-bot
                  className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-bg-1 px-3 py-2 text-xs font-semibold text-text-1 hover:text-text-0 disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-accent/60"
                >
                  <span>{pausing ? t('Pausing…') : t('Pause bot')}</span>
                </button>
              )
            )}
            <button
              type="button"
              disabled={openingChat}
              onClick={() => void openChat()}
              data-bot-open-chat
              className="inline-flex items-center gap-1.5 rounded-lg bg-accent px-3.5 py-2 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-accent/60"
            >
              <MessageSquare size={14} aria-hidden="true" />
              <span>{openingChat ? t('Opening…') : t('Open chat')}</span>
            </button>
          </div>
        </div>

        <header className="rounded-xl border border-line bg-bg-1 p-4 sm:p-6 space-y-3">
          <div className="flex flex-wrap items-start gap-3">
            <BotPicture bot={bot} size={52} />
            <div className="min-w-0 flex-1 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-xl font-bold text-text-0 truncate">{bot.display_name}</h1>
                <AgentBadge />
              </div>
              {bot.agent?.title && <p className="text-sm text-text-2">{bot.agent.title}</p>}
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 pt-1 text-xs text-text-1">
                <span className="inline-flex items-center gap-1.5">
                  <Server size={13} className="text-text-2" aria-hidden="true" />
                  <span>{host}</span>
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <Cpu size={13} className="text-text-2" aria-hidden="true" />
                  <span>{modelText}</span>
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="text-text-2">{t('Status:')}</span>
                  <span>{activity}</span>
                </span>
                {pendingCount > 0 && (
                  <span className="inline-flex items-center gap-1 rounded-full border border-warn/40 bg-warn/15 px-2 py-0.5 text-[11px] font-medium text-warn">
                    <Clock size={11} aria-hidden="true" />
                    {pendingCount === 1
                      ? t('Waiting for approval')
                      : t('{n} approvals waiting', { n: pendingCount })}
                  </span>
                )}
              </div>
            </div>
          </div>

          {bot.agent?.paused && (
            <div
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-warn/40 bg-warn/10 px-3 py-2.5 text-xs"
              role="alert"
              data-bot-detail-paused
            >
              <div className="space-y-0.5">
                <div className="font-semibold text-warn">
                  {bot.agent.paused_reason === 'tainted_blocks'
                    ? t('{name} has been paused for safety.', { name: bot.display_name })
                    : t('{name} is paused.', { name: bot.display_name })}
                </div>
                <div className="text-text-1">
                  {t('New chat turns and scheduled tasks are held until you resume it. Any turn already in progress finishes its current step (or can be stopped in chat).')}
                </div>
              </div>
              {allowResume && (
                <button
                  type="button"
                  disabled={resuming}
                  onClick={() => void resumeBot()}
                  data-bot-detail-resume
                  className="rounded-md border border-line bg-bg-3 px-3 py-1.5 text-xs font-semibold text-text-0 hover:bg-bg-4 disabled:opacity-50"
                >
                  {resuming ? t('Resuming…') : t('Resume bot')}
                </button>
              )}
            </div>
          )}

          {isMinor && (
            <p className="rounded-lg border border-line bg-bg-0/60 px-3 py-2 text-xs text-text-2" data-bot-detail-readonly>
              {t('Only an adult member can change a bot’s personality, rules, or permissions.')}
            </p>
          )}
        </header>

        <div
          role="tablist"
          aria-label={t('Bot settings sections')}
          className="flex flex-wrap gap-1.5 border-b border-line pb-2"
        >
          {tabs.map((tb, idx) => {
            const active = tab === tb.id
            return (
              <button
                key={tb.id}
                type="button"
                role="tab"
                id={'bot-tab-' + tb.id}
                aria-selected={active ? 'true' : 'false'}
                aria-controls={'bot-panel-' + tb.id}
                data-bot-tab={tb.id}
                onClick={() => setTab(tb.id)}
                onKeyDown={(e) => onTabKeyDown(e, idx)}
                className={
                  'inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition focus:outline-none focus:ring-2 focus:ring-accent/60 ' +
                  (active
                    ? 'bg-text-0 text-bg-0'
                    : 'bg-bg-1 text-text-1 border border-line hover:bg-bg-3 hover:text-text-0')
                }
              >
                {tb.icon}
                <span>{tb.label}</span>
              </button>
            )
          })}
        </div>

        {tab === 'personality' && (
          <form
            id="bot-panel-personality"
            role="tabpanel"
            aria-labelledby="bot-tab-personality"
            onSubmit={(e) => void savePersonality(e)}
            className="rounded-xl border border-line bg-bg-1 p-4 sm:p-6 space-y-4"
            data-bot-panel="personality"
          >
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label htmlFor="bc-name" className="block text-xs font-medium text-text-1 mb-1">
                  {t('Bot name')}
                </label>
                <input
                  id="bc-name"
                  type="text"
                  value={name}
                  disabled={!canEditBot || savingPersonality}
                  onChange={(e) => setName(e.target.value)}
                  maxLength={40}
                  data-bc-name
                  className="w-full rounded-lg border border-line bg-bg-0 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-text-2 disabled:opacity-60"
                />
              </div>
              <div>
                <label htmlFor="bc-title" className="block text-xs font-medium text-text-1 mb-1">
                  {t('Role / short description')}
                </label>
                <input
                  id="bc-title"
                  type="text"
                  value={title}
                  disabled={!canEditBot || savingPersonality}
                  onChange={(e) => setTitle(e.target.value)}
                  maxLength={60}
                  data-bc-title
                  className="w-full rounded-lg border border-line bg-bg-0 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-text-2 disabled:opacity-60"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <div className="text-xs font-medium text-text-1 mb-1.5">{t('Avatar color')}</div>
                <div className="flex flex-wrap gap-2">
                  {AVATAR_COLORS.map((c) => (
                    <button
                      key={c}
                      type="button"
                      disabled={!canEditBot || savingPersonality}
                      onClick={() => setAvatarColor(c)}
                      aria-label={t('Pick color {color}', { color: c })}
                      className={
                        'h-7 w-7 rounded-full border-2 transition disabled:opacity-50 ' +
                        (avatarColor === c ? 'border-text-0 scale-110' : 'border-transparent')
                      }
                      style={{ background: c }}
                    />
                  ))}
                </div>
              </div>
              <div>
                <div className="text-xs font-medium text-text-1 mb-1.5">{t('Avatar icon')}</div>
                <div className="flex flex-wrap gap-1.5">
                  {AVATAR_ICONS.map(({ id, label, Icon }) => (
                    <button
                      key={id}
                      type="button"
                      disabled={!canEditBot || savingPersonality}
                      onClick={() => setAvatarIcon(id)}
                      aria-label={t(label)}
                      className={
                        'h-8 w-8 rounded-lg border flex items-center justify-center transition disabled:opacity-50 ' +
                        (avatarIcon === id
                          ? 'border-text-0 bg-bg-3 text-text-0'
                          : 'border-line bg-bg-0 text-text-2 hover:text-text-0')
                      }
                    >
                      <Icon size={15} aria-hidden="true" />
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <div>
              <label htmlFor="bc-soul" className="block text-xs font-medium text-text-1 mb-1">
                {t('Personality & tone')}
              </label>
              <textarea
                id="bc-soul"
                rows={4}
                value={soulFile}
                disabled={!canEditBot || savingPersonality}
                onChange={(e) => setSoulFile(e.target.value)}
                maxLength={8000}
                data-bc-soul
                placeholder={t('Describe how this bot talks, its tone, and its style.')}
                className="w-full rounded-lg border border-line bg-bg-0 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-text-2 disabled:opacity-60"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label htmlFor="bc-voice" className="block text-xs font-medium text-text-1 mb-1">
                  {t('Voice Preference')}
                </label>
                <VoicePreferenceSelect
                  id="bc-voice"
                  value={voice}
                  disabled={!canEditBot || savingPersonality}
                  onChange={setVoice}
                  className="w-full rounded-lg border border-line bg-bg-0 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-text-2 disabled:opacity-60"
                />
              </div>

            </div>

            {canEditBot && (
              <div className="flex justify-end border-t border-line pt-3">
                <button
                  type="submit"
                  disabled={savingPersonality}
                  data-bc-save-personality
                  className="rounded-lg bg-accent px-4 py-2 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50"
                >
                  {savingPersonality ? t('Saving…') : t('Save personality')}
                </button>
              </div>
            )}
          </form>
        )}

        {tab === 'model' && (
          <form
            id="bot-panel-model"
            role="tabpanel"
            aria-labelledby="bot-tab-model"
            onSubmit={(e) => void saveModel(e)}
            className="rounded-xl border border-line bg-bg-1 p-4 sm:p-6 space-y-4"
            data-bot-panel="model"
          >
            <div className="space-y-1">
              <h2 className="text-sm font-semibold text-text-0">{t('Model')}</h2>
              <p className="text-xs text-text-2">
                {t('Choose whether the swarm picks the best available model automatically or pins this bot to one model.')}
              </p>
            </div>

            <div className="space-y-2">
              <div className="text-xs font-medium text-text-1">{t('Model Routing')}</div>
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  disabled={!canEditBot || savingModel}
                  onClick={() => setRoutingMode('auto')}
                  data-bc-model-auto
                  className={
                    'rounded-lg border px-2.5 py-2 text-xs font-medium flex items-center justify-center gap-1.5 transition disabled:opacity-50 ' +
                    (routingMode === 'auto'
                      ? 'border-text-0 bg-bg-3 text-text-0'
                      : 'border-line bg-bg-0 text-text-2 hover:text-text-0')
                  }
                >
                  <Radio size={13} aria-hidden="true" />
                  <span>{t('Party line')}</span>
                </button>
                <button
                  type="button"
                  disabled={!canEditBot || savingModel}
                  onClick={() => setRoutingMode('pinned')}
                  data-bc-model-pinned
                  className={
                    'rounded-lg border px-2.5 py-2 text-xs font-medium flex items-center justify-center gap-1.5 transition disabled:opacity-50 ' +
                    (routingMode === 'pinned'
                      ? 'border-text-0 bg-bg-3 text-text-0'
                      : 'border-line bg-bg-0 text-text-2 hover:text-text-0')
                  }
                >
                  <Cpu size={13} aria-hidden="true" />
                  <span>{t('Pinned Model')}</span>
                </button>
              </div>
              {routingMode === 'pinned' && (
                <>
                  <input
                    type="text"
                    list="bc-swarm-models"
                    value={pinnedModel}
                    disabled={!canEditBot || savingModel}
                    onChange={(e) => setPinnedModel(e.target.value)}
                    placeholder={t('Model ID')}
                    data-bc-model-input
                    className="w-full rounded-lg border border-line bg-bg-0 px-3 py-1.5 text-xs text-text-0 focus:outline-none focus:border-text-2 disabled:opacity-60"
                  />
                  <datalist id="bc-swarm-models">
                    {swarmModels.map((m) => <option key={m} value={m} />)}
                  </datalist>
                </>
              )}
            </div>

            {canEditBot && (
              <AgentChoiceFields botId={bot.id}
                agent={agentSoftware}
                ownLine={ownLine}
                onAgent={setAgentSoftware}
                onOwnLine={setOwnLine}
                answers={answers}
              />
            )}

            {canEditBot && (
              <div className="flex justify-end border-t border-line pt-3">
                <button
                  type="submit"
                  disabled={savingModel}
                  data-bc-save-model
                  className="rounded-lg bg-accent px-4 py-2 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50"
                >
                  {savingModel ? t('Saving…') : t('Save model')}
                </button>
              </div>
            )}
          </form>
        )}

        {tab === 'rules' && (
          <form
            id="bot-panel-rules"
            role="tabpanel"
            aria-labelledby="bot-tab-rules"
            onSubmit={(e) => void saveRules(e)}
            className="rounded-xl border border-line bg-bg-1 p-4 sm:p-6 space-y-4"
            data-bot-panel="rules"
          >
            <div>
              <label htmlFor="bc-directives" className="block text-xs font-medium text-text-1 mb-1">
                {t('Standing instructions & rules')}
              </label>
              <p className="text-xs text-text-2 mb-2">
                {t('Tell this bot what it should always follow, avoid, or double-check before answering.')}
              </p>
              <textarea
                id="bc-directives"
                rows={5}
                value={directives}
                disabled={!canEditBot || savingRules}
                onChange={(e) => setDirectives(e.target.value)}
                maxLength={4000}
                data-bc-directives
                placeholder={t('Example: Keep answers brief. Never guess file paths. Ask before changing anything.')}
                className="w-full rounded-lg border border-line bg-bg-0 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-text-2 disabled:opacity-60"
              />
            </div>

            <div>
              <label htmlFor="bc-rules-approval" className="block text-xs font-medium text-text-1 mb-1">
                {t('When this bot wants to take an action')}
              </label>
              <select
                id="bc-rules-approval"
                value={approvalLevel}
                disabled={!canEditBot || savingRules}
                onChange={(e) => setApprovalLevel(e.target.value as 'ask' | 'auto-safe' | 'strict')}
                data-bc-rules-approval
                className="w-full max-w-md rounded-lg border border-line bg-bg-0 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-text-2 disabled:opacity-60"
              >
                <option value="ask">{t('Ask before actions')}</option>
                <option value="auto-safe">{t('Auto-approve safe actions')}</option>
                <option value="strict">{t('Strict — ask for everything')}</option>
              </select>
            </div>

            <div className="rounded-lg border border-line bg-bg-0/60 p-3 space-y-2">
              <div className="text-xs font-semibold text-text-0">{t('Workspace guardrails')}</div>
              {botWorkspaces.length === 0 ? (
                <p className="text-xs text-text-2">
                  {t('This bot is not in a workspace yet.')}
                </p>
              ) : (
                <ul className="space-y-1.5">
                  {botWorkspaces.map((g) => (
                    <li key={g.id} className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <span className="text-text-1">{g.name}</span>
                      <Link
                        to={'/settings/' + g.id + '/guardrails'}
                        className="text-text-0 underline hover:opacity-80"
                      >
                        {t('View workspace guardrails')}
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            {canEditBot && (
              <div className="flex justify-end border-t border-line pt-3">
                <button
                  type="submit"
                  disabled={savingRules}
                  data-bc-save-rules
                  className="rounded-lg bg-accent px-4 py-2 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50"
                >
                  {savingRules ? t('Saving…') : t('Save rules')}
                </button>
              </div>
            )}
          </form>
        )}

        {tab === 'permissions' && (
          <div
            id="bot-panel-permissions"
            role="tabpanel"
            aria-labelledby="bot-tab-permissions"
            className="space-y-4"
            data-bot-panel="permissions"
          >
            <p className="text-xs text-text-2">
              {t('These are the same permissions shown in Bot Settings and Workspace Settings. Changes here update both places right away.')}
            </p>

            <section className="rounded-xl border border-line bg-bg-1 p-4 sm:p-6 space-y-4" data-bc-bot-perms>
              <h2 className="text-sm font-semibold text-text-0">{t('Bot permissions')}</h2>

              <div className="rounded-lg border border-line bg-bg-0/60 p-3 space-y-2.5">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-text-0">
                      <Wrench size={14} className="text-text-2 shrink-0" aria-hidden="true" />
                      <span>{t('Tools')}</span>
                    </div>
                    <p className="text-[11px] text-text-2">
                      {toolCaps?.commands_available
                        ? t('Can read and search its own private folder without asking. Saving a file or running a command asks for your approval first. Workspace file and command tools cannot reach the internet.')
                        : t('Can read and search its own private folder without asking. Saving a file asks for your approval first. Workspace file tools cannot reach the internet.')}
                    </p>
                  </div>
                  <Toggle
                    checked={toolsEnabled}
                    disabled={!allowToolsEdit || savingTools}
                    onChange={(v) => void toggleTools(v)}
                    label={t('Allow workspace tools')}
                    data-bc-tools-toggle=""
                    className="focus:outline-none focus:ring-2 focus:ring-accent/60"
                  />
                </div>
                {!allowToolsEdit && (
                  <p className="text-[11px] text-text-2">
                    {t('Only an adult administrator or the bot owner can change this setting.')}
                  </p>
                )}
                <div className="rounded-md border border-line bg-bg-1 px-2.5 py-2 text-[11px] text-text-1 space-y-1">
                  {toolCaps === null ? (
                    <span className="text-text-2">{t('Checking what this computer supports…')}</span>
                  ) : toolCaps.commands_available ? (
                    <span className="text-success font-medium">
                      {t("Commands can run on this computer, kept inside this bot's own folder. Workspace commands cannot reach the internet.")}
                    </span>
                  ) : (
                    <>
                      <div className="font-medium text-warn">
                        {t('Commands are not available on this computer right now.')}
                      </div>
                      <div className="text-text-2">{commandUnavailableReason(toolCaps, t)}</div>
                    </>
                  )}
                </div>
              </div>

              <div>
                <label htmlFor="bc-perm-approval" className="block text-xs font-medium text-text-1 mb-1">
                  {t("This bot's permissions & approvals")}
                </label>
                <select
                  id="bc-perm-approval"
                  value={approvalLevel}
                  disabled={!canEditBot || savingApproval}
                  onChange={(e) => void changeApprovalLevel(e.target.value as 'ask' | 'auto-safe' | 'strict')}
                  data-bc-perm-approval
                  className="w-full max-w-md rounded-lg border border-line bg-bg-0 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-text-2 disabled:opacity-60"
                >
                  <option value="ask">{t('Ask before actions')}</option>
                  <option value="auto-safe">{t('Auto-approve safe actions')}</option>
                  <option value="strict">{t('Strict — ask for everything')}</option>
                </select>
              </div>
            </section>

            <section className="rounded-xl border border-line bg-bg-1 p-4 sm:p-6 space-y-3" data-bc-workspace-perms>
              <h2 className="text-sm font-semibold text-text-0">{t('Workspace roles & permissions')}</h2>
              <p className="text-xs text-text-2" data-bc-web-access-note>{t('Web Access only applies when a web-capable helper is enabled; local workspace file and command tools never have internet access.')}</p>
              {botWorkspaces.length === 0 ? (
                <p className="text-xs text-text-2">
                  {t('This bot is not in any workspace yet, so it has no workspace roles.')}
                </p>
              ) : (
                <div className="space-y-3">
                  {botWorkspaces.map((g) => {
                    const gRoles = roles[g.id] ?? {}
                    const gMembers = members[g.id] ?? {}
                    const world: World = { guild: g, roles: gRoles, members: gMembers, users }
                    const botMember = gMembers[bot.id]
                    const assignedIds = botMember?.roles ?? []
                    const eff = effectivePerms(world, bot.id)
                    const grantedNames = permNames(eff.effective)
                    const myEff = meId && gMembers[meId] ? effectivePerms(world, meId).effective : 0
                    const canManageRoles =
                      !isMinor &&
                      Boolean(meId) &&
                      (g.owner_id === meId || has(myEff, P.ADMINISTRATOR) || has(myEff, P.MANAGE_ROLES))
                    const eligibleToAdd = Object.values(gRoles)
                      .filter((r) => r.scope !== 'human' && !assignedIds.includes(r.id))
                      .sort((a, b) => b.position - a.position)

                    return (
                      <div
                        key={g.id}
                        className="rounded-lg border border-line bg-bg-0/60 p-3.5 space-y-2.5"
                        data-bc-workspace-perm={g.id}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-sm font-semibold text-text-0">{g.name}</span>
                          <Link
                            to={'/settings/' + g.id + '/members'}
                            className="text-xs text-text-1 underline hover:text-text-0"
                            data-bc-open-ws-members={g.id}
                          >
                            {t('Open workspace permissions')}
                          </Link>
                        </div>

                        <div className="flex flex-wrap items-center gap-1.5" data-bc-role-chips={g.id}>
                          {assignedIds.length === 0 ? (
                            <span className="text-xs text-text-2">{t('No roles assigned')}</span>
                          ) : (
                            assignedIds.map((rid) => {
                              const role: Role | undefined = gRoles[rid]
                              if (!role) return null
                              const busy = roleBusy === g.id + ':' + rid
                              return (
                                <span
                                  key={rid}
                                  data-bc-role-chip={rid}
                                  className="inline-flex items-center gap-1.5 rounded-full border border-line bg-bg-2 px-2.5 py-0.5 text-xs text-text-0"
                                >
                                  <span>{role.name}</span>
                                  {canManageRoles && (
                                    <button
                                      type="button"
                                      disabled={busy}
                                      onClick={() => void setWorkspaceRole(g.id, rid, false)}
                                      aria-label={t('Remove role {role}', { role: role.name })}
                                      data-bc-remove-role={g.id + ':' + rid}
                                      className="text-text-2 hover:text-danger disabled:opacity-40"
                                    >
                                      ×
                                    </button>
                                  )}
                                </span>
                              )
                            })
                          )}
                        </div>

                        {canManageRoles && eligibleToAdd.length > 0 && (
                          <div className="flex flex-wrap items-center gap-2 pt-1">
                            <select
                              aria-label={t('Add role in {workspace}', { workspace: g.name })}
                              value={roleDraft[g.id] ?? ''}
                              onChange={(e) => setRoleDraft((d) => ({ ...d, [g.id]: e.target.value }))}
                              data-bc-add-role-select={g.id}
                              className="rounded-md border border-line bg-bg-1 px-2.5 py-1 text-xs text-text-0"
                            >
                              <option value="">{t('Choose a role to add…')}</option>
                              {eligibleToAdd.map((r) => (
                                <option key={r.id} value={r.id}>{r.name}</option>
                              ))}
                            </select>
                            <button
                              type="button"
                              disabled={!roleDraft[g.id] || roleBusy !== null}
                              onClick={() => void setWorkspaceRole(g.id, roleDraft[g.id], true)}
                              data-bc-add-role-btn={g.id}
                              className="rounded-md border border-line bg-bg-3 px-2.5 py-1 text-xs font-medium text-text-0 hover:bg-bg-4 disabled:opacity-40"
                            >
                              {t('Add role')}
                            </button>
                          </div>
                        )}

                        <div className="border-t border-line/60 pt-2 text-[11px] text-text-2">
                          <span className="font-medium text-text-1">{t('Effective permissions:')} </span>
                          {grantedNames.length > 0 ? grantedNames.join(', ') : t('None')}
                        </div>
                      </div>
                    )
                  })}
                </div>
              )}
            </section>
          </div>
        )}
        {tab === 'schedules' && (
          <BotScheduledTasksSection bot={bot} canEdit={canEditBot} />
        )}
      </div>
    </div>
  )
}

export default function BotControlPage() {
  const t = useT()
  const { botId } = useParams()
  const users = useStore((s) => s.users)
  const guilds = useStore((s) => s.guilds)
  const members = useStore((s) => s.members)
  const jobs = useStore((s) => s.jobs)
  const approvals = useStore((s) => s.approvals)
  const meId = useStore((s) => s.meId)
  const chatAccess = useStore((s) => s.chatAccess)

  const me = meId ? users[meId] : undefined
  const isMinor = Boolean(me?.is_minor || me?.account_profile === 'kid')
  const canCreate = Boolean(me && me.account_type === 'human' && !isMinor && !chatAccess.chatOnly)

  const [createTarget, setCreateTarget] = useState<{ open: boolean; workspaceId: string | null }>({
    open: false,
    workspaceId: null,
  })

  if (botId) {
    const bot = users[botId]
    if (!bot || bot.account_type !== 'agent' || bot.agent?.archived || !botPermitted(chatAccess, bot)) {
      return (
        <div className="flex-1 flex flex-col items-center justify-center gap-3 p-6 text-center" data-bot-not-found>
          <p className="text-sm text-text-2">{t('Bot not found or not available to your account.')}</p>
          <Link to="/bots" className="rounded-lg border border-line bg-bg-1 px-3 py-1.5 text-xs font-medium text-text-0 hover:bg-bg-3">
            {t('Back to Bot Control')}
          </Link>
        </div>
      )
    }
    return <BotDetailView bot={bot} />
  }

  const { groups, totalVisible } = groupVisibleBotsByWorkspace(users, guilds, members, chatAccess)

  return (
    <div className="flex-1 overflow-y-auto bg-bg-0 p-4 sm:p-6" data-bot-control-page>
      <div className="mx-auto max-w-5xl space-y-6">
        <header className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <h1 className="flex items-center gap-2 text-xl  font-bold text-text-0">
              <Bot size={22} className="text-text-1 shrink-0" aria-hidden="true" />
              <span>{t('Bot Control')}</span>
            </h1>
            <p className="text-xs  text-text-2">
              {t('See all bots you can access, check what they are doing, and adjust their personality, rules, and permissions.')}
            </p>
          </div>
          {canCreate && (
            <button
              type="button"
              onClick={() => setCreateTarget({ open: true, workspaceId: null })}
              data-bot-control-new
              className="inline-flex items-center gap-1.5 rounded-lg bg-accent px-3.5 py-2 text-xs font-semibold text-white hover:opacity-90 focus:outline-none focus:ring-2 focus:ring-accent/60"
            >
              <Plus size={15} aria-hidden="true" />
              <span>{t('New bot')}</span>
            </button>
          )}
        </header>

        {totalVisible === 0 ? (
          <section
            className="rounded-xl border border-line bg-bg-1 p-6 text-center space-y-3"
            data-bots-empty-state
          >
            <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-line bg-bg-3 text-text-1">
              <Bot size={24} aria-hidden="true" />
            </div>
            <h2 className="text-base font-semibold text-text-0">{t('No bots yet')}</h2>
            <p className="mx-auto max-w-md text-xs  text-text-2">
              {canCreate
                ? t('Create a bot to chat, help with files in its own private folder, or join a workspace.')
                : t('No bots are available to your account yet. Ask an adult administrator to add one for you.')}
            </p>
            {canCreate && (
              <div className="pt-1">
                <button
                  type="button"
                  onClick={() => setCreateTarget({ open: true, workspaceId: null })}
                  data-bots-empty-new
                  className="inline-flex items-center gap-1.5 rounded-lg bg-accent px-4 py-2 text-xs font-semibold text-white hover:opacity-90"
                >
                  <Plus size={15} aria-hidden="true" />
                  <span>{t('New bot')}</span>
                </button>
              </div>
            )}
          </section>
        ) : (
          <div className="space-y-6">
            {groups.map((grp) => {
              const sectionKey = grp.guild ? grp.guild.id : 'unassigned'
              const sectionTitle = grp.guild ? grp.guild.name : t('Direct & unassigned bots')
              return (
                <section key={sectionKey} className="space-y-3" data-bot-workspace-group={sectionKey}>
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line pb-2">
                    <div className="flex items-center gap-2 min-w-0">
                      {grp.guild && (
                        <span
                          className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md text-[11px] font-bold text-white"
                          style={{ background: grp.guild.icon_color || '#475569' }}
                          aria-hidden="true"
                        >
                          {grp.guild.name.slice(0, 2).toUpperCase()}
                        </span>
                      )}
                      <h2 className="text-sm font-semibold text-text-0 truncate">{sectionTitle}</h2>
                      <span className="rounded-full border border-line bg-bg-1 px-2 py-0.5 text-[11px] tabular-nums text-text-2">
                        {grp.bots.length}
                      </span>
                    </div>
                    {canCreate && grp.guild && (
                      <button
                        type="button"
                        onClick={() => setCreateTarget({ open: true, workspaceId: grp.guild!.id })}
                        data-workspace-new-bot={grp.guild.id}
                        className="inline-flex items-center gap-1 rounded-md border border-line bg-bg-1 px-2.5 py-1 text-xs font-medium text-text-1 hover:bg-bg-3 hover:text-text-0 focus:outline-none focus:ring-2 focus:ring-accent/60"
                      >
                        <Plus size={13} aria-hidden="true" />
                        <span>{t('New bot')}</span>
                      </button>
                    )}
                  </div>

                  {grp.bots.length === 0 ? (
                    <p className="rounded-lg border border-line bg-bg-1 px-3.5 py-3 text-xs text-text-2">
                      {t('No bots in this workspace yet.')}
                    </p>
                  ) : (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                      {grp.bots.map((b) => (
                        <BotListCard key={b.id} bot={b} jobs={jobs} approvals={approvals} />
                      ))}
                    </div>
                  )}
                </section>
              )
            })}
          </div>
        )}
      </div>

      {createTarget.open && (
        <NewAgentChat
          initialCreating
          workspaceId={createTarget.workspaceId}
          onClose={() => setCreateTarget({ open: false, workspaceId: null })}
        />
      )}
    </div>
  )
}
