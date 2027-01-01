import { Archive, ArchiveRestore, BookOpen, Coffee, Compass, Cpu, Radio, Shield, Sparkles, Terminal, Trash2, Wrench } from '../lib/icons'
import { useEffect, useState } from 'react'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { fetchSwarmOverview } from '../lib/nodeSwarmOverviewApi'
import { canToggleBotTools, commandUnavailableReason, fetchToolCapabilities } from '../lib/chatTools'
import type { ToolCapabilities, User } from '../lib/types'
import { useStore } from '../store'
import Modal from './Modal'
import VoicePreferenceSelect from './VoicePreferenceSelect'
import AgentChoiceFields from './AgentChoiceFields'
import { useBotAnswers } from '../lib/botAnswers'
import Toggle from './Toggle'
import type { AgentChoiceId } from '../lib/agentLinksApi'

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

export function BotAvatarBadge({ icon, color, size = 32 }: { icon?: string; color: string; size?: number }) {
  const entry = AVATAR_ICONS.find((i) => i.id === icon) ?? AVATAR_ICONS[0]
  const Icon = entry.Icon
  return (
    <span
      className="inline-flex shrink-0 items-center justify-center rounded-full text-white"
      style={{ width: size, height: size, background: color || '#475569' }}
    >
      <Icon size={Math.max(14, Math.round(size * 0.52))} />
    </span>
  )
}

export default function BotSettingsModal({
  bot,
  onClose,
  onDeleted,
}: {
  bot: User
  onClose: () => void
  onDeleted?: () => void
}) {
  const t = useT()
  const pushToast = useStore((s) => s.pushToast)
  const applyEvent = useStore((s) => s.applyEvent)
  const meId = useStore((s) => s.meId)
  const users = useStore((s) => s.users)
  const guilds = useStore((s) => s.guilds)
  const roles = useStore((s) => s.roles)
  const members = useStore((s) => s.members)
  const me = meId ? users[meId] : undefined
  const allowToolsEdit = canToggleBotTools(me, bot, guilds, roles, members, users)
  const isDynamic = !bot.agent?.model || ['auto', 'local-default', 'party-line'].includes(bot.agent.model)

  const [name, setName] = useState(bot.display_name)
  const [title, setTitle] = useState(bot.agent?.title ?? 'Personal Assistant')
  const [avatarColor, setAvatarColor] = useState(bot.avatar_color || '#14b8a6')
  const [avatarIcon, setAvatarIcon] = useState(bot.agent?.avatar_icon || 'sparkles')
  const [directives, setDirectives] = useState(bot.agent?.directives ?? '')
  const [soulFile, setSoulFile] = useState(bot.agent?.soul_file ?? '')
  const [voice, setVoice] = useState(bot.agent?.voice ?? '')
  const [routingMode, setRoutingMode] = useState<'auto' | 'pinned'>(isDynamic ? 'auto' : 'pinned')
  const [pinnedModel, setPinnedModel] = useState(isDynamic ? '' : (bot.agent?.model ?? ''))
  const [approvalLevel, setApprovalLevel] = useState<'ask' | 'auto-safe' | 'strict'>(
    (bot.agent?.approval_level as 'ask' | 'auto-safe' | 'strict') || 'ask',
  )
  const [agentSoftware, setAgentSoftware] = useState<AgentChoiceId>((bot.agent?.agent_software || 'direct') as AgentChoiceId)
  const [ownLine, setOwnLine] = useState(!!bot.agent?.own_line)
  const [toolsEnabled, setToolsEnabled] = useState(bot.agent?.tools_enabled === true)
  const answers = useBotAnswers(bot.id)
  const [toolCaps, setToolCaps] = useState<ToolCapabilities | null>(null)
  const [swarmModels, setSwarmModels] = useState<string[]>([])
  const [saving, setSaving] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [err, setErr] = useState<string | null>(null)

  useEffect(() => {
    void fetchSwarmOverview().then((ov) => {
      const models = new Set<string>()
      for (const m of ov.machines ?? []) {
        if (m.model?.name) models.add(m.model.name)
        for (const mn of m.model?.models ?? []) models.add(mn)
      }
      setSwarmModels(Array.from(models))
    }).catch(() => { /* ignore */ })
    let alive = true
    void fetchToolCapabilities().then((caps) => { if (alive) setToolCaps(caps) })
    return () => { alive = false }
  }, [])

  const save = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!name.trim()) {
      setErr(t('Please give your bot a name.'))
      return
    }
    setSaving(true)
    setErr(null)
    try {
      const updated = await api.patch<User>(`/agents/${bot.id}`, {
        display_name: name.trim(),
        title: title.trim() || 'Personal Assistant',
        avatar_color: avatarColor,
        avatar_icon: avatarIcon,
        directives,
        soul_file: soulFile,
        voice,
        model: routingMode === 'auto' ? 'auto' : (pinnedModel.trim() || 'auto'),
        approval_level: approvalLevel,
        agent_software: agentSoftware,
        own_line: ownLine,
        ...(allowToolsEdit ? { tools_enabled: toolsEnabled } : {}),
        ...answers.payload(agentSoftware),
      })
      applyEvent({ t: 'USER_UPDATE', d: updated })
      pushToast(t('Saved'))
      onClose()
    } catch (ex) {
      setErr((ex as Error).message)
    } finally {
      setSaving(false)
    }
  }

  const toggleArchive = async () => {
    setSaving(true)
    setErr(null)
    try {
      const nextArchived = !bot.agent?.archived
      const updated = await api.patch<User>(`/agents/${bot.id}`, { archived: nextArchived })
      applyEvent({ t: 'USER_UPDATE', d: updated })
      pushToast(nextArchived ? t('Bot archived') : t('Bot restored'))
      onClose()
    } catch (ex) {
      setErr((ex as Error).message)
    } finally {
      setSaving(false)
    }
  }

  const removeBot = async () => {
    setSaving(true)
    setErr(null)
    try {
      await api.delete(`/agents/${bot.id}`)
      applyEvent({ t: 'USER_DELETE', d: { id: bot.id } })
      pushToast(t('Bot deleted'))
      onClose()
      onDeleted?.()
    } catch (ex) {
      setErr((ex as Error).message)
    } finally {
      setSaving(false)
    }
  }

  return (
    <Modal title={t('Bot Settings & Personality')} onClose={onClose} width="max-w-2xl">
      <form onSubmit={(e) => void save(e)} className="space-y-4 max-h-[75vh] overflow-y-auto pr-1">
        {err && <div className="rounded border border-danger/40 bg-danger/10 px-3 py-2 text-xs text-danger">{err}</div>}

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label className="block text-xs font-medium text-text-1 mb-1">{t('Bot Name')}</label>
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              maxLength={40}
              className="w-full rounded-md border border-line bg-bg-0 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-accent"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-text-1 mb-1">{t('Role / Title')}</label>
            <input
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              maxLength={60}
              className="w-full rounded-md border border-line bg-bg-0 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-accent"
            />
          </div>
        </div>

        <div className="rounded-lg border border-line bg-bg-0/60 p-3 space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-text-1">{t('Profile Picture')}</span>
            <BotAvatarBadge icon={avatarIcon} color={avatarColor} size={30} />
          </div>
          <div className="flex flex-wrap gap-1.5">
            {AVATAR_ICONS.map(({ id, label, Icon }) => (
              <button
                key={id}
                type="button"
                onClick={() => setAvatarIcon(id)}
                title={label}
                className={`rounded-md border px-2 py-1.5 text-xs flex items-center gap-1 transition-colors ${avatarIcon === id ? 'border-text-0 bg-bg-3 text-text-0' : 'border-line bg-bg-1 text-text-2 hover:text-text-0'}`}
              >
                <Icon size={14} />
              </button>
            ))}
          </div>
          <div className="flex flex-wrap gap-2 pt-1">
            {AVATAR_COLORS.map((c) => (
              <button
                key={c}
                type="button"
                onClick={() => setAvatarColor(c)}
                aria-label={c}
                className={`h-6 w-6 rounded-full border-2 transition-transform ${avatarColor === c ? 'border-text-0 scale-110' : 'border-transparent'}`}
                style={{ background: c }}
              />
            ))}
          </div>
        </div>

        <div>
          <label className="block text-xs font-medium text-text-1 mb-1">{t('Directives / System Prompt')}</label>
          <textarea
            value={directives}
            onChange={(e) => setDirectives(e.target.value)}
            rows={3}
            placeholder={t("e.g. Keep answers short and practical. Always check my swarm status before starting heavy work.")}
            className="w-full rounded-md border border-line bg-bg-0 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-accent"
          />
        </div>

        <div>
          <label className="block text-xs font-medium text-text-1 mb-1">{t('Personality & Soul File')}</label><p className="text-[11px] text-text-2 mb-1">{t('The Soul File is this bot\'s written character and instructions.')}</p>
          <textarea
            value={soulFile}
            onChange={(e) => setSoulFile(e.target.value)}
            rows={4}
            placeholder={t("Describe this bot's personality, tone, habits, and guiding principles...")}
            className="w-full rounded-md border border-line bg-bg-0 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-accent"
          />
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label className="block text-xs font-medium text-text-1 mb-1">{t('Voice Preference')}</label>
            <VoicePreferenceSelect
              value={voice}
              onChange={setVoice}
              className="w-full rounded-md border border-line bg-bg-0 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-accent"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-text-1 mb-1">{t("This bot's permissions & approvals")}</label>
            <select
              value={approvalLevel}
              onChange={(e) => setApprovalLevel(e.target.value as 'ask' | 'auto-safe' | 'strict')}
              className="w-full rounded-md border border-line bg-bg-0 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-accent"
            >
              <option value="ask">{t('Ask before actions')}</option>
              <option value="auto-safe">{t('Auto-approve safe reads')}</option>
              <option value="strict">{t('Strict (approve everything)')}</option>
            </select>
          </div>
        </div>

        <div className="rounded-lg border border-line bg-bg-0/60 p-3 space-y-2">
          <div className="text-xs font-medium text-text-1">{t('Model Routing')}</div>
          <div className="grid grid-cols-2 gap-2">
            <button
              type="button"
              onClick={() => setRoutingMode('auto')}
              className={`rounded-md border p-2 text-left text-xs flex items-center gap-2 ${routingMode === 'auto' ? 'border-text-0 bg-bg-3 text-text-0' : 'border-line bg-bg-1 text-text-2'}`}
            >
              <Radio size={14} /> {t('Dynamic Swarm (Party Line)')}
            </button>
            <button
              type="button"
              onClick={() => setRoutingMode('pinned')}
              className={`rounded-md border p-2 text-left text-xs flex items-center gap-2 ${routingMode === 'pinned' ? 'border-text-0 bg-bg-3 text-text-0' : 'border-line bg-bg-1 text-text-2'}`}
            >
              <Cpu size={14} /> {t('Pinned Model')}
            </button>
          </div>
          {routingMode === 'pinned' && (
            <div className="space-y-1.5 pt-1">
              <input
                type="text"
                value={pinnedModel}
                onChange={(e) => setPinnedModel(e.target.value)}
                list="swarm-model-options"
                placeholder="e.g. qwen4"
                className="w-full rounded-md border border-line bg-bg-0 px-3 py-1.5 text-sm text-text-0"
              />
              <datalist id="swarm-model-options">
                {swarmModels.map((m) => <option key={m} value={m} />)}
              </datalist>
            </div>
          )}
        </div>

        <div className="rounded-lg border border-line bg-bg-0/60 p-3 space-y-2.5" data-bot-tools-section>
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0 flex-1 space-y-0.5">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-text-0">
                <Wrench size={14} className="text-text-2 shrink-0" aria-hidden="true" />
                <span>{t('Tools')}</span>
              </div>
              <p className="text-[11px] text-text-2">
                {toolCaps?.commands_available ? t('Can read and search its own private folder without asking. Saving a file or running a command asks for your approval first. No internet access.') : t('Can read and search its own private folder without asking. Saving a file asks for your approval first. No internet access.')}
              </p>
            </div>
            <Toggle
              checked={toolsEnabled}
              disabled={!allowToolsEdit || saving}
              onChange={setToolsEnabled}
              label={t('Allow workspace tools')}
              data-bot-tools-toggle=""
              className="focus:outline-none focus:ring-2 focus:ring-accent/60"
            />
          </div>
          {!allowToolsEdit && (
            <p className="text-[11px] text-text-2" data-bot-tools-readonly>
              {t('Only an adult administrator or the bot owner can change this setting.')}
            </p>
          )}
          <div
            className="rounded-md border border-line bg-bg-1 px-2.5 py-2 text-[11px] text-text-1 space-y-1"
            data-bot-tools-capabilities
          >
            {toolCaps === null ? (
              <span className="text-text-2">{t('Checking what this computer supports…')}</span>
            ) : toolCaps.commands_available ? (
              <span className="text-success font-medium">
                {t("Commands can run on this computer, kept inside this bot's own folder with no internet access.")}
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

        <AgentChoiceFields botId={bot.id} onNavigate={onClose} agent={agentSoftware} ownLine={ownLine} onAgent={setAgentSoftware} onOwnLine={setOwnLine} answers={answers} />

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line pt-3">
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={saving}
              onClick={() => void toggleArchive()}
              className="rounded-md border border-line bg-bg-1 px-3 py-1.5 text-xs font-medium text-text-1 hover:bg-bg-3 flex items-center gap-1.5"
            >
              {bot.agent?.archived ? <ArchiveRestore size={14} /> : <Archive size={14} />}
              {bot.agent?.archived ? t('Restore Bot') : t('Archive Bot')}
            </button>
            {!confirmDelete ? (
              <button
                type="button"
                disabled={saving}
                onClick={() => setConfirmDelete(true)}
                className="rounded-md border border-danger/40 bg-danger/10 px-3 py-1.5 text-xs font-medium text-danger hover:bg-danger/20 flex items-center gap-1.5"
              >
                <Trash2 size={14} /> {t('Delete Bot')}
              </button>
            ) : (
              <div className="flex items-center gap-1.5 rounded-md border border-danger bg-danger/10 px-2.5 py-1 text-xs">
                <span className="text-danger font-medium">{t('Delete {name}?', { name: bot.display_name })}</span>
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => void removeBot()}
                  className="rounded bg-danger px-2 py-0.5 text-white font-semibold"
                >
                  {t('Delete')}
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmDelete(false)}
                  className="rounded border border-line bg-bg-1 px-2 py-0.5 text-text-1"
                >
                  {t('Cancel')}
                </button>
              </div>
            )}
          </div>
          <div className="flex items-center gap-2">
            <button type="button" onClick={onClose} className="rounded-md border border-line bg-bg-1 px-3 py-1.5 text-xs font-medium text-text-1 hover:bg-bg-3">
              {t('Cancel')}
            </button>
            <button type="submit" disabled={saving} className="rounded-md bg-accent px-4 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50">
              {t('Save')}
            </button>
          </div>
        </div>
      </form>
    </Modal>
  )
}
