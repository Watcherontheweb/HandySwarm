import { useState } from 'react'
import { useNavigate } from '../lib/router'
import { Plus, Radio, Cpu } from '../lib/icons'
import { useStore } from '../store'
import { api } from '../lib/api'
import type { Channel, User } from '../lib/types'
import Modal from './Modal'
import Avatar, { AgentBadge } from './Avatar'
import { useT } from '../lib/i18n'
import { useBotRuntime } from '../lib/botRuntime'
import AgentChoiceFields from './AgentChoiceFields'
import { useBotAnswers } from '../lib/botAnswers'
import type { AgentChoiceId } from '../lib/agentLinksApi'

/**
 * Starts a 1-on-1 chat with an existing Bot, or walks the user through creating and naming their first Bot.
 * Distinguishes clearly between a Bot (who you chat with) and an Agent (bolt-on software like Hermes/OpenClaw).
 */
function BotNoModel({ user }: { user: User }) {
  const t = useT()
  const runtime = useBotRuntime(user)
  return runtime?.badgeKey === 'no_model' ? <span data-bot-no-model>{' · ' + t('No model loaded')}</span> : null
}

export default function NewAgentChat({ onClose, initialCreating = false, workspaceId = null }: { onClose: () => void; initialCreating?: boolean; workspaceId?: string | null }) {
  const t = useT()
  const users = useStore((s) => s.users)
  const navigate = useNavigate()
  const bots = Object.values(users).filter((u) => u.account_type === 'agent')
  const [creating, setCreating] = useState(initialCreating || bots.length === 0)
  const [name, setName] = useState('')
  const [title, setTitle] = useState('')
  const [routingMode, setRoutingMode] = useState<'auto' | 'pinned'>('auto')
  const [pinnedModel, setPinnedModel] = useState('')
  const [agentSoftware, setAgentSoftware] = useState<AgentChoiceId>('direct')
  const [ownLine, setOwnLine] = useState(false)
  const answers = useBotAnswers()
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)

  const open = async (botId: string) => {
    const ch = await api.post<Channel>('/users/@me/channels', { recipient_id: botId })
    onClose()
    navigate(`/channels/@me/${ch.id}`)
  }

  const createAndOpen = async (e: React.FormEvent) => {
    e.preventDefault()
    const trimmed = name.trim()
    if (!trimmed) {
      setErr(t('Please give your bot a name.'))
      return
    }
    if (routingMode === 'pinned' && !pinnedModel.trim()) {
      setErr(t('Enter a model ID to pin, or choose Dynamic Swarm Routing.'))
      return
    }
    setBusy(true)
    setErr(null)
    try {
      const created = await api.post<User>('/agents', {
        display_name: trimmed,
        title: title.trim() || 'Personal Assistant (Lead model)',
        model: routingMode === 'pinned' ? pinnedModel.trim() : 'auto',
        agent_software: agentSoftware,
        own_line: ownLine,
      })
      useStore.setState((s) => ({ users: { ...s.users, [created.id]: created } }))
      const answerPatch = answers.payload(agentSoftware)
      if (answerPatch.answers) await api.patch<User>('/agents/' + created.id, answerPatch)
      if (workspaceId) {
        try { await api.post('/guilds/' + workspaceId + '/agents', { agent_id: created.id }) } catch { /* ignore if already added */ }
      }
      const ch = await api.post<Channel>('/users/@me/channels', { recipient_id: created.id })
      onClose()
      navigate(`/channels/@me/${ch.id}`)
    } catch (e2) {
      setErr((e2 as Error).message || t('Could not create bot'))
    } finally {
      setBusy(false)
    }
  }

  const modelBadge = (m?: string) => {
    const v = (m ?? '').trim()
    if (!v || v === 'auto' || v === 'local-default' || v === 'party-line') return t('Party line (auto)')
    return v
  }

  return (
    <Modal
      title={t('New bot chat')}
      onClose={onClose}
      width="max-w-3xl"
      footer={(creating || bots.length === 0) ? (
        <div className="flex justify-end gap-2" data-create-agent-actions>
              {bots.length > 0 && (
                <button type="button" onClick={() => setCreating(false)} className="btn-ghost">
                  {t('Cancel')}
                </button>
              )}
              <button type="submit" form="create-agent-form" disabled={busy} className="btn-primary" data-create-agent-submit>
                <Plus size={15} />
                {busy ? t('Creating…') : t('Create & start chat')}
              </button>
            </div>
      ) : undefined}
    >
      <div className="space-y-3">
        {bots.length > 0 && !creating && (
          <>
            <p className="text-sm text-text-2">{t('Pick a bot to chat with, or create a new one with its own name, persona, and model routing.')}</p>
            <div className="space-y-1.5 rounded-xl border border-line bg-bg-0 p-2">
              {bots.map((b) => (
                <button
                  key={b.id}
                  type="button"
                  onClick={() => void open(b.id)}
                  className="w-full flex items-center gap-3 rounded-lg bg-bg-3 border border-line/60 px-3 py-2.5 hover:bg-bg-4 text-left transition"
                  data-pick-agent={b.id}
                >
                  <Avatar user={b} size={36} presence />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5 font-semibold text-text-0">
                      <span className="truncate">{b.display_name}</span>
                      <AgentBadge small />
                    </div>
                    <div className="truncate text-xs text-text-2">
                      {b.agent?.title} · {modelBadge(b.agent?.model)}
                      <BotNoModel user={b} />
                      {b.agent?.agent_software ? ' · ' + b.agent.agent_software : ''}
                      {b.agent?.own_line ? ' · ' + t('own line') : ''}
                    </div>
                  </div>
                </button>
              ))}
            </div>
          </>
        )}

        {creating ? (
          <form id="create-agent-form" onSubmit={(e) => void createAndOpen(e)} className="grid gap-2 md:grid-cols-2" data-compact-create data-create-agent-form>
            {bots.length === 0 && (
              <div className="rounded-xl border border-line bg-bg-3 p-3 text-sm text-text-1 md:col-span-2" data-no-bots-notice>
                <div className="font-semibold text-text-0">{t("You don't have any bots set up yet.")}</div>
                <p className="mt-1 text-xs text-text-2">
                  {t('A Bot is the named teammate you chat with directly. Give your first bot a name and choose how it picks models.')}
                </p>
              </div>
            )}
            {err && <div className="rounded-lg border border-danger/40 bg-danger/10 px-3 py-2 text-xs text-danger md:col-span-2">{err}</div>}
            <div className="rounded-xl border border-line bg-bg-0 p-2 space-y-2">
              <label className="block">
                <span className="label">{t('Bot name')}</span>
                <input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  required
                  maxLength={40}
                  placeholder={t('e.g. Atlas, Nova, Sage')}
                  className="input"
                  data-new-agent-name
                />
              </label>
              <label className="block">
                <span className="label">{t('Role / persona')}</span>
                <input
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  maxLength={60}
                  placeholder={t('Personal Assistant (Lead model)')}
                  className="input"
                  data-new-agent-title
                />
              </label>
            </div>

            <div className="rounded-xl border border-line bg-bg-3 p-3 space-y-2">
              <div className="text-[11px] font-bold uppercase tracking-wider text-text-2">{t('Model routing')}</div>
              <button
                type="button"
                onClick={() => setRoutingMode('auto')}
                className={`w-full flex items-start gap-2 rounded-lg border p-1.5 text-left transition ${routingMode === 'auto' ? 'border-text-0 bg-bg-4' : 'border-line bg-bg-1 hover:bg-bg-2'}`}
                data-routing-auto
              >
                <Radio size={16} className="mt-0.5 shrink-0 text-agent" />
                <div>
                  <div className="text-xs font-semibold text-text-0">{t('Dynamic Swarm Routing (Party line)')}</div>
                  <div className="text-[11px] text-text-2">{t('Recommended: whoever is free answers fast, and heavier jobs escalate automatically.')}</div>
                </div>
              </button>
              <button
                type="button"
                onClick={() => setRoutingMode('pinned')}
                className={`w-full flex items-start gap-2 rounded-lg border p-1.5 text-left transition ${routingMode === 'pinned' ? 'border-text-0 bg-bg-4' : 'border-line bg-bg-1 hover:bg-bg-2'}`}
                data-routing-pinned
              >
                <Cpu size={16} className="mt-0.5 shrink-0 text-text-1" />
                <div>
                  <div className="text-xs font-semibold text-text-0">{t('Pinned Model')}</div>
                  <div className="text-[11px] text-text-2">{t('Always send this bot to one specific local model.')}</div>
                </div>
              </button>
              {routingMode === 'pinned' && (
                <input
                  value={pinnedModel}
                  onChange={(e) => setPinnedModel(e.target.value)}
                  placeholder={t('e.g. qwen4')}
                  className="input mt-1"
                  data-pinned-model-input
                />
              )}
            </div>

            <AgentChoiceFields agent={agentSoftware} ownLine={ownLine} onAgent={setAgentSoftware} onOwnLine={setOwnLine} answers={answers} />

          </form>
        ) : (
          <div className="border-t border-line pt-2">
            <button
              type="button"
              onClick={() => setCreating(true)}
              className="w-full flex items-center justify-center gap-1.5 rounded-lg border border-line bg-bg-3 px-3 py-2 text-xs font-medium text-text-0 hover:bg-bg-4 transition"
              data-open-create-agent
            >
              <Plus size={14} />
              {t('Create a new bot')}
            </button>
          </div>
        )}
      </div>
    </Modal>
  )
}
