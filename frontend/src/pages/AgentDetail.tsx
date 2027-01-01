import { friendlyName, readableValue } from '../lib/displayLabels'
import { AgentSandboxBadge } from '../components/SandboxBadge'
import { Cpu, Gauge, Link2, MessageSquare, Play, Server, Wrench } from '../lib/icons'
import { useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useParams } from '../lib/router'
import { useStore } from '../store'
import type { ToolCall, User } from '../lib/types'
import { effectivePerms, type World } from '../lib/guardrails'
import { permNames } from '../lib/perms'
import { kTokens } from '../lib/format'
import { renderMarkdown } from '../lib/markdown'
import { api } from '../lib/api'
import Avatar, { AgentBadge } from '../components/Avatar'
import ToolCallCard from '../components/ToolCallCard'
import { useT } from '../lib/i18n'
import { resolveAgentRuntimeState, useBotMachines } from '../lib/botRuntime'

export { resolveAgentRuntimeState, type AgentRuntimeState } from '../lib/botRuntime'

const DEMO_TEXT = 'Picked up **SW-214**. Plan:\n\n1. Read the failing test output\n2. Patch `ws.ts` reconnect backoff\n3. Re-run the suite and hand off to Checker for review\n\nThe flaky case was a missing jitter cap; fixed and green.'
const DEMO_TOOLS: Omit<ToolCall, 'id' | 'status'>[] = [
  { name: 'read_file', args: 'frontend/src/lib/ws.ts', result: '212 lines', duration_ms: 38 },
  { name: 'run_tests', args: 'vitest run ws', result: '14 passed, 0 failed', duration_ms: 2140 },
]

/** One agent: model, host, context window, owner ceiling, current work, tools, and a streaming / tool-call preview. */
export default function AgentDetail() {
  const t = useT()
  const { agentId = '' } = useParams()
  const navigate = useNavigate()
  const s = useStore()
  const u = s.users[agentId]
  const [text, setText] = useState('')
  const [tools, setTools] = useState<ToolCall[]>([])
  const [running, setRunning] = useState(false)
  const [editing, setEditing] = useState(false)
  const [editName, setEditName] = useState(u?.display_name ?? '')
  const [editTitle, setEditTitle] = useState(u?.agent?.title ?? '')
  const [editMode, setEditMode] = useState<'auto' | 'pinned'>((!u?.agent?.model || u.agent.model === 'auto' || u.agent.model === 'local-default' || u.agent.model === 'party-line') ? 'auto' : 'pinned')
  const [editModel, setEditModel] = useState((!u?.agent?.model || u.agent.model === 'auto' || u.agent.model === 'local-default' || u.agent.model === 'party-line') ? '' : u.agent.model)
  const [saving, setSaving] = useState(false)
  const machines = useBotMachines()
  const timers = useRef<number[]>([])
  useEffect(() => () => timers.current.forEach(clearTimeout), [])
  if (!u || u.account_type !== 'agent' || !u.agent) return <div className="flex-1 flex items-center justify-center text-text-2">{t('Agent not found')}</div>
  const a = u.agent
  const owner = u.owner_id ? s.users[u.owner_id] : undefined
  const job = a.current_job_id ? s.jobs[a.current_job_id] : undefined
  const guilds = Object.values(s.guilds).filter((g) => s.members[g.id]?.[u.id])
  const rooms = Object.values(s.channels).filter((c) => c.agent_ids?.includes(u.id))
  const pct = (n: number) => `${Math.min(100, (n / a.context_window) * 100)}%`
  const overflow = a.context_used + a.output_reservation > a.context_window

  const saveBot = async (e: React.FormEvent) => {
    e.preventDefault()
    setSaving(true)
    try {
      const updated = await api.patch<User>(`/agents/${u.id}`, {
        display_name: editName.trim() || u.display_name,
        title: editTitle.trim() || a.title,
        model: editMode === 'pinned' ? (editModel.trim() || 'auto') : 'auto',
      })
      useStore.setState((st) => ({ users: { ...st.users, [updated.id]: updated } }))
      setEditing(false)
    } finally { setSaving(false) }
  }

  const replay = () => {
    timers.current.forEach(clearTimeout); timers.current = []
    setText(''); setTools([]); setRunning(true)
    const at = (ms: number, f: () => void) => { timers.current.push(window.setTimeout(f, ms)) }
    DEMO_TOOLS.forEach((tc, i) => {
      at(300 + i * 900, () => setTools((xs) => [...xs, { ...tc, id: `d${i}`, status: 'running', result: undefined }]))
      at(300 + i * 900 + 700, () => setTools((xs) => xs.map((x) => (x.id === `d${i}` ? { ...tc, id: x.id, status: 'ok' } : x))))
    })
    const words = DEMO_TEXT.split(/(\s+)/)
    words.forEach((_, i) => at(2200 + i * 35, () => setText(words.slice(0, i + 1).join(''))))
    at(2200 + words.length * 35 + 50, () => setRunning(false))
  }
  const runtimeState = resolveAgentRuntimeState(u.status, machines, a.host)
  const statusLabel = runtimeState.badgeKey === 'no_model' ? t('No model loaded') : runtimeState.badgeKey === 'unknown' ? t('Unknown') : t(readableValue(u.status))
  const statusTone = runtimeState.badgeKey === 'online'
    ? 'bg-success/15 text-success'
    : runtimeState.badgeKey === 'idle'
      ? 'bg-warn/15 text-warn'
      : 'bg-bg-4 text-text-2'
  const openChat = async () => { const c = await api.post<{ id: string }>('/users/@me/channels', { recipient_id: u.id }); navigate(`/channels/@me/${c.id}`) }

  return (
    <div className="flex-1 min-w-0 overflow-y-auto bg-bg-2 px-8 py-6" data-agent-detail={u.id}>
      <div className="flex items-start gap-4">
        <Avatar user={u} size={72} presence />
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2"><h1 className="text-2xl font-bold">{u.display_name}</h1><AgentBadge /><AgentSandboxBadge agentId={u.id} name={u.display_name} /><span data-agent-runtime-status={runtimeState.badgeKey} className={`rounded-full px-2 py-0.5 text-xs font-semibold ${statusTone}`}>{statusLabel}</span></div>
          <div className="text-text-1">{a.title}</div>
          {u.activity && <div className="text-sm text-text-2">{u.activity}</div>}
        </div>
        <button className="btn-primary" onClick={() => void openChat()}><MessageSquare size={16} />{t('Open agent chat')}</button>
      </div>

      <div className="mt-4 rounded-xl border border-line bg-bg-3 p-4" data-bot-settings-card>
        <div className="flex items-center justify-between gap-2">
          <div>
            <div className="text-xs font-bold uppercase tracking-wider text-text-2">{t('Bot identity & model routing')}</div>
            <div className="text-sm text-text-0 mt-0.5">{u.display_name} · {a.title} · {(!a.model || a.model === 'auto' || a.model === 'local-default') ? t('Dynamic Swarm Routing (Party line)') : `${t('Pinned')}: ${a.model}`}</div>
          </div>
          <button type="button" onClick={() => setEditing((v) => !v)} className="rounded-lg border border-line bg-bg-1 px-3 py-1.5 text-xs font-medium text-text-0 hover:bg-bg-4" data-edit-bot-btn>{editing ? t('Cancel') : t('Rename / Routing')}</button>
        </div>
        {editing && (
          <form onSubmit={(e) => void saveBot(e)} className="mt-3 grid grid-cols-1 sm:grid-cols-3 gap-3 border-t border-line pt-3">
            <label className="block"><span className="label">{t('Bot name')}</span><input value={editName} onChange={(e) => setEditName(e.target.value)} maxLength={40} className="input" data-edit-bot-name /></label>
            <label className="block"><span className="label">{t('Role / persona')}</span><input value={editTitle} onChange={(e) => setEditTitle(e.target.value)} maxLength={60} className="input" /></label>
            <div className="space-y-1.5">
              <span className="label">{t('Model routing')}</span>
              <select value={editMode} onChange={(e) => setEditMode(e.target.value as 'auto' | 'pinned')} className="input">
                <option value="auto">{t('Party line (Dynamic auto)')}</option>
                <option value="pinned">{t('Pinned model')}</option>
              </select>
              {editMode === 'pinned' && <input value={editModel} onChange={(e) => setEditModel(e.target.value)} placeholder="e.g. qwen4" className="input" />}
            </div>
            <div className="sm:col-span-3 flex justify-end">
              <button type="submit" disabled={saving} className="btn-primary">{saving ? t('Saving…') : t('Save bot settings')}</button>
            </div>
          </form>
        )}
      </div>
      <div className="mt-6 grid grid-cols-3 gap-4">
        <div className="rounded-xl border border-line bg-bg-1 p-4">
          <div className="label flex items-center gap-1.5"><Cpu size={13} />{t('Model')}</div>
          <div className="font-mono text-sm">{friendlyName(a.model)}</div>
          <div className="label mt-3 flex items-center gap-1.5"><Server size={13} />{t('Runs on')}</div>
          <div className="text-sm">{a.host}</div>
        </div>
        <div className="rounded-xl border border-line bg-bg-1 p-4" data-context-window>
          <div className="label flex items-center gap-1.5"><Gauge size={13} />{t('Context window')}</div>
          <div className="text-sm"><b>{kTokens(a.context_used)}</b> {t('used')} + <b>{kTokens(a.output_reservation)}</b> {t('reserved for output')} / <b>{kTokens(a.context_window)}</b></div>
          <div className="mt-2 h-3 rounded-full bg-bg-4 overflow-hidden flex">
            <div className="h-full bg-accent" style={{ width: pct(a.context_used) }} />
            <div className="h-full bg-warn/70" style={{ width: pct(a.output_reservation) }} />
          </div>
          <div className={`mt-1.5 text-xs ${overflow ? 'text-danger' : 'text-text-2'}`}>{overflow ? t('Prompt + reservation exceeds the window — the dispatcher will refuse this job.') : t('Prompt + reservation fits the window (checked per model before dispatch).')}</div>
        </div>
        <div className="rounded-xl border border-line bg-bg-1 p-4">
          <div className="label flex items-center gap-1.5"><Link2 size={13} />{t('Acts for')}</div>
          {owner ? <div className="flex items-center gap-2 text-sm"><Avatar user={owner} size={22} />{owner.display_name}</div> : '—'}
          <div className="label mt-3">{t('Current job')}</div>
          {job ? <Link to="/jobs" className="text-sm hover:underline">{job.title}</Link> : <div className="text-sm text-text-2">{t('Idle')}</div>}
        </div>
      </div>

      <div className="mt-4 grid grid-cols-3 gap-4">
        <div className="rounded-xl border border-line bg-bg-1 p-4">
          <div className="label flex items-center gap-1.5"><Wrench size={13} />{t('Tools')}</div>
          <div className="flex flex-wrap gap-1.5">{a.tools.map((x) => <span key={x} className="rounded bg-bg-3 px-1.5 py-0.5 font-mono text-xs">{x}</span>)}</div>
          <div className="label mt-3">{t('Rooms')}</div>
          <div className="text-sm space-y-0.5">{rooms.map((c) => <Link key={c.id} to={c.guild_id ? `/channels/${c.guild_id}/${c.id}` : `/channels/@me/${c.id}`} className="block hover:underline">{c.kind === 'dm' ? t('agent chat') : `#${c.name}`} <span className="text-text-2 text-xs">{c.guild_id ? s.guilds[c.guild_id]?.name : ''}</span></Link>)}</div>
        </div>
        <div className="col-span-2 rounded-xl border border-line bg-bg-1 p-4">
          <div className="label">{t('Effective permissions per workspace (capped at {name})', { name: owner?.display_name ?? '—' })}</div>
          {guilds.map((g) => {
            const w: World = { guild: g, users: s.users, roles: s.roles[g.id] ?? {}, members: s.members[g.id] ?? {} }
            const e = effectivePerms(w, u.id)
            return (
              <div key={g.id} className="py-1.5 text-sm border-b border-line last:border-0">
                <b>{g.name}</b>: <span className="text-success">{permNames(e.effective).join(', ') || t('none')}</span>
                {e.clipped ? <div className="text-xs text-warn">{t('Inactive (owner lacks them): {list}', { list: permNames(e.clipped).join(', ') })}</div> : null}
              </div>
            )
          })}
        </div>
      </div>

      <div className="mt-4 rounded-xl border border-line bg-bg-1 p-4" data-stream-preview>
        <div className="flex items-center"><div className="label mb-0">{t('Streaming & tool-call preview')}</div><button className="btn-ghost ml-auto" onClick={replay} disabled={running} data-replay><Play size={14} />{t('Replay stream')}</button></div>
        <div className="mt-3 flex gap-3">
          <Avatar user={u} size={36} />
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-1.5"><b>{u.display_name}</b><AgentBadge small /><span className="text-xs text-text-2">{friendlyName(a.model)}</span></div>
            <div className="mt-1 space-y-1.5">{tools.map((tc) => <ToolCallCard key={tc.id} call={tc} />)}</div>
            <div className="msg-content mt-1">{text ? renderMarkdown(text) : !running && <span className="text-sm text-text-2">{t('Press Replay to watch a streamed reply with live tool calls.')}</span>}{running && <span className="stream-caret" />}</div>
          </div>
        </div>
      </div>
    </div>
  )
}
