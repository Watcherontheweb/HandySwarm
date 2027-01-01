import { useEffect, useState } from 'react'
import { useSearchParams } from '../lib/router'
import { STORAGE_PREFIX } from '../lib/brand'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { useStore } from '../store'
import { ANSWER_GROUPS, type AnswerOption, type BotAnswers } from '../lib/botAnswers'
import { loadAnswerOptions } from './AnswerDropdown'
import { AGENT_CHOICES } from './AgentChoiceFields'

type RoutingMode = 'auto' | 'fast' | 'quality' | 'quiet'
interface RoutingPrefs {
  mode: RoutingMode
  default: string
  tasks: Record<string, string>
  saved: boolean
  quickChatModel?: string
  codingModel?: string
  writingModel?: string
  version?: number
}

const PREFS_KEY = STORAGE_PREFIX + 'routingPrefs'
const MODES: { id: string; label: string; detail: string }[] = [
  { id: 'mode:auto', label: 'Auto (Smartest)', detail: 'Automatically picks the best computer and model for every request.' },
  { id: 'mode:fast', label: 'Fastest Response', detail: 'Prefers quick, lightweight models for instant answers.' },
  { id: 'mode:quality', label: 'Best Quality', detail: 'Routes work to your strongest model for thorough, detailed replies.' },
  { id: 'mode:quiet', label: 'Quiet & Power-Saver', detail: 'Keeps fans quiet and favors low-power computers.' },
]
const PRIMARY: { id: string; label: string }[] = [
  { id: 'chat', label: 'Quick chat' },
  { id: 'code', label: 'Coding' },
  { id: 'research', label: 'Research' },
  { id: 'reasoning', label: 'Deep reasoning' },
  { id: 'image', label: 'Image requests' },
  { id: 'writing', label: 'Writing' },
]
const MORE: { id: string; label: string }[] = [
  { id: 'analysis', label: 'Analysis' },
  { id: 'audio', label: 'Audio requests' },
  { id: 'planning', label: 'Planning' },
  { id: 'summarization', label: 'Summaries' },
  { id: 'translation', label: 'Translation' },
  { id: 'other', label: 'Other questions' },
]

function legacyLocal(): RoutingPrefs | null {
  try {
    const raw = localStorage.getItem(PREFS_KEY)
    if (!raw) return null
    const p = JSON.parse(raw) as Partial<RoutingPrefs>
    if (p.version === 2) return null
    const mode: RoutingMode = p.mode === 'fast' || p.mode === 'quality' || p.mode === 'quiet' ? p.mode : 'auto'
    const tasks: Record<string, string> = {}
    if (p.quickChatModel) tasks.chat = 'model:' + p.quickChatModel
    if (p.codingModel) tasks.code = 'model:' + p.codingModel
    if (p.writingModel) tasks.writing = 'model:' + p.writingModel
    if (mode === 'auto' && Object.keys(tasks).length === 0) return null
    return { mode, default: 'mode:' + mode, tasks, saved: true }
  } catch { return null }
}

function normalize(p: RoutingPrefs): RoutingPrefs {
  return {
    ...p,
    default: p.default || 'mode:' + (p.mode || 'auto'),
    tasks: p.tasks ?? {},
  }
}

export default function TaskRoutingList({ refreshKey = 0 }: { refreshKey?: number }) {
  const t = useT()
  const users = useStore((s) => s.users)
  const pushToast = useStore((s) => s.pushToast)
  const [params] = useSearchParams()
  const queryBot = params.get('bot') ?? ''
  const [bot, setBot] = useState(queryBot)
  const [prefs, setPrefs] = useState<RoutingPrefs | null>(null)
  const [options, setOptions] = useState<AnswerOption[]>([])
  const [botData, setBotData] = useState<{ id: string; value: BotAnswers } | null>(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => { setBot(queryBot) }, [queryBot])

  useEffect(() => {
    let alive = true
    const payload = (p: RoutingPrefs) => ({ mode: p.mode, default: p.default, tasks: p.tasks })
    void api.get<RoutingPrefs>('/routing/prefs').then(async (saved) => {
      let next = normalize(saved)
      const old = legacyLocal()
      if (old && (!saved.saved || (next.default === 'mode:auto' && Object.keys(next.tasks).length === 0))) {
        next = normalize(await api.put<RoutingPrefs>('/routing/prefs', payload(old)))
      }
      try { localStorage.setItem(PREFS_KEY, JSON.stringify({ version: 2 })) } catch { /* ignore */ }
      if (alive) setPrefs(next)
    }).catch(() => { if (alive) setError(t('Could not load Task Routing.')) })
    return () => { alive = false }
  }, [])

  useEffect(() => {
    let alive = true
    void loadAnswerOptions().then((list) => {
      if (alive) setOptions(list)
    }).catch(() => undefined)
    return () => { alive = false }
  }, [refreshKey])

  useEffect(() => {
    let alive = true
    setBotData(null)
    if (bot) {
      void api.get<BotAnswers>('/agents/' + encodeURIComponent(bot) + '/answers').then((a) => {
        if (alive) setBotData({ id: bot, value: { main: a?.main ?? '', tasks: a?.tasks ?? {} } })
      }).catch(() => { if (alive) setError(t('Could not load Task Routing.')) })
    }
    return () => { alive = false }
  }, [bot])

  const allOptions: AnswerOption[] = [
    ...options,
    ...AGENT_CHOICES.map((c) => ({ id: 'agent:' + c.id, group: (c.id === 'direct' ? 'local' : 'api') as AnswerOption['group'], label: t(c.label) })),
  ]
  const bots = Object.values(users).filter((u) => u.account_type === 'agent' && !u.agent?.archived)
  const activeBot = bot && botData?.id === bot ? botData.value : null
  const disabled = saving || !prefs || (!!bot && !activeBot)

  async function change(cls: string, value: string) {
    if (!prefs || disabled) return
    setSaving(true)
    setError('')
    try {
      if (bot && activeBot) {
        const tasks = { ...activeBot.tasks }
        let main = activeBot.main
        if (cls === '') main = value
        else if (value) tasks[cls] = value
        else delete tasks[cls]
        await api.patch('/agents/' + encodeURIComponent(bot), { answers: { main, tasks } })
        const latest = await api.get<BotAnswers>('/agents/' + encodeURIComponent(bot) + '/answers')
        setBotData({ id: bot, value: { main: latest?.main ?? '', tasks: latest?.tasks ?? {} } })
      } else if (!bot) {
        const tasks = { ...prefs.tasks }
        let def = prefs.default
        if (cls === '') def = value || 'mode:auto'
        else if (value) tasks[cls] = value
        else delete tasks[cls]
        const mode = (MODES.some((m) => m.id === def) ? def.slice(5) : 'auto') as RoutingMode
        const saved = await api.put<RoutingPrefs>('/routing/prefs', { mode, default: def, tasks })
        setPrefs(normalize(saved))
      }
      pushToast(t('Routing preferences saved.'))
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setSaving(false)
    }
  }

  const labelOf = (v: string) => {
    const mode = MODES.find((m) => m.id === v)
    if (mode) return t(mode.label)
    if (v.startsWith('model:')) return v.slice(6)
    return allOptions.find((o) => o.id === v)?.label ?? t('Saved choice (currently unavailable)')
  }

  const selectClass = 'w-full rounded-lg border border-line bg-bg-0 px-3 py-2 text-sm text-text-0 disabled:opacity-60'

  const row = (c: { id: string; label: string }) => {
    const value = bot
      ? (c.id === '' ? activeBot?.main ?? '' : activeBot?.tasks[c.id] ?? '')
      : (c.id === '' ? prefs?.default ?? 'mode:auto' : prefs?.tasks[c.id] ?? '')
    const known = MODES.some((m) => m.id === value) || allOptions.some((o) => o.id === value)
    const inherited = prefs ? (!bot && c.id !== '' ? prefs.default : bot ? (prefs.tasks[c.id] || prefs.default) : prefs.default) : 'mode:auto'
    let emptyLabel = c.id === ''
      ? t('Auto (Smartest)')
      : t('Same as Everything else') + ' (' + labelOf(inherited) + ')'
    if (bot) {
      if (c.id === '' || activeBot?.main) {
        emptyLabel = c.id === ''
          ? t('Use household settings')
          : t("Same as this bot's main choice")
      } else {
        emptyLabel = t('Use household settings') + ' (' + labelOf(inherited) + ')'
      }
    }
    return (
      <label key={c.id || 'default'} className="flex items-center gap-3 px-4 py-2" style={{ borderTop: c.id === '' ? '1px solid var(--color-line, rgba(128,128,128,.4))' : '1px solid rgba(128,128,128,.18)' }}>
        <span className={c.id === '' ? 'text-sm font-semibold text-text-0' : 'text-sm text-text-1'} style={{ flex: '1 1 0', minWidth: 0 }}>{t(c.label)}</span>
        <span style={{ flex: '1 1 0', minWidth: 0, maxWidth: '24rem' }}>
          <select
            className={selectClass}
            aria-label={t(c.label)}
            data-routing-task={c.id || 'default'}
            value={value}
            disabled={disabled}
            onChange={(e) => void change(c.id, e.target.value)}
          >
            {(c.id !== '' || bot) && <option value="">{emptyLabel}</option>}
            <optgroup label={t('Task Routing')}>
              {MODES.map((m) => <option key={m.id} value={m.id} title={t(m.detail)}>{t(m.label)}</option>)}
            </optgroup>
            {ANSWER_GROUPS.map((g) => {
              const list = allOptions.filter((o) => o.group === g.id)
              if (list.length === 0) return null
              return (
                <optgroup key={g.id} label={t(g.label)}>
                  {list.map((o) => <option key={o.id} value={o.id} disabled={o.unavailable && o.id !== value}>{o.label}{o.unavailable ? ' (' + t('Unavailable') + ')' : ''}</option>)}
                </optgroup>
              )
            })}
            {value && !known && <option value={value}>{labelOf(value)}</option>}
          </select>
        </span>
      </label>
    )
  }

  const hasMore = MORE.some((c) => !!(bot ? activeBot?.tasks[c.id] : prefs?.tasks[c.id]))
  return (
    <section className="space-y-2" data-routing-list>
      {error && <p role="alert" className="text-xs text-danger">{error}</p>}
      {bots.length > 0 && (
        <label className="flex items-center gap-2 text-xs text-text-2">
          {t('Settings for')}
          <select
            className="rounded-lg border border-line bg-bg-0 px-3 py-2 text-sm text-text-0"
            value={bot}
            disabled={saving}
            data-routing-bot
            onChange={(e) => { setError(''); setBot(e.target.value) }}
          >
            <option value="">{t('All bots')}</option>
            {bots.map((b) => <option key={b.id} value={b.id}>{b.display_name || b.username}</option>)}
          </select>
        </label>
      )}
      {bot && <p className="text-xs text-text-2">{t("This bot's choices override the household settings on the Task Routing page.")}</p>}
      {activeBot?.main && <p className="text-xs text-text-2">{t("This bot's main choice overrides household settings. Clear it on Everything else to use household settings.")}</p>}
      <div className="rounded-xl border border-line bg-bg-1 overflow-hidden">
        {PRIMARY.map(row)}
        <details key={bot + ':' + String(hasMore)} open={hasMore || undefined}>
          <summary className="cursor-pointer px-4 py-2 text-xs text-text-2">{t('More task types')}</summary>
          {MORE.map(row)}
        </details>
        {row({ id: '', label: t('Everything else') })}
      </div>
    </section>
  )
}
