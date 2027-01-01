import { useEffect, useId, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { BYOA, groupedAnswers, type AnswerOption } from '../lib/botAnswers'
import {
  checkByoaAgentHealth, fetchByoaAgents, registerByoaAgent, removeByoaAgent, updateByoaAgent,
  type DockByoaAgent, type DockByoaHealth,
} from '../lib/nodeDockApi'
import BringYourOwnAgentPanel from './BringYourOwnAgentPanel'
import EnginePicker from './EnginePicker'

export default function AnswerDropdown({ value, options, onChange, onBringYourOwn, label, defaultLabel, disabled = false, scope = 'main' }: {
  value: string
  options: AnswerOption[]
  onChange: (value: string) => void
  onBringYourOwn: () => void
  label: string
  defaultLabel?: string
  disabled?: boolean
  scope?: string
}) {
  const t = useT()
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const id = useId()
  const root = useRef<HTMLDivElement>(null)
  const trigger = useRef<HTMLButtonElement>(null)
  const search = useRef<HTMLInputElement>(null)
  const selected = options.find((o) => o.id === value)
  const searchable = options.length > 6

  useEffect(() => {
    if (!open) return
    search.current?.focus()
    const outside = (e: MouseEvent) => {
      if (root.current && !root.current.contains(e.target as Node)) setOpen(false)
    }
    const escape = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault()
        e.stopImmediatePropagation()
        setOpen(false)
        trigger.current?.focus()
      }
    }
    document.addEventListener('mousedown', outside)
    window.addEventListener('keydown', escape, true)
    return () => {
      document.removeEventListener('mousedown', outside)
      window.removeEventListener('keydown', escape, true)
    }
  }, [open])

  const pick = (v: string) => {
    setOpen(false)
    setQuery('')
    if (v === BYOA) onBringYourOwn()
    else onChange(v)
    trigger.current?.focus()
  }

  const statusText = (o: AnswerOption) => o.status || (o.unavailable ? t('Unavailable') : o.busy ? t('Busy') : '')
  const currentText = value === '' && defaultLabel
    ? defaultLabel
    : selected ? selected.label : value ? t('Saved choice (currently unavailable)') : t('Choose an agent or model')

  const row = (v: string, text: string, detail?: string, status?: string, off?: boolean) => (
    <button
      key={v}
      type="button"
      role="option"
      aria-selected={value === v}
      disabled={off}
      onClick={() => pick(v)}
      data-answer-option={scope + ':' + v}
      className={'w-full rounded-md px-2.5 py-2 text-left text-xs disabled:opacity-50 ' + (value === v ? 'bg-bg-4 text-text-0 font-semibold' : 'text-text-1 hover:bg-bg-2')}
    >
      <span className="flex items-center justify-between gap-2">
        <span className="break-words">{value === v ? '✓ ' : ''}{text}</span>
        {status && <span className="shrink-0 text-[10px] text-text-2">{status}</span>}
      </span>
      {detail && <span className="block text-[11px] font-normal text-text-2">{detail}</span>}
    </button>
  )

  const groups = groupedAnswers(options, searchable ? query : '', t)

  return (
    <div ref={root} className="min-w-0" data-answer-dropdown={scope}>
      <button
        ref={trigger}
        type="button"
        disabled={disabled}
        aria-label={label + ': ' + currentText}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? id : undefined}
        onClick={() => { setOpen(!open); setQuery('') }}
        className="w-full flex items-center justify-between gap-2 rounded-lg border border-line bg-bg-1 px-3 py-2 text-left text-xs text-text-0 disabled:opacity-60"
        data-answer-current={value}
      >
        <span className="min-w-0 break-words font-semibold">{currentText}</span>
        <span aria-hidden="true" className="shrink-0 text-text-2">▾</span>
      </button>
      {open && (
        <div className="mt-1 rounded-lg border border-line bg-bg-1 p-1 space-y-1" data-context-menu>
          {searchable && (
            <input
              ref={search}
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') e.preventDefault()
                if (e.key === 'ArrowDown') {
                  e.preventDefault()
                  document.getElementById(id)?.querySelector<HTMLButtonElement>('button:not(:disabled)')?.focus()
                }
              }}
              placeholder={t('Search agents and models')}
              aria-label={t('Search agents and models')}
              className="w-full rounded-md border border-line bg-bg-0 px-2.5 py-1.5 text-xs text-text-0"
              data-answer-search
            />
          )}
          <div
            id={id}
            role="listbox"
            aria-label={label}
            className="overflow-y-auto"
            style={{ maxHeight: 288 }}
            onKeyDown={(e) => {
              if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return
              const buttons = Array.from(e.currentTarget.querySelectorAll<HTMLButtonElement>('button:not(:disabled)'))
              const i = buttons.indexOf(document.activeElement as HTMLButtonElement)
              const next = e.key === 'ArrowDown' ? Math.min(buttons.length - 1, i + 1) : Math.max(0, i - 1)
              e.preventDefault()
              buttons[next]?.focus()
            }}
          >
            {defaultLabel && !query.trim() && row('', defaultLabel)}
            {groups.map((g) => (
              <div key={g.id} role="group" aria-label={t(g.label)} data-answer-group={g.id}>
                <div className="px-2.5 pt-2 pb-1 text-[10px] font-bold uppercase tracking-wider text-text-2">{t(g.label)}</div>
                {g.options.map((o) => row(o.id, o.label, scope === 'main' ? o.detail : undefined, statusText(o), o.disabled && o.id !== value))}
              </div>
            ))}
            {groups.length === 0 && query.trim() && <div className="px-2.5 py-2 text-xs text-text-2">{t('No matches')}</div>}
            <div className="mt-1 border-t border-line pt-1">
              {row(BYOA, t('Bring your own agent'), t('Set up your own agent or connect a Custom OpenAI-compatible API.'))}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

export async function loadAnswerOptions(): Promise<AnswerOption[]> {
  const res = await api.get<{ options: AnswerOption[] }>('/answer-options')
  return Array.isArray(res?.options) ? res.options : []
}

export function BringYourOwnSetup({ onClose, onCreated }: { onClose: () => void; onCreated: (id: string) => void }) {
  const t = useT()
  const [mode, setMode] = useState<'dock' | 'api'>('dock')
  const [agents, setAgents] = useState<DockByoaAgent[]>([])
  const [health, setHealth] = useState<Record<string, DockByoaHealth>>({})
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    let alive = true
    void fetchByoaAgents().then((r) => { if (alive) setAgents(r.custom_agents ?? []) }).catch(() => undefined)
    return () => { alive = false }
  }, [])

  const run = async (fn: () => Promise<void>) => {
    setBusy(true)
    setError('')
    try { await fn() } catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }
  const reload = async () => {
    const r = await fetchByoaAgents()
    setAgents(r.custom_agents ?? [])
    return r.custom_agents ?? []
  }

  if (typeof document === 'undefined') return null
  return createPortal(
    <div className="fixed inset-0 flex items-center justify-center bg-black/70 p-3" style={{ zIndex: 100 }} data-context-menu
      onKeyDownCapture={(e) => {
        if (e.key === 'Escape') { e.stopPropagation(); onClose() }
      }}>
      <EscapeClose onClose={onClose} />
      <div role="dialog" aria-modal="true" aria-label={t('Bring your own agent')} className="w-full max-w-3xl rounded-2xl border border-line bg-bg-1 text-text-0 overflow-y-auto p-4 space-y-3" style={{ maxHeight: '90vh' }} data-byoa-setup>
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-base font-semibold">{t('Bring your own agent')}</h2>
          <button type="button" className="btn-ghost" onClick={onClose} data-byoa-done>{t('Done')}</button>
        </div>
        <div className="flex flex-wrap gap-2" role="tablist">
          <button type="button" role="tab" aria-selected={mode === 'dock'} onClick={() => setMode('dock')}
            className={'rounded-lg border px-3 py-2 text-xs ' + (mode === 'dock' ? 'border-text-0 bg-bg-4 text-text-0' : 'border-line text-text-1')}>
            {t('Agent Dock custom agent')}
          </button>
          <button type="button" role="tab" aria-selected={mode === 'api'} onClick={() => setMode('api')}
            className={'rounded-lg border px-3 py-2 text-xs ' + (mode === 'api' ? 'border-text-0 bg-bg-4 text-text-0' : 'border-line text-text-1')}>
            {t('Custom OpenAI-compatible')}
          </button>
        </div>
        {error && <div role="alert" className="text-xs text-danger">{error}</div>}
        {mode === 'dock' ? (
          <BringYourOwnAgentPanel
            agents={agents}
            busy={busy}
            healthById={health}
            t={t}
            onRegister={(req) => void run(async () => {
              const before = new Set(agents.map((a) => a.id))
              await registerByoaAgent(req)
              const next = await reload()
              const added = next.find((a) => !before.has(a.id))
              if (added) onCreated('custom:' + encodeURIComponent(added.id))
            })}
            onUpdate={(id, req) => void run(async () => { await updateByoaAgent(id, req); await reload() })}
            onRemove={(id) => void run(async () => { await removeByoaAgent(id); await reload() })}
            onCheckHealth={(id) => void run(async () => {
              const r = await checkByoaAgentHealth(id)
              setHealth((h) => ({ ...h, [id]: r.health }))
            })}
          />
        ) : <EnginePicker initialAdvanced />}
        <p className="text-xs text-text-2">{t('After you add your agent, close this window to choose it from the list.')}</p>
      </div>
    </div>,
    document.body,
  )
}

function EscapeClose({ onClose }: { onClose: () => void }) {
  useEffect(() => {
    const f = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopImmediatePropagation()
        onClose()
      }
    }
    window.addEventListener('keydown', f, true)
    return () => window.removeEventListener('keydown', f, true)
  }, [onClose])
  return null
}
