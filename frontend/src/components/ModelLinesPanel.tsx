import { useCallback, useEffect, useState } from 'react'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { lineSizeParts, maxModelLines, removedAssignments, splitWarnings, type ModelLinesData, type ModelLinesServer, type ModelLineTarget } from '../lib/modelLines'

// Light, distinct colors with dark text keep every segment readable in either theme.
const colors = ['#a7f3d0', '#bfdbfe', '#fde68a', '#fbcfe8', '#ddd6fe', '#fed7aa', '#a5f3fc', '#d9f99d']
const sharedColor = '#e5e7eb'
const button = 'rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-sm text-text-0 disabled:opacity-50'
const primary = 'rounded-lg bg-accent px-3 py-1.5 text-sm font-medium text-white disabled:opacity-50'

function sizeText(t: ReturnType<typeof useT>, tokens: number): string {
  const p = lineSizeParts(tokens)
  return t('~{tokens} tokens, about {pages} pages', { tokens: p.tokens, pages: p.pages })
}

type Change = { id: string; action: 'assign' | 'split' | 'cancel'; line?: number; assignment?: string; lines?: number; confirm?: boolean; revision?: number }

function ServerLines({ s, targets, canManage, busy, change }: {
  s: ModelLinesServer
  targets: ModelLineTarget[]
  canManage: boolean
  busy: boolean
  change: (c: Change) => Promise<boolean>
}) {
  const t = useT()
  const [choice, setChoice] = useState<number | null>(null)
  const [advanced, setAdvanced] = useState(false)
  const [custom, setCustom] = useState('')
  const maximum = maxModelLines(s.total_context)
  const lines = s.assignments ?? []
  const locked = busy || !!s.pending_lines || !!s.restarting

  const label = (assignment: string, fallback?: string) => {
    if (!assignment) return t('Shared')
    return targets.find((x) => x.id === assignment)?.name || fallback || t('Reserved')
  }
  const presets = [
    { n: 1, label: t('One big line (best for long jobs)') },
    { n: 2, label: t('2 equal lines') },
    { n: 3, label: t('3 equal lines') },
    { n: 4, label: t('4 equal lines') },
  ]
  const warning = choice ? splitWarnings(s, choice, targets) : null
  const removed = choice ? removedAssignments(s, choice) : []
  const noShared = lines.length > 0 && lines.every((l) => !!l.assignment)

  return (
    <article className="rounded-xl border border-line bg-bg-2 p-4 space-y-3" data-model-lines-server={s.id}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-text-0">{s.name}</h3>
          <div className="text-xs text-text-2">
            {s.remote ? s.computer : t('This computer')}
            {s.main ? ' · ' + t('Main chat model') : ''}
            {s.status !== 'running' ? ' · ' + (s.status === 'starting' ? t('Starting') : t('Not running')) : ''}
          </div>
        </div>
        {s.lines > 0 && (
          <div className="text-xs text-text-2">
            {t('{n} line(s) · total {size}', { n: s.lines, size: s.context_per_line > 0 ? sizeText(t, s.configured ? s.total_context : s.lines * s.context_per_line) : t('Context size unknown') })}
          </div>
        )}
      </div>

      {s.lines <= 0 ? (
        <p className="text-xs text-text-2">{t('This model server does not report how many lines it has.')}</p>
      ) : (
        <>
          <div role="list" aria-label={t('Model server lines')} style={{ display: 'flex', gap: 3, width: '100%', overflowX: 'auto' }}>
            {Array.from({ length: s.lines }, (_, i) => {
              const a = lines[i] ?? { assignment: '' }
              const who = label(a.assignment, a.label)
              const size = s.context_per_line > 0 ? sizeText(t, s.context_per_line) : t('Context size unknown')
              return (
                <div key={i} role="listitem" title={who + ' — ' + size} data-model-line={i}
                  style={{ flex: '1 1 0', minWidth: 64, background: a.assignment ? colors[i % colors.length] : sharedColor, color: '#111827', borderRadius: 6, padding: '8px 8px', overflow: 'hidden' }}>
                  <div style={{ fontSize: 12, fontWeight: 700, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{who}</div>
                  <div style={{ fontSize: 11, lineHeight: 1.3 }}>{size}</div>
                </div>
              )
            })}
          </div>
          {s.configured && <p className="text-xs text-text-2">{t('These are the saved sizes. The actual sizes appear when the server is running.')}</p>}

          {!s.remote && (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 8 }}>
              {lines.map((a, i) => (
                <label key={i} className="text-xs text-text-1" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <span style={{ width: 10, height: 10, flexShrink: 0, borderRadius: 3, background: a.assignment ? colors[i % colors.length] : sharedColor }} />
                  <span style={{ whiteSpace: 'nowrap' }}>{t('Line {n}', { n: i + 1 })}</span>
                  <select className="rounded-lg border border-line bg-bg-1 px-2 py-1 text-sm text-text-0" style={{ flex: 1, minWidth: 0 }}
                    aria-label={t('Who uses line {n}', { n: i + 1 })} disabled={!canManage || locked}
                    value={a.assignment} onChange={(e) => void change({ id: s.id, action: 'assign', line: i, assignment: e.target.value })}>
                    <option value="">{t('Shared')}</option>
                    {a.assignment && !targets.some((x) => x.id === a.assignment) && <option value={a.assignment}>{label(a.assignment, a.label)}</option>}
                    <optgroup label={t('Bots')}>
                      {targets.filter((x) => x.kind === 'bot').map((x) => <option key={x.id} value={x.id} disabled={x.disabled}>{x.name}</option>)}
                    </optgroup>
                    <optgroup label={t('People')}>
                      {targets.filter((x) => x.kind === 'person').map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}
                    </optgroup>
                  </select>
                </label>
              ))}
            </div>
          )}
          {noShared && <p className="text-xs text-text-2">{t('Every line is reserved. Other requests will use the least busy line.')}</p>}
        </>
      )}

      {s.restarting ? (
        <p role="status" className="text-sm text-text-1">{t('Restarting this model server with {n} line(s)…', { n: s.pending_lines ?? 0 })}</p>
      ) : s.pending_lines ? (
        <div role="status" className="flex flex-wrap items-center gap-2 text-sm text-text-1">
          <span>{t('Waiting for this model server to be idle before restarting it with {n} line(s).', { n: s.pending_lines })}</span>
          {canManage && <button type="button" className={button} disabled={busy} onClick={() => void change({ id: s.id, action: 'cancel' })}>{t('Cancel change')}</button>}
        </div>
      ) : null}
      {s.error && <p role="alert" className="text-sm text-danger">{t(s.error)}</p>}

      {s.managed && !s.remote && canManage && (
        <div className="space-y-2">
          <div className="flex flex-wrap gap-2">
            {presets.map((p) => (
              <button key={p.n} type="button" className={button}
                style={s.lines === p.n ? { borderColor: 'currentColor', fontWeight: 700 } : undefined}
                aria-pressed={s.lines === p.n}
                disabled={locked || p.n > maximum || s.lines === p.n || s.status === 'starting'}
                onClick={() => { setChoice(p.n); setCustom(String(p.n)) }}>{p.label}</button>
            ))}
            <button type="button" className={button} aria-expanded={advanced} onClick={() => { setAdvanced(!advanced); if (!advanced) setCustom(String(s.lines)) }}>{t('Advanced')}</button>
          </div>
          {advanced && (
            <div className="rounded-lg border border-line bg-bg-1 p-3 space-y-2">
              <label className="flex flex-wrap items-center gap-2 text-sm text-text-1">
                {t('Number of lines')}
                <input type="number" min={1} max={maximum} step={1} value={custom} disabled={locked}
                  className="rounded-lg border border-line bg-bg-2 px-2 py-1 text-sm text-text-0" style={{ width: 76 }}
                  onChange={(e) => {
                    const v = e.target.value
                    setCustom(v)
                    const n = Number(v)
                    setChoice(Number.isInteger(n) && n >= 1 && n <= maximum && n !== s.lines ? n : null)
                  }} />
                <span className="text-xs text-text-2">{t('Up to {n} on this server', { n: maximum })}</span>
              </label>
              {Number(custom) >= 1 && Number.isInteger(Number(custom)) && Number(custom) <= maximum && (
                <p className="text-xs text-text-1" aria-live="polite">{t('Each line: {size}', { size: sizeText(t, Math.floor(s.total_context / Number(custom))) })}</p>
              )}
              {custom !== '' && (!Number.isInteger(Number(custom)) || Number(custom) < 1 || Number(custom) > maximum) && (
                <p role="alert" className="text-xs text-danger">{t('That number of lines does not fit in this model server\'s context.')}</p>
              )}
            </div>
          )}
          {choice !== null && warning && !s.pending_lines && (
            <div role="alertdialog" aria-label={t('Confirm line change')} className="rounded-lg border border-line bg-bg-1 p-3 space-y-2" data-model-lines-confirm>
              <p className="text-sm font-semibold text-text-0">
                {s.status === 'running'
                  ? t('This will restart {name} with {n} line(s).', { name: s.name, n: choice })
                  : t('This saves {n} line(s) for the next time {name} starts.', { name: s.name, n: choice })}
              </p>
              <p className="text-xs text-text-1">{t('Each line: {size}', { size: sizeText(t, warning.size) })}</p>
              {s.status === 'running' && <p className="text-xs text-text-2">{t('HandySwarm waits until the server is idle. If it is busy, the change stays queued and you can cancel it.')}</p>}
              {s.main && s.lines === 1 && s.status === 'running' && <p className="text-xs text-text-2">{t('Your main chat model will not restart while it is in use.')}</p>}
              {warning.small && <p className="text-xs text-text-1" role="alert">{t('Each line would have fewer than 8K tokens, which can be too little for longer conversations.')}</p>}
              {warning.bots.map((b) => (
                <p key={b.id} className="text-xs text-text-1" role="alert">{t('{name} needs about {n} tokens, more than each line would have.', { name: b.name, n: b.required_context ?? 0 })}</p>
              ))}
              {removed.length > 0 && <p className="text-xs text-text-1" role="alert">{t('These reserved lines will be removed: {names}', { names: removed.map((a) => label(a.assignment, a.label)).join(', ') })}</p>}
              <div className="flex flex-wrap gap-2">
                <button type="button" className={primary} disabled={busy} onClick={() => {
                  void change({ id: s.id, action: 'split', lines: choice, confirm: true, revision: s.revision }).then((ok) => { if (ok) setChoice(null) })
                }}>{s.status === 'running' ? t('Change lines when idle') : t('Save line change')}</button>
                <button type="button" className={button} disabled={busy} onClick={() => setChoice(null)}>{t('Cancel')}</button>
              </div>
            </div>
          )}
        </div>
      )}
      {!s.managed && (
        <p className="text-xs text-text-2">
          {s.remote ? t('To change this server, open HandySwarm on that computer.') : t('HandySwarm did not start this model server, so it cannot change its number of lines.')}
        </p>
      )}
    </article>
  )
}

export default function ModelLinesPanel() {
  const t = useT()
  const [data, setData] = useState<ModelLinesData | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const refresh = useCallback(async () => {
    try {
      const d = await api.get<ModelLinesData>('/model-lines')
      setData({ servers: d.servers ?? [], targets: d.targets ?? [], can_manage: !!d.can_manage })
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }, [])

  useEffect(() => {
    let alive = true
    let timer: ReturnType<typeof setTimeout> | undefined
    const tick = async () => {
      await refresh()
      if (alive) timer = setTimeout(() => void tick(), 4000)
    }
    void tick()
    return () => { alive = false; if (timer) clearTimeout(timer) }
  }, [refresh])

  const change = async (c: Change) => {
    setBusy(true)
    setError('')
    try {
      await api.post('/model-lines', c)
      await refresh()
      return true
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
      await refresh()
      return false
    } finally {
      setBusy(false)
    }
  }

  return (
    <section id="model-lines" className="rounded-xl border border-line bg-bg-1 p-5 space-y-4" data-model-lines-panel>
      <div>
        <h2 className="text-base font-semibold text-text-0">{t('Model server lines')}</h2>
        <p className="text-sm text-text-2">{t('Each line answers one request at a time. Fewer lines give each request more room to read and remember.')}</p>
        <p className="text-xs text-text-2">{t('Lines on one server are always equal; for one big plus small ones, run a second model server')}</p>
      </div>
      {error && <p role="alert" className="text-sm text-danger">{t(error)}</p>}
      {!data && !error && <p className="text-sm text-text-2">{t('Loading…')}</p>}
      {data && data.servers.length === 0 && <p className="text-sm text-text-2">{t('No model servers found.')}</p>}
      {data?.servers.map((s) => <ServerLines key={s.id} s={s} targets={data.targets} canManage={data.can_manage} busy={busy} change={change} />)}
    </section>
  )
}
