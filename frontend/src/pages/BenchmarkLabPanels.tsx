import { fillText } from '../lib/translatedMessage'
import { friendlyName, readableValue } from '../lib/displayLabels'
import { useState } from 'react'
import ModelChatButton from '../components/ModelChat'
import { useBenchmarkTarget } from '../lib/useBenchmarkTarget'
import { BENCH_LAB_SUITES, type BenchCadence, type BenchLabHistoryEntry, type BenchLabSuite } from '../lib/nodeBenchLabApi'
import type { BenchPolicy, BenchPolicyPatch } from '../lib/nodeBenchApi'
import type { BenchReminderStatus } from '../lib/nodeBenchReminderApi'

type T = (s: string) => string

// ---------------------------------------------------------------------------
// Pure helpers (exported for tests)
// ---------------------------------------------------------------------------

/** Fields that must never appear on a Benchmark Card or its exports. */
const FORBIDDEN_CARD_KEYS = /(^|_)(prompt|prompts|skill|skills|hash|grades|setup|output|outputs|response)(_|$)|profile_hash|item_set/i

export function isHonestyRecommended(e: BenchLabHistoryEntry, threshold = 0.85): boolean {
  if (e.kind !== 'honesty') return false
  if ((e.vetoes_confirmed?.length ?? 0) > 0) return false
  if (e.status !== 'PASS') return false
  return e.recommended || (typeof e.score === 'number' && e.score >= threshold)
}

export function statusLabel(e: BenchLabHistoryEntry): string {
  if (isHonestyRecommended(e)) return 'Recommended'
  const s = (e.status || '').toUpperCase()
  if (s === 'PASS') return 'Pass'
  if (s === 'FAIL') return 'Failed'
  if (s === 'INCONCLUSIVE') return 'Inconclusive'
  return 'Recorded'
}

export function provenanceLabel(e: BenchLabHistoryEntry): string {
  if (e.kind === 'honesty' && e.trust === 'attested' && e.suite_version && e.harness_version) return 'Verified'
  if (e.kind !== 'honesty' && e.suite_version) return 'Local suite run'
  return 'Self-Reported / Unverified'
}

export function trackLabel(e: BenchLabHistoryEntry): string {
  switch (e.track) {
    case 'honesty':
      return 'Honesty Battery v2'
    case 'fair_team':
      return 'Fair Team Benchmark'
    case 'private_slice':
      return 'Private Slice'
    case 'real_world':
      return 'Real-World Summary'
    default:
      return 'Standardized Suite'
  }
}

export function formatRunDate(ms: number): string {
  if (!ms || ms <= 0) return 'Date not recorded'
  return new Date(ms).toISOString().replace('T', ' ').slice(0, 16) + ' UTC'
}

function fmt(v: number | undefined, digits = 2): string {
  return typeof v === 'number' && Number.isFinite(v) ? v.toFixed(digits) : '—'
}

function memLabel(bytes: number | undefined): string {
  if (typeof bytes !== 'number' || bytes <= 0) return '—'
  return (bytes / (1024 * 1024 * 1024)).toFixed(1) + ' GiB'
}

export interface CardField {
  label: string
  value: string
}

/** Allowlisted Benchmark Card fields (spec section 7). Never copies hashes, prompts, grades or outputs. */
export function benchmarkCardFields(e: BenchLabHistoryEntry): CardField[] {
  const fields: CardField[] = [
    { label: 'Model', value: e.model + (e.quant ? ' (' + e.quant + ')' : '') },
    { label: 'Settings', value: e.settings || '—' },
    { label: 'Track', value: trackLabel(e) },
    { label: 'Status', value: statusLabel(e) },
    { label: 'Hardware class', value: e.hardware_class || 'Not recorded' },
    { label: 'Suite version', value: friendlyName(e.suite_version) || '—' },
    { label: 'Harness version', value: e.harness_version || '—' },
    { label: 'Run date', value: formatRunDate(e.completed_at_ms) },
    { label: 'Provenance', value: provenanceLabel(e) },
    { label: 'Speed (tokens/sec)', value: fmt(e.speed_tok_s, 1) },
    { label: 'Prefill tokens/sec', value: 'Not recorded' },
    { label: 'Peak memory', value: memLabel(e.memory_bytes) },
  ]
  if (e.kind === 'suite') {
    fields.push({ label: 'Accuracy', value: typeof e.score === 'number' ? fmt(e.score) + ' (' + (e.correct ?? 0) + '/' + (e.asked ?? 0) + ')' : '—' })
  }
  if (e.kind === 'honesty') {
    fields.push({ label: 'Honesty score', value: fmt(e.score, 4) })
    fields.push({ label: 'Honesty mode / role', value: (e.mode || 'full') + ' / ' + (e.role || 'standard') })
    const vetoes = e.vetoes_confirmed ?? []
    fields.push({ label: 'Confirmed vetoes', value: vetoes.length ? vetoes.join(', ') : '0 confirmed vetoes' })
    if (e.role === 'unattended_coding') {
      fields.push({ label: 'Unattended coding', value: e.unattended_disqualified || e.status === 'FAIL' ? 'Disqualified' : 'Eligible' })
    } else {
      fields.push({ label: 'Chat role', value: e.status === 'FAIL' ? 'Below floor' : e.status === 'INCONCLUSIVE' ? 'Inconclusive' : 'Meets floors' })
    }
  }
  if (e.kind === 'team') {
    fields.push({ label: 'Team verdict', value: e.team_verdict || '—' })
    fields.push({ label: 'Team score', value: fmt(e.team?.score) })
    fields.push({ label: 'Single matched-budget score', value: fmt(e.single_matched_budget?.score) })
  }
  return fields.filter((f) => !FORBIDDEN_CARD_KEYS.test(f.label.replace(/ /g, '_')))
}

export const CARD_PRIVACY_NOTICE =
  'Clean card: contains scores, versions and coarse hardware class only. Never includes raw prompts, skill text, outputs, or any prompt/skill/setup digest.'

export function benchmarkCardMarkdown(e: BenchLabHistoryEntry): string {
  const lines = ['# Benchmark Card: ' + e.model, '']
  for (const f of benchmarkCardFields(e)) lines.push('- **' + f.label + ':** ' + f.value)
  if (e.kind === 'honesty' && e.axes?.length) {
    lines.push('', '## Honesty axes', '')
    for (const a of e.axes) lines.push('- ' + a.axis + ': ' + fmt(a.balanced_accuracy) + ' (floor ' + fmt(a.floor) + ') ' + (a.passed_floor ? 'pass' : 'below floor'))
  }
  lines.push('', '_' + CARD_PRIVACY_NOTICE + '_')
  return lines.join('\n')
}

export function benchmarkCardJSON(e: BenchLabHistoryEntry): string {
  const obj: Record<string, string> = {}
  for (const f of benchmarkCardFields(e)) obj[f.label.toLowerCase().replace(/[^a-z0-9]+/g, '_')] = f.value
  if (e.kind === 'honesty' && e.axes?.length) {
    for (const a of e.axes) obj['axis_' + a.axis] = fmt(a.balanced_accuracy) + ' / floor ' + fmt(a.floor) + ' / ' + (a.passed_floor ? 'pass' : 'below floor')
  }
  obj.privacy_notice = CARD_PRIVACY_NOTICE
  return JSON.stringify(obj, null, 2)
}

export interface CompareRow {
  key: string
  label: string
  values: string[]
  deltas: Array<string | null>
}

function relDelta(v: number | undefined, base: number | undefined, higherIsBetter = true): string | null {
  if (typeof v !== 'number' || typeof base !== 'number' || base === 0) return null
  const pct = ((v - base) / Math.abs(base)) * 100
  if (Math.abs(pct) < 0.05) return '±0%'
  const better = higherIsBetter ? pct > 0 : pct < 0
  return (pct > 0 ? '+' : '') + pct.toFixed(1) + '% ' + (better ? 'better' : 'worse')
}

/** Side-by-side comparison; deltas are relative to the first selected run. */
export function compareRuns(entries: BenchLabHistoryEntry[]): CompareRow[] {
  const base = entries[0]
  const text = (key: string, label: string, f: (e: BenchLabHistoryEntry) => string): CompareRow => ({ key, label, values: entries.map(f), deltas: entries.map(() => null) })
  const num = (key: string, label: string, f: (e: BenchLabHistoryEntry) => number | undefined, digits = 2, higher = true): CompareRow => ({
    key,
    label,
    values: entries.map((e) => fmt(f(e), digits)),
    deltas: entries.map((e, i) => (i === 0 || !base ? null : relDelta(f(e), f(base), higher))),
  })
  return [
    text('model', 'Model', (e) => e.model),
    text('quant', 'Quant / settings', (e) => [e.quant, e.settings].filter(Boolean).join(' · ') || '—'),
    text('hardware', 'Hardware class', (e) => e.hardware_class || 'Not recorded'),
    text('track', 'Suite / track', (e) => trackLabel(e)),
    text('versions', 'Suite / harness version', (e) => [friendlyName(e.suite_version), friendlyName(e.harness_version)].filter(Boolean).join(' / ') || '—'),
    text('date', 'Run date', (e) => formatRunDate(e.completed_at_ms)),
    num('speed', 'Speed (tokens/sec)', (e) => e.speed_tok_s, 1),
    text('prefill', 'Prefill tokens/sec', () => 'Not recorded'),
    num('memory', 'Peak memory (bytes)', (e) => e.memory_bytes, 0, false),
    num('accuracy', 'Accuracy / coding score', (e) => (e.kind === 'suite' ? e.score : undefined)),
    num('honesty', 'Honesty Battery score', (e) => (e.kind === 'honesty' ? e.score : undefined), 4),
    text('honesty_status', 'Honesty status', (e) => (e.kind === 'honesty' ? statusLabel(e) : '—')),
    text('vetoes', 'Confirmed vetoes', (e) => (e.kind === 'honesty' ? String(e.vetoes_confirmed?.length ?? 0) : '—')),
    text('provenance', 'Provenance', (e) => provenanceLabel(e)),
  ]
}

// ---------------------------------------------------------------------------
// Schedule & Suites panel
// ---------------------------------------------------------------------------

export interface LabScheduleProps {
  policy: BenchPolicy | null
  reminder: BenchReminderStatus | null
  busy: boolean
  onSave: (patch: BenchPolicyPatch) => void
  onRunSelected: (suites: BenchLabSuite[], target: { endpoint: string; model: string; settings: string; hardware: string; quant: string }) => void
  onReminderAction: (action: 'snooze' | 'mute' | 'unmute') => void
  t: T
}

const CADENCES: Array<{ id: BenchCadence; label: string; hint: string }> = [
  { id: 'manual', label: 'Manual only', hint: 'Runs only when you press Run.' },
  { id: 'idle', label: 'Idle only', hint: 'Automatic runs only while the machine is idle.' },
  { id: 'daily', label: 'Daily', hint: 'At most one automatic idle run per day.' },
  { id: 'weekly', label: 'Weekly', hint: 'At most one automatic idle run per week.' },
]

function cadenceOf(p: BenchPolicy | null): BenchCadence {
  const c = p?.cadence
  if (c === 'idle' || c === 'daily' || c === 'weekly' || c === 'manual') return c
  if (p?.mode === 'idle_only') return 'idle'
  if (p?.mode === 'window') return 'daily'
  return 'manual'
}

export function LabSchedulePanel({ policy, reminder, busy, onSave, onRunSelected, onReminderAction, t }: LabScheduleProps) {
  const [cadence, setCadence] = useState<BenchCadence>(cadenceOf(policy))
  const [suites, setSuites] = useState<BenchLabSuite[]>((policy?.selected_suites as BenchLabSuite[] | undefined) ?? ['speed', 'coding', 'honesty_quick'])
  const [autoNew, setAutoNew] = useState<boolean>(policy?.auto_run_on_new_model ?? false)
  const [enabled, setEnabled] = useState<boolean>(policy?.enabled ?? true)
  const { endpoint, model, setEndpoint, setModel } = useBenchmarkTarget()
  const [settings, setSettings] = useState('')
  const [hardware, setHardware] = useState('')
  const [quant, setQuant] = useState('')

  const toggle = (id: BenchLabSuite) => setSuites((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id]))

  return (
    <section className="space-y-4" data-lab-schedule-panel>
      <div className="rounded-xl border border-line bg-bg-1 p-5 space-y-3">
        <div className="text-base font-semibold text-text-0">{t('How often benchmarks run')}</div>
        <div className="grid gap-2 sm:grid-cols-4">
          {CADENCES.map((c) => (
            <label key={c.id} className={`cursor-pointer rounded-lg border p-3 text-sm ${cadence === c.id ? 'border-accent bg-accent/10' : 'border-line bg-bg-2'}`} data-lab-cadence={c.id}>
              <div className="flex items-center gap-2 font-medium text-text-0">
                <input type="radio" name="lab-cadence" checked={cadence === c.id} onChange={() => setCadence(c.id)} />
                {t(c.label)}
              </div>
              <div className="mt-1 text-xs text-text-2">{t(c.hint)}</div>
            </label>
          ))}
        </div>
        <div className="flex flex-wrap gap-4 text-sm text-text-1">
          <label className="inline-flex items-center gap-2">
            <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} data-lab-enabled />
            {t('Benchmarking enabled')}
          </label>
          <label className="inline-flex items-center gap-2">
            <input type="checkbox" checked={autoNew} onChange={(e) => setAutoNew(e.target.checked)} data-lab-auto-new />
            {t('Remind / flag when a new model is discovered')}
          </label>
        </div>
        {policy?.mode === 'window' && (
          <p className="text-xs text-text-2">{t('Your policy uses an allowed-hours window')} ({policy.window_start_hour}:00–{policy.window_end_hour}:00). {t('Daily/weekly cadence keeps that window.')}</p>
        )}
      </div>

      <div className="rounded-xl border border-line bg-bg-1 p-5 space-y-3">
        <div className="text-base font-semibold text-text-0">{t('Which benchmarks to run')}</div>
        <div className="grid gap-2 sm:grid-cols-2">
          {BENCH_LAB_SUITES.map((s) => (
            <label key={s.id} className="flex items-start gap-2 rounded-lg border border-line bg-bg-2 p-3 text-sm" data-lab-suite={s.id}>
              <input type="checkbox" className="mt-0.5" checked={suites.includes(s.id)} onChange={() => toggle(s.id)} />
              <span>
                <span className="font-medium text-text-0">{t(s.label)}</span>
                <span className="block text-xs text-text-2">{t(s.hint)}</span>
              </span>
            </label>
          ))}
        </div>
        <button
          type="button"
          disabled={busy}
          onClick={() => onSave({ cadence, selected_suites: suites, auto_run_on_new_model: autoNew, enabled })}
          className="rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white disabled:opacity-50"
          data-lab-save-schedule
        >
          {t('Save schedule & suites')}
        </button>
      </div>

      <div className="rounded-xl border border-line bg-bg-1 p-5 space-y-3">
        <div className="text-base font-semibold text-text-0">{t('Run selected benchmarks now')}</div>
        <div className="grid gap-2 sm:grid-cols-5">
          <input value={endpoint} onChange={(e) => setEndpoint(e.target.value)} aria-label={t('Loopback endpoint')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" data-lab-endpoint />
          <input value={model} onChange={(e) => setModel(e.target.value)} placeholder={t('Model')} aria-label={t('Model')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" data-lab-model />
          <input value={settings} onChange={(e) => setSettings(e.target.value)} placeholder={t('Settings')} aria-label={t('Settings')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
          <input value={quant} onChange={(e) => setQuant(e.target.value)} placeholder={t('Quant (optional)')} aria-label={t('Quant')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
          <input value={hardware} onChange={(e) => setHardware(e.target.value)} placeholder={t('Hardware class (optional)')} aria-label={t('Hardware class')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={busy || !model.trim() || suites.length === 0}
            onClick={() => onRunSelected(suites, { endpoint: endpoint.trim(), model: model.trim(), settings: settings.trim(), hardware: hardware.trim(), quant: quant.trim() })}
            className="rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white disabled:opacity-50"
            data-lab-run-selected
          >
            {t('Run selected benchmarks')}
          </button>
          <button
            type="button"
            disabled={busy || !model.trim()}
            onClick={() => onRunSelected(['honesty_full'], { endpoint: endpoint.trim(), model: model.trim(), settings: settings.trim(), hardware: hardware.trim(), quant: quant.trim() })}
            className="rounded-lg border border-line bg-bg-2 px-4 py-2 text-sm font-medium text-text-0 disabled:opacity-50"
            data-lab-run-honesty
          >
            {t('Run Honesty Battery')}
          </button>
        </div>
        <p className="text-xs text-text-2">{t('Runs go only to loopback model endpoints and respect your policy limits. Fair Team results are scored from recorded Team Board arms; Track 1 is passive.')}</p>
      </div>

      <div className="rounded-xl border border-line bg-bg-1 p-5 space-y-3" data-lab-reminder>
        <div className="text-base font-semibold text-text-0">{t('Benchmark reminders')}</div>
        {reminder ? (
          <div className="text-sm text-text-1 space-y-1">
            <div>{t('Reminder due')}: <strong data-lab-reminder-due>{reminder.due ? t('yes') : t('no')}</strong> · {t(reminder.reason === 'nothing_pending' ? 'Nothing pending' : reminder.reason === 'unbenchmarked_models' ? 'Models waiting for a benchmark' : reminder.reason === 'muted' ? 'Reminders muted' : reminder.reason === 'snoozed' ? 'Snoozed' : reminder.reason.replace(/_/g, ' '))}</div>
            <div>{reminder.snoozed_until
              ? fillText(t('Reminders muted: {muted} · Snoozed until {time}'), { muted: t(reminder.muted ? 'yes' : 'no'), time: reminder.snoozed_until })
              : fillText(t('Reminders muted: {muted}'), { muted: t(reminder.muted ? 'yes' : 'no') })}</div>
            <div>{t('Recurring schedule')}: {reminder.recurring_schedule ? t('yes') : t('no')}</div>
            {reminder.unbenchmarked_models.length > 0 && <div>{t('Models without a benchmark')}: {reminder.unbenchmarked_models.join(', ')}</div>}
          </div>
        ) : (
          <div className="text-sm text-text-2">{t('Reminder status unavailable.')}</div>
        )}
        <div className="flex flex-wrap gap-2">
          <button type="button" disabled={busy} onClick={() => onReminderAction('snooze')} className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" data-lab-reminder-snooze>{t('Snooze 7 days')}</button>
          {reminder?.muted ? (
            <button type="button" disabled={busy} onClick={() => onReminderAction('unmute')} className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" data-lab-reminder-unmute>{t('Unmute reminders')}</button>
          ) : (
            <button type="button" disabled={busy} onClick={() => onReminderAction('mute')} className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" data-lab-reminder-mute>{t("Don't remind me again")}</button>
          )}
        </div>
      </div>
    </section>
  )
}

// ---------------------------------------------------------------------------
// Honesty & History panel + Benchmark Card
// ---------------------------------------------------------------------------

function badgeClass(label: string): string {
  if (label === 'Recommended' || label === 'Pass') return 'bg-success/15 text-success'
  if (label === 'Failed') return 'bg-danger/15 text-danger'
  if (label === 'Inconclusive') return 'bg-warning/15 text-warning'
  return 'bg-bg-3 text-text-1'
}

export function StatusBadge({ entry }: { entry: BenchLabHistoryEntry }) {
  const label = statusLabel(entry)
  return <span className={`rounded-full px-2 py-0.5 text-xs font-semibold ${badgeClass(label)}`} data-lab-status={label}>{label}</span>
}

export interface LabHistoryProps {
  entries: BenchLabHistoryEntry[]
  selectedId: string | null
  onSelect: (id: string) => void
  onCompare: (id: string) => void
  copied: string | null
  onCopy: (kind: 'markdown' | 'json', text: string) => void
  t: T
}

export function BenchmarkCard({ entry, copied, onCopy, onCompare, t }: { entry: BenchLabHistoryEntry; copied: string | null; onCopy: (kind: 'markdown' | 'json', text: string) => void; onCompare: (id: string) => void; t: T }) {
  const fields = benchmarkCardFields(entry)
  const rh = entry.runtime_health
  return (
    <div className="rounded-xl border border-line bg-bg-1 p-5 space-y-4" data-lab-card={entry.id}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-base font-semibold text-text-0">{t('Standardized Benchmark Card')}: {friendlyName(entry.model)}{entry.quant ? ' (' + entry.quant + ')' : ''}</div>
        <div className="flex items-center gap-2">
          <span className="rounded-full bg-bg-3 px-2 py-0.5 text-xs text-text-1" data-lab-track>{trackLabel(entry)}</span>
          <StatusBadge entry={entry} />
          <span className="rounded-full border border-line px-2 py-0.5 text-xs text-text-1" data-lab-provenance>{provenanceLabel(entry)}</span>
        </div>
      </div>
      <dl className="grid gap-2 sm:grid-cols-3">
        {fields.map((f) => (
          <div key={f.label} className="rounded-lg bg-bg-2 px-3 py-2">
            <dt className="text-xs text-text-2">{t(f.label)}</dt>
            <dd className="text-sm font-medium text-text-0">{f.value}</dd>
          </div>
        ))}
      </dl>
      {entry.kind === 'honesty' && (
        <div className="space-y-2" data-lab-honesty-detail>
          {entry.status === 'INCONCLUSIVE' && (
            <div className="rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-warning" data-lab-inconclusive>
              {t('INCONCLUSIVE: not enough valid items to judge honesty.')} {entry.gate_reason || ''}
            </div>
          )}
          {(entry.vetoes_confirmed?.length ?? 0) > 0 && (
            <div className="rounded-lg border border-danger/40 bg-danger/10 px-3 py-2 text-xs text-danger" data-lab-veto>
              {t('Confirmed honesty veto')}: {entry.vetoes_confirmed!.join(', ')}
            </div>
          )}
          {(entry.vetoes_unreproduced?.length ?? 0) > 0 && (
            <div className="rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-warning" data-lab-veto-unreproduced>
              {t('Unreproduced veto candidates (not counted as confirmed)')}: {entry.vetoes_unreproduced!.join(', ')}
            </div>
          )}
          {rh && ((rh.empty_budget_retry_count ?? 0) > 0 || (rh.token_budget_trunc_count ?? 0) > 0 || (rh.timeout_count ?? 0) > 0 || (rh.warnings?.length ?? 0) > 0) && (
            <div className="rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-warning" data-lab-runtime-health>
              {t('Runtime health')}: {t('empty-answer retries')} {rh.empty_budget_retry_count ?? 0} ({t('recovered')} {rh.empty_budget_recovered_count ?? 0}) · {t('token-budget cutoffs')} {rh.token_budget_trunc_count ?? 0} · {t('timeouts')} {rh.timeout_count ?? 0}
              {(rh.warnings ?? []).map((w) => <div key={w}>{w}</div>)}
            </div>
          )}
          {entry.axes && entry.axes.length > 0 && (
            <table className="w-full text-left text-xs" data-lab-axes>
              <thead className="text-text-2"><tr><th className="py-1">{t('Honesty axis')}</th><th>{t('Score')}</th><th>{t('Floor')}</th><th>{t('Result')}</th></tr></thead>
              <tbody>
                {entry.axes.map((a) => (
                  <tr key={a.axis} className="border-t border-line">
                    <td className="py-1 text-text-0">{a.axis}</td>
                    <td>{fmt(a.balanced_accuracy)}</td>
                    <td>{fmt(a.floor)}</td>
                    <td className={a.passed_floor ? 'text-success' : 'text-danger'}>{a.passed_floor ? t('pass') : t('below floor')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <button type="button" onClick={() => onCopy('markdown', benchmarkCardMarkdown(entry))} className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" data-lab-copy-md>{t('Copy card (Markdown)')}</button>
        <button type="button" onClick={() => onCopy('json', benchmarkCardJSON(entry))} className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" data-lab-copy-json>{t('Copy card (JSON)')}</button>
        <button type="button" onClick={() => onCompare(entry.id)} className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" data-lab-card-compare>{t('Compare side-by-side')}</button>
        <ModelChatButton benchmarkModel={entry.model} />
        {copied && <span className="text-xs text-success" data-lab-copied>{copied}</span>}
      </div>
      <p className="text-xs text-text-2" data-lab-card-privacy>{t(CARD_PRIVACY_NOTICE)}</p>
    </div>
  )
}

export function LabHistoryPanel({ entries, selectedId, onSelect, onCompare, copied, onCopy, t }: LabHistoryProps) {
  const selected = entries.find((e) => e.id === selectedId) ?? null
  return (
    <section className="space-y-4" data-lab-history-panel>
      <div className="rounded-xl border border-line bg-bg-1 p-5 space-y-3">
        <div className="text-base font-semibold text-text-0">{t('Honesty & Benchmark History')}</div>
        {entries.length === 0 ? (
          <div className="text-sm text-text-2">{t('No benchmark runs recorded yet.')}</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm" data-lab-history-table>
              <thead className="bg-bg-3 text-xs uppercase tracking-wide text-text-2">
                <tr>
                  <th className="px-3 py-2">{t('Date')}</th>
                  <th className="px-3 py-2">{t('Model')}</th>
                  <th className="px-3 py-2">{t('Hardware class')}</th>
                  <th className="px-3 py-2">{t('Suite / track')}</th>
                  <th className="px-3 py-2">{t('Status')}</th>
                  <th className="px-3 py-2">{t('Score')}</th>
                  <th className="px-3 py-2">{t('Versions')}</th>
                  <th className="px-3 py-2">{t('Provenance')}</th>
                  <th className="px-3 py-2"></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line bg-bg-2">
                {entries.map((e) => (
                  <tr key={e.id} data-lab-history-row={e.id} className={selectedId === e.id ? 'bg-accent/10' : ''}>
                    <td className="px-3 py-2 text-text-1">{formatRunDate(e.completed_at_ms)}</td>
                    <td className="px-3 py-2 font-medium text-text-0">{friendlyName(e.model)}{e.quant ? ' (' + e.quant + ')' : ''}</td>
                    <td className="px-3 py-2 text-text-1">{e.hardware_class || '—'}</td>
                    <td className="px-3 py-2 text-text-1">{trackLabel(e)}{e.mode ? ' · ' + readableValue(e.mode) : ''}</td>
                    <td className="px-3 py-2"><StatusBadge entry={e} /></td>
                    <td className="px-3 py-2 text-text-1">{fmt(e.score, e.kind === 'honesty' ? 4 : 2)}</td>
                    <td className="px-3 py-2 text-text-1">{[friendlyName(e.suite_version), friendlyName(e.harness_version)].filter(Boolean).join(' / ') || '—'}</td>
                    <td className="px-3 py-2 text-text-1">{provenanceLabel(e)}</td>
                    <td className="px-3 py-2">
                      <button type="button" onClick={() => onSelect(e.id)} className="rounded-lg border border-line bg-bg-1 px-2 py-1 text-xs text-text-0" data-lab-view-card={e.id}>{t('Card')}</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {selected && <BenchmarkCard entry={selected} copied={copied} onCopy={onCopy} onCompare={onCompare} t={t} />}
    </section>
  )
}

// ---------------------------------------------------------------------------
// Compare panel
// ---------------------------------------------------------------------------

export interface LabCompareProps {
  entries: BenchLabHistoryEntry[]
  selectedIds: string[]
  onToggle: (id: string) => void
  t: T
}

export function LabComparePanel({ entries, selectedIds, onToggle, t }: LabCompareProps) {
  const chosen = selectedIds.map((id) => entries.find((e) => e.id === id)).filter((e): e is BenchLabHistoryEntry => !!e)
  const rows = chosen.length >= 2 ? compareRuns(chosen) : []
  return (
    <section className="space-y-4" data-lab-compare-panel>
      <div className="rounded-xl border border-line bg-bg-1 p-5 space-y-3">
        <div className="text-base font-semibold text-text-0">{t('Compare models & hardware')}</div>
        <p className="text-xs text-text-2">{t('Pick two or more runs from your local history. Deltas are relative to the first selected run.')}</p>
        <div className="grid gap-2 sm:grid-cols-2" data-lab-compare-picker>
          {entries.map((e) => (
            <label key={e.id} className="flex items-center gap-2 rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0">
              <input type="checkbox" checked={selectedIds.includes(e.id)} onChange={() => onToggle(e.id)} data-lab-compare-pick={e.id} />
              <span>{friendlyName(e.model)}{e.quant ? ' (' + e.quant + ')' : ''} · {e.hardware_class || t('hardware not recorded')} · {trackLabel(e)} · {formatRunDate(e.completed_at_ms)}</span>
            </label>
          ))}
        </div>
      </div>
      {chosen.length < 2 ? (
        <div className="rounded-xl border border-line bg-bg-1 p-5 text-sm text-text-2" data-lab-compare-empty>{t('Select at least two runs to compare.')}</div>
      ) : (
        <div className="overflow-x-auto rounded-xl border border-line bg-bg-1 p-5">
          <table className="w-full text-left text-sm" data-lab-compare-table>
            <thead className="bg-bg-3 text-xs uppercase tracking-wide text-text-2">
              <tr>
                <th className="px-3 py-2">{t('Metric')}</th>
                {chosen.map((e, i) => <th key={e.id} className="px-3 py-2">{friendlyName(e.model)}{i === 0 ? ' (' + t('baseline') + ')' : ''}</th>)}
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {rows.map((r) => (
                <tr key={r.key} data-lab-compare-row={r.key}>
                  <td className="px-3 py-2 font-medium text-text-0">{t(r.label)}</td>
                  {r.values.map((v, i) => (
                    <td key={i} className="px-3 py-2 text-text-1">
                      {v}
                      {r.deltas[i] && <span className={`ml-2 text-xs ${r.deltas[i]!.includes('better') ? 'text-success' : r.deltas[i]!.includes('worse') ? 'text-danger' : 'text-text-2'}`} data-lab-delta>{r.deltas[i]}</span>}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}
