import { friendlyName, readableValue } from '../lib/displayLabels'
import { BarChart3, Play, RefreshCw, SlidersHorizontal } from '../lib/icons'
import { useCallback, useEffect, useRef, useState } from 'react'
import { useT } from '../lib/i18n'
import { BACKEND } from '../lib/api'
import { Link } from '../lib/router'
import FlamingSpeedometer from '../components/FlamingSpeedometer'
import { useBenchmarkTarget } from '../lib/useBenchmarkTarget'
import BenchRunControls from './BenchRunControls'
import ModelChatButton from '../components/ModelChat'
import ModelTuning from '../components/ModelTuning'
import { maxOptSettingDetail, maxOptSettingLabel, ROUTING_SCORE_NOTE, statusLabel } from '../lib/plainLabels'
import {
  LabComparePanel,
  LabHistoryPanel,
  LabSchedulePanel,
  type LabScheduleProps,
} from './BenchmarkLabPanels'
import {
  fetchBenchLabHistory,
  runHonestyBattery,
  type BenchLabHistoryEntry,
  type BenchLabSuite,
} from '../lib/nodeBenchLabApi'
import { actBenchReminder, fetchBenchReminder, type BenchReminderStatus } from '../lib/nodeBenchReminderApi'

export interface LabPanelBundle {
  history: BenchLabHistoryEntry[]
  reminder: BenchReminderStatus | null
  cardId: string | null
  compareIds: string[]
  copied: string | null
  onRunSelected: LabScheduleProps['onRunSelected']
  onReminderAction: LabScheduleProps['onReminderAction']
  onSelectCard: (id: string) => void
  onCompareFromCard: (id: string) => void
  onToggleCompare: (id: string) => void
  onCopy: (kind: 'markdown' | 'json', text: string) => void
}
import {
  applyCommunityMaxOpt,
  enableCommunityMaxOpt,
  exportCommunityBatch,
  fetchBenchPolicy,
  fetchBenchResults,
  fetchBenchRouting,
  fetchBenchStatus,
  fetchCommunityMaxOpt,
  fetchCommunityOptimize,
  fetchCommunityScout,
  intakeScoutTip,
  pickCommunityOption,
  revertCommunityMaxOpt,
  sendCommunityBatch,
  triggerBenchRun,
  updateBenchPolicy,
  type BenchMode,
  type BenchPolicy,
  type BenchPolicyPatch,
  type BenchResultsResponse,
  type BenchRoutingResponse,
  type BenchRunRequest,
  type BenchRunResponse,
  type BenchStatus,
  type CommunityMaxOptResponse,
  type CommunityOptimizeResponse,
  type CommunityScoutResponse,
} from '../lib/nodeBenchApi'

export type BenchTab = 'lab' | 'history' | 'compare' | 'overview' | 'policy' | 'results' | 'routing' | 'community'

export interface BenchViewData {
  status: BenchStatus | null
  policy: BenchPolicy | null
  results: BenchResultsResponse | null
  routing: BenchRoutingResponse | null
  scout?: CommunityScoutResponse | null
  optimize?: CommunityOptimizeResponse | null
  maxOpt?: CommunityMaxOptResponse | null
}

export interface BenchBodyProps {
  tab: BenchTab
  onTab: (tab: BenchTab) => void
  data: BenchViewData
  loading: boolean
  busy: boolean
  error: string | null
  notice: string | null
  lastRun: BenchRunResponse | null
  onRefresh: () => void
  onTriggerRun: (req: BenchRunRequest) => void
  onUpdatePolicy: (patch: BenchPolicyPatch) => void
  onIntakeTip?: (id: string, text: string) => void
  onPickOption?: (optionId: string) => void
  onEnableMaxOpt?: (enabled: boolean, signedAdmin: boolean) => void
  onApplyMaxOpt?: (key: string, value: string) => void
  onRevertMaxOpt?: () => void
  onExportCommunity?: () => void
  onSendCommunity?: (endpoint: string, useTor: boolean) => void
  lab?: LabPanelBundle
  t: (s: string) => string
}

const TABS: Array<{ id: BenchTab; label: string }> = [
  { id: 'lab', label: 'Schedule & Suites' },
  { id: 'history', label: 'History' },
  { id: 'compare', label: 'Compare' },
  { id: 'overview', label: 'Overview & Run' },
  { id: 'policy', label: 'Policy' },
  { id: 'routing', label: 'Routing Scores' },
  { id: 'community', label: 'Community Tuning' },
]

export function BenchPageBody({
  tab,
  onTab,
  data,
  loading,
  busy,
  error,
  notice,
  lastRun,
  onRefresh,
  onTriggerRun,
  onUpdatePolicy,
  onIntakeTip,
  onPickOption,
  onEnableMaxOpt,
  onApplyMaxOpt,
  onRevertMaxOpt,
  onExportCommunity,
  onSendCommunity,
  lab,
  t,
}: BenchBodyProps) {
  const pol = data.policy ?? data.status?.policy ?? null

  const { endpoint, model, setEndpoint, setModel } = useBenchmarkTarget()
  const [settings, setSettings] = useState('default')
  const [runningCategory] = useState<'generalized' | 'specialist' | null>(null)
  const [categoryNote, setCategoryNote] = useState<string | null>(null)
  const categoryRef = useRef<HTMLElement | null>(null)
  const [runModel] = useState('')
  // The two category cards at the top of Benchmark Lab start a run directly.
  // Generalized: built-in suite (speed, reasoning, context) plus the quick Honesty Battery.
  // Task specialist: built-in suite, whose coding, extraction and instruction tasks are the role-specific checks.
  const [chooserKind, setChooserKind] = useState<'generalized' | 'specialist' | null>(null)
  // The category cards open the chooser below, where the user picks tests and models.
  const startCategory = (kind: 'generalized' | 'specialist') => {
    setChooserKind(kind)
    setCategoryNote(null)
  }
  const [source, setSource] = useState<'suite' | 'private'>('suite')
  const [machineState, setMachineState] = useState<'idle' | 'busy'>('idle')
  const [override, setOverride] = useState(false)
  const [tipId, setTipId] = useState('')
  const [tipText, setTipText] = useState('')
  const [maxOptKey, setMaxOptKey] = useState('settings.speed_mode')
  const [maxOptVal, setMaxOptVal] = useState('balanced')
  const [signedAdmin, setSignedAdmin] = useState(true)
  const [communityEndpoint, setCommunityEndpoint] = useState('')
  const [useTor, setUseTor] = useState(false)

  const [mode, setMode] = useState<BenchMode>(pol?.mode ?? 'manual_only')
  const [enabled, setEnabled] = useState<boolean>(pol?.enabled ?? true)
  const [winStart, setWinStart] = useState(String(pol?.window_start_hour ?? 1))
  const [winEnd, setWinEnd] = useState(String(pol?.window_end_hour ?? 5))
  const [maxRuns, setMaxRuns] = useState(String(pol?.max_runs_per_day ?? 4))
  const [maxDur, setMaxDur] = useState(String(pol?.max_duration_sec_per_run ?? 120))
  const [maxPrompts, setMaxPrompts] = useState(String(pol?.max_prompts_per_run ?? 16))
  const [maxTokens, setMaxTokens] = useState(String(pol?.max_tokens_per_run ?? 8192))
  const [shareOpt, setShareOpt] = useState<boolean>(pol?.community_share_opt_in ?? false)

  const st = data.status
  const rows = data.results?.rows ?? []
  const scores = data.routing?.scores ?? []

  return (
    <div className="flex-1 overflow-y-auto bg-bg-2 p-6" data-bench-page>
      <div className="mx-auto max-w-6xl space-y-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex min-w-0 flex-1 items-start gap-3">
            <FlamingSpeedometer size={64} detailed />
            <div className="min-w-0">
            <h1 className="flex items-center gap-2 text-2xl font-bold text-text-0">
              {t('Benchmark Lab')}
            </h1>
            <p className="mt-1 text-sm text-text-2">
              {t('Benchmark loopback local models within the limits you set in Benchmark Policy. Community sharing is opt-in only and never auto-sends.')}
            </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
          <Link
            to="/models?tab=recommendations"
            className="inline-flex items-center gap-2 rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm font-medium text-text-0 hover:bg-bg-3"
            data-bench-recommendations-link
          >
            {t('Model Recommendations')}
          </Link>
          <button
            type="button"
            onClick={onRefresh}
            disabled={loading || busy}
            className="inline-flex items-center gap-2 rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50"
            data-bench-refresh
          >
            <RefreshCw size={15} className={loading ? 'animate-spin' : ''} />
            {t('Refresh')}
          </button>
          </div>
        </div>

        {error && (
          <div role="alert" className="rounded-lg border border-danger/40 bg-danger/10 px-4 py-3 text-sm text-danger" data-bench-error>
            {error}
          </div>
        )}
        {notice && (
          <div role="status" className="rounded-lg border border-success/40 bg-success/10 px-4 py-3 text-sm text-success" data-bench-notice>
            {notice}
          </div>
        )}

        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <div className="rounded-xl border border-line bg-bg-1 p-4">
            <div className="text-xs uppercase tracking-wide text-text-2">{t('Stored Results')}</div>
            <div className="mt-1 text-lg font-bold text-text-0" data-bench-stored>{st?.stored_results ?? rows.length}</div>
            <div className="mt-0.5 text-xs text-text-2">{friendlyName(st?.builtin_suite_version ?? 'builtin-v1')} ({st?.builtin_items ?? 0} {t('items')})</div>
          </div>
          <div className="rounded-xl border border-line bg-bg-1 p-4">
            <div className="text-xs uppercase tracking-wide text-text-2">{t('Runs Today')}</div>
            <div className="mt-1 text-lg font-bold text-text-0">{st?.runs_today ?? 0} / {pol?.max_runs_per_day ?? 4}</div>
            <div className="mt-0.5 text-xs text-text-2">{st?.run_in_progress ? t('Run active') : t('Idle')}</div>
          </div>
          <div className="rounded-xl border border-line bg-bg-1 p-4">
            <div className="text-xs uppercase tracking-wide text-text-2">{t('Policy Mode')}</div>
            <div className="mt-1 text-lg font-bold text-text-0">{benchModeLabel(pol?.mode ?? 'manual_only', t)}</div>
            <div className="mt-0.5 text-xs text-text-2">{pol?.enabled === false ? t('Disabled') : t('Enabled')}</div>
          </div>
          <div className="rounded-xl border border-line bg-bg-1 p-4">
            <div className="text-xs uppercase tracking-wide text-text-2">{t('Cheat Flags')}</div>
            <div className="mt-1 text-lg font-bold text-text-0">{st?.active_cheat_flags ?? 0}</div>
            <div className="mt-0.5 text-xs text-text-2">{t('Auto-send: OFF')}</div>
          </div>
        </div>

        <section className="grid gap-3 sm:grid-cols-2" data-benchmark-split ref={categoryRef}>
          <button
            type="button"
            onClick={() => startCategory('generalized')}
            aria-disabled={busy}
            className="rounded-xl border border-line bg-bg-1 p-4 space-y-1 text-left hover:border-accent hover:bg-bg-3"
            data-benchmark-category="generalized"
          >
            <div className="text-sm font-semibold text-text-0">{t('Generalized Benchmarks')}</div>
            <p className="text-xs text-text-2">
              {t('Baseline speed, reasoning, context fidelity, and the Honesty Battery across all candidate models.')}
            </p>
            <span className="inline-block pt-1 text-xs font-semibold text-accent">{t('Click to choose tests and models')}</span>
          </button>
          <button
            type="button"
            onClick={() => startCategory('specialist')}
            aria-disabled={busy}
            className="rounded-xl border border-line bg-bg-1 p-4 space-y-1 text-left hover:border-accent hover:bg-bg-3"
            data-benchmark-category="specialist"
          >
            <div className="text-sm font-semibold text-text-0">{t('Task-Specialist Benchmarks')}</div>
            <p className="text-xs text-text-2">
              {t('Role-specific evaluations for coding, triage, writing, tool use, and structured specialist jobs.')}
            </p>
            <span className="inline-block pt-1 text-xs font-semibold text-accent">{t('Click to choose tests and models')}</span>
          </button>
        </section>
        {(categoryNote || (busy && runningCategory)) && (
          <p role="status" className="rounded-lg border border-line bg-bg-1 px-4 py-3 text-sm text-text-1" data-benchmark-category-status>
            {busy && runningCategory
              ? (runningCategory === 'generalized' ? t('Running the Generalized benchmark on') + ' ' + runModel + '…' : t('Running the Task specialist benchmark on') + ' ' + runModel + '…')
              : categoryNote}
          </p>
        )}

        <BenchRunControls kind={chooserKind} fallbackEndpoint={endpoint} fallbackModel={model} t={t} onFinished={onRefresh} />

        <div className="flex flex-wrap gap-2 border-b border-line pb-2" role="tablist">
          {TABS.map((item) => (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={tab === item.id}
              onClick={() => onTab(item.id)}
              data-bench-tab={item.id}
              className={`rounded-lg px-3 py-1.5 text-sm font-medium transition-colors ${tab === item.id ? 'bg-accent text-white' : 'bg-bg-1 text-text-1 hover:bg-bg-3'}`}
            >
              {t(item.label)}
            </button>
          ))}
        </div>

        {tab === 'lab' && lab && (
          <LabSchedulePanel
            key={JSON.stringify([pol?.cadence, pol?.selected_suites, pol?.auto_run_on_new_model, pol?.enabled])}
            policy={pol}
            reminder={lab.reminder}
            busy={busy}
            onSave={onUpdatePolicy}
            onRunSelected={lab.onRunSelected}
            onReminderAction={lab.onReminderAction}
            t={t}
          />
        )}

        {tab === 'history' && lab && (
          <LabHistoryPanel
            entries={lab.history}
            selectedId={lab.cardId}
            onSelect={lab.onSelectCard}
            onCompare={lab.onCompareFromCard}
            copied={lab.copied}
            onCopy={lab.onCopy}
            t={t}
          />
        )}

        {tab === 'compare' && lab && (
          <LabComparePanel entries={lab.history} selectedIds={lab.compareIds} onToggle={lab.onToggleCompare} t={t} />
        )}

        {tab === 'overview' && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-line bg-bg-1 px-4 py-3 text-sm" data-bench-engine-link>
            <span className="text-text-1">{t('Engines are listed and managed in one place: Model Library, under Engines.')}</span>
            <a href="/models?tab=engines" className="rounded-md border border-line bg-bg-3 px-3 py-1.5 text-xs font-semibold text-text-0 hover:border-text-0" data-bench-open-engines>{t('Open Engines in Model Library')}</a>
          </div>
        )}

        {tab === 'overview' && (
          <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4" data-bench-run-panel>
            <div className="flex items-center gap-2 text-base font-semibold text-text-0">
              <Play size={18} className="text-accent" />
              {t('Trigger Local Benchmark Run')}
            </div>
            <p className="text-sm text-text-2">
              {t('Endpoints must be loopback (127.0.0.1 / localhost). Runs stay within your Benchmark Policy limits and stop cleanly when caps are reached.')}
            </p>
            <div className="grid gap-3 sm:grid-cols-3">
              <input value={endpoint} onChange={(e) => setEndpoint(e.target.value)} placeholder="http://127.0.0.1:8080" className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0 font-mono" />
              <input value={model} onChange={(e) => setModel(e.target.value)} placeholder={t('Model identifier')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
              <input value={settings} onChange={(e) => setSettings(e.target.value)} placeholder={t('Settings tag')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
            </div>
            <div className="flex flex-wrap items-center gap-4 text-sm text-text-1">
              <select value={source} onChange={(e) => setSource(e.target.value as 'suite' | 'private')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0">
                <option value="suite">{t('Built-in suite')}</option>
                <option value="private">{t('Private slice')}</option>
              </select>
              <select value={machineState} onChange={(e) => setMachineState(e.target.value as 'idle' | 'busy')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0">
                <option value="idle">{t('Machine idle')}</option>
                <option value="busy">{t('Machine busy')}</option>
              </select>
              <label className="inline-flex items-center gap-2">
                <input type="checkbox" checked={override} onChange={(e) => setOverride(e.target.checked)} />
                {t('Admin override')}
              </label>
              <button
                type="button"
                disabled={busy || !model.trim() || !endpoint.trim()}
                onClick={() => onTriggerRun({
                  endpoint: endpoint.trim(),
                  model: model.trim(),
                  settings: settings.trim(),
                  source,
                  machine_state: machineState,
                  override,
                })}
                className="rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white hover:opacity-90 disabled:opacity-50"
                data-bench-run-btn
              >
                {t('Run Benchmark')}
              </button>
            </div>
            {lastRun && (
              <div className="rounded-lg border border-line bg-bg-2 p-3 text-sm text-text-0 space-y-1">
                <div className="font-semibold">{friendlyName(lastRun.model)} · {friendlyName(lastRun.suite_version)}</div>
                <div className="text-xs text-text-2">
                  {t('Score')}: {lastRun.correct}/{lastRun.asked} · {t('Errors')}: {lastRun.errors} · {t('Tokens')}: {lastRun.tokens_used} · {lastRun.elapsed_ms} ms ({readableValue(lastRun.stopped_reason)})
                </div>
              </div>
            )}
          </section>
        )}

        {tab === 'policy' && (
          <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4" data-bench-policy-panel>
            <div className="flex items-center gap-2 text-base font-semibold text-text-0">
              <SlidersHorizontal size={18} className="text-accent" />
              {t('Benchmark Policy')}
            </div>
            <div className="grid gap-3 sm:grid-cols-3">
              <label className="space-y-1 text-xs text-text-2">
                <span>{t('Scheduling Mode')}</span>
                <select value={mode} onChange={(e) => setMode(e.target.value as BenchMode)} className="w-full rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0">
                  <option value="manual_only">{t('Only when I start it')}</option>
                  <option value="idle_only">{t('Only while the computer is idle')}</option>
                  <option value="window">{t('Only during set hours')}</option>
                </select>
              </label>
              <label className="space-y-1 text-xs text-text-2">
                <span>{t('Window Start Hour (0-23)')}</span>
                <input value={winStart} onChange={(e) => setWinStart(e.target.value)} className="w-full rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
              </label>
              <label className="space-y-1 text-xs text-text-2">
                <span>{t('Window End Hour (0-23)')}</span>
                <input value={winEnd} onChange={(e) => setWinEnd(e.target.value)} className="w-full rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
              </label>
              <label className="space-y-1 text-xs text-text-2">
                <span>{t('Max Runs / Day')}</span>
                <input value={maxRuns} onChange={(e) => setMaxRuns(e.target.value)} className="w-full rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
              </label>
              <label className="space-y-1 text-xs text-text-2">
                <span>{t('Max Duration (sec/run)')}</span>
                <input value={maxDur} onChange={(e) => setMaxDur(e.target.value)} className="w-full rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
              </label>
              <label className="space-y-1 text-xs text-text-2">
                <span>{t('Max Prompts / Run')}</span>
                <input value={maxPrompts} onChange={(e) => setMaxPrompts(e.target.value)} className="w-full rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
              </label>
              <label className="space-y-1 text-xs text-text-2">
                <span>{t('Max Tokens / Run')}</span>
                <input value={maxTokens} onChange={(e) => setMaxTokens(e.target.value)} className="w-full rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
              </label>
            </div>
            <div className="flex flex-wrap items-center gap-4 text-sm text-text-1">
              <label className="inline-flex items-center gap-2">
                <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
                {t('Benchmarker enabled')}
              </label>
              <label className="inline-flex items-center gap-2">
                <input type="checkbox" checked={shareOpt} onChange={(e) => setShareOpt(e.target.checked)} />
                {t('Allow manual community export (never auto-sent)')}
              </label>
              <button
                type="button"
                disabled={busy}
                onClick={() => onUpdatePolicy({
                  mode,
                  enabled,
                  window_start_hour: Number(winStart) || 0,
                  window_end_hour: Number(winEnd) || 0,
                  max_runs_per_day: Number(maxRuns) || 0,
                  max_duration_sec_per_run: Number(maxDur) || 120,
                  max_prompts_per_run: Number(maxPrompts) || 16,
                  max_tokens_per_run: Number(maxTokens) || 8192,
                  community_share_opt_in: shareOpt,
                })}
                className="rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white hover:opacity-90 disabled:opacity-50"
                data-bench-save-policy
              >
                {t('Save Policy')}
              </button>
            </div>
          </section>
        )}

        {(tab === 'history' || tab === 'results') && (
          <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4" data-bench-results-panel>
            <div className="flex items-center gap-2 text-base font-semibold text-text-0">
              <BarChart3 size={18} className="text-accent" />
              {t('Results History')} ({rows.length})
            </div>
            {rows.length === 0 ? (
              <p className="text-sm text-text-2">{t('No benchmark results recorded yet.')}</p>
            ) : (
              <div className="overflow-x-auto rounded-lg border border-line">
                <table className="w-full text-left text-sm">
                  <thead className="bg-bg-3 text-xs uppercase text-text-2">
                    <tr>
                      <th className="px-3 py-2">{t('Model')}</th>
                      <th className="px-3 py-2">{t('Category')}</th>
                      <th className="px-3 py-2">{t('Suite')}</th>
                      <th className="px-3 py-2">{t('Correctness')}</th>
                      <th className="px-3 py-2">{t('Real-World')}</th>
                      <th className="px-3 py-2">{t('Speed')}</th>
                      <th className="px-3 py-2">{t('Memory')}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line bg-bg-2">
                    {rows.map((r, i) => (
                      <tr key={`${r.key.model}-${readableValue(r.key.category)}-${i}`}>
                        <td className="px-3 py-2 font-medium text-text-0">{friendlyName(r.key.model)} <ModelChatButton benchmarkModel={r.key.model} /></td>
                        <td className="px-3 py-2 text-text-1">{readableValue(r.key.category)}{r.key.subtype ? `/${readableValue(r.key.subtype)}` : ''}</td>
                        <td className="px-3 py-2 text-xs text-text-2">{friendlyName(r.key.suite_version)}</td>
                        <td className="px-3 py-2 text-text-0">{r.suite_correctness.value} ({r.suite_correctness.samples})</td>
                        <td className="px-3 py-2 text-text-1">{r.real_world_outcome.value} ({r.real_world_outcome.samples})</td>
                        <td className="px-3 py-2 text-text-1">{r.speed.value}</td>
                        <td className="px-3 py-2 text-text-1">{r.memory.value}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        )}

        {tab === 'routing' && (
          <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4" data-bench-routing-panel>
            <div className="text-base font-semibold text-text-0">{t('Routing Scores')}</div>
            <p className="text-xs text-text-2">{t(ROUTING_SCORE_NOTE)}</p>
            {scores.length === 0 ? (
              <div className="space-y-2" data-bench-routing-empty>
                <p className="text-sm text-text-2">{t('No routing scores yet. To get scores, run a Generalized or Task specialist benchmark on one of your models.')}</p>
                <div className="flex flex-wrap gap-2">
                  <button type="button" className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs font-semibold text-text-0 hover:border-accent" data-bench-routing-goto="generalized" onClick={() => { categoryRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' }); (categoryRef.current?.querySelector('[data-benchmark-category="generalized"]') as HTMLElement | null)?.focus() }}>{t('Go to Generalized Benchmarks')}</button>
                  <button type="button" className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs font-semibold text-text-0 hover:border-accent" data-bench-routing-goto="specialist" onClick={() => { categoryRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' }); (categoryRef.current?.querySelector('[data-benchmark-category="specialist"]') as HTMLElement | null)?.focus() }}>{t('Go to Task-Specialist Benchmarks')}</button>
                </div>
              </div>
            ) : (
              <div className="overflow-x-auto rounded-lg border border-line">
                <table className="w-full text-left text-sm">
                  <thead className="bg-bg-3 text-xs uppercase text-text-2">
                    <tr>
                      <th className="px-3 py-2">{t('Model')}</th>
                      <th className="px-3 py-2">{t('Category')}</th>
                      <th className="px-3 py-2">{t('Routing Score')}</th>
                      <th className="px-3 py-2">{t('Suite Score')}</th>
                      <th className="px-3 py-2">{t('Cheat Status')}</th>
                      <th className="px-3 py-2">{t('Style Fit')}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line bg-bg-2">
                    {scores.map((s, i) => (
                      <tr key={`${s.model}-${s.category}-${i}`}>
                        <td className="px-3 py-2 font-medium text-text-0">{friendlyName(s.model)}</td>
                        <td className="px-3 py-2 text-text-1">{readableValue(s.category)}</td>
                        <td className="px-3 py-2 font-semibold text-text-0">{s.routing_score.toFixed(2)}</td>
                        <td className="px-3 py-2 text-text-1">{s.suite_score.toFixed(2)}</td>
                        <td className="px-3 py-2 text-text-1">{s.cheat_status} (×{s.cheat_penalty.toFixed(2)})</td>
                        <td className="px-3 py-2 text-text-1">{s.style_fit_samples > 0 ? s.style_fit.toFixed(2) : '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        )}

        {tab === 'community' && (
          <section className="space-y-4" data-bench-community-panel>
            {/* Scout Tips */}
            <div className="rounded-xl border border-line bg-bg-1 p-5 space-y-3">
              <div className="text-base font-semibold text-text-0">{t('Scout Tips')}</div>
              <p className="text-xs text-text-2">
                {t('New model and settings tips arrive as untrusted plain text and become offers only after a passing local idle-time test.')}
              </p>
              <div className="flex flex-wrap gap-2">
                <input
                  value={tipId}
                  onChange={(e) => setTipId(e.target.value)}
                  placeholder={t('Tip ID')}
                  className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-sm text-text-0"
                />
                <input
                  value={tipText}
                  onChange={(e) => setTipText(e.target.value)}
                  placeholder={t('Plain-text tip description')}
                  className="min-w-[240px] flex-1 rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-sm text-text-0"
                />
                <button
                  type="button"
                  disabled={busy || !tipId.trim() || !tipText.trim()}
                  onClick={() => { onIntakeTip?.(tipId.trim(), tipText.trim()); setTipId(''); setTipText('') }}
                  className="rounded-lg bg-accent px-3 py-1.5 text-sm font-medium text-white disabled:opacity-50"
                >
                  {t('Intake Tip')}
                </button>
              </div>
              {(data.scout?.tips ?? []).length === 0 ? (
                <p className="text-sm text-text-2">{t('No scout tips recorded yet.')}</p>
              ) : (
                <ul className="divide-y divide-line rounded-lg border border-line bg-bg-2 text-sm">
                  {(data.scout?.tips ?? []).map((tip) => (
                    <li key={tip.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                      <div>
                        <span className="font-medium text-text-0">{tip.id}</span>
                        <span className="ml-2 text-xs uppercase text-text-2">[{statusLabel(tip.status)}]</span>
                        <div className="text-xs text-text-1">{tip.text}</div>
                      </div>
                      {tip.status === 'unproven' && (
                        <span className="text-xs text-text-2">{t('No test has been run for this tip.')}</span>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </div>

            {BACKEND === 'go' && <ModelTuning />}

            {/* Daily Optimization */}
            <div className="rounded-xl border border-line bg-bg-1 p-5 space-y-3">
              <div className="text-base font-semibold text-text-0">{t('Daily Optimization')}</div>
              <p className="text-xs text-text-2">
                {t('Options that widen permissions, caps, or cloud use are automatically dropped. Model changes always require passkey approval.')}
              </p>
              {(data.optimize?.options ?? []).length === 0 ? (
                <p className="text-sm text-text-2">{t('No daily recommendations loaded.')}</p>
              ) : (
                <ul className="divide-y divide-line rounded-lg border border-line bg-bg-2 text-sm">
                  {(data.optimize?.options ?? []).map((opt) => (
                    <li key={opt.ID} className="flex items-center justify-between gap-2 px-3 py-2">
                      <div>
                        <span className="font-medium text-text-0">{opt.Label}</span>
                        <span className="ml-2 text-xs uppercase text-text-2">({opt.Kind})</span>
                      </div>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => onPickOption?.(opt.ID)}
                        className="rounded-md border border-line bg-bg-1 px-2.5 py-1 text-xs font-medium text-text-0 hover:bg-bg-3"
                      >
                        {opt.Kind === 'model' ? t('Request Passkey Approval') : t('Pick Tweak')}
                      </button>
                    </li>
                  ))}
                </ul>
              )}
              {(data.optimize?.drops ?? []).length > 0 && (
                <div className="text-xs text-text-2">
                  {t('Dropped widening options:')} {(data.optimize?.drops ?? []).map((d) => `${d.ID} (${d.Reason})`).join(', ')}
                </div>
              )}
            </div>

            {/* Maximum Optimization */}
            <div className="rounded-xl border border-line bg-bg-1 p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="text-base font-semibold text-text-0">{t('Maximum Optimization')}</div>
                  <p className="text-xs text-text-2">
                    {t('Allowlisted settings tuning only—applied strictly after a passing local idle-time A/B test, with one-click revert. Model swaps are never auto-applied.')}
                  </p>
                </div>
                <span className="rounded-full border border-line bg-bg-2 px-2.5 py-1 text-xs font-medium text-text-0">
                  {data.maxOpt?.active ? t('Active') : t('Disabled')}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-3 text-sm">
                <label className="flex items-center gap-1.5 text-text-1">
                  <input type="checkbox" checked={signedAdmin} onChange={(e) => setSignedAdmin(e.target.checked)} />
                  {t('Signed admin approval')}
                </label>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => onEnableMaxOpt?.(!data.maxOpt?.enabled, signedAdmin)}
                  className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs font-medium text-text-0 hover:bg-bg-3"
                >
                  {data.maxOpt?.enabled ? t('Disable Maximum Optimization') : t('Enable Maximum Optimization')}
                </button>
                <button
                  type="button"
                  disabled={busy || (data.maxOpt?.applied?.length ?? 0) === 0}
                  onClick={() => onRevertMaxOpt?.()}
                  className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs font-medium text-text-0 disabled:opacity-50"
                >
                  {t('Revert Last Tweak')}
                </button>
              </div>
              <div className="flex flex-wrap gap-2">
                <select
                  value={maxOptKey}
                  onChange={(e) => setMaxOptKey(e.target.value)}
                  className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-sm text-text-0"
                >
                  {(data.maxOpt?.allowlist ?? ['settings.speed_mode']).map((k) => (
                    <option key={k} value={k} title={maxOptSettingDetail(k)}>{maxOptSettingLabel(k)}</option>
                  ))}
                </select>
                <input
                  value={maxOptVal}
                  onChange={(e) => setMaxOptVal(e.target.value)}
                  placeholder={t('New value')}
                  className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-sm text-text-0"
                />
                <button
                  type="button"
                  disabled
                  onClick={() => onApplyMaxOpt?.(maxOptKey, maxOptVal)}
                  className="rounded-lg bg-accent px-3 py-1.5 text-sm font-medium text-white disabled:opacity-50"
                >
                  {t('Apply')}
                </button>
              </div>
              <p className="text-xs text-text-2" data-bench-tuning-untested>
                {t('This setting cannot be applied here because no A/B test has been run.')}
              </p>
            </div>

            {/* Community Sync (Direct HTTPS, Stripped Headers) */}
            <div className="rounded-xl border border-line bg-bg-1 p-5 space-y-3">
              <div className="text-base font-semibold text-text-0">{t('Community Sync (Direct HTTPS, Stripped Headers)')}</div>
              <p className="text-xs text-text-2">
                {t('Opt-in submissions use direct HTTPS by default with all identifying headers stripped (no cookies, no user-agent, no node ID, no X-Forwarded-For) under a strict zero-IP-logging collector policy. Optional proxy/Tor transport is available for power users.')}
              </p>
              <div className="flex flex-wrap items-center gap-2">
                <input
                  value={communityEndpoint}
                  onChange={(e) => setCommunityEndpoint(e.target.value)}
                  placeholder={t('Collector HTTPS endpoint')}
                  className="min-w-[260px] flex-1 rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-sm text-text-0"
                />
                <label className="flex items-center gap-1.5 text-xs text-text-1">
                  <input type="checkbox" checked={useTor} onChange={(e) => setUseTor(e.target.checked)} />
                  {t('Use optional proxy/Tor')}
                </label>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => onExportCommunity?.()}
                  className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs font-medium text-text-0"
                >
                  {t('Build Local Export')}
                </button>
                <button
                  type="button"
                  disabled={busy || !communityEndpoint.trim()}
                  onClick={() => onSendCommunity?.(communityEndpoint.trim(), useTor)}
                  className="rounded-lg bg-accent px-3 py-1.5 text-xs font-medium text-white disabled:opacity-50"
                >
                  {t('Send Batch')}
                </button>
              </div>
            </div>
          </section>
        )}
      </div>
    </div>
  )
}

export default function BenchPage() {
  const t = useT()
  const [tab, setTab] = useState<BenchTab>(() => typeof window !== 'undefined' && new URLSearchParams(window.location.search).get('tune') ? 'community' : 'lab')
  const [data, setData] = useState<BenchViewData>({ status: null, policy: null, results: null, routing: null })
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [lastRun, setLastRun] = useState<BenchRunResponse | null>(null)
  const [history, setHistory] = useState<BenchLabHistoryEntry[]>([])
  const [reminder, setReminder] = useState<BenchReminderStatus | null>(null)
  const [cardId, setCardId] = useState<string | null>(null)
  const [compareIds, setCompareIds] = useState<string[]>([])
  const [copied, setCopied] = useState<string | null>(null)

  const refresh = useCallback(async (keepError = false) => {
    setLoading(true)
    if (!keepError) setError(null)
    try {
      const [status, polRes, results, routing, scout, optimize, maxOpt] = await Promise.all([
        fetchBenchStatus(),
        fetchBenchPolicy(),
        fetchBenchResults(),
        fetchBenchRouting(),
        fetchCommunityScout(),
        fetchCommunityOptimize(),
        fetchCommunityMaxOpt(),
      ])
      setData({ status, policy: polRes.policy, results, routing, scout, optimize, maxOpt })
      // Benchmark Lab data is optional: an older node without these routes still shows the classic tabs.
      try {
        const h = await fetchBenchLabHistory()
        setHistory(h.entries ?? [])
      } catch {
        setHistory([])
      }
      try {
        setReminder(await fetchBenchReminder())
      } catch {
        setReminder(null)
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : t('Failed to load benchmarker status'))
    } finally {
      setLoading(false)
    }
  }, [t])

  useEffect(() => { void refresh() }, [refresh])

  let pendingLabNotice: string | null = null
  const setPendingLabNotice = (s: string) => { pendingLabNotice = s }
  const runAction = async (fn: () => Promise<void>, okMsg: string) => {
    setBusy(true)
    setError(null)
    setNotice(null)
    pendingLabNotice = null
    try {
      await fn()
      setNotice(pendingLabNotice ?? okMsg)
    } catch (e) {
      setError(e instanceof Error ? e.message : t('Action failed'))
    } finally {
      // A later step can fail after an earlier benchmark already stored a result.
      // Reload the counts either way, so Stored Results and Runs Today update
      // as soon as the run ends.
      await refresh(true)
      setBusy(false)
    }
  }

  return (
    <BenchPageBody
      tab={tab}
      onTab={setTab}
      data={data}
      loading={loading}
      busy={busy}
      error={error}
      notice={notice}
      lastRun={lastRun}
      onRefresh={() => void refresh()}
      onTriggerRun={(req) => void runAction(async () => { setLastRun(await triggerBenchRun(req)) }, t('Benchmark run finished.'))}
      onUpdatePolicy={(patch) => void runAction(async () => { await updateBenchPolicy(patch) }, t('Benchmark policy saved.'))}
      onIntakeTip={(id, text) => void runAction(async () => { await intakeScoutTip(id, text) }, t('Scout tip recorded as unproven.'))}
      onPickOption={(id) => void runAction(async () => {
        const res = await pickCommunityOption(id)
        if (res.needs_passkey_approval) throw new Error(t('Model option requires passkey approval (never auto-applied).'))
      }, t('Daily optimization option picked.'))}
      onEnableMaxOpt={(en, sig) => void runAction(async () => { await enableCommunityMaxOpt(en, sig) }, en ? t('Maximum optimization enabled.') : t('Maximum optimization disabled.'))}
      onApplyMaxOpt={(k, v) => void runAction(async () => { await applyCommunityMaxOpt(k, v) }, t('Tweak applied.'))}
      onRevertMaxOpt={() => void runAction(async () => { await revertCommunityMaxOpt() }, t('Reverted last applied tweak.'))}
      onExportCommunity={() => void runAction(async () => { await exportCommunityBatch() }, t('Built local privacy-scrubbed export batch.'))}
      onSendCommunity={(ep, tor) => void runAction(async () => { await sendCommunityBatch(ep, tor) }, t('Community batch sent over stripped-header HTTPS.'))}
      lab={{
        history,
        reminder,
        cardId,
        compareIds,
        copied,
        onSelectCard: setCardId,
        onCompareFromCard: (id) => {
          setCompareIds((ids) => (ids.includes(id) ? ids : [id, ...ids]))
          setTab('compare')
        },
        onToggleCompare: (id) => setCompareIds((ids) => (ids.includes(id) ? ids.filter((x) => x !== id) : [...ids, id])),
        onCopy: (kind, text) => {
          const label = kind === 'markdown' ? t('Copied Markdown card.') : t('Copied JSON card.')
          if (typeof navigator !== 'undefined' && navigator.clipboard) {
            navigator.clipboard.writeText(text).then(() => setCopied(label), () => setCopied(t('Copy failed; select and copy manually.')))
          } else {
            setCopied(t('Clipboard unavailable in this browser.'))
          }
        },
        onReminderAction: (action) => void runAction(async () => {
          setReminder(await actBenchReminder(action, action === 'snooze' ? 7 : undefined))
        }, t('Reminder settings updated.')),
        onRunSelected: (suites: BenchLabSuite[], target) => void runAction(async () => {
          const done: string[] = []
          const skipped: string[] = []
          const wantsSuite = suites.some((x) => x === 'speed' || x === 'coding' || x === 'track_standardized')
          if (wantsSuite) {
            await triggerBenchRun({ endpoint: target.endpoint, model: target.model, settings: target.settings, source: 'suite', machine_state: 'idle' })
            done.push(t('suite'))
          }
          const honestyModes: Array<'quick' | 'full'> = []
          if (suites.includes('honesty_quick')) honestyModes.push('quick')
          if (suites.includes('honesty_full')) honestyModes.push('full')
          for (const mode of honestyModes) {
            await runHonestyBattery({
              endpoint: target.endpoint,
              model: target.model,
              settings: target.settings,
              mode,
              quant: target.quant || undefined,
              hardware_class: target.hardware || undefined,
              machine_state: 'idle',
            })
            done.push(t('Honesty Battery') + ' (' + mode + ')')
          }
          if (suites.includes('fair_team')) skipped.push(t('Fair Team Benchmark is scored from recorded Team Board arms'))
          if (suites.includes('track_realworld')) skipped.push(t('Track 1 real-world summary is passive'))
          if (done.length === 0 && skipped.length === 0) throw new Error(t('Select at least one runnable benchmark.'))
          setPendingLabNotice([done.length ? t('Finished') + ': ' + done.join(', ') : '', skipped.length ? t('Not run from here') + ': ' + skipped.join('; ') : ''].filter(Boolean).join('. '))
        }, t('Selected benchmarks finished.')),
      }}
      t={t}
    />
  )
}

/** Plain-English name for a benchmark scheduling mode. */
function benchModeLabel(mode: string, t: (s: string) => string): string {
  const map: Record<string, string> = { manual_only: 'Only when I start it', idle_only: 'Only while the computer is idle', window: 'Only during set hours' }
  return t(map[mode] ?? mode.replace(/_/g, ' '))
}
