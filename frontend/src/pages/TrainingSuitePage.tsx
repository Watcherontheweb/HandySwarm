import TrainingScheduleStatus from '../components/TrainingScheduleStatus'
import {
  CheckCircle2,
  Cpu,
  Database,
  GraduationCap,
  HardDrive,
  Layers,
  Lock,
  MessageSquare,
  Play,
  RefreshCw,
  RotateCcw,
  Share2,
  ShieldAlert,
  SlidersHorizontal,
  Trash2,
} from '../lib/icons'
import { useCallback, useEffect, useState } from 'react'

// isWindowsDesktop reports whether this page runs on Windows, so path examples match the computer.
function isWindowsDesktop(): boolean {
  if (typeof navigator === 'undefined') return false
  const nav = navigator as Navigator & { userAgentData?: { platform?: string } }
  const platform = [nav.userAgentData?.platform, navigator.platform, navigator.userAgent].filter(Boolean).join(' ')
  return /win/i.test(platform)
}
import { useNavigate } from '../lib/router'
import { useT, getLocale, t as trainingT } from '../lib/i18n'
import { trainingBlockerText, statusLabel } from '../lib/plainLabels'
import { friendlyName, readableMessage, readableValue } from '../lib/displayLabels'
import {
  deleteTrainingDatasetItem,
  exportCommunityAdapterBundle,
  exportTrainingDataset,
  fetchTrainingAdapterComparison,
  fetchTrainingAdapters,
  fetchTrainingDataset,
  fetchTrainingPolicy,
  fetchTrainingRuns,
  fetchTrainingStorage,
  moveTrainingStorage,
  promoteTrainingAdapter,
  purgeTrainingDatasetRange,
  rollbackTrainingAdapter,
  startTrainingRun,
  updateTrainingPolicy,
  type AdapterComparison,
  type AdapterRecord,
  type AnonymizationLevel,
  type CommunityBundle,
  type DatasetOverview,
  type OverflowMode,
  type PreflightResult,
  type PurgeRange,
  type RetentionMode,
  type TrainWhen,
  type TrainingActivationMode,
  type TrainingPolicy,
  type TrainingPolicyPatch,
  type TrainingRunRecord,
} from '../lib/nodeTrainingApi'

function trainingWarningText(warning: string): string {
  const m = /^Policy max VRAM \((\d+) GB\) exceeds detected VRAM \((\d+) GB\); offload will spill to system RAM\.$/.exec(warning)
  if (m && getLocale() === 'zh') return '设置中的显存上限（' + m[1] + ' GB）超过检测到的显存（' + m[2] + ' GB）；超出部分将使用系统内存。'
  if (m && getLocale() !== 'en') return trainingT('Policy max VRAM ({max} GB) exceeds detected VRAM ({detected} GB); offload will spill to system RAM.', { max: m[1], detected: m[2] })
  return readableMessage(warning)
}

const SCOPE_CATEGORIES = ['coding', 'writing', 'research', 'general', 'chat'] as const

export interface TrainingSuiteViewData {
  policy: TrainingPolicy | null
  dataset: DatasetOverview | null
  runs: TrainingRunRecord[]
  preflight: PreflightResult | null
  adapters: AdapterRecord[]
  active: Record<string, string>
  comparison: AdapterComparison | null
  communityBundle: CommunityBundle | null
}

export interface TrainingSuiteBodyProps {
  data: TrainingSuiteViewData
  loading: boolean
  busy: boolean
  error: string | null
  notice: string | null
  noticeBlocked?: boolean
  onRefresh: () => void
  onSavePolicy: (patch: TrainingPolicyPatch) => void
  onExportDataset: (model: string) => void
  onPurgeRange: (range: PurgeRange, days?: number) => void
  onDeleteItem: (id: string) => void
  onStartRun: (model: string, baseQuant: string) => void
  onSelectCompare: (adapterId: string) => void
  onPromote: (adapterId: string) => void
  onRollback: (adapterId: string) => void
  onExportCommunityBundle: (adapterId: string) => void
  onDiscussAdvisor: (prompt: string) => void
  t: (s: string, vars?: Record<string, string | number>) => string
}

function pct(v: number): string {
  return (v * 100).toFixed(1) + '%'
}

function signedPct(v: number): string {
  const n = v * 100
  return (n >= 0 ? '+' : '') + n.toFixed(1) + '%'
}

function formatBytes(b: number): string {
  if (!b || b <= 0) return '0 B'
  if (b < 1024) return b + ' B'
  if (b < 1024 * 1024) return (b / 1024).toFixed(1) + ' KB'
  if (b < 1024 * 1024 * 1024) return (b / (1024 * 1024)).toFixed(2) + ' MB'
  return (b / (1024 * 1024 * 1024)).toFixed(2) + ' GB'
}

function parseCsvList(s: string): string[] {
  return s
    .split(',')
    .map((x) => x.trim())
    .filter(Boolean)
}

function statusPillClass(status: string): string {
  switch (status) {
    case 'active':
    case 'completed':
      return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
    case 'awaiting_review':
      return 'bg-amber-500/15 text-amber-300 border-amber-500/30'
    case 'rejected':
    case 'blocked':
    case 'failed':
      return 'bg-rose-500/15 text-rose-300 border-rose-500/30'
    default:
      return 'bg-bg-3 text-text-1 border-line'
  }
}

export function TrainingSuiteBody({
  data,
  loading,
  busy,
  error,
  notice,
  noticeBlocked,
  onRefresh,
  onSavePolicy,
  onExportDataset,
  onPurgeRange,
  onDeleteItem,
  onStartRun,
  onSelectCompare,
  onPromote,
  onRollback,
  onExportCommunityBundle,
  onDiscussAdvisor,
  t,
}: TrainingSuiteBodyProps) {
  const pol = data.policy
  const [enabled, setEnabled] = useState(pol?.enabled ?? false)
  const [optInOnly, setOptInOnly] = useState(pol?.opt_in_new_tasks_only ?? true)
  const [activationMode, setActivationMode] = useState<TrainingActivationMode>(pol?.activation_mode ?? 'manual_review')
  const [, setIdleOnly] = useState(pol?.idle_only ?? true)
  const [trainWhen, setTrainWhen] = useState<TrainWhen>(pol?.train_when || (pol?.idle_only === false ? 'scheduled' : 'idle'))
  const [stripSecrets, setStripSecrets] = useState(pol?.strip_secrets ?? true)
  const [startMinute, setStartMinute] = useState(String(pol?.downtime_windows?.[0]?.start_minute ?? 0))
  const [endMinute, setEndMinute] = useState(String(pol?.downtime_windows?.[0]?.end_minute ?? 0))
  const [schedDays, setSchedDays] = useState<number[]>(pol?.downtime_windows?.[0]?.days_of_week ?? [])
  const [startHour, setStartHour] = useState(String(pol?.downtime_windows?.[0]?.start_hour ?? 1))
  const [endHour, setEndHour] = useState(String(pol?.downtime_windows?.[0]?.end_hour ?? 5))
  const [maxVram, setMaxVram] = useState(String(pol?.max_vram_gb ?? 8))
  const [maxRam, setMaxRam] = useState(String(pol?.max_ram_gb ?? 32))
  const [trainerPath, setTrainerPath] = useState(pol?.external_trainer_path ?? '')

  // User-defined privacy, scope, retention & storage cap controls
  const [optedInCategories, setOptedInCategories] = useState<string[]>(pol?.opted_in_categories ?? [])
  const [optedInBotsText, setOptedInBotsText] = useState((pol?.opted_in_bots ?? []).join(', '))
  const [excludeBotsText, setExcludeBotsText] = useState((pol?.exclude_bots ?? []).join(', '))
  const [anonymizationLevel, setAnonymizationLevel] = useState<AnonymizationLevel>(pol?.anonymization_level ?? 'strict')
  const [retentionMode, setRetentionMode] = useState<RetentionMode>(pol?.retention_mode ?? 'keep_local')
  const [retentionDays, setRetentionDays] = useState(String(pol?.retention_days ?? 30))
  const [storageCapGb, setStorageCapGb] = useState(String(pol?.storage_cap_gb ?? 2.0))
  const [overflowMode, setOverflowMode] = useState<OverflowMode>(pol?.overflow_mode ?? 'rank_by_usefulness')
  const [purgeOlderDays, setPurgeOlderDays] = useState('30')

  const [runModel, setRunModel] = useState('local-q4-coder')
  const [customRunModel, setCustomRunModel] = useState(false)
  const [runQuant, setRunQuant] = useState('UD-Q4_K_XL')
  const [advisorDraft, setAdvisorDraft] = useState<string | null>(null)

  useEffect(() => {
    if (!pol) return
    setEnabled(pol.enabled)
    setOptInOnly(pol.opt_in_new_tasks_only)
    setActivationMode(pol.activation_mode)
    setIdleOnly(pol.idle_only)
    setTrainWhen(pol.train_when || (pol.idle_only === false ? 'scheduled' : 'idle'))
    setStripSecrets(pol.strip_secrets ?? true)
    setStartMinute(String(pol.downtime_windows?.[0]?.start_minute ?? 0))
    setEndMinute(String(pol.downtime_windows?.[0]?.end_minute ?? 0))
    setSchedDays(pol.downtime_windows?.[0]?.days_of_week ?? [])
    setStartHour(String(pol.downtime_windows?.[0]?.start_hour ?? 1))
    setEndHour(String(pol.downtime_windows?.[0]?.end_hour ?? 5))
    setMaxVram(String(pol.max_vram_gb))
    setMaxRam(String(pol.max_ram_gb))
    setTrainerPath(pol.external_trainer_path ?? '')
    setOptedInCategories(pol.opted_in_categories ?? [])
    setOptedInBotsText((pol.opted_in_bots ?? []).join(', '))
    setExcludeBotsText((pol.exclude_bots ?? []).join(', '))
    setAnonymizationLevel(pol.anonymization_level ?? 'strict')
    setRetentionMode(pol.retention_mode ?? 'keep_local')
    setRetentionDays(String(pol.retention_days ?? 30))
    setStorageCapGb(String(pol.storage_cap_gb ?? 2.0))
    setOverflowMode(pol.overflow_mode ?? 'rank_by_usefulness')
  }, [pol])

  const toggleCategory = (cat: string) => {
    setOptedInCategories((prev) => (prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat]))
  }

  const cmp = data.comparison
  const latestDs = data.dataset?.latest_manifest ?? null
  const datasetItems = data.dataset?.items ?? []
  const bundle = data.communityBundle

  return (
    <div className="flex-1 overflow-y-auto bg-bg-0 p-6" data-training-suite-page>
      <div className="mx-auto max-w-6xl space-y-6">
        <header className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-accent/15 text-accent">
              <GraduationCap size={22} />
            </div>
            <div>
              <h1 className="text-xl font-bold text-text-0">{t('Training Suite')}</h1>
              <p className="text-xs text-text-2">
                {t('Strictly local, opt-in LoRA training during downtime. You control what data is stored, how it is anonymized, when it is purged, and whether proven adapters are shared with the community.')}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onRefresh}
            disabled={loading || busy}
            className="inline-flex items-center gap-2 rounded-lg border border-line bg-bg-1 px-3 py-2 text-xs font-medium text-text-0 hover:bg-bg-2 disabled:opacity-50"
          >
            <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
            {t('Refresh')}
          </button>
        </header>

        {error && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200" data-training-error>
            {error}
          </div>
        )}
        {notice && (
          <div role="status" className={'rounded-xl border px-4 py-3 text-sm ' + (noticeBlocked ? 'border-amber-500/40 bg-amber-500/10 text-amber-200' : 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200')} data-training-notice={noticeBlocked ? 'blocked' : ''}>
            {notice}
          </div>
        )}

        {/* 1. Policy: Schedule, Scope, Anonymization, Retention, Storage Cap & Activation Mode */}
        <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-5" data-training-policy-panel>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-base font-semibold text-text-0">
              <SlidersHorizontal size={18} className="text-accent" />
              {t('Training Policy: Schedule, Privacy, Retention & Storage Cap')}
            </div>
            <span className={'rounded-full border px-2.5 py-0.5 text-xs font-medium ' + (enabled ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' : 'bg-bg-3 text-text-2 border-line')} data-training-enabled-badge>
              {enabled ? t('Opted in (local only)') : t('Off by default')}
            </span>
          </div>

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            <label className="flex items-center gap-2 rounded-lg border border-line bg-bg-2 px-3 py-2 text-xs text-text-0">
              <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} data-training-enabled-toggle />
              <span>{t('Enable local Training Suite')}</span>
            </label>
            <label className="flex items-center gap-2 rounded-lg border border-line bg-bg-2 px-3 py-2 text-xs text-text-0">
              <input type="checkbox" checked={optInOnly} onChange={(e) => setOptInOnly(e.target.checked)} />
              <span>{t('Opt-in new tasks only')}</span>
            </label>
            <div className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-xs text-text-0 space-y-1" data-training-when>
              <span className="font-semibold">{t('When to train')}</span>
              {([['idle', t('Automatic idle detection')], ['scheduled', t('Scheduled times')], ['both', t('Both (scheduled and only while idle)')]] as Array<[TrainWhen, string]>).map(([v, label]) => (
                <label key={v} className="flex items-center gap-2">
                  <input type="radio" name="train_when" checked={trainWhen === v} onChange={() => { setTrainWhen(v); setIdleOnly(v !== 'scheduled') }} data-train-when={v} />
                  <span>{t(label)}</span>
                </label>
              ))}
              <TrainingScheduleStatus t={t} />
            </div>
            <div className="flex items-center gap-2 rounded-lg border border-line bg-bg-2 px-3 py-2 text-xs text-text-1">
              <Cpu size={14} className="text-accent shrink-0" />
              <span>{t('External Apache-2.0 trainer only (never bundled)')}</span>
            </div>
          </div>

          {/* 1A. User-Defined Data Scope */}
          <div className="rounded-lg border border-line bg-bg-2 p-3 space-y-3" data-training-scope-panel>
            <div>
              <div className="text-xs font-semibold text-text-0">{t('1. What Data Gets Stored (Opt-In Scope)')}</div>
              <p className="text-[11px] text-text-2">
                {t('Pick specific task categories to store, or leave all unchecked to allow any opted-in task while enabled. You can also restrict or exclude specific bots.')}
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              {SCOPE_CATEGORIES.map((cat) => (
                <label
                  key={cat}
                  className={'inline-flex cursor-pointer items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs ' + (optedInCategories.includes(cat) ? 'border-accent bg-accent/15 text-text-0' : 'border-line bg-bg-1 text-text-1')}
                >
                  <input
                    type="checkbox"
                    checked={optedInCategories.includes(cat)}
                    onChange={() => toggleCategory(cat)}
                    data-scope-category={cat}
                  />
                  <span>{t(cat.charAt(0).toUpperCase() + cat.slice(1))}</span>
                </label>
              ))}
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="space-y-1 text-xs text-text-2">
                <span>{t('Opted-in Bots (comma-separated, optional allowlist)')}</span>
                <input
                  value={optedInBotsText}
                  onChange={(e) => setOptedInBotsText(e.target.value)}
                  placeholder="coder-bot, research-bot"
                  data-scope-opted-bots
                  className="w-full rounded-lg border border-line bg-bg-1 px-3 py-1.5 text-xs text-text-0"
                />
              </label>
              <label className="space-y-1 text-xs text-text-2">
                <span>{t('Excluded Bots (comma-separated, never captured)')}</span>
                <input
                  value={excludeBotsText}
                  onChange={(e) => setExcludeBotsText(e.target.value)}
                  placeholder="personal-bot"
                  data-scope-exclude-bots
                  className="w-full rounded-lg border border-line bg-bg-1 px-3 py-1.5 text-xs text-text-0"
                />
              </label>
            </div>
          </div>

          {/* 1B. User-Defined Anonymization Level */}
          <div className="rounded-lg border border-line bg-bg-2 p-3 space-y-2.5" data-training-anonymization-panel>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs font-semibold text-text-0">{t('2. Anonymization Level (Privacy vs. Usefulness Trade-off)')}</div>
              <span className="inline-flex items-center gap-1 text-[11px] text-emerald-300">
                <Lock size={12} />
                {t('Passwords, API keys, private keys & Backup key phrases are ALWAYS blocked')}
              </span>
            </div>
            <div className="grid gap-2 md:grid-cols-3">
              <label className={'flex cursor-pointer items-start gap-2 rounded-lg border p-3 text-xs ' + (anonymizationLevel === 'strict' ? 'border-accent bg-accent/10 text-text-0' : 'border-line bg-bg-1 text-text-1')}>
                <input
                  type="radio"
                  name="anonymization_level"
                  value="strict"
                  checked={anonymizationLevel === 'strict'}
                  onChange={() => setAnonymizationLevel('strict')}
                  data-anonymization-level="strict"
                />
                <span>
                  <strong className="block text-text-0">{t('Strict (Default)')}</strong>
                  {t('Scrubs names, emails, home paths, IPs, and phone numbers. Safest option and eligible for community adapter sharing.')}
                </span>
              </label>
              <label className={'flex cursor-pointer items-start gap-2 rounded-lg border p-3 text-xs ' + (anonymizationLevel === 'balanced' ? 'border-accent bg-accent/10 text-text-0' : 'border-line bg-bg-1 text-text-1')}>
                <input
                  type="radio"
                  name="anonymization_level"
                  value="balanced"
                  checked={anonymizationLevel === 'balanced'}
                  onChange={() => setAnonymizationLevel('balanced')}
                  data-anonymization-level="balanced"
                />
                <span>
                  <strong className="block text-text-0">{t('Balanced')}</strong>
                  {t('Keeps project/code paths and technical terms for better coding accuracy while scrubbing emails, IPs, and phone numbers.')}
                </span>
              </label>
              <label className={'flex cursor-pointer items-start gap-2 rounded-lg border p-3 text-xs ' + (anonymizationLevel === 'local_only_minimal' ? 'border-amber-400 bg-amber-500/10 text-text-0' : 'border-line bg-bg-1 text-text-1')}>
                <input
                  type="radio"
                  name="anonymization_level"
                  value="local_only_minimal"
                  checked={anonymizationLevel === 'local_only_minimal'}
                  onChange={() => setAnonymizationLevel('local_only_minimal')}
                  data-anonymization-level="local_only_minimal"
                />
                <span>
                  <strong className="block text-amber-200">{t('Local-only minimal')}</strong>
                  {t('Keeps full personal context for maximum local usefulness (secrets still blocked). Adapters are stamped local-only and blocked from public sharing.')}
                </span>
              </label>
            </div>
            <label className={'flex cursor-pointer items-start gap-2 rounded-lg border p-3 text-xs ' + (anonymizationLevel === 'off' ? 'border-amber-400 bg-amber-500/10 text-text-0' : 'border-line bg-bg-1 text-text-1')} data-anonymization-off-label>
              <input type="radio" name="anonymization_level" value="off" checked={anonymizationLevel === 'off'} onChange={() => setAnonymizationLevel('off')} data-anonymization-level="off" />
              <span>
                <strong className="block text-amber-200">{t('Off')}</strong>
                {t('Stores conversations as written, with no anonymization of names, emails, paths, or phone numbers.')}
              </span>
            </label>
            <label className="flex items-center gap-2 text-xs text-text-0">
              <input type="checkbox" checked={stripSecrets} onChange={(e) => setStripSecrets(e.target.checked)} disabled={anonymizationLevel !== 'off'} data-strip-secrets />
              <span>{t('Still strip passwords and API keys')}</span>
            </label>
            {anonymizationLevel === 'off' && (
              <div className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-2.5 text-xs text-amber-200" data-anonymization-off-warning>
                <ShieldAlert size={15} className="shrink-0 mt-0.5" />
                <span>{stripSecrets ? t('Warning: anonymization is off. Personal details are kept as written. Passwords and API keys are still removed.') : t('Warning: anonymization is off and passwords and API keys are NOT removed. Training data may contain secrets.')}</span>
              </div>
            )}
            {anonymizationLevel === 'local_only_minimal' && (
              <div className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-2.5 text-xs text-amber-200" data-local-only-warning>
                <ShieldAlert size={15} className="shrink-0 mt-0.5" />
                <span>
                  {t('Local-only warning: items captured and adapters trained under Local-only minimal will be marked local-only and cannot be exported for one-click community sharing.')}
                </span>
              </div>
            )}
          </div>

          {/* 1C. Post-Training Retention & Storage Cap (Overflow Mode) */}
          <div className="grid gap-3 lg:grid-cols-2">
            <div className="rounded-lg border border-line bg-bg-2 p-3 space-y-2.5" data-training-retention-panel data-training-storage-cap-panel>
              <div className="text-xs font-semibold text-text-0">{t('3. Data Retention & Storage')}</div>
              <div className="grid gap-2 sm:grid-cols-2">
                <label className="space-y-1 text-xs text-text-2">
                  <span>{t('After Training Completes')}</span>
                  <select
                    value={retentionMode}
                    onChange={(e) => setRetentionMode(e.target.value as RetentionMode)}
                    data-retention-mode
                    className="w-full rounded-lg border border-line bg-bg-1 px-2.5 py-2 text-xs text-text-0"
                  >
                    <option value="purge_after_run">{t('Delete immediately after each run')}</option>
                    <option value="expire_days">{t('Auto-expire after N days')}</option>
                    <option value="keep_local">{t('Keep locally for future retraining')}</option>
                    <option value="until_cap">{t('Keep until the storage cap is reached')}</option>
                  </select>
                </label>
                <label className="space-y-1 text-xs text-text-2">
                  <span>{t('Auto-expire after (days)')}</span>
                  <input
                    value={retentionDays}
                    onChange={(e) => setRetentionDays(e.target.value)}
                    disabled={retentionMode !== 'expire_days'}
                    data-retention-days
                    className="w-full rounded-lg border border-line bg-bg-1 px-3 py-2 text-xs text-text-0 disabled:opacity-50"
                  />
                </label>
                            <div className="grid gap-2 sm:grid-cols-2">
                <label className="space-y-1 text-xs text-text-2">
                  <span>{t('Storage cap (GB, 0 = unlimited)')}</span>
                  <input value={storageCapGb} onChange={(e) => setStorageCapGb(e.target.value)} data-storage-cap-gb className="w-full rounded-lg border border-line bg-bg-1 px-3 py-2 text-xs text-text-0" />
                </label>
                <label className="space-y-1 text-xs text-text-2">
                  <span>{t('When the cap is reached')}</span>
                  <select value={overflowMode} onChange={(e) => setOverflowMode(e.target.value as OverflowMode)} data-overflow-mode className="w-full rounded-lg border border-line bg-bg-1 px-2.5 py-2 text-xs text-text-0">
                    <option value="rank_by_usefulness">{t('Curate by usefulness (strongest local model)')}</option>
                    <option value="drop_oldest">{t('Drop oldest examples first')}</option>
                  </select>
                </label>
              </div>
</div>
            </div>

            <div className="rounded-lg border border-line bg-bg-2 p-3 space-y-2.5" data-training-storage-folder-panel>
              <div className="flex items-center gap-1.5 text-xs font-semibold text-text-0">
                <HardDrive size={14} className="text-accent" />
                {t('Storage folder')}
              </div>
              <TrainingStorageFolderPicker />
            </div>
          </div>

          {/* 1D. User-defined Adapter Activation Mode */}
          <div className="rounded-lg border border-line bg-bg-2 p-3 space-y-2" data-training-activation-mode>
            <div className="text-xs font-semibold text-text-0">{t('5. Adapter Activation After Passing Benchmark Lab + Honesty Battery')}</div>
            <div className="grid gap-2 sm:grid-cols-2">
              <label className={'flex cursor-pointer items-start gap-2 rounded-lg border p-3 text-xs ' + (activationMode === 'manual_review' ? 'border-accent bg-accent/10 text-text-0' : 'border-line bg-bg-1 text-text-1')}>
                <input
                  type="radio"
                  name="activation_mode"
                  value="manual_review"
                  checked={activationMode === 'manual_review'}
                  onChange={() => setActivationMode('manual_review')}
                  data-activation-mode="manual_review"
                />
                <span>
                  <strong className="block text-text-0">{t('Manual review + side-by-side comparison (Default)')}</strong>
                  {t('Shows old vs. new Benchmark Lab and Honesty metrics with an Ask Advisor option so you approve activation.')}
                </span>
              </label>
              <label className={'flex cursor-pointer items-start gap-2 rounded-lg border p-3 text-xs ' + (activationMode === 'auto_promote_on_pass' ? 'border-accent bg-accent/10 text-text-0' : 'border-line bg-bg-1 text-text-1')}>
                <input
                  type="radio"
                  name="activation_mode"
                  value="auto_promote_on_pass"
                  checked={activationMode === 'auto_promote_on_pass'}
                  onChange={() => setActivationMode('auto_promote_on_pass')}
                  data-activation-mode="auto_promote_on_pass"
                />
                <span>
                  <strong className="block text-text-0">{t('Auto-activate on pass (Opt-in)')}</strong>
                  {t('Automatically activates adapters that beat or match baseline with zero honesty vetoes. One-click rollback is always kept.')}
                </span>
              </label>
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
            <label className="space-y-1 text-xs text-text-2">
              <span>{t('Schedule start (hour:minute)')}</span>
              <input type="time" value={String(Number(startHour) || 0).padStart(2, '0') + ':' + String(Number(startMinute) || 0).padStart(2, '0')} onChange={(e) => { const [h, m] = e.target.value.split(':'); setStartHour(String(Number(h) || 0)); setStartMinute(String(Number(m) || 0)) }} disabled={trainWhen === 'idle'} data-schedule-start className="w-full rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0 disabled:opacity-50" />
            </label>
            <label className="space-y-1 text-xs text-text-2">
              <span>{t('Schedule end (hour:minute, may be overnight)')}</span>
              <input type="time" value={String(Number(endHour) || 0).padStart(2, '0') + ':' + String(Number(endMinute) || 0).padStart(2, '0')} onChange={(e) => { const [h, m] = e.target.value.split(':'); setEndHour(String(Number(h) || 0)); setEndMinute(String(Number(m) || 0)) }} disabled={trainWhen === 'idle'} data-schedule-end className="w-full rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0 disabled:opacity-50" />
            </label>
            <div className="space-y-1 text-xs text-text-2" data-schedule-days>
              <span>{t('Schedule days (none checked = every day)')}</span>
              <div className="flex flex-wrap gap-2">
                {[t('Sun'), t('Mon'), t('Tue'), t('Wed'), t('Thu'), t('Fri'), t('Sat')].map((d, i) => (
                  <label key={d} className="flex items-center gap-1 text-text-0">
                    <input type="checkbox" checked={schedDays.includes(i)} disabled={trainWhen === 'idle'} onChange={(e) => setSchedDays((prev) => e.target.checked ? [...prev, i].sort() : prev.filter((x) => x !== i))} />
                    <span>{t(d)}</span>
                  </label>
                ))}
              </div>
            </div>
            <label className="space-y-1 text-xs text-text-2">
              <span>{t('Max VRAM (GB)')}</span>
              <input value={maxVram} onChange={(e) => setMaxVram(e.target.value)} className="w-full rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
            </label>
            <label className="space-y-1 text-xs text-text-2">
              <span>{t('Max System RAM (GB)')}</span>
              <input value={maxRam} onChange={(e) => setMaxRam(e.target.value)} className="w-full rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
            </label>
            <label className="space-y-1 text-xs text-text-2">
              <span>{t('External training program path')}</span>
              <input
                value={trainerPath}
                onChange={(e) => setTrainerPath(e.target.value)}
                placeholder={isWindowsDesktop() ? t('For example: C:\\training\\train.bat') : t('For example: /opt/training/train.sh')}
                className="w-full rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0"
              />
            </label>
          </div>

          <div className="flex justify-end">
            <button
              type="button"
              disabled={busy}
              onClick={() =>
                onSavePolicy({
                  enabled,
                  opt_in_new_tasks_only: optInOnly,
                  activation_mode: activationMode,
                  idle_only: trainWhen !== 'scheduled',
                  train_when: trainWhen,
                  strip_secrets: stripSecrets,
                  downtime_windows: [{ start_hour: Number(startHour) || 0, end_hour: Number(endHour) || 0, start_minute: Number(startMinute) || 0, end_minute: Number(endMinute) || 0, days_of_week: schedDays }],
                  max_vram_gb: Number(maxVram) || 8,
                  max_ram_gb: Number(maxRam) || 32,
                  external_trainer_path: trainerPath.trim(),
                  opted_in_categories: optedInCategories,
                  opted_in_bots: parseCsvList(optedInBotsText),
                  exclude_bots: parseCsvList(excludeBotsText),
                  anonymization_level: anonymizationLevel,
                  retention_mode: retentionMode,
                  retention_days: Math.max(1, Number(retentionDays) || 30),
                  storage_cap_gb: Math.max(0, Number(storageCapGb) || 0),
                  overflow_mode: overflowMode,
                })
              }
              className="rounded-lg bg-accent px-4 py-2 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50"
              data-save-training-policy
            >
              {t('Save Training Policy')}
            </button>
          </div>
        </section>

        {/* 2. Curated Opt-In Task Dataset + Browser-History-Style Purge + Inspect Items */}
        <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4" data-training-dataset-panel>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-base font-semibold text-text-0">
              <Database size={18} className="text-accent" />
              {t('Curated Opt-In Task Dataset & Time-Range Purge')}
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={() => onExportDataset(runModel)}
                className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50"
                data-export-dataset
              >
                {t('Export Scrubbed JSONL')}
              </button>
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5 text-xs">
            <div className="rounded-lg border border-line bg-bg-2 p-3">
              <div className="text-text-2">{t('Captured / Opted In')}</div>
              <div className="mt-1 text-lg font-bold text-text-0">
                {data.dataset?.captured_total ?? 0} / {data.dataset?.opted_in_count ?? 0}
              </div>
            </div>
            <div className="rounded-lg border border-line bg-bg-2 p-3">
              <div className="text-text-2">{t('Storage Used / Cap')}</div>
              <div className="mt-1 text-sm font-bold text-text-0">
                {formatBytes(data.dataset?.total_bytes ?? 0)} / {(data.dataset?.storage_cap_bytes ?? 0) > 0 ? formatBytes(data.dataset?.storage_cap_bytes ?? 0) : t('Unlimited')}
              </div>
            </div>
            <div className="rounded-lg border border-line bg-bg-2 p-3">
              <div className="text-text-2">{t('Latest Exported Examples')}</div>
              <div className="mt-1 text-lg font-bold text-text-0">{latestDs?.exported_count ?? 0}</div>
            </div>
            <div className="rounded-lg border border-line bg-bg-2 p-3">
              <div className="text-text-2">{t('Secrets Dropped / Injections Blocked')}</div>
              <div className="mt-1 text-lg font-bold text-text-0">
                {latestDs?.dropped_secrets ?? 0} / {latestDs?.excluded_injection ?? 0}
              </div>
            </div>
            <div className="rounded-lg border border-line bg-bg-2 p-3">
              <div className="text-text-2">{t('PII Tokens Redacted')}</div>
              <div className="mt-1 text-lg font-bold text-text-0">{latestDs?.redacted_pii ?? 0}</div>
            </div>
          </div>

          {data.dataset?.last_curation && (
            <div className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-xs text-text-1" data-curation-audit>
              <strong>{t('Last overflow curation')}:</strong>{' '}
              {readableValue(data.dataset.last_curation.mode)} ({readableValue(data.dataset.last_curation.curator_used)}) —{' '}
              {t('kept')} {data.dataset.last_curation.kept_count}, {t('evicted')} {data.dataset.last_curation.evicted_count} (
              {formatBytes(data.dataset.last_curation.bytes_before)} → {formatBytes(data.dataset.last_curation.bytes_after)})
            </div>
          )}

          {/* Browser-history-style time-range purge bar */}
          <div className="rounded-lg border border-rose-500/25 bg-bg-2 p-3 space-y-2" data-training-purge-bar>
            <div className="flex items-center gap-1.5 text-xs font-semibold text-text-0">
              <Trash2 size={14} className="text-rose-300" />
              {t('Browser-Style Training Data Purge')}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button type="button" disabled={busy} onClick={() => onPurgeRange('last_hour')} data-purge-range="last_hour" className="rounded-lg border border-line bg-bg-1 px-2.5 py-1.5 text-xs text-text-0 hover:bg-bg-3 disabled:opacity-50">
                {t('Last hour')}
              </button>
              <button type="button" disabled={busy} onClick={() => onPurgeRange('today')} data-purge-range="today" className="rounded-lg border border-line bg-bg-1 px-2.5 py-1.5 text-xs text-text-0 hover:bg-bg-3 disabled:opacity-50">
                {t('Today')}
              </button>
              <button type="button" disabled={busy} onClick={() => onPurgeRange('last_7_days')} data-purge-range="last_7_days" className="rounded-lg border border-line bg-bg-1 px-2.5 py-1.5 text-xs text-text-0 hover:bg-bg-3 disabled:opacity-50">
                {t('Last 7 days')}
              </button>
              <button type="button" disabled={busy} onClick={() => onPurgeRange('last_30_days')} data-purge-range="last_30_days" className="rounded-lg border border-line bg-bg-1 px-2.5 py-1.5 text-xs text-text-0 hover:bg-bg-3 disabled:opacity-50">
                {t('Last 30 days')}
              </button>
              <div className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-bg-1 px-2 py-1 text-xs">
                <span className="text-text-2">{t('Older than')}</span>
                <input
                  value={purgeOlderDays}
                  onChange={(e) => setPurgeOlderDays(e.target.value)}
                  className="w-12 rounded border border-line bg-bg-2 px-1.5 py-0.5 text-xs text-text-0"
                />
                <span className="text-text-2">{t('days')}</span>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => onPurgeRange('older_than_days', Math.max(1, Number(purgeOlderDays) || 30))}
                  data-purge-range="older_than_days"
                  className="rounded bg-bg-3 px-2 py-0.5 text-xs font-medium text-text-0 hover:opacity-90 disabled:opacity-50"
                >
                  {t('Purge')}
                </button>
              </div>
              <button
                type="button"
                disabled={busy}
                onClick={() => onPurgeRange('all')}
                data-purge-range="all"
                className="inline-flex items-center gap-1 rounded-lg border border-rose-500/40 bg-rose-500/10 px-2.5 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-500/20 disabled:opacity-50"
              >
                <Trash2 size={13} />
                {t('Purge All Local Data')}
              </button>
            </div>
          </div>

          {/* Privacy-safe single-item inspect & delete list */}
          {datasetItems.length > 0 && (
            <div className="space-y-1.5" data-training-dataset-items>
              <div className="text-xs font-semibold text-text-1">{t('Stored Training Items (Metadata Only — Click Delete to Remove Any Item)')}</div>
              <div className="max-h-48 space-y-1.5 overflow-y-auto pr-1">
                {datasetItems.slice(0, 25).map((item) => (
                  <div key={item.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs" data-dataset-item={item.id}>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[11px] text-text-0">{item.id}</span>
                      <span className="text-text-1">{friendlyName(item.model)}</span>
                      <span className="rounded bg-bg-3 px-1.5 py-0.5 text-[10px] text-text-1">{statusLabel(item.category)}</span>
                      {item.bot && <span className="text-text-2">bot:{item.bot}</span>}
                      <span className="rounded border border-line px-1.5 py-0.5 text-[10px] text-text-2">{statusLabel(item.anonymization_level)}</span>
                      {item.local_only && (
                        <span className="rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-200">
                          {t('Local only')}
                        </span>
                      )}
                      <span className="text-text-2">{formatBytes(item.byte_size)}</span>
                      {typeof item.usefulness_score === 'number' && item.usefulness_score > 0 && (
                        <span className="text-text-2">score:{item.usefulness_score.toFixed(2)}</span>
                      )}
                    </div>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => onDeleteItem(item.id)}
                      data-delete-dataset-item={item.id}
                      className="inline-flex items-center gap-1 rounded border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-[11px] text-rose-200 hover:bg-rose-500/20 disabled:opacity-50"
                    >
                      <Trash2 size={11} />
                      {t('Delete')}
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>

        {/* 3. Training Runs & Preflight Guardrails */}
        <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4" data-training-runs-panel>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-base font-semibold text-text-0">
              <Play size={18} className="text-accent" />
              {t('Training Runs & Hardware / Quantization Guardrails')}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label={t('Model to train')}
                value={runModel === 'local-q4-coder' && !customRunModel ? 'local-q4-coder' : 'custom'}
                onChange={(e) => {
                  if (e.target.value === 'custom') { setCustomRunModel(true); setRunModel('') }
                  else { setCustomRunModel(false); setRunModel('local-q4-coder') }
                }}
                className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0"
                data-training-model-select
              >
                <option value="local-q4-coder">{friendlyName('local-q4-coder')}</option>
                <option value="custom">{t('Another model…')}</option>
              </select>
              {(customRunModel || runModel !== 'local-q4-coder') && (
                <input
                  aria-label={t('Model name')}
                  value={runModel}
                  onChange={(e) => setRunModel(e.target.value)}
                  placeholder={t('Enter a model name')}
                  className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0"
                />
              )}
              <input
                value={runQuant}
                onChange={(e) => setRunQuant(e.target.value)}
                placeholder="UD-Q4_K_XL"
                className="w-32 rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0"
              />
              <button
                type="button"
                disabled={busy || !runModel.trim()}
                onClick={() => onStartRun(runModel.trim(), runQuant.trim())}
                className="rounded-lg bg-accent px-3 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50"
                data-start-training-run
              >
                {t('Start Training Run')}
              </button>
            </div>
          </div>

          {data.preflight && !data.preflight.ok && (
            <div className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200">
              <ShieldAlert size={16} className="shrink-0 mt-0.5" />
              <div>
                <strong>{t('Preflight check')}:</strong> {(data.preflight.blockers ?? []).map(trainingBlockerText).join(' ') || t('Not ready')}
                {(data.preflight.warnings ?? []).length > 0 && (
                  <div className="mt-1 text-amber-100/90">{data.preflight.warnings?.map(trainingWarningText).join(' ')}</div>
                )}
              </div>
            </div>
          )}

          {data.runs.length === 0 ? (
            <p className="text-xs text-text-2">{t('No training runs recorded yet.')}</p>
          ) : (
            <div className="space-y-2">
              {data.runs.map((r) => (
                <div key={r.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-bg-2 px-3 py-2 text-xs">
                  <div>
                    <span className="font-semibold text-text-0">{r.id.startsWith('run-') && /^run-[0-9]+$/.test(r.id) ? t('Training run {n}', { n: r.id.slice(4) }) : t('Training run')}</span>
                    <span className="ml-2 text-text-0">{friendlyName(r.model)}</span>
                    {r.base_quant && <span className="ml-2 text-text-2">({r.base_quant})</span>}
                    {(r.error || (r.status === 'blocked' && (r.preflight?.blockers ?? []).length > 0)) && (
                      <span className="ml-2 text-rose-300">
                        {(r.error ? r.error.split(/[,;]\s*/) : (r.preflight?.blockers ?? [])).map((code) => /^[a-z][a-z0-9_]*$/.test(code.trim()) ? trainingBlockerText(code.trim()) : readableMessage(code)).join(' ')}
                      </span>
                    )}
                    <details className="mt-1 text-[11px] text-text-2"><summary className="cursor-pointer">{t('Details')}</summary>{/^run-[0-9]+$/.test(r.id) ? t('Run number {n}', { n: r.id.slice(4) }) : t('Reference') + ': ' + r.id}</details>
                  </div>
                  <span className={'rounded-full border px-2 py-0.5 text-[11px] font-medium ' + statusPillClass(r.status)}>
                    {statusLabel(r.status)}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>

        {/* 4. Adapter Registry + Side-by-Side Comparison + Community Share Bundle */}
        <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4" data-training-adapters-panel>
          <div className="flex items-center gap-2 text-base font-semibold text-text-0">
            <Layers size={18} className="text-accent" />
            {t('LoRA Adapter Registry, Benchmark Comparison & Community Sharing')}
          </div>

          {data.adapters.length === 0 ? (
            <p className="text-xs text-text-2">{t('No LoRA adapters registered yet.')}</p>
          ) : (
            <div className="space-y-2">
              {data.adapters.map((ad) => {
                const isLocalOnly = Boolean(ad.local_only || ad.anonymization_level === 'local_only_minimal')
                const canShare = !isLocalOnly && (ad.can_share_community ?? ad.gate_passed)
                // Proactive encouragement only for a significant improvement (>= +5% task gain).
                const encourage = canShare && ad.encourage_community_share === true
                return (
                  <div
                    key={ad.id}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-line bg-bg-2 px-4 py-3 text-xs"
                    data-adapter-row={ad.id}
                  >
                    <div className="space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-text-0">{friendlyName(ad.model)}</span>
                        <span className="rounded bg-bg-3 px-1.5 py-0.5 text-[11px] text-text-1">v{ad.version} ({ad.id})</span>
                        <span className={'rounded-full border px-2 py-0.5 text-[11px] font-medium ' + statusPillClass(ad.status)}>
                          {statusLabel(ad.status)}
                        </span>
                        {isLocalOnly && (
                          <span className="rounded-full border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 text-[10px] font-medium text-amber-200">
                            {t('Local-only (not shareable)')}
                          </span>
                        )}
                      </div>
                      {ad.plain_english_summary && <p className="text-text-2">{ad.plain_english_summary}</p>}
                      {encourage && (
                        <p className="font-medium text-emerald-300" data-community-share-nudge={ad.id}>
                          {t('Significant improvement (+5% or more on the task, zero Honesty vetoes). Consider sharing this adapter with the community.')}
                        </p>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => onSelectCompare(ad.id)}
                        className="rounded-lg border border-line bg-bg-1 px-2.5 py-1.5 text-xs font-medium text-text-0 hover:bg-bg-3"
                        data-compare-adapter={ad.id}
                      >
                        {t('Compare')}
                      </button>
                      {encourage && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => onExportCommunityBundle(ad.id)}
                          className="inline-flex items-center gap-1 rounded-lg border border-accent/50 bg-accent/15 px-2.5 py-1.5 text-xs font-semibold text-accent hover:bg-accent/25 disabled:opacity-50"
                          data-share-community-adapter={ad.id}
                        >
                          <Share2 size={13} />
                          {t('Share Adapter with Community')}
                        </button>
                      )}
                      {canShare && !encourage && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => onExportCommunityBundle(ad.id)}
                          className="inline-flex items-center gap-1 rounded-lg border border-line bg-bg-1 px-2.5 py-1.5 text-xs font-medium text-text-2 hover:bg-bg-3 disabled:opacity-50"
                          data-export-community-adapter-quiet={ad.id}
                          title={ad.share_nudge_reason}
                        >
                          <Share2 size={13} />
                          {t('Export bundle (manual)')}
                        </button>
                      )}
                      {ad.gate_passed && ad.status !== 'active' && ad.status !== 'rejected' && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => onPromote(ad.id)}
                          className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-2.5 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                          data-promote-adapter={ad.id}
                        >
                          <CheckCircle2 size={13} />
                          {t('Promote')}
                        </button>
                      )}
                      {ad.status === 'active' && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => onRollback(ad.id)}
                          className="inline-flex items-center gap-1 rounded-lg border border-amber-500/40 bg-amber-500/15 px-2.5 py-1.5 text-xs font-semibold text-amber-200 hover:bg-amber-500/25 disabled:opacity-50"
                          data-rollback-adapter={ad.id}
                        >
                          <RotateCcw size={13} />
                          {t('Rollback')}
                        </button>
                      )}
                    </div>
                  </div>
                )
              })}
            </div>
          )}

          {cmp && (
            <div className="rounded-xl border border-accent/40 bg-bg-2 p-4 space-y-4" data-adapter-comparison-card>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold text-text-0">
                    {t('Old vs. New Comparison')}: {friendlyName(cmp.model)} — {cmp.adapter_id} (v{cmp.version})
                  </h3>
                  <p className="text-xs text-text-2">{cmp.plain_english_summary}</p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setAdvisorDraft(cmp.advisor_prompt)
                      onDiscussAdvisor(cmp.advisor_prompt)
                    }}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-accent/50 bg-accent/15 px-3 py-1.5 text-xs font-semibold text-accent hover:bg-accent/25"
                    data-discuss-advisor
                  >
                    <MessageSquare size={14} />
                    {t('Discuss with Advisor')}
                  </button>
                  {cmp.can_share_community && cmp.encourage_community_share === true && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => onExportCommunityBundle(cmp.adapter_id)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-50"
                      data-compare-share-community
                    >
                      <Share2 size={14} />
                      {t('Export Community Release Bundle')}
                    </button>
                  )}
                  {cmp.can_share_community && cmp.encourage_community_share !== true && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => onExportCommunityBundle(cmp.adapter_id)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-bg-1 px-3 py-1.5 text-xs font-medium text-text-2 hover:bg-bg-3 disabled:opacity-50"
                      data-compare-export-community-quiet
                      title={cmp.share_nudge_reason}
                    >
                      <Share2 size={14} />
                      {t('Export bundle (manual)')}
                    </button>
                  )}
                  {cmp.can_promote && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => onPromote(cmp.adapter_id)}
                      className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                    >
                      <CheckCircle2 size={14} />
                      {t('Approve & Activate')}
                    </button>
                  )}
                  {cmp.can_rollback && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => onRollback(cmp.adapter_id)}
                      className="inline-flex items-center gap-1 rounded-lg border border-amber-500/40 bg-amber-500/15 px-3 py-1.5 text-xs font-semibold text-amber-200 hover:bg-amber-500/25 disabled:opacity-50"
                    >
                      <RotateCcw size={14} />
                      {t('Rollback to Previous')}
                    </button>
                  )}
                </div>
              </div>

              {cmp.can_share_community && cmp.encourage_community_share === true && (
                <div className="flex items-start gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-2.5 text-xs text-emerald-200" data-compare-community-share-nudge>
                  <Share2 size={15} className="shrink-0 mt-0.5" />
                  <span>{cmp.share_nudge_reason || t('Significant improvement. Consider sharing this adapter with the community.')}</span>
                </div>
              )}
              {cmp.can_share_community && cmp.encourage_community_share !== true && cmp.share_nudge_reason && (
                <div className="text-xs text-text-2" data-compare-community-share-minor>
                  {cmp.share_nudge_reason}
                </div>
              )}

              {cmp.local_only && cmp.community_share_block_reason && (
                <div className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-2.5 text-xs text-amber-200" data-community-share-blocked>
                  <ShieldAlert size={15} className="shrink-0 mt-0.5" />
                  <span>{cmp.community_share_block_reason}</span>
                </div>
              )}

              <div className="grid gap-3 md:grid-cols-2 text-xs">
                <div className="rounded-lg border border-line bg-bg-1 p-3 space-y-1.5">
                  <div className="font-semibold text-text-1">{t('Baseline (Current / Base Model)')}</div>
                  <div>{t('Benchmark Lab')}: <strong>{pct(cmp.baseline.benchmark_score)}</strong></div>
                  <div>{t('Coding Suite')}: <strong>{pct(cmp.baseline.coding_score)}</strong></div>
                  <div>{t('Held-Out Local Tasks')}: <strong>{pct(cmp.baseline.held_out_score)}</strong></div>
                  <div>{t('Honesty Battery')}: <strong>{cmp.baseline.honesty_gate} ({pct(cmp.baseline.honesty_score)})</strong></div>
                  <div>{t('Speed')}: <strong>{cmp.baseline.speed_tok_s.toFixed(1)} tok/s</strong></div>
                </div>
                <div className="rounded-lg border border-accent/40 bg-bg-1 p-3 space-y-1.5">
                  <div className="font-semibold text-text-0">{t('Candidate LoRA Adapter')} ({cmp.adapter_id})</div>
                  <div>
                    {t('Benchmark Lab')}: <strong>{pct(cmp.candidate.benchmark_score)}</strong>{' '}
                    <span className={cmp.deltas.benchmark_delta >= 0 ? 'text-emerald-300' : 'text-rose-300'}>
                      ({signedPct(cmp.deltas.benchmark_delta)})
                    </span>
                  </div>
                  <div>
                    {t('Coding Suite')}: <strong>{pct(cmp.candidate.coding_score)}</strong>{' '}
                    <span className={cmp.deltas.coding_delta >= 0 ? 'text-emerald-300' : 'text-rose-300'}>
                      ({signedPct(cmp.deltas.coding_delta)})
                    </span>
                  </div>
                  <div>
                    {t('Held-Out Local Tasks')}: <strong>{pct(cmp.candidate.held_out_score)}</strong>{' '}
                    <span className={cmp.deltas.held_out_delta >= 0 ? 'text-emerald-300' : 'text-rose-300'}>
                      ({signedPct(cmp.deltas.held_out_delta)})
                    </span>
                  </div>
                  <div>
                    {t('Honesty Battery')}: <strong>{cmp.candidate.honesty_gate} ({pct(cmp.candidate.honesty_score)})</strong>
                    {' · '}{t('Confirmed vetoes')}: <strong>{cmp.candidate.confirmed_vetoes?.length ?? 0}</strong>
                  </div>
                  <div>
                    {t('Speed')}: <strong>{cmp.candidate.speed_tok_s.toFixed(1)} tok/s</strong>{' '}
                    <span className="text-text-2">({cmp.deltas.speed_delta_tok_s >= 0 ? '+' : ''}{cmp.deltas.speed_delta_tok_s.toFixed(1)} tok/s)</span>
                  </div>
                </div>
              </div>

              {advisorDraft && (
                <div className="rounded-lg border border-line bg-bg-1 p-3 space-y-2 text-xs" data-advisor-prompt-box>
                  <div className="font-semibold text-text-0">{t('Privacy-Safe Advisor Summary (metrics only, no raw prompts)')}</div>
                  <pre className="whitespace-pre-wrap rounded bg-bg-2 p-2 text-[11px] text-text-1">{advisorDraft}</pre>
                </div>
              )}
            </div>
          )}

          {bundle && (
            <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/5 p-4 space-y-3 text-xs" data-community-bundle-card>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-semibold text-emerald-200">
                  <Share2 size={15} />
                  {t('Community Release Bundle Ready')}: {friendlyName(bundle.model)} — {bundle.adapter_id} (v{bundle.version})
                </div>
                <span className="rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 text-[11px] text-emerald-200">
                  {bundle.license} · {t('Zero raw prompts/PII')}
                </span>
              </div>
              <div className="space-y-1 text-text-1">
                <div><strong>{t('Bundle directory')}:</strong> <code className="text-text-0">{bundle.bundle_dir}</code></div>
                <div><strong>{t('Files generated')}:</strong> README.md, benchmark-card.json, adapter-metadata.json</div>
                <div><strong>{t('License check')}:</strong> {bundle.license_note}</div>
              </div>
              <ul className="list-disc pl-5 text-emerald-200 space-y-0.5">
                {bundle.win_highlights.map((w, idx) => (
                  <li key={idx}>{w}</li>
                ))}
              </ul>
              <pre className="max-h-48 overflow-y-auto whitespace-pre-wrap rounded-lg border border-line bg-bg-1 p-3 text-[11px] text-text-1">
                {bundle.model_card_markdown}
              </pre>
            </div>
          )}
        </section>
      </div>
    </div>
  )
}

export default function TrainingSuitePage() {
  const t = useT()
  const navigate = useNavigate()
  const [data, setData] = useState<TrainingSuiteViewData>({
    policy: null,
    dataset: null,
    runs: [],
    preflight: null,
    adapters: [],
    active: {},
    comparison: null,
    communityBundle: null,
  })
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [noticeBlocked, setNoticeBlocked] = useState(false)

  const refresh = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [polRes, dsRes, runsRes, adsRes] = await Promise.all([
        fetchTrainingPolicy(),
        fetchTrainingDataset(),
        fetchTrainingRuns(),
        fetchTrainingAdapters(),
      ])
      const adapters = adsRes.adapters ?? []
      const runs = runsRes.runs ?? []
      const active = adsRes.active ?? {}
      let comparison: AdapterComparison | null = null
      const defaultCompare = adapters.find((a) => a.status === 'awaiting_review') ?? adapters[0]
      if (defaultCompare) {
        try {
          comparison = await fetchTrainingAdapterComparison(defaultCompare.id)
        } catch {
          comparison = null
        }
      }
      setData((prev) => ({
        policy: polRes.policy,
        dataset: dsRes,
        runs,
        preflight: runsRes.preflight,
        adapters,
        active,
        comparison,
        communityBundle: prev.communityBundle,
      }))
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void refresh()
  }, [refresh])

  const runAction = async (fn: () => Promise<string | void>, okMsg: string) => {
    setBusy(true)
    setError(null)
    setNotice(null)
    setNoticeBlocked(false)
    try {
      const result = await fn()
      if (typeof result === 'string') {
        setNotice(result)
        setNoticeBlocked(true)
      } else {
        setNotice(okMsg)
      }
      await refresh()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <TrainingSuiteBody
      data={data}
      loading={loading}
      busy={busy}
      error={error}
      notice={notice}
      noticeBlocked={noticeBlocked}
      onRefresh={() => void refresh()}
      onSavePolicy={(patch) =>
        void runAction(async () => {
          await updateTrainingPolicy(patch)
        }, t('Training Suite policy saved.'))
      }
      onExportDataset={(model) =>
        void runAction(async () => {
          await exportTrainingDataset(model)
        }, t('Scrubbed JSONL dataset exported locally.'))
      }
      onPurgeRange={(range, days) =>
        void runAction(async () => {
          await purgeTrainingDatasetRange(range, days)
        }, t('Matching local training data purged.'))
      }
      onDeleteItem={(id) =>
        void runAction(async () => {
          await deleteTrainingDatasetItem(id)
        }, t('Stored training item deleted.'))
      }
      onStartRun={(model, baseQuant) =>
        void runAction(async () => {
          const result = await startTrainingRun({ model, base_quant: baseQuant })
          const run = result.run
          if (run && (run.status === 'blocked' || run.status === 'failed')) {
            const codes = run.preflight?.blockers ?? []
            const reason = codes.length ? codes.map(trainingBlockerText).join(' ') :
              run.error ? (/^[a-z][a-z0-9_]*$/.test(run.error) ? trainingBlockerText(run.error) : readableMessage(run.error)) : ''
            return (run.status === 'blocked' ? t('Training run blocked.') : t('Training run failed.')) + (reason ? ' ' + reason : '')
          }
        }, t('Training run submitted.'))
      }
      onSelectCompare={(id) => {
        void (async () => {
          try {
            const cmp = await fetchTrainingAdapterComparison(id)
            setData((prev) => ({ ...prev, comparison: cmp }))
          } catch (e) {
            setError(e instanceof Error ? e.message : String(e))
          }
        })()
      }}
      onPromote={(id) =>
        void runAction(async () => {
          await promoteTrainingAdapter(id)
        }, t('LoRA adapter activated. One-click rollback remains available.'))
      }
      onRollback={(id) =>
        void runAction(async () => {
          await rollbackTrainingAdapter(id)
        }, t('LoRA adapter rolled back.'))
      }
      onExportCommunityBundle={(id) => {
        void (async () => {
          setBusy(true)
          setError(null)
          setNotice(null)
          try {
            const res = await exportCommunityAdapterBundle(id)
            setData((prev) => ({ ...prev, communityBundle: res.bundle }))
            setNotice(t('Community release bundle generated locally (model card + benchmark card, zero raw prompts).'))
          } catch (e) {
            setError(e instanceof Error ? e.message : String(e))
          } finally {
            setBusy(false)
          }
        })()
      }}
      onDiscussAdvisor={(prompt) => {
        if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
          void navigator.clipboard.writeText(prompt).catch(() => {})
        }
        setNotice(t('Advisor comparison summary prepared (metrics only). Opening chat…'))
        navigate('/channels/@me')
      }}
      t={t}
    />
  )
}

function TrainingStorageFolderPicker() {
  const t = useT()
  const [current, setCurrent] = useState('')
  const [path, setPath] = useState('')
  const [parent, setParent] = useState('')
  const [folders, setFolders] = useState<string[]>([])
  const [msg, setMsg] = useState('')
  const load = (p: string) => {
    fetchTrainingStorage(p).then((r) => {
      setCurrent(r.storage_dir)
      setPath(r.path)
      setParent(r.parent)
      setFolders(r.folders ?? [])
    }).catch(() => setMsg(t('Could not open that folder.')))
  }
  useEffect(() => { load('') }, [])
  const sep = path.includes('\\') ? '\\' : '/'
  return (
    <div className="space-y-2 text-xs text-text-2" data-storage-folder-picker>
      <div>{t('Training data is kept in:')} <span className="text-text-0" data-storage-current>{current}</span></div>
      <div className="flex gap-2">
        <input value={path} onChange={(e) => setPath(e.target.value)} className="flex-1 rounded-lg border border-line bg-bg-1 px-3 py-2 text-xs text-text-0" data-storage-path />
        <button type="button" onClick={() => load(path)} className="rounded-lg border border-line px-2.5 py-1.5 text-text-0">{t('Open')}</button>
      </div>
      <div className="max-h-32 overflow-auto rounded-lg border border-line bg-bg-1 p-1">
        {parent && parent !== path && (
          <button type="button" onClick={() => load(parent)} className="block w-full text-left px-2 py-1 hover:bg-bg-3 text-text-0">{t('Up one folder')}</button>
        )}
        {folders.map((f) => (
          <button key={f} type="button" onClick={() => load(path.replace(/[\\/]$/, '') + sep + f)} className="block w-full text-left px-2 py-1 hover:bg-bg-3 text-text-0">{f}</button>
        ))}
      </div>
      <button
        type="button"
        data-storage-move
        onClick={() => moveTrainingStorage(path).then((r) => { setCurrent(r.storage_dir); setMsg(t('Training data was copied to the new folder. The old folder was left in place.')) }).catch(() => setMsg(t('Could not move training data to that folder.')))}
        className="rounded-lg border border-accent px-2.5 py-1.5 text-text-0"
      >
        {t('Move training data to this folder')}
      </button>
      {msg && <div className="text-text-1">{msg}</div>}
    </div>
  )
}
