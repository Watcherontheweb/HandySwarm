import { ChevronDown, ChevronRight, GitBranch, ListChecks, RefreshCw, Terminal } from '../lib/icons'
import { useCallback, useEffect, useState } from 'react'
import { Link } from '../lib/router'
import { useT } from '../lib/i18n'
import {
  fetchRunnerConfig,
  fetchRunnerProbe,
  fetchSorterConfig,
  previewRunnerSandbox,
  sortJobCategories,
  updateRunnerConfig,
  type RunnerConfigResponse,
  type RunnerProbeResponse,
  type SorterConfigResponse,
  type SorterSortResponse,
} from '../lib/nodeModelsApi'
import { useStore } from '../store'
import TaskRoutingList from '../components/TaskRoutingList'
import WebBotsSettings from '../components/WebBotsSettings'
import ImageGenerationSettings from '../components/ImageGenerationSettings'

export default function TaskRoutingPage() {
  const t = useT()
  const activeJobs = useStore((s) => Object.values(s.jobs).filter((j) => j.status === 'active' || j.status === 'queued').length)

  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [refreshKey, setRefreshKey] = useState(0)

  // Advanced technical state (tucked away under collapsed Advanced)
  const [sorter, setSorter] = useState<SorterConfigResponse | null>(null)
  const [probe, setProbe] = useState<RunnerProbeResponse | null>(null)
  const [runnerConfig, setRunnerConfig] = useState<RunnerConfigResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const [sortInput, setSortInput] = useState('["coding", "reasoning"]')
  const [sortOverride, setSortOverride] = useState('')
  const [lastSort, setLastSort] = useState<SorterSortResponse | null>(null)
  const [wsRoot, setWsRoot] = useState('')
  const [allowEnv, setAllowEnv] = useState('LANG')
  const [defEgress, setDefEgress] = useState(false)
  const [defWritable, setDefWritable] = useState(false)
  const [previewCmd, setPreviewCmd] = useState('git status --short')
  const [sandboxPreview, setSandboxPreview] = useState<string[] | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [s, p, rc] = await Promise.all([
        fetchSorterConfig().catch(() => null),
        fetchRunnerProbe().catch(() => null),
        fetchRunnerConfig().catch(() => null),
      ])
      setSorter(s)
      setProbe(p)
      if (rc) setRunnerConfig((prev) => ({ ...(prev ?? { runs_count: 0 }), config: rc.config }))
      if (rc?.config) {
        setWsRoot(rc.config.workspace_root || '')
        setAllowEnv((rc.config.allow_env ?? ['LANG']).join(', '))
        setDefEgress(!!rc.config.default_egress)
        setDefWritable(!!rc.config.default_writable_root)
      }
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { void load() }, [load])

  const runSort = async () => {
    setBusy(true); setError(null); setNotice(null)
    try {
      const ov = sortOverride.trim() ? sortOverride.split(',').map((x) => x.trim()).filter(Boolean) : undefined
      const res = await sortJobCategories({ model_output: sortInput, override: ov })
      setLastSort(res)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const saveRunner = async () => {
    setBusy(true); setError(null); setNotice(null)
    try {
      const envList = allowEnv.split(',').map((s) => s.trim()).filter(Boolean)
      const rc = await updateRunnerConfig({
        workspace_root: probe?.blocked || probe?.platform === 'windows' ? '' : wsRoot.trim(),
        allow_env: envList,
        default_egress: defEgress,
        default_writable_root: defWritable,
      })
      if (rc) setRunnerConfig((prev) => ({ ...(prev ?? { runs_count: 0 }), config: rc.config }))
      setNotice(t('Saved'))
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const runPreview = async () => {
    setBusy(true); setError(null)
    try {
      const res = await previewRunnerSandbox({
        argv: previewCmd.trim().split(/\s+/),
        root: wsRoot.trim(),
        egress: defEgress,
        writable_root: defWritable,
      })
      setSandboxPreview(res.argv ?? [])
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex-1 overflow-y-auto bg-bg-2 p-6" data-task-routing-page>
      <div className="mx-auto max-w-5xl space-y-6">
        {/* Header with Job Queue sub-button */}
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="flex items-center gap-2 text-2xl font-bold text-text-0">
              <GitBranch size={22} className="text-accent" />
              {t('Task Routing')}
            </h1>
            <p className="mt-1 text-sm text-text-2">
              {t('Choose how each kind of task is answered; tasks without their own choice use Everything else.')}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Link
              to="/jobs"
              data-routing-job-queue-btn
              className="inline-flex items-center gap-2 rounded-lg bg-accent px-3.5 py-2 text-sm font-semibold text-white hover:opacity-90"
            >
              <ListChecks size={16} />
              {t('Job Queue')}
              {activeJobs > 0 && (
                <span className="rounded-full bg-white/20 px-1.5 py-0.5 text-[11px] font-bold">
                  {activeJobs}
                </span>
              )}
            </Link>
            <button
              type="button"
              onClick={() => { setRefreshKey((k) => k + 1); void load() }}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm font-medium text-text-0 hover:bg-bg-3"
            >
              <RefreshCw size={15} className={loading ? 'animate-spin' : ''} />
              {t('Refresh')}
            </button>
          </div>
        </div>

        <TaskRoutingList refreshKey={refreshKey} />

        <WebBotsSettings />
        <ImageGenerationSettings />

        {/* Collapsed Advanced Technical Controls */}
        <section className="rounded-xl border border-line bg-bg-1 overflow-hidden">
          <button
            type="button"
            onClick={() => setAdvancedOpen((v) => !v)}
            className="w-full flex items-center justify-between px-5 py-3 text-left text-xs font-semibold text-text-2 hover:text-text-0"
            data-routing-advanced-toggle
          >
            <span className="flex items-center gap-2">
              {advancedOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
              {t('Advanced')}
            </span>
            <Terminal size={14} />
          </button>

          {advancedOpen && (
            <div className="border-t border-line p-5 space-y-5 text-xs">
              {error && <div className="rounded border border-danger/40 bg-danger/10 px-3 py-2 text-danger">{error}</div>}
              {notice && <div className="rounded border border-success/40 bg-success/10 px-3 py-2 text-success">{notice}</div>}

              <div className="space-y-2">
                <div className="font-semibold text-text-1">{t('Category Sorter Test')} ({t(sorter ? 'ready' : 'Auto')})</div>
                <div className="flex flex-wrap gap-2">
                  <input value={sortInput} onChange={(e) => setSortInput(e.target.value)} className="flex-1 min-w-[200px] rounded border border-line bg-bg-0 px-2.5 py-1.5 text-text-0" />
                  <input value={sortOverride} onChange={(e) => setSortOverride(e.target.value)} placeholder={t('override model (optional)')} className="w-48 rounded border border-line bg-bg-0 px-2.5 py-1.5 text-text-0" />
                  <button type="button" disabled={busy} onClick={() => void runSort()} className="rounded border border-line bg-bg-3 px-3 py-1.5 font-medium text-text-0">{t('Test')}</button>
                </div>
                {lastSort && <pre className="rounded bg-bg-0 p-2 text-[11px] text-text-1 overflow-x-auto">{JSON.stringify(lastSort, null, 2)}</pre>}
              </div>

              <div className="space-y-2 border-t border-line pt-4">
                <div className="font-semibold text-text-1">{t('Sandboxed Runner')} ({probe ? (probe.blocked || probe.platform === 'windows' ? t('Blocked') : t('ready')) : t('probe')})</div>
                {probe?.platform === 'windows' && (
                  <div className="text-text-2">{t('Not available on Windows (Linux-only sandbox)')}</div>
                )}
                {probe?.blocked && probe.platform !== 'windows' && (probe.blockers ?? []).length > 0 && (
                  <div className="text-text-2">{probe.blockers.map((b) => t(String(b))).join(', ')}</div>
                )}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {(!probe || (!probe.blocked && probe.platform !== 'windows')) && <input value={wsRoot} onChange={(e) => setWsRoot(e.target.value)} placeholder={t('workspace root')} className="rounded border border-line bg-bg-0 px-2.5 py-1.5 text-text-0" />}
                  <input value={allowEnv} onChange={(e) => setAllowEnv(e.target.value)} placeholder={t('allow env')} className="rounded border border-line bg-bg-0 px-2.5 py-1.5 text-text-0" />
                </div>
                <div className="flex flex-wrap items-center gap-4">
                  <label className="flex items-center gap-1.5 text-text-1">
                    <input type="checkbox" checked={defEgress} onChange={(e) => setDefEgress(e.target.checked)} /> {t('Default network egress')}
                  </label>
                  <label className="flex items-center gap-1.5 text-text-1">
                    <input type="checkbox" checked={defWritable} onChange={(e) => setDefWritable(e.target.checked)} /> {t('Default workspace writable')}
                  </label>
                  <button type="button" disabled={busy} onClick={() => void saveRunner()} className="rounded bg-accent px-3 py-1.5 font-semibold text-white">{t('Save')}</button>
                </div>
                {(!probe || (!probe.blocked && probe.platform !== 'windows')) && (
                  <>
                <div className="flex gap-2 pt-2">
                  <input value={previewCmd} onChange={(e) => setPreviewCmd(e.target.value)} className="flex-1 rounded border border-line bg-bg-0 px-2.5 py-1.5 text-text-0" />
                  <button type="button" disabled={busy} onClick={() => void runPreview()} className="rounded border border-line bg-bg-3 px-3 py-1.5 font-medium text-text-0">{t('Preview')}</button>
                </div>
                {sandboxPreview && <pre className="rounded bg-bg-0 p-2 text-[11px] text-text-1 overflow-x-auto">{sandboxPreview.join(' ')}</pre>}
                  </>
                )}
                {runnerConfig && <div className="text-[11px] text-text-2">{t('Active runner jobs: {n}', { n: runnerConfig.runs_count })}</div>}
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  )
}
