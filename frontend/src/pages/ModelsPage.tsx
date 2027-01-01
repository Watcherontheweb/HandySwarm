import { friendlyName, readableMessage, readableValue } from '../lib/displayLabels'
import { Boxes, Cpu, FolderLock, HardDrive, RefreshCw, ShieldAlert, ShieldCheck, Tag, Terminal } from '../lib/icons'
import { useCallback, useEffect, useRef, useState } from 'react'
import { APP_NAME } from '../lib/brand'
import EnginePicker from '../components/EnginePicker'
import { EngineDetectPanel } from '../components/EngineRunPanel'
import ModelQuickSetup from '../components/ModelQuickSetup'
import MyModels, { useModelFinder } from '../components/MyModels'
import OnlineModelResults, { type HubResult } from '../components/OnlineModelResults'
import FastSwitchToggles from '../components/FastSwitchToggles'
import FrontmanPanel from '../components/FrontmanPanel'
import { fetchSwarmOverview, type SwarmOverviewMachine } from '../lib/nodeSwarmOverviewApi'
import MemoryPanel from '../components/MemoryPanel'
import ModelRecommendationsPanel from '../components/ModelRecommendationsPanel'
import ModelDownloadsList from '../components/ModelDownloads'
import ModelLinesPanel from '../components/ModelLinesPanel'
import ModelServers from '../components/ModelServers'
import { useT } from '../lib/i18n'
import { LEAD_MODEL_LABEL } from '../lib/swarmChat'
import { useLocation } from '../lib/router'
import {
  addModelSource,
  fetchMachines,
  fetchModelSources,
  fetchModelsPolicy,
  fetchModelsStatus,
  fetchRunnerConfig,
  fetchRunnerProbe,
  fetchSorterConfig,
  lookupVerifyRecord,
  previewRunnerSandbox,
  removeModelSource,
  saveMachines,
  sortJobCategories,
  updateModelFetchPolicy,
  updateRunnerConfig,
  verifyModelFile,
  type MachineRecord,
  type ModelsPolicyResponse,
  type ModelsSourcesResponse,
  type ModelsStatus,
  type RunnerConfigResponse,
  type RunnerProbeResponse,
  type SorterConfigResponse,
  type SorterSortResponse,
  type VerifyRecordResponse,
  type VerifyResponse,
} from '../lib/nodeModelsApi'

export type ModelsTab = 'mine' | 'find' | 'sourcing' | 'recommendations' | 'downloads' | 'verify' | 'machines' | 'engines' | 'frontman' | 'memory' | 'sorter' | 'runner'

export interface ModelsViewData {
  status: ModelsStatus | null
  sources: ModelsSourcesResponse | null
  policy: ModelsPolicyResponse | null
  machines: MachineRecord[]
  sorter: SorterConfigResponse | null
  runnerProbe: RunnerProbeResponse | null
  runnerConfig: RunnerConfigResponse | null
}

export interface ModelsBodyProps {
  tab: ModelsTab
  onTab: (tab: ModelsTab) => void
  data: ModelsViewData
  loading: boolean
  busy: boolean
  error: string | null
  notice: string | null
  lastVerify: VerifyResponse | null
  lastLookup: VerifyRecordResponse | null
  lastSort: SorterSortResponse | null
  sandboxPreview: string[] | null
  onRefresh: () => void
  onAddSource: (req: { id: string; name: string; list_url: string; signed: boolean }) => void
  onRemoveSource: (id: string, signed: boolean) => void
  onSetFetchRoute: (route: 'tor' | 'direct', signed: boolean) => void
  onVerifyFile: (req: { path: string; expected_sha256: string; licence: string }) => void
  onLookupHash: (sha256: string) => void
  onAddMachine: (machine: MachineRecord) => void
  onSortTest: (modelOutput: string, overrideCsv: string) => void
  onSaveRunnerConfig: (req: { workspace_root: string; allow_env: string[]; default_egress: boolean; default_writable_root: boolean; sandboxed?: boolean }) => void
  onPreviewSandbox: (argvText: string, sandboxed: boolean) => void
  t: (s: string) => string
}

const TABS: Array<{ id: ModelsTab; label: string }> = [
  { id: 'sourcing', label: 'Sourcing & Policy' },
  { id: 'recommendations', label: 'Recommendations' },
  { id: 'downloads', label: 'Downloads & Servers' },
  { id: 'verify', label: 'Verify Files' },
  { id: 'machines', label: 'Machines' },
  { id: 'engines', label: 'Engines' },
  { id: 'frontman', label: LEAD_MODEL_LABEL },
  { id: 'memory', label: 'Memory' },
  { id: 'sorter', label: 'Job Sorter' },
  { id: 'runner', label: 'Sandboxed Runner' },
]

function isWindowsRunner(probe: RunnerProbeResponse | null, st: ModelsViewData['status']): boolean {
  return probe?.platform === 'windows' || st?.runner_platform === 'windows'
}

function runnerUnavailable(probe: RunnerProbeResponse | null, st: ModelsViewData['status']): boolean {
  return isWindowsRunner(probe, st) || probe?.blocked === true || (!probe && st?.runner_blocked === true)
}

function fmtGiB(bytes: number): string {
  if (!bytes || bytes <= 0) return '—'
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(1)} GiB`
}

export function ModelsPageBody({
  tab,
  onTab,
  data,
  loading,
  busy,
  error,
  notice,
  lastVerify,
  lastLookup,
  lastSort,
  sandboxPreview,
  onRefresh,
  onAddSource,
  onRemoveSource,
  onSetFetchRoute,
  onVerifyFile,
  onLookupHash,
  onAddMachine,
  onSortTest,
  onSaveRunnerConfig,
  onPreviewSandbox,
  t,
}: ModelsBodyProps) {
  const [srcId, setSrcId] = useState('')
  const [srcName, setSrcName] = useState('')
  const [srcUrl, setSrcUrl] = useState('')
  const [srcSigned, setSrcSigned] = useState(true)
  const [directSigned, setDirectSigned] = useState(false)

  const [verifyPath, setVerifyPath] = useState('')
  const [verifySha, setVerifySha] = useState('')
  const [verifyLicence, setVerifyLicence] = useState('Apache-2.0')
  const [lookupSha, setLookupSha] = useState('')

  const [mNode, setMNode] = useState('')
  const [mLabel, setMLabel] = useState('')
  const [mGpu, setMGpu] = useState('')
  const [mVramGb, setMVramGb] = useState('')
  const [mRamGb, setMRamGb] = useState('')
  const [mCores, setMCores] = useState('')
  const [mRuntime, setMRuntime] = useState('llama.cpp')

  const [sortInput, setSortInput] = useState('coding, reasoning')
  const [sortOverride, setSortOverride] = useState('')

  const [wsRoot, setWsRoot] = useState(data.runnerConfig?.config.workspace_root ?? '')
  const [allowEnv, setAllowEnv] = useState((data.runnerConfig?.config.allow_env ?? ['LANG']).join(', '))
  const [defEgress, setDefEgress] = useState(data.runnerConfig?.config.default_egress ?? false)
  const [defWritable, setDefWritable] = useState(data.runnerConfig?.config.default_writable_root ?? false)
  const [sandboxed, setSandboxed] = useState(data.runnerConfig?.config.sandboxed !== false)
  const runnerHydrated = useRef(false)
  useEffect(() => {
    if (!runnerHydrated.current && data.runnerConfig?.config) {
      runnerHydrated.current = true
      setWsRoot(data.runnerConfig.config.workspace_root ?? '')
      setSandboxed(data.runnerConfig.config.sandboxed !== false)
    }
  }, [data.runnerConfig])
  const [previewCmd, setPreviewCmd] = useState('git status --short')
  const [hubQuery, setHubQuery] = useState('')
  const [hubFilter, setHubFilter] = useState('all')
  const [hubSearching, setHubSearching] = useState(false)
  const [hubResults, setHubResults] = useState<HubResult[]>([])
  const [hubVRAM, setHubVRAM] = useState(0)
  const [hubSearchedQuery, setHubSearchedQuery] = useState('')
  const [hubSearchErr, setHubSearchErr] = useState<string | null>(null)
  const [hubsConfigOpen, setHubsConfigOpen] = useState(false)
  const [hubsList, setHubsList] = useState<Array<{ id: string; name: string; host: string; kind: string; enabled: boolean }>>([
    { id: 'huggingface', name: 'Hugging Face', host: 'huggingface.co', kind: 'huggingface', enabled: true },
    { id: 'ollama', name: 'Ollama Library', host: 'ollama.com', kind: 'ollama', enabled: true },
  ])
  const [newHubName, setNewHubName] = useState('')
  const [newHubHost, setNewHubHost] = useState('')

  const runLiveHubSearch = async (qOverride?: string, hubOverride?: string) => {
    const q = (qOverride ?? hubQuery).trim()
    const hub = hubOverride ?? hubFilter
    if (!q) {
      setHubResults([])
      setHubSearchErr(null)
      return
    }
    setHubSearching(true)
    setHubSearchErr(null)
    try {
      const resp = await fetch('/api/models/search?q=' + encodeURIComponent(q) + '&hub=' + encodeURIComponent(hub))
      if (!resp.ok) throw new Error('Search failed (' + resp.status + ')')
      const json = await resp.json() as { results?: HubResult[]; hubs?: typeof hubsList; warnings?: string[]; vram_bytes?: number }
      setHubResults(json.results ?? [])
      setHubVRAM(json.vram_bytes ?? 0)
      setHubSearchedQuery(q)
      if (json.hubs && json.hubs.length > 0) setHubsList(json.hubs)
      if ((json.results ?? []).length === 0 && json.warnings && json.warnings.length > 0) {
        setHubSearchErr(json.warnings.join(' · '))
      }
    } catch (e) {
      setHubSearchErr(e instanceof Error ? e.message : 'Model hub search failed.')
    } finally {
      setHubSearching(false)
    }
  }

  const saveHubSources = async (next: typeof hubsList) => {
    setHubsList(next)
    try {
      await fetch('/api/models/hubs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hubs: next }),
      })
    } catch {
      // ignore
    }
  }

  const finder = useModelFinder(true, loading)
  const [visitedMine, setVisitedMine] = useState(tab === 'mine')
  const [visitedFind, setVisitedFind] = useState(tab === 'find')
  useEffect(() => {
    if (tab === 'mine') setVisitedMine(true)
    if (tab === 'find') setVisitedFind(true)
  }, [tab])
  const st = data.status
  const userSources = data.sources?.user_sources ?? []
  const fetchRoute = data.policy?.fetch_route ?? st?.fetch_route ?? 'direct'

  return (
    <div className="flex-1 overflow-y-auto bg-bg-2 p-6" data-models-page>
      <div className="mx-auto max-w-6xl space-y-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="flex items-center gap-2 text-2xl font-bold text-text-0">
              <Boxes size={24} className="text-accent" />
              {t('Model Library')}
            </h1>
            <p className="mt-1 text-sm text-text-2">
              {st?.notice ? t(st.notice) : t(`${APP_NAME} provides no models or weights. Search live model hubs over direct HTTPS, or enable optional Tor routing under Advanced Settings.`)}
            </p>
          </div>
          <button
            type="button"
            onClick={onRefresh}
            disabled={loading || busy}
            className="inline-flex items-center gap-2 rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50"
            data-models-refresh
          >
            <RefreshCw size={15} className={loading ? 'animate-spin' : ''} />
            {t('Refresh')}
          </button>
        </div>

        {error && (
          <div role="alert" className="rounded-lg border border-danger/40 bg-danger/10 px-4 py-3 text-sm text-danger" data-models-error>
            {readableMessage(error)}
          </div>
        )}
        {notice && (
          <div role="status" className="rounded-lg border border-success/40 bg-success/10 px-4 py-3 text-sm text-success" data-models-notice>
            {readableMessage(notice)}
          </div>
        )}

        <div className="ml-main-tabs" role="tablist" aria-label={t('Model Library')}>
          <button type="button" role="tab" id="models-main-mine" aria-controls="models-panel-mine" aria-selected={tab === 'mine'} onClick={() => onTab('mine')} data-models-tab="mine">
            <span>{t('My models')}</span>
            <small>{t('Models in your library and on this computer')}</small>
          </button>
          <button type="button" role="tab" id="models-main-find" aria-controls="models-panel-find" aria-selected={tab === 'find'} onClick={() => onTab('find')} data-models-tab="find">
            <span>{t('Find new models')}</span>
            <small>{t('Search online for models to download')}</small>
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 border-b border-line pb-2" role="tablist" aria-label={t('More model tools')}>
          <span className="ml-muted">{t('More model tools')}</span>
          {TABS.map((item) => (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={tab === item.id}
              onClick={() => onTab(item.id)}
              data-models-tab={item.id}
              className={tab === item.id ? 'ml-button ml-primary' : 'ml-button'}
            >
              {t(item.label)}
            </button>
          ))}
        </div>

        {(tab === 'mine' || visitedMine) && <div hidden={tab !== 'mine'}><ModelQuickSetup />
        <EngineDetectPanel /></div>}

        {(tab === 'mine' || visitedMine) && <MyModels finder={finder} t={t} active={tab === 'mine'} />}

        {tab !== 'mine' && tab !== 'find' && <div className="grid grid-cols-2 gap-3 sm:grid-cols-4" data-models-stats>
          <div className="rounded-xl border border-line bg-bg-1 p-4">
            <div className="text-xs uppercase tracking-wide text-text-2">{t('Download connection')}</div>
            <div className="mt-1 text-lg font-bold text-text-0" data-models-route>{fetchRoute === 'tor' ? t('Tor') : t('Direct')}</div>
            <div className="mt-0.5 text-xs text-text-2">{fetchRoute === 'tor' ? t('Advanced: Tor enabled') : t('Direct HTTPS')}</div>
          </div>
          <div className="rounded-xl border border-line bg-bg-1 p-4">
            <div className="text-xs uppercase tracking-wide text-text-2">{t('User Sources')}</div>
            <div className="mt-1 text-lg font-bold text-text-0">{st?.user_sources_count ?? userSources.length}</div>
            <div className="mt-0.5 text-xs text-text-2">{t('0 bundled models')}</div>
          </div>
          <div className="rounded-xl border border-line bg-bg-1 p-4">
            <div className="text-xs uppercase tracking-wide text-text-2">{t('Machines')}</div>
            <div className="mt-1 text-lg font-bold text-text-0" data-models-machines-count><MachinesCount registered={st?.machines_count ?? data.machines.length} /></div>
            <div className="mt-0.5 text-xs text-text-2">{t('Hardware inventory')}</div>
          </div>
          <div className="rounded-xl border border-line bg-bg-1 p-4">
            <div className="text-xs uppercase tracking-wide text-text-2">{t('Runner Sandbox')}</div>
            <div className="mt-1 text-lg font-bold text-text-0">{data.runnerProbe?.blocked ? t('Blocked') : t('Ready')}</div>
            <div className={isWindowsRunner(data.runnerProbe, st) ? 'mt-0.5 text-xs text-text-2' : 'mt-0.5 text-xs text-text-2 truncate'}>
              {isWindowsRunner(data.runnerProbe, st)
                ? t('Not available on Windows (Linux-only sandbox)')
                : (data.runnerProbe?.bwrap_path || st?.runner_bwrap_path || 'bwrap')}
            </div>
          </div>
        </div>}

        {(tab === 'find' || visitedFind) && <div hidden={tab !== 'find'} className="ml-screen" role="tabpanel" id="models-panel-find" aria-labelledby="models-main-find" data-find-new-models>
        <div className="ml-between ml-discover-heading"><h2>{t('Find new models')}</h2><button type="button" className="ml-button" onClick={() => onTab('mine')}>{t('View my models')}</button></div>
        <section className="rounded-xl border border-line bg-bg-1 p-4 space-y-3" data-model-hub-search>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-text-0">{t('Unified Model Search')}</h2>
              <p className="text-xs text-text-2">{fetchRoute === 'tor' ? t('Search live across Hugging Face, Ollama Library, and your own custom mirrors via Tor.') : t('Search live across Hugging Face, Ollama Library, and your own custom mirrors over direct HTTPS.')}</p>
            </div>
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              {[{ id: 'all', name: 'All Hubs' }, ...hubsList.filter((h) => h.enabled)].map((hub) => (
                <button
                  key={hub.id}
                  type="button"
                  onClick={() => { setHubFilter(hub.id); if (hubQuery.trim()) void runLiveHubSearch(hubQuery, hub.id) }}
                  className={`rounded-full border px-2.5 py-1 transition-colors ${hubFilter === hub.id ? 'border-text-0 bg-text-0 text-bg-0 font-semibold' : 'border-line bg-bg-2 text-text-1 hover:bg-bg-3'}`}
                  data-model-hub={hub.id}
                >
                  {t(hub.name)}
                </button>
              ))}
              <button
                type="button"
                onClick={() => setHubsConfigOpen((v) => !v)}
                className="rounded-full border border-line bg-bg-2 px-2.5 py-1 text-text-2 hover:text-text-0"
              >
                {hubsConfigOpen ? t('Hide hubs') : t('Edit hubs')}
              </button>
            </div>
          </div>
          <form
            className="flex gap-2"
            onSubmit={(e) => { e.preventDefault(); void runLiveHubSearch() }}
          >
            <input
              type="search"
              value={hubQuery}
              onChange={(e) => setHubQuery(e.target.value)}
              placeholder={t('Search models (e.g. qwen, llama, mistral, gemma)…')}
              className="input flex-1"
              data-model-search-input
            />
            <button
              type="submit"
              disabled={hubSearching}
              className="rounded-lg bg-text-0 px-4 py-2 text-sm font-semibold text-bg-0 hover:opacity-90 disabled:opacity-50"
              data-model-search-submit
            >
              {hubSearching ? t('Searching…') : t('Search')}
            </button>
          </form>
          {hubsConfigOpen && (
            <div className="rounded-lg border border-line bg-bg-2 p-3 space-y-2 text-xs">
              <div className="font-semibold text-text-0">{t('Configured Model Hubs (editable mirrors)')}</div>
              <div className="space-y-1">
                {hubsList.map((h, idx) => (
                  <div key={h.id + idx} className="flex items-center justify-between gap-2">
                    <label className="inline-flex items-center gap-2 text-text-1">
                      <input
                        type="checkbox"
                        checked={h.enabled}
                        onChange={(e) => {
                          const next = hubsList.map((item, i) => i === idx ? { ...item, enabled: e.target.checked } : item)
                          void saveHubSources(next)
                        }}
                      />
                      <span className="font-medium text-text-0">{h.name}</span>
                      <span className="font-mono text-text-2">{h.host}</span>
                    </label>
                    <button
                      type="button"
                      onClick={() => void saveHubSources(hubsList.filter((_, i) => i !== idx))}
                      className="text-text-2 hover:text-danger"
                    >
                      {t('Remove')}
                    </button>
                  </div>
                ))}
              </div>
              <div className="flex flex-wrap gap-2 pt-1">
                <input value={newHubName} onChange={(e) => setNewHubName(e.target.value)} placeholder={t('Mirror name')} className="input text-xs flex-1 min-w-[120px]" />
                <input value={newHubHost} onChange={(e) => setNewHubHost(e.target.value)} placeholder={t('Host (e.g. hf-mirror.com)')} className="input text-xs flex-1 min-w-[160px]" />
                <button
                  type="button"
                  onClick={() => {
                    if (!newHubHost.trim()) return
                    const next = [...hubsList, { id: newHubHost.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-'), name: newHubName.trim() || newHubHost.trim(), host: newHubHost.trim(), kind: 'huggingface', enabled: true }]
                    setNewHubName(''); setNewHubHost('')
                    void saveHubSources(next)
                  }}
                  className="rounded-lg border border-line bg-bg-1 px-3 py-1 font-medium text-text-0 hover:bg-bg-3"
                >
                  {t('Add Hub')}
                </button>
              </div>
            </div>
          )}
          {hubSearchErr && <div className="text-xs text-danger">{t(hubSearchErr)}</div>}
          {hubResults.length > 0 && (
            <OnlineModelResults results={hubResults} library={finder.state?.library ?? []} vram={hubVRAM} query={hubSearchedQuery} t={t} onShowLibrary={() => onTab('mine')} />
          )}
        </section>
        </div>}

        {tab === 'sourcing' && (
          <div className="space-y-6" data-models-sourcing-panel>
            <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4">
              <div className="flex items-center gap-2 text-base font-semibold text-text-0">
                <FolderLock size={18} className="text-accent" />
                {t('Download & Network Policy')}
              </div>
              <p className="text-sm text-text-2">
                {fetchRoute === 'tor'
                  ? t('Model searches and downloads are currently routed through Tor. You can switch to Direct HTTPS under Advanced Settings below.')
                  : t('Model searches and downloads are currently routed over Direct HTTPS. Optional Tor routing is available under Advanced Settings below.')}
              </p>
              <details className="rounded-lg border border-line bg-bg-2 p-3" data-models-advanced-tor>
                <summary className="cursor-pointer text-sm font-medium text-text-0">
                  {t('Advanced Settings (Optional Tor Egress)')}
                </summary>
                <div className="mt-3 space-y-3">
                  <p className="text-xs text-text-2">
                    {t(data.policy?.exposure_notice ?? st?.exposure_notice ?? 'Enable Tor only if you run a local Tor proxy and want model downloads routed through it.')}
                  </p>
                  <div className="flex flex-wrap items-center gap-3">
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => onSetFetchRoute('direct', directSigned)}
                      className={`rounded-lg px-3 py-2 text-sm font-medium ${fetchRoute !== 'tor' ? 'bg-text-0 text-bg-0' : 'border border-line bg-bg-1 text-text-0 hover:bg-bg-3'}`}
                      data-models-route-direct
                    >
                      {t('Direct HTTPS')}
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => onSetFetchRoute('tor', true)}
                      className={`rounded-lg px-3 py-2 text-sm font-medium ${fetchRoute === 'tor' ? 'bg-accent text-white' : 'border border-line bg-bg-1 text-text-0 hover:bg-bg-3'}`}
                      data-models-route-tor
                    >
                      {t('Route via Tor (Advanced)')}
                    </button>
                    <label className="inline-flex items-center gap-2 text-xs text-text-1">
                      <input type="checkbox" checked={directSigned} onChange={(e) => setDirectSigned(e.target.checked)} />
                      {t('Signed direct-fetch override')}
                    </label>
                  </div>
                </div>
              </details>
              <div className="rounded-lg border border-line bg-bg-2 p-3 text-xs text-text-2">
                <strong className="text-text-1">{t('Torrent status:')}</strong>{' '}
                {data.policy?.torrent_settings.Enabled ? t('Enabled') : t('Disabled (default)')} ·{' '}
                {data.policy?.torrent_settings.Seeding ? t('Seeding ON') : t('Seeding OFF')} ·{' '}
                {t(data.policy?.torrent_notice ?? st?.torrent_notice ?? 'No transfers start automatically.')}
              </div>
            </section>

            <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4">
              <div className="text-base font-semibold text-text-0">{t('User-Supplied Model Sources')}</div>
              {userSources.length === 0 ? (
                <p className="text-sm text-text-2">{t('No user-supplied sources configured yet.')}</p>
              ) : (
                <div className="divide-y divide-line rounded-lg border border-line bg-bg-2">
                  {userSources.map((s) => (
                    <div key={s.ID} className="flex flex-wrap items-center justify-between gap-3 p-3">
                      <div className="min-w-0">
                        <div className="font-medium text-text-0">{s.Name} <span className="text-xs text-text-2">({s.ID})</span></div>
                        <div className="truncate text-xs text-text-2">{s.ListURL}</div>
                      </div>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => onRemoveSource(s.ID, true)}
                        className="rounded-lg border border-danger/40 px-2.5 py-1 text-xs font-medium text-danger hover:bg-danger/10"
                      >
                        {t('Remove')}
                      </button>
                    </div>
                  ))}
                </div>
              )}

              <div className="grid gap-3 sm:grid-cols-3">
                <input
                  value={srcId}
                  onChange={(e) => setSrcId(e.target.value)}
                  placeholder={t('Source ID (e.g. local-mirror)')}
                  className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0"
                />
                <input
                  value={srcName}
                  onChange={(e) => setSrcName(e.target.value)}
                  placeholder={t('Display name')}
                  className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0"
                />
                <input
                  value={srcUrl}
                  onChange={(e) => setSrcUrl(e.target.value)}
                  placeholder={t('List URL (https://...)')}
                  className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0"
                />
              </div>
              <div className="flex flex-wrap items-center gap-4">
                <label className="inline-flex items-center gap-2 text-sm text-text-1">
                  <input type="checkbox" checked={srcSigned} onChange={(e) => setSrcSigned(e.target.checked)} />
                  {t('Signed admin action')}
                </label>
                <button
                  type="button"
                  disabled={busy || !srcId.trim() || !srcName.trim() || !srcUrl.trim()}
                  onClick={() => {
                    onAddSource({ id: srcId.trim(), name: srcName.trim(), list_url: srcUrl.trim(), signed: srcSigned })
                    setSrcId('')
                    setSrcName('')
                    setSrcUrl('')
                  }}
                  className="rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white hover:opacity-90 disabled:opacity-50"
                >
                  {t('Add Source')}
                </button>
              </div>
            </section>
          </div>
        )}

        {tab === 'recommendations' && (
          <div className="space-y-6" data-models-recommendations-tab>
            <ModelRecommendationsPanel />
          </div>
        )}

        {tab === 'downloads' && <div className="space-y-6"><ModelDownloadsList /><ModelServers /><ModelLinesPanel /></div>}

        {tab === 'verify' && (
          <div className="space-y-6" data-models-verify-panel>
            <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4">
              <div className="flex items-center gap-2 text-base font-semibold text-text-0">
                <ShieldCheck size={18} className="text-accent" />
                {t('Verify Local Model File (GGUF / Safetensors)')}
              </div>
              <p className="text-sm text-text-2">
                {t('Default deny: unknown formats, hash mismatches, and unsigned pickle files are quarantined and never loaded.')}
              </p>
              <div className="grid gap-3 sm:grid-cols-3">
                <input
                  value={verifyPath}
                  onChange={(e) => setVerifyPath(e.target.value)}
                  placeholder={isWindowsRunner(data.runnerProbe, st) ? t('Full path to the model file') : t('File path (e.g. /var/lib/handyswarm/models/model.gguf)')}
                  className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0"
                />
                <input
                  value={verifySha}
                  onChange={(e) => setVerifySha(e.target.value)}
                  placeholder={t('Expected SHA-256 (64 hex chars)')}
                  className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0 font-mono"
                />
                <input
                  value={verifyLicence}
                  onChange={(e) => setVerifyLicence(e.target.value)}
                  placeholder={t('Licence (e.g. Apache-2.0)')}
                  className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0"
                />
              </div>
              <button
                type="button"
                disabled={busy || !verifyPath.trim() || !verifySha.trim()}
                onClick={() => onVerifyFile({ path: verifyPath.trim(), expected_sha256: verifySha.trim(), licence: verifyLicence.trim() })}
                className="rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white hover:opacity-90 disabled:opacity-50"
              >
                {t('Verify File')}
              </button>
              {lastVerify && (
                <div className="rounded-lg border border-line bg-bg-2 p-3 text-sm space-y-1">
                  <div className="font-semibold text-text-0">
                    {lastVerify.loadable ? t('Verified — Loadable') : t('Quarantined — Refused')} ({lastVerify.result.Format})
                  </div>
                  <div className="font-mono text-xs text-text-2">SHA-256: {lastVerify.result.SHA256}</div>
                  {lastVerify.licence_warning && (
                    <div className="flex items-center gap-1.5 text-xs text-danger">
                      <ShieldAlert size={14} /> {t(lastVerify.licence_warning)}
                    </div>
                  )}
                </div>
              )}
            </section>

            <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-3">
              <div className="text-base font-semibold text-text-0">{t('Lookup Recorded SHA-256')}</div>
              <div className="flex flex-wrap gap-3">
                <input
                  value={lookupSha}
                  onChange={(e) => setLookupSha(e.target.value)}
                  placeholder={t('SHA-256 hex digest')}
                  className="flex-1 min-w-[260px] rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0 font-mono"
                />
                <button
                  type="button"
                  disabled={busy || !lookupSha.trim()}
                  onClick={() => onLookupHash(lookupSha.trim())}
                  className="rounded-lg border border-line bg-bg-2 px-4 py-2 text-sm font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50"
                >
                  {t('Check Record')}
                </button>
              </div>
              {lastLookup && (
                <div className="text-xs text-text-1">
                  {lastLookup.recorded ? t('Hash is recorded in verified log.') : t('No verified record found for that digest.')}
                </div>
              )}
            </section>
          </div>
        )}

        {tab === 'machines' && (
          <div className="space-y-6" data-models-machines-panel>
            <FastSwitchToggles />
            <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4">
              <div className="flex items-center gap-2 text-base font-semibold text-text-0">
                <HardDrive size={18} className="text-accent" />
                {t('Machine Hardware Inventory')}
              </div>
              {data.machines.length === 0 ? (
                <SeenComputers />
              ) : (
                <div className="overflow-x-auto rounded-lg border border-line">
                  <table className="w-full text-left text-sm">
                    <thead className="bg-bg-3 text-xs uppercase text-text-2">
                      <tr>
                        <th className="px-3 py-2">{t('Node')}</th>
                        <th className="px-3 py-2">{t('Label')}</th>
                        <th className="px-3 py-2">{t('GPU Class')}</th>
                        <th className="px-3 py-2">{t('VRAM')}</th>
                        <th className="px-3 py-2">{t('RAM')}</th>
                        <th className="px-3 py-2">{t('CPU')}</th>
                        <th className="px-3 py-2">{t('Runtime')}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-line bg-bg-2">
                      {data.machines.map((m) => (
                        <tr key={m.node}>
                          <td className="px-3 py-2 font-mono text-xs text-text-0">{m.node}</td>
                          <td className="px-3 py-2 text-text-0">{m.label}</td>
                          <td className="px-3 py-2 text-text-1">{m.gpu_class}</td>
                          <td className="px-3 py-2 text-text-1">{fmtGiB(m.vram_bytes)}</td>
                          <td className="px-3 py-2 text-text-1">{fmtGiB(m.ram_bytes)}</td>
                          <td className="px-3 py-2 text-text-1">{m.cpu_cores}</td>
                          <td className="px-3 py-2 text-text-1">{friendlyName(m.runtime)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              <div className="grid gap-3 sm:grid-cols-4">
                <input value={mNode} onChange={(e) => setMNode(e.target.value)} placeholder={t('Node ID')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
                <input value={mLabel} onChange={(e) => setMLabel(e.target.value)} placeholder={t('Label')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
                <input value={mGpu} onChange={(e) => setMGpu(e.target.value)} placeholder={t('GPU class')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
                <input value={mRuntime} onChange={(e) => setMRuntime(e.target.value)} list="models-runtime-engines" placeholder={t('Runtime')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
                <datalist id="models-runtime-engines">
                  <option value="llama.cpp" />
                  <option value="magnitude" />
                  <option value="ollama" />
                  <option value="lmstudio" />
                  <option value="mlx" />
                  <option value="vllm" />
                  <option value="sglang" />
                  <option value="koboldcpp" />
                  <option value="jan" />
                  <option value="tabbyapi" />
                  <option value="openvino" />
                  <option value="gufo" />
                  <option value="tensorfold" />
                  <option value="custom" />
                </datalist>
                <input value={mVramGb} onChange={(e) => setMVramGb(e.target.value)} placeholder={t('VRAM (GiB)')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
                <input value={mRamGb} onChange={(e) => setMRamGb(e.target.value)} placeholder={t('RAM (GiB)')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
                <input value={mCores} onChange={(e) => setMCores(e.target.value)} placeholder={t('CPU cores')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
                <button
                  type="button"
                  disabled={busy || !mNode.trim() || !mLabel.trim()}
                  onClick={() => {
                    onAddMachine({
                      v: 1,
                      node: mNode.trim(),
                      label: mLabel.trim(),
                      gpu_class: mGpu.trim() || 'cpu-only',
                      vram_bytes: Math.max(0, Number(mVramGb) || 0) * 1024 * 1024 * 1024,
                      ram_bytes: Math.max(1, Number(mRamGb) || 16) * 1024 * 1024 * 1024,
                      cpu_cores: Math.max(1, Number(mCores) || 4),
                      os_class: 'linux-amd64',
                      runtime: mRuntime.trim() || 'llama.cpp',
                      sig: '',
                    })
                    setMNode('')
                    setMLabel('')
                  }}
                  className="rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white hover:opacity-90 disabled:opacity-50"
                >
                  {t('Register Machine')}
                </button>
              </div>
            </section>
          </div>
        )}

        {tab === 'engines' && (
          <div className="space-y-6" data-models-engines-panel>
            <EnginePicker />
            <EngineDetectPanel />
          </div>
        )}

        {tab === 'frontman' && (
          <div className="space-y-6" data-models-frontman-panel>
            <FrontmanPanel />
          </div>
        )}

        {tab === 'memory' && (
          <div className="space-y-6" data-models-memory-panel>
            <MemoryPanel />
          </div>
        )}

        {tab === 'sorter' && (
          <div className="space-y-6" data-models-sorter-panel>
            <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4">
              <div className="flex items-center gap-2 text-base font-semibold text-text-0">
                <Tag size={18} className="text-accent" />
                {t('Category List')} ({data.sorter?.categories.Version ?? 'v1'})
              </div>
              <div className="flex flex-wrap gap-2">
                {(data.sorter?.categories.Categories ?? []).map((c) => (
                  <span key={c} className="rounded-full border border-line bg-bg-2 px-3 py-1 text-xs font-medium text-text-0">
                    {readableValue(c)}
                  </span>
                ))}
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <input
                  value={sortInput}
                  onChange={(e) => setSortInput(e.target.value)}
                  placeholder={t('Raw model tag output')}
                  className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0 font-mono"
                />
                <input
                  value={sortOverride}
                  onChange={(e) => setSortOverride(e.target.value)}
                  placeholder={t('Optional person override (comma-separated)')}
                  className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0"
                />
              </div>
              <button
                type="button"
                disabled={busy}
                onClick={() => onSortTest(sortInput, sortOverride)}
                className="rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white hover:opacity-90 disabled:opacity-50"
              >
                {t('Test Sorter')}
              </button>
              {lastSort && (
                <div className="rounded-lg border border-line bg-bg-2 p-3 text-sm text-text-0">
                  <strong>{t('Validated categories:')}</strong> {lastSort.result.Categories.map(readableValue).join(', ')} ({t('source')}: {readableValue(lastSort.result.Source)})
                </div>
              )}
            </section>
          </div>
        )}

        {tab === 'runner' && (
          <div className="space-y-6" data-models-runner-panel>
            <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4">
              <div className="flex items-center gap-2 text-base font-semibold text-text-0">
                <Terminal size={18} className="text-accent" />
                {t('Sandboxed Tool Runner')}
              </div>
              <div className="grid gap-3 sm:grid-cols-2 text-sm">
                <div className="rounded-lg border border-line bg-bg-2 p-3">
                  <div className="text-xs text-text-2">{t('Sandbox Probe')}</div>
                  <div className="mt-1 font-medium text-text-0">
                    {isWindowsRunner(data.runnerProbe, st)
                      ? t('Blocked') + ' · ' + t('Not available on Windows')
                      : (data.runnerProbe?.blocked ? t('Blocked') : t('Available')) + ' · ' + (data.runnerProbe?.bwrap_path || 'bwrap')}
                  </div>
                  {(data.runnerProbe?.blockers ?? []).length > 0 && (
                    <div className="mt-1 text-xs text-danger">{data.runnerProbe?.blockers.map(readableMessage).join(', ')}</div>
                  )}
                </div>
                <div className="rounded-lg border border-line bg-bg-2 p-3">
                  <div className="text-xs text-text-2">{t('Completed Runs')}</div>
                  <div className="mt-1 font-medium text-text-0">{data.runnerConfig?.runs_count ?? st?.runner_runs_count ?? 0}</div>
                </div>
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                {!runnerUnavailable(data.runnerProbe, st) && <input value={wsRoot} onChange={(e) => setWsRoot(e.target.value)} placeholder={t('Workspace root')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0 font-mono" />}
                <input value={allowEnv} onChange={(e) => setAllowEnv(e.target.value)} placeholder={t('Allowed env vars (comma-separated)')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0 font-mono" />
              </div>
              <div className="flex flex-wrap items-center gap-4 text-sm text-text-1">
                <label className="inline-flex items-center gap-2">
                  <input type="checkbox" checked={defEgress} onChange={(e) => setDefEgress(e.target.checked)} />
                  {t('Default network egress')}
                </label>
                <label className="inline-flex items-center gap-2">
                  <input type="checkbox" checked={defWritable} onChange={(e) => setDefWritable(e.target.checked)} />
                  {t('Default writable root')}
                </label>
                <div className="inline-flex items-center gap-2" data-runner-sandbox-toggle>
                  <button type="button" onClick={() => setSandboxed(true)} className={`rounded-md border px-2 py-1 text-xs ${sandboxed ? 'border-success bg-success/15 text-success' : 'border-line'}`} data-runner-mode="sandboxed">{t('Sandboxed')}</button>
                  <button type="button" onClick={() => setSandboxed(false)} className={`rounded-md border px-2 py-1 text-xs ${!sandboxed ? 'border-warn bg-warn/15 text-warn' : 'border-line'}`} data-runner-mode="unsandboxed">{t('Unsandboxed')}</button>
                </div>
                <button
                  type="button"
                  disabled={busy || (!runnerUnavailable(data.runnerProbe, st) && !wsRoot.trim())}
                  onClick={() => onSaveRunnerConfig({
                    workspace_root: runnerUnavailable(data.runnerProbe, st) ? '' : wsRoot.trim(),
                    allow_env: allowEnv.split(',').map((s) => s.trim()).filter(Boolean),
                    default_egress: defEgress,
                    default_writable_root: defWritable,
                    sandboxed,
                  })}
                  className="rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white hover:opacity-90 disabled:opacity-50"
                >
                  {t('Save Runner Config')}
                </button>
              </div>

              {!runnerUnavailable(data.runnerProbe, st) && (
              <div className="border-t border-line pt-4 space-y-3">
                <div className="flex items-center gap-2 text-sm font-semibold text-text-0">
                  <Cpu size={16} className="text-accent" />
                  {t('Sandbox Command Preview')}
                </div>
                <div className="flex flex-wrap gap-3">
                  <input value={previewCmd} onChange={(e) => setPreviewCmd(e.target.value)} className="flex-1 min-w-[240px] rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0 font-mono" />
                  <button
                    type="button"
                    disabled={busy || !previewCmd.trim()}
                    onClick={() => onPreviewSandbox(previewCmd, sandboxed)}
                    className="rounded-lg border border-line bg-bg-2 px-4 py-2 text-sm font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50"
                  >
                    {t('Preview Argv')}
                  </button>
                </div>
                {sandboxPreview && (
                  <pre className="overflow-x-auto rounded-lg border border-line bg-bg-0 p-3 text-xs text-text-1 font-mono">
                    {sandboxPreview.join(' ')}
                  </pre>
                )}
              </div>
              )}
            </section>
          </div>
        )}
      </div>
    </div>
  )
}

export default function ModelsPage() {
  const t = useT()
  const [tab, setTab] = useState<ModelsTab>(() => {
    const q = typeof window !== 'undefined' ? new URLSearchParams(window.location.search).get('tab') : null
    const all: ModelsTab[] = ['mine', 'find', 'sourcing', 'recommendations', 'downloads', 'verify', 'machines', 'engines', 'frontman', 'memory', 'sorter', 'runner']
    return (all.find((x) => x === q) ?? 'mine')
  })
  const location = useLocation()
  useEffect(() => {
    const q = new URLSearchParams(location.search).get('tab') as ModelsTab | null
    if (q && (q === 'mine' || q === 'find' || TABS.some((item) => item.id === q))) setTab(q)
  }, [location.search])
  const [data, setData] = useState<ModelsViewData>({
    status: null,
    sources: null,
    policy: null,
    machines: [],
    sorter: null,
    runnerProbe: null,
    runnerConfig: null,
  })
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [lastVerify, setLastVerify] = useState<VerifyResponse | null>(null)
  const [lastLookup, setLastLookup] = useState<VerifyRecordResponse | null>(null)
  const [lastSort, setLastSort] = useState<SorterSortResponse | null>(null)
  const [sandboxPreview, setSandboxPreview] = useState<string[] | null>(null)

  const refresh = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [status, sources, policy, machinesRes, sorter, runnerProbe, runnerConfig] = await Promise.all([
        fetchModelsStatus(),
        fetchModelSources(),
        fetchModelsPolicy(),
        fetchMachines(),
        fetchSorterConfig(),
        fetchRunnerProbe(),
        fetchRunnerConfig(),
      ])
      setData({
        status,
        sources,
        policy,
        machines: machinesRes.machines ?? [],
        sorter,
        runnerProbe,
        runnerConfig,
      })
    } catch (e) {
      setError(e instanceof Error ? e.message : t('Failed to load model subsystem status'))
    } finally {
      setLoading(false)
    }
  }, [t])

  useEffect(() => { void refresh() }, [refresh])

  const runAction = async (fn: () => Promise<void>, okMsg: string) => {
    setBusy(true)
    setError(null)
    setNotice(null)
    try {
      await fn()
      setNotice(okMsg)
      await refresh()
    } catch (e) {
      setError(e instanceof Error ? e.message : t('Action failed'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <ModelsPageBody
      tab={tab}
      onTab={setTab}
      data={data}
      loading={loading}
      busy={busy}
      error={error}
      notice={notice}
      lastVerify={lastVerify}
      lastLookup={lastLookup}
      lastSort={lastSort}
      sandboxPreview={sandboxPreview}
      onRefresh={() => void refresh()}
      onAddSource={(req) => void runAction(async () => { await addModelSource(req) }, t('Model source added.'))}
      onRemoveSource={(id, signed) => void runAction(async () => { await removeModelSource({ id, signed }) }, t('Model source removed.'))}
      onSetFetchRoute={(route, signed) => void runAction(async () => { await updateModelFetchPolicy({ route, signed }) }, t('Fetch route updated.'))}
      onVerifyFile={(req) => void runAction(async () => { setLastVerify(await verifyModelFile(req)) }, t('Model verification completed.'))}
      onLookupHash={(sha) => void runAction(async () => { setLastLookup(await lookupVerifyRecord(sha)) }, t('Verification record checked.'))}
      onAddMachine={(m) => void runAction(async () => { await saveMachines([...data.machines, m]) }, t('Machine inventory updated.'))}
      onSortTest={(modelOutput, overrideCsv) => void runAction(async () => {
        const override = overrideCsv.split(',').map((s) => s.trim()).filter(Boolean)
        setLastSort(await sortJobCategories({ model_output: modelOutput, ...(override.length > 0 ? { override } : {}) }))
      }, t('Sorter evaluated.'))}
      onSaveRunnerConfig={(req) => void runAction(async () => { await updateRunnerConfig(req) }, t('Runner configuration saved.'))}
      onPreviewSandbox={(cmd, sandboxed) => void runAction(async () => {
        const res = await previewRunnerSandbox({ argv: cmd.trim().split(/\s+/), sandboxed })
        setSandboxPreview(res.argv)
      }, t('Sandbox argv preview generated.'))}
      t={t}
    />
  )
}

/** The computers Overview sees, shown when no machine was added to the inventory by hand. */
function SeenComputers() {
  const t = useT()
  const [seen, setSeen] = useState<SwarmOverviewMachine[] | null>(null)
  useEffect(() => { let live = true; fetchSwarmOverview().then((o) => { if (live) setSeen(o.machines ?? []) }).catch(() => { if (live) setSeen([]) }); return () => { live = false } }, [])
  if (seen === null) return <p className="text-sm text-text-2">{t('Checking for computers…')}</p>
  if (seen.length === 0) return <p className="text-sm text-text-2">{t('No machines registered yet.')}</p>
  return (
    <div className="space-y-2" data-models-seen-computers>
      <p className="text-sm text-text-2">{t('Computers this swarm sees (the same list as Overview). None were added to the inventory by hand.')}</p>
      <div className="overflow-x-auto rounded-lg border border-line">
        <table className="w-full text-left text-sm">
          <thead className="bg-bg-3 text-xs uppercase text-text-2">
            <tr><th className="px-3 py-2">{t('Computer')}</th><th className="px-3 py-2">{t('GPU Class')}</th><th className="px-3 py-2">{t('VRAM')}</th><th className="px-3 py-2">{t('RAM')}</th><th className="px-3 py-2">{t('CPU')}</th></tr>
          </thead>
          <tbody className="divide-y divide-line bg-bg-2">
            {seen.map((c) => (
              <tr key={c.node_id} data-seen-computer={c.node_id}>
                <td className="px-3 py-2 text-text-0">{c.label || c.node_id}{c.local ? ' (' + t('this computer') + ')' : ''}</td>
                <td className="px-3 py-2 text-text-1">{c.hardware?.gpu_class || '—'}</td>
                <td className="px-3 py-2 text-text-1">{c.hardware?.vram_bytes ? fmtGiB(c.hardware.vram_bytes) : '—'}</td>
                <td className="px-3 py-2 text-text-1">{c.hardware?.ram_bytes ? fmtGiB(c.hardware.ram_bytes) : '—'}</td>
                <td className="px-3 py-2 text-text-1">{c.hardware?.cpu_cores ?? '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

/** Registered machines, or the computers the swarm sees when none were registered by hand. */
function MachinesCount({ registered }: { registered: number }) {
  const [seen, setSeen] = useState<number | null>(null)
  useEffect(() => { let live = true; if (registered === 0) fetchSwarmOverview().then((o) => { if (live) setSeen((o.machines ?? []).length) }).catch(() => {}); return () => { live = false } }, [registered])
  return <>{registered > 0 ? registered : (seen ?? registered)}</>
}
