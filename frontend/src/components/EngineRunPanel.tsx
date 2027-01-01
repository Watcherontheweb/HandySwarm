import { useEffect, useState } from 'react'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { modelButton, modelPrimaryButton } from '../lib/modelDownloadsApi'
import type { LocalModelSettings } from '../lib/modelServersApi'

const base = '/node/v1/models/servers'
const msg = (e: unknown) => e instanceof Error ? e.message : String(e)

interface Recommendation {
  source: string
  source_label: string
  detail: string
  settings: LocalModelSettings & { gpu_layers?: number }
  temperature?: number
}

interface Choice {
  id: string
  name: string
  installed: boolean
  path?: string
  version?: string
  can_install: boolean
  recommended: boolean
  note: string
  runnable: boolean
}

interface Detected {
  engine: string
  name: string
  path: string
  version?: string
  source: string
  running?: boolean
  endpoint?: string
}

interface ImageEngineStatus {
  path: string
  running: boolean
  endpoint?: string
}

interface RunFile {
  path: string
  kind: string
  engine?: string
  model?: string
  settings: Record<string, string>
}

export interface SavedRun {
  id: string
  name: string
  download_id: string
  model: string
  engine: string
  settings: LocalModelSettings
}

interface InstallState {
  status: string
  message: string
  received_bytes: number
  total_bytes: number
  reused?: boolean
  path?: string
}

export function RecommendedSettings({ downloadId, onApply }: { downloadId: string; onApply: (s: LocalModelSettings) => void }) {
  const t = useT()
  const [recs, setRecs] = useState<Recommendation[]>([])
  const [note, setNote] = useState('')
  const [error, setError] = useState('')
  useEffect(() => {
    if (!downloadId) return
    let alive = true
    api.get<{ recommendations: Recommendation[]; network_note?: string }>(base + '/recommend?download_id=' + encodeURIComponent(downloadId))
      .then((r) => { if (alive) { setRecs(r.recommendations ?? []); setNote(r.network_note ?? '') } })
      .catch((e) => { if (alive) setError(msg(e)) })
    return () => { alive = false }
  }, [downloadId])
  return (
    <div className="space-y-2 rounded-lg border border-line bg-bg-1 p-3" data-recommended-settings>
      <h3 className="text-sm font-semibold text-text-0">{t('Recommended settings')}</h3>
      {error && <p role="alert" className="text-xs text-danger">{t(error)}</p>}
      {note && <p className="text-xs text-text-2" data-network-note>{t(note)}</p>}
      {recs.length === 0 && !error && <p className="text-xs text-text-2">{t('Loading…')}</p>}
      <ul className="space-y-2">
        {recs.map((r, i) => (
          <li key={r.source + i} className="rounded-lg border border-line bg-bg-2 p-2 text-xs" data-recommendation-source={r.source}>
            <div className="font-medium text-text-0">{t(r.source_label)}</div>
            <div className="text-text-2">{t(r.detail)}</div>
            <div className="text-text-1">
              {t('Context size')}: {r.settings.context_size} · {t('CPU threads')}: {r.settings.threads} · {t('Batch size')}: {r.settings.batch_size} · {t('Flash attention')}: {r.settings.flash_attention} · {t('Memory cache type')}: {r.settings.cache_type} · {r.settings.device === 'nvidia' ? t('NVIDIA GPU') : t('CPU')}
              {r.settings.gpu_layers ? ' · ' + t('GPU layers') + ': ' + r.settings.gpu_layers : ''}
              {r.temperature ? ' · ' + t('Temperature') + ': ' + r.temperature : ''}
            </div>
            <button type="button" className={modelButton} onClick={() => onApply(r.settings)} data-apply-recommendation={r.source}>{t('Apply')}</button>
          </li>
        ))}
      </ul>
      <p className="text-xs text-text-2">{t('Apply fills the settings below. You can change them before running.')}</p>
    </div>
  )
}

export function EngineDetectPanel({ onChanged, onUseRun }: { onChanged?: () => void; onUseRun?: (run: SavedRun, start: boolean) => void }) {
  const t = useT()
  const [engines, setEngines] = useState<Detected[]>([])
  const [choices, setChoices] = useState<Choice[]>([])
  const [files, setFiles] = useState<RunFile[]>([])
  const [note, setNote] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [browse, setBrowse] = useState<{ path: string; parent: string; items: { name: string; path: string; dir: boolean }[] } | null>(null)
  const [install, setInstall] = useState<InstallState | null>(null)
  const [runs, setRuns] = useState<SavedRun[]>([])
  const [imageStatuses, setImageStatuses] = useState<ImageEngineStatus[]>([])

  const refreshImageStatus = async () => {
    try {
      const r = await api.get<{ engines: ImageEngineStatus[] }>(base + '/engines/image/status')
      setImageStatuses(r.engines ?? [])
    } catch (e) { setError(msg(e)) }
  }

  const detect = async () => {
    setBusy(true); setError('')
    try {
      const r = await api.get<{ engines: Detected[]; choices: Choice[]; default_note: string; run_files: RunFile[]; saved_runs: SavedRun[] }>(base + '/engines/detect')
      setEngines(r.engines ?? [])
      setChoices(r.choices ?? [])
      setNote(r.default_note ?? '')
      setFiles(r.run_files ?? [])
      setRuns(r.saved_runs ?? [])
      await refreshImageStatus()
    } catch (e) { setError(msg(e)) }
    finally { setBusy(false) }
  }

  const startImageEngine = async (path: string) => {
    setError('')
    try {
      await api.post(base + '/engines/image/start', { path })
      await refreshImageStatus()
    } catch (e) { setError(msg(e)) }
  }

  const stopImageEngine = async (path: string) => {
    setError('')
    try {
      await api.post(base + '/engines/image/stop', { path })
      await refreshImageStatus()
    } catch (e) { setError(msg(e)) }
  }

  useEffect(() => { void detect() }, [])

  useEffect(() => {
    const changed = () => { void api.get<{ runs: SavedRun[] }>(base + '/runs').then((r) => setRuns(r.runs ?? [])).catch((e) => setError(msg(e))) }
    window.addEventListener('handyswarm-saved-runs', changed)
    return () => window.removeEventListener('handyswarm-saved-runs', changed)
  }, [])

  useEffect(() => {
    if (!install || (install.status !== 'downloading' && install.status !== 'installing')) return
    const id = window.setInterval(() => {
      void api.get<InstallState>(base + '/engines/install').then((s) => {
        setInstall(s)
        if (s.status === 'installed') { void detect(); onChanged?.() }
      }).catch(() => {})
    }, 800)
    return () => window.clearInterval(id)
  }, [install?.status])

  const startInstall = async (engine: string) => {
    setError('')
    try {
      setInstall(await api.post<InstallState>(base + '/engines/install', { engine }))
    } catch (e) { setError(msg(e)) }
  }

  const openBrowse = async (path = '') => {
    try {
      const q = path ? '?path=' + encodeURIComponent(path) : ''
      setBrowse(await api.get(base + '/engines/browse' + q))
    } catch (e) { setError(msg(e)) }
  }

  const addEngine = async (path: string) => {
    try {
      await api.post(base + '/engines/add', { path })
      setBrowse(null)
      await detect()
      onChanged?.()
    } catch (e) { setError(msg(e)) }
  }

  const importFile = async (f: RunFile) => {
    const num = (k: string, d: number) => {
      const v = Number(f.settings[k])
      return Number.isFinite(v) && v > 0 ? v : d
    }
    try {
      await api.post(base + '/runs/import', {
        name: (f.model || f.path.split(/[\\/]/).pop() || 'Imported run').slice(0, 80),
        download_id: '',
        model: f.model || '',
        engine: f.engine || 'llama.cpp',
        settings: {
          context_size: num('ctx-size', num('c', num('num_ctx', 4096))),
          threads: num('threads', num('t', 4)),
          parallel: 1,
          batch_size: num('batch-size', num('b', 512)),
          device: 'cpu',
          flash_attention: 'auto',
          cache_type: 'f16',
        },
      })
      const r = await api.get<{ runs: SavedRun[] }>(base + '/runs')
      setRuns(r.runs ?? [])
    } catch (e) { setError(msg(e)) }
  }

  const refreshRuns = async () => {
    const r = await api.get<{ runs: SavedRun[] }>(base + '/runs')
    setRuns(r.runs ?? [])
  }

  const imageEngines = engines.filter((e) => e.source === 'image-engine')

  return (
    <section className="space-y-3 rounded-xl border border-line bg-bg-1 p-4" data-engine-detect>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-base font-semibold text-text-0">{t('Engines on this computer')}</h2>
        <div className="flex flex-wrap gap-2">
          <button type="button" className={modelPrimaryButton} disabled={busy} onClick={() => void detect()} data-detect-engines>{busy ? t('Detecting…') : t('Detect engines')}</button>
          <button type="button" className={modelButton} onClick={() => void openBrowse()} data-add-engine>{t('Add engine from a file or folder')}</button>
        </div>
      </div>
      <p className="text-xs text-text-2">{t('Detection looks for installed engines, running local model servers, and saved run files. Found scripts are only read, never run.')}</p>
      {note && <p className="text-sm text-text-1">{t(note)}</p>}
      {error && <p role="alert" className="text-sm text-danger">{t(error)}</p>}
      {install && (
        <div className="space-y-1 text-sm" data-engine-install-progress>
          <p role="status">{t(install.message)}</p>
          {(install.status === 'downloading' || install.status === 'installing') && (
            <progress max={Math.max(1, install.total_bytes)} value={install.received_bytes} />
          )}
        </div>
      )}
      <ul className="space-y-2">
        {choices.map((c) => (
          <li key={c.id} className="rounded-lg border border-line bg-bg-2 p-2 text-sm" data-engine-choice={c.id} data-engine-installed={c.installed}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium text-text-0">{c.name}{c.recommended ? ' · ' + t('Recommended') : ''}</span>
              <span>{c.installed ? t('Installed') : t('Not installed')}</span>
            </div>
            {c.path && <div className="break-all text-xs text-text-2">{c.path}{c.version ? ' · ' + c.version : ''}</div>}
            <p className="text-xs text-text-2">{t(c.note)}</p>
            {!c.installed && c.can_install && (
              <button type="button" className={modelPrimaryButton} onClick={() => void startInstall(c.id)} data-install-engine={c.id}>{t('Install engine')}</button>
            )}
            {c.installed && (c.id === 'llama.cpp' || c.id === 'ollama') && (
              <button type="button" className={modelButton} onClick={() => void startInstall(c.id)} data-reuse-engine={c.id}>{t('Use installed engine')}</button>
            )}
          </li>
        ))}
      </ul>
      {imageEngines.length > 0 && (
        <div className="space-y-2" data-image-engines>
          <h3 className="text-sm font-semibold text-text-0">{t('Image engines')}</h3>
          <ul className="space-y-2">
            {imageEngines.map((e) => {
              const status = imageStatuses.find((s) => s.path === e.path)
              const running = status ? status.running : e.running ?? false
              const endpoint = status?.endpoint || e.endpoint || ''
              return (
                <li key={e.path} className="rounded-lg border border-line bg-bg-2 p-2 text-sm" data-image-engine={e.path} data-image-engine-running={running}>
                  <div className="font-medium text-text-0">{e.name}</div>
                  <div className="break-all text-xs text-text-2">{e.path}{e.version ? ' · ' + e.version : ''}</div>
                  <div className="text-xs text-text-1">{running ? t('Running') : t('Stopped')}{endpoint ? ' · ' + endpoint : ''}</div>
                  <div className="flex flex-wrap gap-2 pt-1">
                    <button type="button" className={modelPrimaryButton} disabled={running} onClick={() => void startImageEngine(e.path)} data-start-image-engine={e.path}>{t('Start')}</button>
                    <button type="button" className={modelButton} disabled={!running} onClick={() => void stopImageEngine(e.path)} data-stop-image-engine={e.path}>{t('Stop')}</button>
                  </div>
                </li>
              )
            })}
          </ul>
        </div>
      )}
      {engines.filter((e) => e.source === 'running-server' || e.source === 'lmstudio-backend').length > 0 && (
        <div>
          <h3 className="text-sm font-semibold text-text-0">{t('Also found')}</h3>
          <ul className="text-xs text-text-2">
            {engines.filter((e) => e.source === 'running-server' || e.source === 'lmstudio-backend').map((e) => (
              <li key={e.source + e.path + e.endpoint}>{e.name} · {e.endpoint || e.path}{e.version ? ' · ' + e.version : ''}</li>
            ))}
          </ul>
        </div>
      )}
      <div>
        <h3 className="text-sm font-semibold text-text-0">{t('Run files found on this computer')}</h3>
        {files.length === 0 ? <p className="text-xs text-text-2">{t('No launch scripts, Modelfiles or presets were found.')}</p> : (
          <ul className="space-y-2">
            {files.map((f) => (
              <li key={f.path} className="rounded-lg border border-line bg-bg-2 p-2 text-xs" data-found-run-file={f.path}>
                <div className="break-all font-medium text-text-0">{f.path}</div>
                <div>{f.kind}{f.engine ? ' · ' + f.engine : ''}{f.model ? ' · ' + f.model : ''}</div>
                <div className="text-text-2">{Object.entries(f.settings).slice(0, 8).map(([k, v]) => k + '=' + v).join(' · ')}</div>
                <button type="button" className={modelButton} onClick={() => void importFile(f)}>{t('Import as a saved run')}</button>
              </li>
            ))}
          </ul>
        )}
      </div>
      {browse && (
        <div className="space-y-2 rounded-lg border border-line bg-bg-2 p-2" data-engine-browse>
          <div className="break-all text-xs">{browse.path}</div>
          {browse.parent && <button type="button" className={modelButton} onClick={() => void openBrowse(browse.parent)}>{t('Up one folder')}</button>}
          <button type="button" className={modelButton} onClick={() => void addEngine(browse.path)}>{t('Use this folder')}</button>
          <ul className="max-h-48 overflow-auto text-xs">
            {browse.items.map((it) => (
              <li key={it.path}>
                <button type="button" className="text-left underline" onClick={() => it.dir ? void openBrowse(it.path) : void addEngine(it.path)}>{it.name}</button>
              </li>
            ))}
          </ul>
          <button type="button" className={modelButton} onClick={() => setBrowse(null)}>{t('Close')}</button>
        </div>
      )}
      <SavedRuns runs={runs} onChange={() => void refreshRuns()} onUseRun={onUseRun} />
    </section>
  )
}

function SavedRuns({ runs, onChange, onUseRun }: { runs: SavedRun[]; onChange: () => void; onUseRun?: (run: SavedRun, start: boolean) => void }) {
  const t = useT()
  const [error, setError] = useState('')
  const act = async (fn: () => Promise<void>) => {
    setError('')
    try { await fn(); onChange() } catch (e) { setError(msg(e)) }
  }
  const exportRun = (r: SavedRun) => {
    const blob = new Blob([JSON.stringify(r, null, 2)], { type: 'application/json' })
    const a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = (r.name || 'run') + '.handyswarm-run.json'
    a.click()
    URL.revokeObjectURL(a.href)
  }
  return (
    <div className="space-y-2" data-saved-runs>
      <h3 className="text-sm font-semibold text-text-0">{t('Saved runs')}</h3>
      {error && <p role="alert" className="text-xs text-danger">{t(error)}</p>}
      {runs.length === 0 && <p className="text-xs text-text-2">{t('No saved runs yet.')}</p>}
      <ul className="space-y-2">
        {runs.map((r) => (
          <li key={r.id} className="rounded-lg border border-line bg-bg-2 p-2 text-sm" data-saved-run={r.id}>
            <div className="font-medium text-text-0">{r.name}</div>
            <div className="text-xs text-text-2">{r.model || r.download_id} · {r.engine} · {t('Context size')}: {r.settings.context_size}</div>
            <div className="flex flex-wrap gap-2 pt-1">
              {onUseRun && <button type="button" className={modelPrimaryButton} onClick={() => onUseRun(r, true)} data-run-saved>{t('Run')}</button>}
              {onUseRun && <button type="button" className={modelButton} onClick={() => onUseRun(r, false)} data-edit-saved>{t('Edit')}</button>}
              <button type="button" className={modelButton} onClick={() => void act(async () => { await api.post(base + '/runs/duplicate', { id: r.id }) })}>{t('Duplicate')}</button>
              <button type="button" className={modelButton} onClick={() => exportRun(r)}>{t('Export')}</button>
              <button type="button" className={modelButton} onClick={() => void act(async () => { await api.post(base + '/runs/delete', { id: r.id }) })}>{t('Delete')}</button>
            </div>
          </li>
        ))}
      </ul>
      <label className="block text-xs text-text-2">{t('Import a saved run file')}
        <input type="file" accept="application/json,.json" onChange={(e) => {
          const file = e.target.files?.[0]
          if (!file) return
          void file.text().then((text) => act(async () => { await api.post(base + '/runs/import', JSON.parse(text)) }))
        }} />
      </label>
    </div>
  )
}
