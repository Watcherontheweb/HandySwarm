import { useEffect, useRef, useState } from 'react'
import { api, ApiError } from '../lib/api'
import ModelServerKey from './ModelServerKey'
import { useT } from '../lib/i18n'
import { ModelDownloadButton } from './ModelDownloads'
import { saveEngineConfig } from '../lib/nodeEnginesApi'
import { fetchModelDownloads, modelButton, modelBytes, modelPrimaryButton, type ModelDownload } from '../lib/modelDownloadsApi'
import { fetchModelServers, modelServerPost, type LocalModelProfile } from '../lib/modelServersApi'
import { loadRecommendations, recommendationsFor, splitByFit, type HardwareFitRecommendation } from '../lib/nodeRecommendationsApi'
import { recommendationFitLabel, recommendationName } from '../lib/recommendationText'
import SetupCloneEntry from './SetupClone'
import { getTourModelStep, consumeTourScan, notifyModelSetup, TOUR_MODEL_EVENT, type TourModelStep } from '../lib/modelSetupTour'

export interface FoundModelServer {
  name: string
  endpoint: string
  api_path_prefix: string
  models: string[]
  engine_id?: string
  selected?: boolean
  port?: number
  process?: string
  needs_key?: boolean
  has_startup_key?: boolean
  startup_key_file?: string
  unverified?: boolean
}

interface ServerAccess {
  api_key?: string
  use_startup_key?: boolean
}

function serverPort(s: FoundModelServer): string {
  if (s.port) return String(s.port)
  try {
    const u = new URL(s.endpoint)
    return u.port || '80'
  } catch { return '' }
}

type Mode = '' | 'scan' | 'new' | 'start' | 'test' | 'done'
const base = '/node/v1/models/scan'
const msg = (e: unknown) => e instanceof Error ? e.message : String(e)

export function foundModelText(t: ReturnType<typeof useT>, s: FoundModelServer): string {
  const vars = { name: t(s.name), port: serverPort(s) }
  if (s.needs_key) return t('{name} on port {port} (needs a key)', vars)
  if (s.unverified) return t('{name} on port {port} (running, but did not list its models)', vars)
  if (s.models.length === 0) return t('{name} on port {port} (no models yet)', vars)
  if (s.models.length === 1) return t('{name} on port {port} (1 model)', vars)
  return t('{name} on port {port} ({n} models)', { ...vars, n: s.models.length })
}

function serverName(d: ModelDownload): string {
  const clean = Array.from(d.name || d.model_id || '').filter((c) => /[\p{L}\p{N} ._()-]/u.test(c)).slice(0, 80).join('').trim()
  return clean || 'Local model'
}

export default function ModelQuickSetup({ initialAction }: { initialAction?: 'scan' | 'setup' } = {}) {
  const initialStarted = useRef(false)
  const t = useT()
  const [tour, setTour] = useState<TourModelStep>(getTourModelStep)
  const [mode, setMode] = useState<Mode>(() => modeFor(getTourModelStep()))
  const [found, setFound] = useState<FoundModelServer[] | null>(null)
  const [scanning, setScanning] = useState(false)
  const [warning, setWarning] = useState('')
  const [access, setAccess] = useState<Record<string, ServerAccess>>({})
  const scanningRef = useRef(false)
  const [manual, setManual] = useState(false)
  const [address, setAddress] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [recs, setRecs] = useState<HardwareFitRecommendation[] | null>(null)
  const [showAll, setShowAll] = useState(false)
  const [downloads, setDownloads] = useState<ModelDownload[]>([])
  const [chosen, setChosen] = useState<ModelDownload | null>(null)
  const [started, setStarted] = useState<LocalModelProfile | null>(null)
  const [using, setUsing] = useState('')
  const [testEngine, setTestEngine] = useState('')
  const [reply, setReply] = useState<{ model: string; reply: string } | null>(null)

  function modeFor(s: TourModelStep): Mode {
    switch (s) {
      case 'model-existing': return 'scan'
      case 'model-new': return 'new'
      case 'model-start': return 'start'
      case 'model-test': return 'test'
      default: return ''
    }
  }

  useEffect(() => {
    const onTour = () => {
      const s = getTourModelStep()
      setTour(s)
      setError('')
      if (s) setMode(modeFor(s))
    }
    window.addEventListener(TOUR_MODEL_EVENT, onTour)
    return () => window.removeEventListener(TOUR_MODEL_EVENT, onTour)
  }, [])

  useEffect(() => {
    if (mode !== 'new') return
    let alive = true
    const load = async () => {
      try {
        const d = await fetchModelDownloads()
        if (alive) setDownloads(d.downloads ?? [])
      } catch (e) {
        if (alive) setError(msg(e))
      }
    }
    void load()
    if (recs === null) {
      void loadRecommendations().then((r) => {
        if (!alive) return
        let list = splitByFit(recommendationsFor(r.data, 'general')).fits
        if (list.length === 0) list = splitByFit(r.data.recommendations ?? []).fits
        if (list.length === 0 && r.hardwareFrom === 'none') {
          list = (r.data.entries ?? []).filter((e) => (e.capabilities ?? []).includes('general')).map((m) => ({ model: m, fit_level: '', fit_reason: '', runnable: true } as HardwareFitRecommendation))
        }
        setRecs(list)
      }).catch(() => { if (alive) setRecs([]) })
    }
    const id = window.setInterval(() => void load(), 2500)
    return () => { alive = false; window.clearInterval(id) }
    // Reload recommendations only when entering this part and none are loaded.
  }, [mode])

  const run = async (fn: () => Promise<void>) => {
    setBusy(true)
    setError('')
    try { await fn() } catch (e) { setError(msg(e)) } finally { setBusy(false) }
  }

  const scan = () => {
    if (scanningRef.current) return
    scanningRef.current = true
    setMode('scan')
    setFound(null)
    setReply(null)
    setWarning('')
    setAccess({})
    setScanning(true)
    void run(async () => {
      let timer: number | undefined
      try {
        try { notifyModelSetup('scan') } catch { /* The scan does not depend on the tour. */ }
        const r = await Promise.race([
          api.post<{ servers: FoundModelServer[]; warning?: string }>(base),
          new Promise<never>((_, reject) => {
            timer = window.setTimeout(() => reject(new Error(t('Scanning took too long. Try again or enter the server address manually.'))), 30000)
          }),
        ])
        if (!r || !Array.isArray(r.servers)) throw new Error(t('HandySwarm returned an unexpected scan result. Try scanning again.'))
        setFound(r.servers.map((s) => ({ ...s, models: Array.isArray(s.models) ? s.models : [] })))
        setWarning(r.warning || '')
      } catch (e) {
        const detail = msg(e)
        if (e instanceof Error && (detail === t('Scanning took too long. Try again or enter the server address manually.') || detail === t('HandySwarm returned an unexpected scan result. Try scanning again.'))) throw e
        if (/not_admin|forbidden|Only an adult/i.test(detail)) throw new Error(t('Your account is not allowed to scan this computer. Ask an adult administrator to scan.'))
        throw new Error(t('Could not scan this computer for model servers. Try again, or enter the server address manually.') + (detail ? ' (' + detail + ')' : ''))
      } finally {
        if (timer !== undefined) window.clearTimeout(timer)
        scanningRef.current = false
        setScanning(false)
      }
    })
  }
  const setupNew = () => {
    setError('')
    setReply(null)
    setMode('new')
    notifyModelSetup('setup')
  }
  const addressOf = (s: FoundModelServer) => s.endpoint + (s.api_path_prefix && s.api_path_prefix !== '/v1' ? s.api_path_prefix : '')
  const checkAddress = (value = address) => void run(async () => {
    const r = await api.post<{ servers: FoundModelServer[] }>(base + '/check', { address: value })
    if (!r || !Array.isArray(r.servers)) throw new Error(t('HandySwarm returned an unexpected scan result. Try scanning again.'))
    const added = r.servers.map((s) => ({ ...s, models: s.models ?? [] }))
    setFound((old) => [...added, ...(old ?? []).filter((s) => !added.some((a) => a.endpoint === s.endpoint))])
  })
  const unlock = (s: FoundModelServer, key: string, startup: boolean) => void run(async () => {
    const auth: ServerAccess = startup ? { use_startup_key: true } : { api_key: key }
    let r: { servers: FoundModelServer[] }
    try {
      r = await api.post<{ servers: FoundModelServer[] }>(base + '/check', { address: addressOf(s), ...auth })
    } catch (e) {
      if (startup && s.startup_key_file && e instanceof ApiError && e.status === 409) {
        setFound((old) => (old ?? []).map((item) => item.endpoint === s.endpoint ? { ...item, has_startup_key: false } : item))
      }
      throw e
    }
    if (!r || !Array.isArray(r.servers) || r.servers.length === 0) throw new Error(t('HandySwarm returned an unexpected scan result. Try scanning again.'))
    const next = r.servers[0]
    setAccess((old) => ({ ...old, [s.endpoint]: auth }))
    setFound((old) => (old ?? []).map((item) => item.endpoint === s.endpoint ? { ...next, models: next.models ?? [] } : item))
  })
  const use = (s: FoundModelServer) => void run(async () => {
    const r = await api.post<FoundModelServer>(base + '/use', { address: addressOf(s), ...(access[s.endpoint] ?? {}) })
    setAccess({})
    setUsing(r.name)
    setTestEngine(r.engine_id ?? '')
    setReply(null)
    setMode('test')
    notifyModelSetup('chosen')
  })
  const choose = (d: ModelDownload) => {
    setChosen(d)
    setError('')
    setMode('start')
    notifyModelSetup('chosen')
  }

  const start = () => void run(async () => {
    if (!chosen) throw new Error(t('Choose a downloaded model first.'))
    const servers = await fetchModelServers()
    if (!servers.engine_available) throw new Error(servers.engine_message || t('No supported engine is installed.'))
    if (!servers.sandbox_available) throw new Error(servers.sandbox_message || t('This computer cannot run the model in a sandbox.'))
    let p = (servers.profiles ?? []).find((x) => x.download_id === chosen.id)
    if (!p) {
      p = await modelServerPost<LocalModelProfile>('save', {
        download_id: chosen.id, name: serverName(chosen), engine: 'llama.cpp', port: 0, settings: servers.defaults,
      })
    }
    if (!p) throw new Error(t('Could not create the model server.'))
    if (p.status !== 'running') {
      if (p.status !== 'starting') await modelServerPost('start', { id: p.id })
      const deadline = Date.now() + 5 * 60 * 1000
      setStarted({ ...p, status: 'starting' })
      for (;;) {
        await new Promise((r) => window.setTimeout(r, 1000))
        const now = await fetchModelServers()
        const cur = (now.profiles ?? []).find((x) => x.id === p!.id)
        if (!cur) throw new Error(t('Could not create the model server.'))
        p = cur
        if (cur.status === 'running') break
        if (cur.status === 'failed' || (cur.status === 'stopped' && cur.error)) {
          setStarted(cur)
          throw new Error(cur.error || t('The model server did not start.'))
        }
        if (Date.now() > deadline) throw new Error(t('The model server is taking a long time to start. Check Downloads & Servers.'))
      }
    }
    await saveEngineConfig({ selected: p.id })
    setStarted(p)
    setUsing(p.name)
    setTestEngine(p.id)
    setMode('test')
    notifyModelSetup('started')
  })

  const test = () => void run(async () => {
    const r = await api.post<{ model: string; reply: string }>(base + '/test', testEngine ? { engine: testEngine } : {})
    setReply(r)
    setMode('done')
    notifyModelSetup('tested')
  })

  const initialRun = useRef<() => void>(() => {})
  initialRun.current = () => {
    if (initialAction === 'scan') scan()
    else if (initialAction === 'setup') setupNew()
  }
  const tourScan = useRef<() => void>(() => {})
  tourScan.current = () => {
    if (!initialAction && consumeTourScan()) scan()
  }
  useEffect(() => {
    const onStep = () => tourScan.current()
    onStep()
    window.addEventListener(TOUR_MODEL_EVENT, onStep)
    return () => window.removeEventListener(TOUR_MODEL_EVENT, onStep)
  }, [initialAction])

  useEffect(() => {
    if (!initialAction || initialStarted.current) return
    initialStarted.current = true
    initialRun.current()
  }, [initialAction])

  const scanButton = t('Scan this computer for running models and model servers')
  const newButton = t('Set up a new model and server')
  const twoButtons = (
    <div className="flex flex-wrap gap-2">
      <button type="button" className={modelPrimaryButton} disabled={busy} onClick={scan} data-model-scan>{scanning ? t('Scanning...') : scanButton}</button>
      <button type="button" className={modelButton} disabled={busy} onClick={setupNew} data-model-setup-new>{newButton}</button>
    </div>
  )
  const verified = downloads.filter((d) => d.status === 'verified')
  const pending = downloads.filter((d) => d.status === 'downloading' || d.status === 'verifying' || d.status === 'paused' || d.status === 'failed')
  const verifiedNames = new Set(verified.map((d) => d.model_id))

  return (
    <section className="rounded-xl border border-line bg-bg-1 p-4 space-y-3" data-model-quick-setup>
      {!initialAction && <h2 className="text-base font-semibold text-text-0">{t('Get an AI running on this computer')}</h2>}
      {!initialAction && (!tour || tour === 'model-choice') && <SetupCloneEntry place="tour" />}
      {!initialAction && (!tour || tour === 'model-choice') && twoButtons}
      {!initialAction && <SetupCloneEntry place="page" />}

      {error && <p role="alert" className="text-sm text-danger">{t(error)}</p>}

      {mode === 'scan' && (
        <div className="space-y-3" data-model-scan-results>
          {scanning && <p role="status" className="text-sm text-text-2" data-model-scanning>{t('Scanning...')}</p>}
          {!scanning && warning && <p role="alert" className="text-sm text-text-1">{t(warning)}</p>}
          {found !== null && found.length === 0 && (
            <div className="space-y-2">
              <p role="status" className="text-sm text-text-1">{t('No running model servers were found on this computer.')}</p>
              <button type="button" className={modelPrimaryButton} disabled={busy} onClick={setupNew} data-model-setup-new-empty>{newButton}</button>
            </div>
          )}
          {found !== null && found.length > 0 && (
            <ul className="space-y-2" style={{ maxHeight: 480, overflowY: 'auto' }}>
              {found.map((s) => (
                <li key={s.endpoint + s.api_path_prefix} className="rounded-lg border border-line bg-bg-2 p-3 flex flex-wrap items-center justify-between gap-2" data-found-model-server={s.endpoint}>
                  <div style={{ minWidth: 0, flex: '1 1 220px' }}>
                    <div className="text-sm font-semibold text-text-0">{foundModelText(t, s)}</div>
                    <div className="text-xs text-text-2 break-all">{s.endpoint}</div>
                    {s.models.length > 0 && <div className="text-xs text-text-1 break-all">{s.models.slice(0, 5).join(', ')}{s.models.length > 5 ? ' …' : ''}</div>}
                  </div>
                  {!s.needs_key && <button type="button" className={modelPrimaryButton} disabled={busy || s.models.length === 0} onClick={() => use(s)} data-model-use>{t('Use this')}</button>}
                  {s.needs_key && <ModelServerKey server={s} busy={busy} onCheck={(key, startup) => unlock(s, key, startup)} />}
                  {s.unverified && !s.needs_key && <ModelServerKey key={'retry-' + s.endpoint} server={s} busy={busy} onCheck={(key, startup) => unlock(s, key, startup)} />}
                </li>
              ))}
            </ul>
          )}
          {!manual ? (
            <button type="button" className="text-sm text-accent hover:underline" onClick={() => setManual(true)} data-model-manual>{t('Enter address manually')}</button>
          ) : (
            <form className="flex flex-wrap gap-2" onSubmit={(e) => { e.preventDefault(); if (address.trim()) checkAddress() }}>
              <input className="rounded-lg border border-line bg-bg-1 px-3 py-1.5 text-sm text-text-0" style={{ flex: '1 1 220px' }}
                aria-label={t('Model server address')} placeholder="http://127.0.0.1:8080" value={address} onChange={(e) => setAddress(e.target.value)} />
              <button type="submit" className={modelButton} disabled={busy || !address.trim()}>{t('Check address')}</button>
            </form>
          )}
          {!scanning && (
            <div className="flex flex-wrap gap-2">
              <button type="button" className={modelButton} disabled={busy} onClick={scan} data-model-scan-again>{t('Scan again')}</button>
              {found !== null && found.length > 0 && <button type="button" className={modelButton} disabled={busy} onClick={setupNew}>{newButton}</button>}
            </div>
          )}
        </div>
      )}

      {mode === 'new' && (
        <div className="space-y-3" style={{ maxHeight: 380, overflowY: 'auto' }} data-model-new>
          {verified.length > 0 && (
            <div className="space-y-2">
              <h3 className="text-sm font-semibold text-text-0">{t('Models already downloaded')}</h3>
              {verified.map((d) => (
                <div key={d.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-bg-2 p-2">
                  <span className="text-sm text-text-0">{d.name || d.model_id}</span>
                  <button type="button" className={modelPrimaryButton} onClick={() => choose(d)} data-model-choose={d.id}>{t('Use this downloaded model')}</button>
                </div>
              ))}
            </div>
          )}
          {pending.map((d) => (
            <p key={d.id} role="status" className="text-xs text-text-1">
              {t('{name}: {status} ({done} of {total})', { name: d.name || d.model_id, status: t(d.status), done: modelBytes(d.received_bytes), total: modelBytes(d.size_bytes) })}
              {d.error ? ' ' + d.error : ''}
            </p>
          ))}
          <h3 className="text-sm font-semibold text-text-0">{t('Recommended for your hardware')}</h3>
          {recs === null && <p className="text-sm text-text-2">{t('Loading…')}</p>}
          {recs !== null && recs.length === 0 && <p className="text-sm text-text-2">{t('No recommendations are available. You can find other models in the tabs below.')}</p>}
          {(showAll ? recs ?? [] : (recs ?? []).slice(0, 3)).map((r) => (
            <div key={r.model.model_id} className="rounded-lg border border-line bg-bg-2 p-3">
              <div className="text-sm font-medium text-text-0">{recommendationName(r.model.display_name)}</div>
              {r.fit_level && <div className="text-xs text-text-2">{recommendationFitLabel(r.fit_level, t)}</div>}
              {verifiedNames.has(r.model.model_id)
                ? <button type="button" className={modelButton} onClick={() => { const d = verified.find((x) => x.model_id === r.model.model_id); if (d) choose(d) }}>{t('Use this downloaded model')}</button>
                : <ModelDownloadButton modelId={r.model.model_id} />}
            </div>
          ))}
          {recs !== null && recs.length > 3 && !showAll && <button type="button" className={modelButton} onClick={() => setShowAll(true)}>{t('Show more recommendations')}</button>}
          {tour && found !== null && <button type="button" className="text-sm text-accent hover:underline" onClick={scan}>{t('Scan again')}</button>}
        </div>
      )}

      {mode === 'start' && (
        <div className="space-y-2">
          {chosen ? (
            <>
              <p className="text-sm text-text-1">{t('Model: {name}', { name: chosen.name || chosen.model_id })}</p>
              <button type="button" className={modelPrimaryButton} disabled={busy} onClick={start} data-model-start>{busy ? t('Starting the model server…') : t('Start this model server')}</button>
            </>
          ) : (
            <button type="button" className={modelButton} onClick={setupNew}>{newButton}</button>
          )}
          {started?.status === 'failed' && started.error && <p className="text-xs text-danger">{started.error}</p>}
          {!busy && <div><button type="button" className="text-sm text-accent hover:underline" onClick={setupNew}>{t('Choose another model')}</button></div>}
        </div>
      )}

      {mode === 'test' && (
        <div className="space-y-2">
          {using && <p role="status" className="text-sm text-text-1">{t('HandySwarm is now using {name}.', { name: using })}</p>}
          <button type="button" className={modelPrimaryButton} disabled={busy} onClick={test} data-model-test>{busy ? t('Sending a test message…') : t('Send a test message')}</button>
        </div>
      )}

      {mode === 'done' && reply && (
        <p role="status" className="text-sm text-text-1" data-model-test-ok>{t('It works. {model} replied: {reply}', { model: reply.model, reply: reply.reply })}</p>
      )}
    </section>
  )
}
