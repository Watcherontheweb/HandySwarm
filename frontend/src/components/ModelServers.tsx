import { useEffect, useState } from 'react'
import { useT } from '../lib/i18n'
import { Link, useSearchParams } from '../lib/router'
import ModelChatButton from './ModelChat'
import { EngineDetectPanel, RecommendedSettings } from './EngineRunPanel'
import { fetchModelDownloads, modelButton, MODEL_DOWNLOADS_CHANGED, modelPrimaryButton, type ModelDownload } from '../lib/modelDownloadsApi'
import { fetchModelServers, MODEL_SERVERS_CHANGED, modelServerPost, type LocalModelProfile, type LocalModelSettings, type LocalModelServers } from '../lib/modelServersApi'

const message = (e: unknown) => e instanceof Error ? e.message : String(e)
const inputClass = 'block w-full rounded-lg border border-line bg-bg-1 px-3 py-1.5 text-sm text-text-0'

type FormState = {
  saved_run_id?: string
  download_id: string
  name: string
  engine: string
  port: string
  settings: Record<keyof LocalModelSettings, string>
}

function cleanName(s: string): string {
  return Array.from(s).filter((c) => /[\p{L}\p{N} ._()-]/u.test(c)).slice(0, 80).join('').trim() || 'Local model'
}

function settingsStrings(s: LocalModelSettings): FormState['settings'] {
  return {
    context_size: String(s.context_size), threads: String(s.threads), parallel: String(s.parallel),
    batch_size: String(s.batch_size), device: s.device, flash_attention: s.flash_attention, cache_type: s.cache_type,
  }
}

export default function ModelServers() {
  const t = useT()
  const [search] = useSearchParams()
  const requested = search.get('setup') ?? ''
  const [data, setData] = useState<LocalModelServers | null>(null)
  const [downloads, setDownloads] = useState<ModelDownload[]>([])
  const [form, setForm] = useState<FormState | null>(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    let alive = true
    let timer: ReturnType<typeof setTimeout> | undefined
    const refresh = async () => {
      try {
        const [servers, dl] = await Promise.all([fetchModelServers(), fetchModelDownloads()])
        if (alive) {
          setData(servers)
          setDownloads((dl.downloads ?? []).filter((d) => d.status === 'verified'))
        }
      } catch (e) {
        if (alive) setError(message(e))
      }
    }
    const tick = async () => {
      await refresh()
      if (alive) timer = setTimeout(() => void tick(), 2000)
    }
    const changed = () => void refresh()
    void tick()
    window.addEventListener(MODEL_DOWNLOADS_CHANGED, changed)
    window.addEventListener(MODEL_SERVERS_CHANGED, changed)
    return () => {
      alive = false
      if (timer) clearTimeout(timer)
      window.removeEventListener(MODEL_DOWNLOADS_CHANGED, changed)
      window.removeEventListener(MODEL_SERVERS_CHANGED, changed)
    }
  }, [])

  const edit = (d: ModelDownload, servers: LocalModelServers | null = data) => {
    if (!servers) return
    const p = servers.profiles.find((x) => x.download_id === d.id)
    setForm({
      download_id: d.id,
      name: p?.name ?? cleanName(d.name || d.model_id),
      engine: p?.engine ?? 'llama.cpp',
      port: String(p?.port ?? 0),
      settings: settingsStrings(p?.settings ?? servers.defaults),
    })
    setError(''); setNotice('')
  }

  const [opened, setOpened] = useState('')
  useEffect(() => {
    if (!requested || !data || opened === requested) return
    const d = downloads.find((x) => x.id === requested)
    if (d) {
      setOpened(requested)
      if (!data.profiles.some((p) => p.download_id === d.id && (p.status === 'running' || p.status === 'starting'))) edit(d, data)
    }
  })

  useEffect(() => {
    const setup = (e: Event) => {
      const id = (e as CustomEvent<string>).detail
      const d = downloads.find((x) => x.id === id)
      if (d && data) {
        const p = data.profiles.find((x) => x.download_id === id)
        if (!p || (p.status !== 'running' && p.status !== 'starting')) edit(d, data)
        document.getElementById('model-servers')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
      }
    }
    window.addEventListener('model-server-setup', setup)
    return () => window.removeEventListener('model-server-setup', setup)
  })

  const run = async (action: () => Promise<void>) => {
    setBusy(true); setError(''); setNotice('')
    try { await action(); setData(await fetchModelServers()) }
    catch (e) { setError(message(e)) }
    finally { setBusy(false) }
  }


  const runSaved = (saved: { download_id: string; name: string; engine: string; settings: LocalModelSettings }) => run(async () => {
    const st = saved.settings
    const profile = await modelServerPost<LocalModelProfile>('save', {
      download_id: saved.download_id, name: saved.name, engine: saved.engine || 'llama.cpp', port: 0,
      settings: {
        context_size: st.context_size, threads: st.threads, parallel: st.parallel,
        batch_size: st.batch_size, device: st.device, flash_attention: st.flash_attention, cache_type: st.cache_type,
      },
    })
    setForm(null)
    await modelServerPost('start', { id: profile.id })
  })

  const save = (start: boolean) => run(async () => {
    if (!form) return
    const s = form.settings
    const saved = await modelServerPost<LocalModelProfile>('save', {
      download_id: form.download_id, name: form.name, engine: form.engine, port: Number(form.port),
      settings: {
        context_size: Number(s.context_size), threads: Number(s.threads), parallel: Number(s.parallel),
        batch_size: Number(s.batch_size), device: s.device, flash_attention: s.flash_attention, cache_type: s.cache_type,
      },
    })
    setForm(null)
    if (start) await modelServerPost('start', { id: saved.id })
    else setNotice(t('Model server setup saved.'))
  })

  const act = (p: LocalModelProfile, action: 'start' | 'stop' | 'health') => run(async () => {
    const result = await modelServerPost<{ healthy?: boolean }>(action, { id: p.id })
    if (action === 'health') setNotice(p.name + ': ' + (result.healthy ? t('The model server is healthy.') : t('The model server is not responding.')))
  })

  const labels: Record<string, string> = {
    stopped: t('Stopped'), starting: t('Starting'), running: t('Running'), stopping: t('Stopping'), failed: t('Failed'),
  }
  const ready = !!data && data.engine_available && data.sandbox_available

  return (
    <section id="model-servers" className="space-y-3 rounded-xl border border-line bg-bg-1 p-4" data-model-servers>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-base font-semibold text-text-0">{t('Model and server setup')}</h2>
        <button type="button" className={modelButton} disabled={busy}
          onClick={() => void run(async () => { setData(await fetchModelServers(true)) })}>{t('Check again')}</button>
      </div>
      <p className="text-sm text-text-2">{t('Set up a verified model to run in a sandbox on this computer only.')}</p>
      {error && <p role="alert" className="text-sm text-danger">{t(error)}</p>}
      {notice && <p role="status" className="text-sm text-text-0">{notice}</p>}
      {data && !data.engine_available && <p role="alert" className="text-sm text-danger" data-engine-missing>{t(data.engine_message)}</p>}
      <EngineDetectPanel onChanged={() => void fetchModelServers(true).then(setData).catch(() => {})} onUseRun={(run, start) => {
          if (!data) return
          const clean = (v: string) => (v.split(/[\\/]/).pop() || '').toLowerCase().replace(/\.gguf$/, '')
          const wanted = clean(run.model || '')
          const d = downloads.find((x) => x.id === run.download_id) ?? (!run.download_id && wanted ? downloads.find((x) => clean(x.file) === wanted || clean(x.name) === wanted) : undefined) ?? (run.download_id && wanted ? downloads.find((x) => clean(x.file) === wanted || clean(x.name) === wanted) : undefined)
          setForm({
            saved_run_id: start ? undefined : run.id,
            download_id: d?.id ?? run.download_id,
            name: run.name,
            engine: run.engine || 'llama.cpp',
            port: '0',
            settings: settingsStrings({ ...data.defaults, ...run.settings }),
          })
          setError(''); setNotice('')
          if (start && d) {
            void runSaved({ ...run, download_id: d.id })
          } else if (!d) {
            setError(t('This saved run is not linked to a model in your library. Choose a verified model below.'))
          }
        }} />
      {data && !data.sandbox_available && <p role="alert" className="text-sm text-danger" data-sandbox-missing>{t(data.sandbox_message)}</p>}
      {data && data.sandbox_available && <p className="text-xs text-text-2">{t('Sandbox')}: {data.sandbox}</p>}

      {data && !form && (
        <div className="flex flex-wrap items-end gap-2">
          <label className="space-y-1 text-sm">
            <span className="block text-xs text-text-2">{t('Verified model')}</span>
            <select className={modelButton} value="" disabled={downloads.length === 0}
              onChange={(e) => { const d = downloads.find((x) => x.id === e.target.value); if (d) edit(d) }}>
              <option value="">{downloads.length ? t('Choose a verified model') : t('No verified models yet')}</option>
              {downloads.map((d) => <option key={d.id} value={d.id}>{d.name} · {d.file}</option>)}
            </select>
          </label>
        </div>
      )}

      {form && data && (
        <form className="space-y-3 rounded-lg border border-line bg-bg-2 p-3" data-model-server-form
          onSubmit={(e) => { e.preventDefault(); void save(false) }}>
          {(form.saved_run_id || !downloads.some((x) => x.id === form.download_id)) && (
            <label className="block text-sm"><span className="block text-xs text-text-2">{t('Verified model')}</span>
              <select className={inputClass} required value={downloads.some((x) => x.id === form.download_id) ? form.download_id : ''}
                onChange={(e) => setForm({ ...form, download_id: e.target.value })} data-form-model>
                <option value="">{t('Choose a verified model')}</option>
                {downloads.map((d) => <option key={d.id} value={d.id}>{d.name} · {d.file}</option>)}
              </select>
            </label>
          )}
          {form.download_id && <RecommendedSettings downloadId={form.download_id} onApply={(st) => setForm({ ...form, settings: settingsStrings(st) })} />}
          <div className="grid grid-cols-2 gap-2">
            <label className="text-sm"><span className="block text-xs text-text-2">{t('Server name')}</span>
              <input className={inputClass} required maxLength={80} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></label>
            <label className="text-sm"><span className="block text-xs text-text-2">{t('Engine')}</span>
              <select className={inputClass} value={form.engine} onChange={(e) => setForm({ ...form, engine: e.target.value })} data-engine-select>
                <option value="llama.cpp">{t('llama.cpp (recommended for GGUF)')}</option>
                <option value="ollama">Ollama</option>
                <option value="lmstudio">{t('LM Studio')}</option>
                <option value="vllm">{t('vLLM')}</option>
              </select></label>
            <label className="text-sm"><span className="block text-xs text-text-2">{t('Run on')}</span>
              <select className={inputClass} value={form.settings.device} onChange={(e) => setForm({ ...form, settings: { ...form.settings, device: e.target.value } })}>
                <option value="cpu">{t('CPU')}</option>
                <option value="nvidia">{t('NVIDIA GPU')}</option>
              </select></label>
            <label className="text-sm"><span className="block text-xs text-text-2">{t('Local port (0 chooses one automatically)')}</span>
              <input className={inputClass} type="number" required min={0} max={65535} step={1} value={form.port} onChange={(e) => setForm({ ...form, port: e.target.value })} /></label>
            {([
              ['context_size', t('Context size'), 512, 131072],
              ['threads', t('CPU threads'), 1, data.max_threads],
              ['parallel', t('Parallel requests'), 1, 8],
              ['batch_size', t('Batch size'), 32, 4096],
            ] as const).map(([key, label, min, max]) => (
              <label key={key} className="text-sm"><span className="block text-xs text-text-2">{label}</span>
                <input className={inputClass} type="number" required min={min} max={max} step={1} value={form.settings[key]}
                  onChange={(e) => setForm({ ...form, settings: { ...form.settings, [key]: e.target.value } })} /></label>
            ))}
            <label className="text-sm"><span className="block text-xs text-text-2">{t('Flash attention')}</span>
              <select className={inputClass} value={form.settings.flash_attention} onChange={(e) => setForm({ ...form, settings: { ...form.settings, flash_attention: e.target.value } })}>
                <option value="auto">{t('Automatic')}</option><option value="on">{t('On')}</option><option value="off">{t('Off')}</option>
              </select></label>
            <label className="text-sm"><span className="block text-xs text-text-2">{t('Memory cache type')}</span>
              <select className={inputClass} value={form.settings.cache_type} onChange={(e) => setForm({ ...form, settings: { ...form.settings, cache_type: e.target.value } })}>
                <option value="f16">F16</option><option value="q8_0">Q8_0</option><option value="q4_0">Q4_0</option>
              </select></label>
          </div>
          <div className="flex flex-wrap gap-2">
            <button type="submit" className={modelButton} disabled={busy}>{t('Save setup')}</button>
            <button type="button" className={modelButton} disabled={busy} onClick={() => {
              if (!form) return
              const st = form.settings
              void modelServerPost<{ id: string }>('runs/save', {
                id: form.saved_run_id ?? '',
                name: form.name, download_id: form.download_id, model: form.name, engine: form.engine,
                settings: {
                  context_size: Number(st.context_size), threads: Number(st.threads), parallel: Number(st.parallel),
                  batch_size: Number(st.batch_size), device: st.device, flash_attention: st.flash_attention, cache_type: st.cache_type,
                },
              }).then((saved) => { setForm((current) => current ? { ...current, saved_run_id: saved.id } : current); setError(''); setNotice(t('Saved run.')); window.dispatchEvent(new Event('handyswarm-saved-runs')) }).catch((e) => setError(message(e)))
            }} data-save-run>{form.saved_run_id ? t('Save changes to this run') : t('Save as a named run')}</button>
            <button type="button" className={modelPrimaryButton} disabled={busy || !ready}
              onClick={(e) => { if (e.currentTarget.form?.reportValidity()) void save(true) }}>{t('Save and start')}</button>
            <button type="button" className={modelButton} disabled={busy} onClick={() => setForm(null)}>{t('Cancel')}</button>
          </div>
        </form>
      )}

      {data && data.profiles.length === 0 && !form && <p className="text-sm text-text-2">{t('No model servers are set up yet.')}</p>}
      <ul className="space-y-3">
        {(data?.profiles ?? []).map((p) => {
          const active = p.status === 'running' || p.status === 'starting' || p.status === 'stopping'
          return (
            <li key={p.id} className="space-y-2 rounded-lg border border-line bg-bg-2 p-3" data-model-server={p.id} data-server-status={p.status}>
              <div className="flex flex-wrap justify-between gap-2 text-sm">
                <span className="font-medium text-text-0">{p.name}</span>
                <span role="status">{labels[p.status] ?? p.status}</span>
              </div>
              <div className="break-all text-xs text-text-2">
                {'llama.cpp'} · {p.settings.device === 'cpu' ? t('CPU') : t('NVIDIA GPU')} · {t('Context size')}: {p.settings.context_size} · {t('CPU threads')}: {p.settings.threads} · {p.endpoint}
              </div>
              {p.error && <p role="alert" className="text-sm text-danger">{t(p.error)}</p>}
              {p.status === 'failed' && p.log && <details><summary className="text-xs">{t('Technical details')}</summary><pre className="whitespace-pre-wrap break-all text-xs text-text-2">{p.log}</pre></details>}
              <div className="flex flex-wrap gap-2">
                {!active && <button type="button" className={modelPrimaryButton} disabled={busy || !ready} onClick={() => void act(p, 'start')}>{t('Start')}</button>}
                {active && <button type="button" className={modelButton} disabled={busy || p.status === 'stopping'} onClick={() => void act(p, 'stop')}>{t('Stop')}</button>}
                {p.status === 'running' && <button type="button" className={modelButton} disabled={busy} onClick={() => void act(p, 'health')}>{t('Check health')}</button>}
                {!active && <button type="button" className={modelButton} disabled={busy} onClick={() => {
                  const d = downloads.find((x) => x.id === p.download_id)
                  if (d) edit(d)
                }}>{t('Edit setup')}</button>}
                {p.status === 'running' && <ModelChatButton profile={p} primary />}
                <Link className={modelButton} to={'/bench?tune=' + encodeURIComponent(p.id)}>{t('Tune this model')}</Link>
                {p.status === 'running' && <Link className={modelButton}
                  to={'/bench?' + new URLSearchParams({ endpoint: p.endpoint, model: p.served_model }).toString()}>{t('Benchmark this model')}</Link>}
              </div>
            </li>
          )
        })}
      </ul>
    </section>
  )
}
