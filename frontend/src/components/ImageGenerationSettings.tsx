import { useCallback, useEffect, useState } from 'react'
import { useT } from '../lib/i18n'
import { api } from '../lib/api'

interface ImageBackend {
  id: string
  name: string
  plugin: string
  plugin_name: string
  url: string
  model?: string
  seconds_per_image: number
  measured: boolean
  quality_tier: number
  healthy: boolean
  busy: boolean
  detail?: string
  managed?: boolean
}

interface PluginInfo { id: string; name: string; default_url: string; managed: boolean; description: string }
interface CatalogModel { id: string; name: string; use: string; license: string; vram: string; format: string; download?: { id: string } }
interface ManagedStatus { engine_installed: boolean; models: string[]; running: boolean; last_error?: string }

/** Image generation settings: fast or best, and the image backends (plugins). */
export default function ImageGenerationSettings() {
  const t = useT()
  const [quality, setQuality] = useState<'ask' | 'fast' | 'best'>('ask')
  const [backends, setBackends] = useState<ImageBackend[]>([])
  const [plugins, setPlugins] = useState<PluginInfo[]>([])
  const [catalog, setCatalog] = useState<CatalogModel[]>([])
  const [managed, setManaged] = useState<ManagedStatus | null>(null)
  const [plugin, setPlugin] = useState('comfyui')
  const [url, setUrl] = useState('')
  const [tier, setTier] = useState(2)
  const [apiKey, setApiKey] = useState('')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [models, setModels] = useState<Record<string, { id: string; name: string }[]>>({})
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)

  const refresh = useCallback(async () => {
    try {
      const list = await api.get<{ backends: ImageBackend[]; image_quality: 'ask' | 'fast' | 'best' }>('/images/backends')
      setBackends(list.backends ?? [])
      setQuality(list.image_quality === 'best' || list.image_quality === 'fast' ? list.image_quality : 'ask')
      setManaged(await api.get<ManagedStatus>('/images/managed'))
    } catch (e) {
      setNote(e instanceof Error ? e.message : String(e))
    }
  }, [])

  useEffect(() => {
    void refresh()
    void api.get<{ plugins: PluginInfo[]; catalog: CatalogModel[] }>('/images/plugins').then((p) => {
      setPlugins(p.plugins ?? [])
      setCatalog(p.catalog ?? [])
    }).catch(() => undefined)
  }, [refresh])

  const saveQuality = async (q: 'ask' | 'fast' | 'best') => {
    setQuality(q)
    try { await api.put('/images/settings', { image_quality: q }) } catch (e) { setNote(e instanceof Error ? e.message : String(e)) }
  }

  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true)
    setNote('')
    try { await fn() } catch (e) { setNote(e instanceof Error ? e.message : String(e)) } finally { setBusy(false); await refresh() }
  }

  return (
    <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4" data-image-generation-settings>
      <h2 className="text-sm font-bold text-text-0">{t('Image generation')}</h2>
      <fieldset className="space-y-1.5">
        <legend className="text-xs font-medium text-text-1">{t('When making images')}</legend>
        <label className="flex items-center gap-2 text-sm text-text-0">
          <input type="radio" name="image_quality" checked={quality === 'ask'} onChange={() => void saveQuality('ask')} data-image-quality="ask" />
          {t('Ask each time')}
        </label>
        <label className="flex items-center gap-2 text-sm text-text-0">
          <input type="radio" name="image_quality" checked={quality === 'fast'} onChange={() => void saveQuality('fast')} data-image-quality="fast" />
          {t('Always fast')}
        </label>
        <label className="flex items-center gap-2 text-sm text-text-0">
          <input type="radio" name="image_quality" checked={quality === 'best'} onChange={() => void saveQuality('best')} data-image-quality="best" />
          {t('Always best')}
        </label>
      </fieldset>

      <div className="space-y-2">
        <div className="text-xs font-medium text-text-1">{t('Image backends')}</div>
        {backends.length === 0 && (
          <p className="text-xs text-text-2" data-image-none>{t('No image model set up yet. Let HandySwarm download and start stable-diffusion.cpp with a model, or connect an existing ComfyUI, AUTOMATIC1111/Forge or InvokeAI server.')}</p>
        )}
        {backends.map((b) => (
          <div key={b.id} className="flex flex-wrap items-center gap-3 rounded-lg border border-line bg-bg-0 px-3 py-2 text-xs" data-image-backend={b.id}>
            <span className="font-semibold text-text-0">{b.name}</span>
            <span className="text-text-2">{b.plugin_name} · {b.url}</span>
            <span className="text-text-2">{t('Quality tier')} {b.quality_tier}</span>
            <span className="text-text-2">{b.seconds_per_image.toFixed(1)} s {b.measured ? t('(measured)') : t('(estimate)')}</span>
            {models[b.id] ? (
              <select value={b.model ?? ''} aria-label={t('Model')} className="max-w-xs rounded border border-line bg-bg-0 px-2 py-1 text-xs text-text-0" onChange={(e) => { const model = e.target.value; void run(() => api.post('/images/backends', { id: b.id, name: b.name, plugin: b.plugin, url: b.url, model, quality_tier: b.quality_tier, managed: b.managed })) }}>
                {!models[b.id].some((m) => m.id === b.model) && <option value={b.model ?? ''}>{b.model || t('Model')}</option>}
                {models[b.id].map((m) => <option key={m.id} value={m.id}>{m.name || m.id}</option>)}
              </select>
            ) : (
              <button type="button" disabled={busy} className="text-accent hover:underline" onClick={() => void run(async () => {
                const d = await api.get<{ models: { id: string; name: string }[] }>('/images/backends/' + encodeURIComponent(b.id) + '/models')
                setModels((prev) => ({ ...prev, [b.id]: d.models ?? [] }))
              })}>{t('Models')}</button>
            )}
            <span className={b.healthy ? 'text-success' : 'text-danger'}>{b.healthy ? (b.busy ? t('Busy') : t('Ready')) : t('Not answering')}</span>
            <button type="button" className="ml-auto text-accent hover:underline" onClick={() => void run(() => api.delete('/images/backends/' + encodeURIComponent(b.id)))}>{t('Remove')}</button>
          </div>
        ))}
      </div>

      <div className="space-y-2 border-t border-line pt-3">
        <div className="text-xs font-medium text-text-1">{t('Built-in stable-diffusion.cpp')}</div>
        <p className="text-xs text-text-2">
          {managed?.engine_installed ? t('Server downloaded.') : t('Server not downloaded yet.')}{' '}
          {managed?.models?.length ? t('Models:') + ' ' + managed.models.join(', ') : t('No image model downloaded yet.')}{' '}
          {managed?.running ? t('Running.') : t('Stopped.')}
        </p>
        <div className="flex flex-wrap gap-2">
          <button type="button" disabled={busy} className="rounded border border-line bg-bg-3 px-3 py-1.5 text-xs font-medium text-text-0" onClick={() => void run(() => api.post('/images/managed/download', { id: 'auto' }))}>{t('Download stable-diffusion.cpp')}</button>
          <button type="button" disabled={busy} className="rounded border border-line bg-bg-3 px-3 py-1.5 text-xs font-medium text-text-0" onClick={() => void run(() => api.post('/images/managed/download', { id: 'sd15-q4_0' }))}>{t('Download Stable Diffusion 1.5')}</button>
          <button type="button" disabled={busy} className="rounded bg-accent px-3 py-1.5 text-xs font-semibold text-white" onClick={() => void run(() => api.post('/images/managed/start', {}))}>{t('Start')}</button>
          <button type="button" disabled={busy} className="rounded border border-line bg-bg-3 px-3 py-1.5 text-xs font-medium text-text-0" onClick={() => void run(() => api.post('/images/managed/stop', {}))}>{t('Stop')}</button>
        </div>
      </div>

      <div className="space-y-2 border-t border-line pt-3">
        <div className="text-xs font-medium text-text-1">{t('Connect an existing image server')}</div>
        <div className="flex flex-wrap gap-2">
          <select value={plugin} onChange={(e) => { setPlugin(e.target.value); const p = plugins.find((x) => x.id === e.target.value); if (p) setUrl(p.default_url) }} className="rounded border border-line bg-bg-0 px-2 py-1.5 text-xs text-text-0" data-image-plugin>
            {plugins.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
          </select>
          <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="http://127.0.0.1:8188" className="w-56 rounded border border-line bg-bg-0 px-2 py-1.5 text-xs text-text-0" />
          <select value={tier} onChange={(e) => setTier(Number(e.target.value))} className="rounded border border-line bg-bg-0 px-2 py-1.5 text-xs text-text-0">
            <option value={1}>{t('Quality tier')} 1</option>
            <option value={2}>{t('Quality tier')} 2</option>
            <option value={3}>{t('Quality tier')} 3</option>
          </select>
          <input type="password" autoComplete="off" value={apiKey} onChange={(e) => setApiKey(e.target.value)} placeholder={t('API key (optional)')} aria-label={t('API key (optional)')} className="w-40 rounded border border-line bg-bg-0 px-2 py-1.5 text-xs text-text-0" data-image-api-key />
          <input autoComplete="off" value={username} onChange={(e) => setUsername(e.target.value)} placeholder={t('Username')} aria-label={t('Username')} className="w-32 rounded border border-line bg-bg-0 px-2 py-1.5 text-xs text-text-0" data-image-username />
          <input type="password" autoComplete="off" value={password} onChange={(e) => setPassword(e.target.value)} placeholder={t('Password')} aria-label={t('Password')} className="w-32 rounded border border-line bg-bg-0 px-2 py-1.5 text-xs text-text-0" data-image-password />
          <button type="button" disabled={busy} className="rounded bg-accent px-3 py-1.5 text-xs font-semibold text-white" onClick={() => void run(async () => { await api.post('/images/backends', { plugin, url, quality_tier: tier, api_key: apiKey, username, password }); setApiKey(''); setPassword('') })}>{t('Connect')}</button>
          <button type="button" disabled={busy} className="rounded border border-line bg-bg-3 px-3 py-1.5 text-xs font-medium text-text-0" onClick={() => void run(async () => {
            const d = await api.post<{ found: { plugin: string; url: string; name: string }[] }>('/images/detect', {})
            if (!d.found.length) { setNote(t('No image server found on the usual ports (8368, 8188, 7860, 9090).')); return }
            for (const f of d.found) await api.post('/images/backends', { plugin: f.plugin, url: f.url, name: f.name, quality_tier: 2 })
          })}>{t('Find running image servers')}</button>
        </div>
      </div>

      {catalog.length > 0 && (
        <details className="text-xs text-text-2">
          <summary className="cursor-pointer">{t('Recommended image models and licenses')}</summary>
          <ul className="mt-1 space-y-0.5">
            {catalog.map((c) => <li key={c.id}>{c.name} · {c.use} · {c.format} · {c.vram} · {c.license}</li>)}
          </ul>
        </details>
      )}
      {note && <div className="text-xs text-danger" data-image-note>{note}</div>}
    </section>
  )
}
