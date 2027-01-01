import { useCallback, useEffect, useState } from 'react'
import { useT } from '../lib/i18n'
import { Link } from '../lib/router'
import ModelChatButton from './ModelChat'
import { pressEvent } from './SigningPopup'
import {
  approveModelDownload, fetchModelDownloads, modelButton, modelBytes, modelDownloadAction,
  MODEL_DOWNLOADS_CHANGED, modelPrimaryButton, prepareModelDownload, previewModelDownload,
  type ModelDownloadPreview, type ModelDownloadsResponse, type PreparedModelDownload,
} from '../lib/modelDownloadsApi'

const message = (e: unknown) => e instanceof Error ? e.message : String(e)

export function ModelDownloadButton({ modelId }: { modelId: string }) {
  const t = useT()
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [preview, setPreview] = useState<ModelDownloadPreview | null>(null)
  const [file, setFile] = useState('')
  const [sources, setSources] = useState<Array<{ id: string; name: string }>>([])
  const [source, setSource] = useState('huggingface')
  const [sourceModel, setSourceModel] = useState(modelId)
  const [prepared, setPrepared] = useState<PreparedModelDownload | null>(null)
  const [started, setStarted] = useState(false)
  const [reuseNotice, setReuseNotice] = useState('')

  const load = async (src = source) => {
    setBusy(true); setError(''); setPreview(null); setPrepared(null); setStarted(false)
    try {
      const list = await fetchModelDownloads()
      setSources(list.sources ?? [])
      const p = await previewModelDownload(modelId, src, src === 'huggingface' ? '' : sourceModel)
      setPreview(p)
      setFile(p.selected_file)
    } catch (e) { setError(message(e)) }
    finally { setBusy(false) }
  }

  const selected = preview?.files.find((f) => f.name === file)
  const noSpace = !!preview && !!selected && preview.free_disk_bytes < selected.size_bytes + 16 * 1024 * 1024
  const blocked = !preview || !selected || preview.problems.length > 0 || !!selected.problem || noSpace

  const prepare = async () => {
    if (!preview || blocked) return
    setBusy(true); setError('')
    try {
      const result = await prepareModelDownload(preview.id, file)
      if (result.reused) {
        setReuseNotice(result.reused.notice || 'Already on this computer')
        setStarted(true)
        window.dispatchEvent(new Event(MODEL_DOWNLOADS_CHANGED))
      } else setPrepared(result)
    }
    catch (e) { setError(message(e)) }
    finally { setBusy(false) }
  }
  const approve = async () => {
    if (!prepared) return
    setBusy(true); setError('')
    try {
      const result = await approveModelDownload(prepared)
      setReuseNotice(result.notice === 'Already on this computer' ? result.notice : '')
      setStarted(true)
    } catch (e) {
      setError(e instanceof DOMException ? t('The passkey approval was cancelled or failed. Nothing was downloaded.') : message(e))
    } finally { setPrepared(null); setBusy(false) }
  }

  if (!open) return (
    <div className="mt-3">
      <button type="button" className={modelButton} data-model-download={modelId}
        onClick={() => { setOpen(true); setReuseNotice(''); void load() }}>{t('Download details')}</button>
    </div>
  )
  return (
    <div className="mt-3 space-y-3 rounded-lg border border-line bg-bg-2 p-3 text-sm" data-model-download-details={modelId}>
      {sources.length > 1 && (
        <div className="flex flex-wrap items-end gap-2">
          <label className="space-y-1">
            <span className="block text-xs text-text-2">{t('Source')}</span>
            <select className={modelButton} value={source} disabled={busy}
              onChange={(e) => {
                const next = e.target.value
                setSource(next); setPreview(null); setPrepared(null)
                if (next === 'huggingface') void load(next)
              }}>
              {sources.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
            </select>
          </label>
          {source !== 'huggingface' && (
            <>
              <label className="space-y-1">
                <span className="block text-xs text-text-2">{t('Model ID at this source')}</span>
                <input className={modelButton} value={sourceModel} disabled={busy} onChange={(e) => setSourceModel(e.target.value)} />
              </label>
              <button type="button" className={modelButton} disabled={busy} onClick={() => void load()}>{t('Check source')}</button>
            </>
          )}
        </div>
      )}
      {busy && !preview && <p role="status">{t('Checking the source for the file, license and checksum…')}</p>}
      {preview && (
        <>
          <dl className="grid grid-cols-2 gap-2">
            <dt className="text-text-2">{t('File')}</dt>
            <dd className="min-w-0">
              {preview.files.length > 0 ? (
                <select aria-label={t('File')} className={modelButton + ' max-w-full'} value={file} disabled={busy || started}
                  onChange={(e) => { setFile(e.target.value); setPrepared(null) }}>
                  {preview.files.map((f) => <option key={f.name} value={f.name}>{f.name}</option>)}
                </select>
              ) : t('Not confirmed')}
            </dd>
            <dt className="text-text-2">{t('Download size')}</dt>
            <dd data-download-size>{selected ? modelBytes(selected.size_bytes) : t('Not confirmed')}</dd>
            <dt className="text-text-2">{t('Source')}</dt>
            <dd className="break-all">{preview.source_url} <span className="text-text-2">({preview.route === 'tor' ? t('Tor') : t('Direct HTTPS')})</span></dd>
            <dt className="text-text-2">{t('License')}</dt>
            <dd data-download-license>{!preview.license || ['unknown', 'other', 'none'].includes(preview.license.toLowerCase()) ? t('Not confirmed') : preview.license}
              <span className="ml-2 text-xs text-text-2">{t('Recommendation:')} {preview.catalog_license}</span>
            </dd>
            <dt className="text-text-2">{t('Free disk space')}</dt>
            <dd data-download-free>{preview.free_disk_bytes >= 0 ? modelBytes(preview.free_disk_bytes) : t('Not confirmed')}</dd>
            <dt className="text-text-2">SHA-256</dt>
            <dd className="break-all font-mono text-xs">{selected?.sha256 || t('Not confirmed')}</dd>
          </dl>
          {selected && selected.fit.length > 0 && (
            <ul className="text-xs text-text-2">
              {selected.fit.map((f, i) => <li key={i}>{f.Label}: {f.Verdict === 'no' ? t('Needs larger hardware') : f.Verdict === 'offload' ? t('Runs on memory; may be slower') : t('Fits comfortably')}</li>)}
            </ul>
          )}
          {preview.problems.map((p) => <p key={p} role="alert" className="text-warn">{t(p)}</p>)}
          {selected?.problem && <p role="alert" className="text-warn">{t(selected.problem)}</p>}
          {noSpace && <p role="alert" className="text-warn">{t('There is not enough free disk space for this model. Free some space and try again.')}</p>}
          {preview.warnings.map((p) => <p key={p} className="text-xs text-text-2">{t(p)}</p>)}
        </>
      )}
      {error && <p role="alert" className="text-danger">{t(error)}</p>}
      {started ? (
        <p role="status">{t(reuseNotice || 'Download started.')} <Link className="underline" to="/models?tab=downloads">{t('View downloads and servers')}</Link></p>
      ) : null}
      <div className="flex flex-wrap gap-2">
        {!started && preview && !prepared && (
          <button type="button" className={modelPrimaryButton} disabled={busy || blocked} data-download-prepare
            onClick={(e) => { if (pressEvent(e).isTrusted) void prepare() }}>{t('Download this model')}</button>
        )}
        {!started && prepared && (
          <button type="button" className={modelPrimaryButton} disabled={busy} data-download-approve
            onClick={(e) => { if (pressEvent(e).isTrusted) void approve() }}>{t('Confirm download with your passkey')}</button>
        )}
        {error && !preview && <button type="button" className={modelButton} disabled={busy} onClick={() => void load()}>{t('Try again')}</button>}
        <button type="button" className={modelButton} disabled={busy} onClick={() => { setOpen(false); setPrepared(null) }}>{t('Close')}</button>
      </div>
    </div>
  )
}

export default function ModelDownloadsList() {
  const t = useT()
  const [data, setData] = useState<ModelDownloadsResponse | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState('')
  const refresh = useCallback(async () => {
    try { setData(await fetchModelDownloads()); setError('') }
    catch (e) { setError(message(e)) }
  }, [])
  useEffect(() => {
    let alive = true
    let timer: ReturnType<typeof setTimeout> | undefined
    const tick = async () => {
      if (!alive) return
      await refresh()
      if (alive) timer = setTimeout(() => void tick(), 1500)
    }
    const changed = () => void refresh()
    void tick()
    window.addEventListener(MODEL_DOWNLOADS_CHANGED, changed)
    return () => {
      alive = false
      if (timer) clearTimeout(timer)
      window.removeEventListener(MODEL_DOWNLOADS_CHANGED, changed)
    }
  }, [refresh])

  const act = async (id: string, action: 'pause' | 'resume' | 'cancel') => {
    setBusy(id); setError('')
    try { await modelDownloadAction(id, action); await refresh() }
    catch (e) { setError(message(e)) }
    finally { setBusy('') }
  }
  const labels: Record<string, string> = {
    downloading: t('Downloading'), verifying: t('Verifying checksum'), paused: t('Paused'),
    cancelled: t('Cancelled'), failed: t('Failed'), verified: t('Verified'), quarantined: t('Quarantined'),
  }
  return (
    <section className="space-y-3 rounded-xl border border-line bg-bg-1 p-4" data-model-downloads>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-base font-semibold text-text-0">{t('Model downloads')}</h2>
        <Link className="text-sm underline" to="/models?tab=recommendations">{t('Model Recommendations')}</Link>
      </div>
      {error && <p role="alert" className="text-sm text-danger">{t(error)}</p>}
      {data && data.downloads.length === 0 && <p className="text-sm text-text-2">{t('No downloads yet. Choose a recommendation to see its download details.')}</p>}
      <ul className="space-y-3">
        {(data?.downloads ?? []).map((d) => (
          <li key={d.id} className="space-y-2 rounded-lg border border-line bg-bg-2 p-3" data-download-id={d.id} data-download-status={d.status}>
            <div className="flex flex-wrap justify-between gap-2 text-sm">
              <span className="font-medium text-text-0">{d.name}</span>
              <span>{labels[d.status] ?? d.status}</span>
            </div>
            <div className="break-all text-xs text-text-2">{d.source_model}/{d.file} · {d.license}</div>
            <progress aria-label={d.name} className="h-2 w-full" max={d.size_bytes || 1} value={d.received_bytes} />
            <div className="text-xs text-text-2">{modelBytes(d.received_bytes)} / {modelBytes(d.size_bytes)}</div>
            {d.error && <p role="alert" className="text-sm text-danger">{t(d.error)}</p>}
            {d.notice && <p className="text-xs text-text-2">{t(d.notice)}</p>}
            {d.status === 'cancelled' && <p className="text-xs text-text-2">{t('The cancelled partial file is kept on this computer but will not be used.')}</p>}
            <div className="flex flex-wrap gap-2">
              {(d.status === 'downloading' || d.status === 'verifying') &&
                <button type="button" className={modelButton} disabled={busy === d.id} onClick={() => void act(d.id, 'pause')}>{t('Pause')}</button>}
              {(d.status === 'paused' || d.status === 'failed') &&
                <button type="button" className={modelPrimaryButton} disabled={busy === d.id} onClick={() => void act(d.id, 'resume')}>{t('Resume')}</button>}
              {d.status === 'verified' && (
                <Link className={modelPrimaryButton} to={'/models?tab=downloads&setup=' + encodeURIComponent(d.id)}
                  onClick={() => window.dispatchEvent(new CustomEvent('model-server-setup', { detail: d.id }))}>{t('Set up and start')}</Link>
              )}
              {d.status === 'verified' && <ModelChatButton download={d} />}
              {(d.status === 'downloading' || d.status === 'verifying' || d.status === 'paused' || d.status === 'failed') &&
                <button type="button" className={modelButton} disabled={busy === d.id} onClick={() => void act(d.id, 'cancel')}>{t('Cancel')}</button>}
            </div>
          </li>
        ))}
      </ul>
    </section>
  )
}

