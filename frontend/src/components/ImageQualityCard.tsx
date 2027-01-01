import { useState } from 'react'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { useStore } from '../store'
import type { ToolCall } from '../lib/types'
import { modelButton, modelPrimaryButton } from '../lib/modelDownloadsApi'

export default function ImageQualityCard({ call, channelId, messageId, canDecide }: { call: ToolCall; channelId: string; messageId: string; canDecide: boolean }) {
  const t = useT()
  const job = useStore((s) => call.job_id ? s.jobs[call.job_id] : undefined)
  const [always, setAlways] = useState(false)
  const [busy, setBusy] = useState(false)
  const [done, setDone] = useState(false)
  const [error, setError] = useState('')
  let data: { quality?: string; request?: { prompt?: string } } = {}
  try { data = JSON.parse(call.args) } catch { /* ignore */ }

  const run = async (path: string, body: unknown) => {
    setBusy(true); setError('')
    try { await api.post(path, body); setDone(true) }
    catch (e) { setError(e instanceof Error ? e.message : String(e)) }
    finally { setBusy(false) }
  }
  const box = { maxWidth: 560 }
  if (call.name === 'image_quality_result') {
    if (data.quality !== 'fast' || !canDecide) return null
    if (call.status === 'redone' as ToolCall['status'] || done) return <div className="mt-1 text-xs text-text-2">{t('Redone in best quality.')}</div>
    return (
      <div className="mt-1">
        <button type="button" className={modelButton} disabled={busy} data-image-redo
          onClick={() => void run('/images/redo', { channel_id: channelId, message_id: messageId, card_id: call.id })}>
          {busy ? t('Making the best-quality image…') : t('Redo in best quality')}
        </button>
        {error && <p role="alert" className="text-xs text-danger">{error}</p>}
      </div>
    )
  }
  const ended = job && ['done', 'failed', 'canceled', 'rejected'].includes(job.status)
  if (done || ended) return null
  return (
    <div className="mt-2 rounded-xl border border-line bg-bg-1 p-3 space-y-2" style={box} data-image-quality-choice>
      <div className="text-sm font-semibold text-text-0">{t('Which quality should this image use?')}</div>
      {data.request?.prompt && <div className="text-xs text-text-2">{data.request.prompt}</div>}
      <div className="flex flex-wrap items-center gap-2">
        <button type="button" className={modelPrimaryButton} disabled={!canDecide || busy} data-image-choice="fast"
          onClick={() => void run('/images/choices/' + encodeURIComponent(call.id), { image_quality: 'fast', always })}>{t('Fast')}</button>
        <button type="button" className={modelButton} disabled={!canDecide || busy} data-image-choice="best"
          onClick={() => void run('/images/choices/' + encodeURIComponent(call.id), { image_quality: 'best', always })}>{t('Best quality')}</button>
        <label className="flex items-center gap-1 text-xs text-text-2">
          <input type="checkbox" checked={always} disabled={!canDecide || busy} onChange={(e) => setAlways(e.target.checked)} data-image-always />
          {t('Always use this')}
        </label>
      </div>
      {error && <p role="alert" className="text-xs text-danger">{error}</p>}
    </div>
  )
}
