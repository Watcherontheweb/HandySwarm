import { useEffect, useState } from 'react'
import { api } from '../lib/api'
import { useStore } from '../store'
import { useT } from '../lib/i18n'
import { renderMarkdown } from '../lib/markdown'

export interface FrontmanBackgroundJob {
  id: string
  channel_id: string
  title: string
  status: string
  status_text: string
  model: string
  created_at: string
  updated_at: string
  elapsed_seconds: number
  active: boolean
  note?: string
}

export function elapsedLabel(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds))
  if (s < 60) return s + ' s'
  return Math.floor(s / 60) + ' min ' + (s % 60) + ' s'
}

export function statusLabel(status: string): string {
  switch (status) {
    case 'done': return 'Finished'
    case 'failed': return 'Failed'
    case 'canceled': return 'Canceled'
    case 'rejected': return 'Not allowed'
    case 'queued': return 'Waiting to start'
    case 'awaiting_approval': return 'Waiting for approval'
    default: return 'Working'
  }
}

/** Splits a posted result into Frontman's short summary and the full result. */
export function splitResult(content: string): { summary: string; full: string } {
  const i = content.indexOf('\n\n')
  if (i < 0) return { summary: content, full: '' }
  return { summary: content.slice(0, i), full: content.slice(i + 2) }
}

function useBackgroundJob(jobId: string | undefined, active: boolean) {
  const [info, setInfo] = useState<FrontmanBackgroundJob | null>(null)
  const updated = useStore((s) => (jobId ? s.jobs[jobId]?.updated_at : undefined))
  useEffect(() => {
    if (!jobId) return
    let alive = true
    const load = () => {
      void api.get<{ jobs: FrontmanBackgroundJob[] }>('/frontman/background-jobs')
        .then((r) => { if (alive) setInfo(r.jobs.find((j) => j.id === jobId) ?? null) })
        .catch(() => undefined)
    }
    load()
    if (!active) return () => { alive = false }
    const timer = setInterval(load, 2000)
    return () => { alive = false; clearInterval(timer) }
  }, [jobId, active, updated])
  return info
}

/** The card in the chat for one big job that Frontman handed off to the background. */
export function FrontmanJobCard({ jobId, title }: { jobId: string; title: string }) {
  const t = useT()
  const job = useStore((s) => s.jobs[jobId])
  const status = job?.status ?? 'running'
  const active = !['done', 'failed', 'canceled', 'rejected'].includes(status)
  const info = useBackgroundJob(jobId, active)
  const [, tick] = useState(0)
  const [cancelling, setCancelling] = useState(false)
  const pushToast = useStore((s) => s.pushToast)
  useEffect(() => {
    if (!active) return
    const i = setInterval(() => tick((n) => n + 1), 1000)
    return () => clearInterval(i)
  }, [active])
  let elapsed = info?.elapsed_seconds ?? 0
  if (active && job?.created_at) {
    const start = new Date(job.created_at).getTime()
    if (!Number.isNaN(start)) elapsed = Math.max(elapsed, (Date.now() - start) / 1000)
  }
  const model = job?.worker || info?.model || ''
  return (
    <div className="mt-1 max-w-[580px] rounded-lg border border-line bg-bg-1 px-3 py-2 text-xs" data-frontman-job-card={jobId} data-frontman-job-status={status}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-semibold text-text-0">{t('Background job')}</span>
        <span className={'rounded-full px-2 py-0.5 ' + (status === 'done' ? 'bg-success/15 text-success' : active ? 'bg-accent/15 text-accent' : 'bg-bg-3 text-text-1')} data-frontman-job-status-label>
          {t(statusLabel(status))}
        </span>
      </div>
      <div className="mt-1 text-text-1">{title}</div>
      <div className="mt-1 flex flex-wrap gap-x-3 text-text-2">
        <span data-frontman-job-model>{t('Model')}: {model || t('the bigger model')}</span>
        <span data-frontman-job-elapsed>{t('Time')}: {elapsedLabel(elapsed)}</span>
      </div>
      {status === 'failed' && (job?.note || info?.note) && <div className="mt-1 text-danger">{job?.note || info?.note}</div>}
      {active && (
        <button
          type="button"
          disabled={cancelling}
          data-frontman-job-cancel={jobId}
          onClick={() => {
            setCancelling(true)
            void api.post('/jobs/' + jobId + '/cancel')
              .then(() => pushToast(t('Canceling the background job')))
              .catch((e) => pushToast((e as Error).message, 'error'))
              .finally(() => setCancelling(false))
          }}
          className="mt-1.5 rounded-md border border-line px-2 py-0.5 text-text-1 hover:border-danger hover:text-danger disabled:opacity-50"
        >
          {t('Cancel')}
        </button>
      )}
    </div>
  )
}

/** Frontman's short summary of a finished background job, with the full result expandable. */
export function FrontmanResult({ content }: { content: string }) {
  const t = useT()
  const [open, setOpen] = useState(false)
  const { summary, full } = splitResult(content)
  return (
    <div className="mt-1 max-w-[580px] rounded-lg border border-line bg-bg-1 px-3 py-2" data-frontman-result>
      <div className="text-text-0">{summary}</div>
      {full && (
        <>
          <button type="button" className="mt-1 text-xs text-accent hover:underline" onClick={() => setOpen((v) => !v)} data-frontman-result-toggle>
            {open ? t('Hide the full result') : t('Show the full result')}
          </button>
          {open && <div className="msg-content mt-1 text-text-0" data-frontman-result-full>{renderMarkdown(full)}</div>}
        </>
      )}
    </div>
  )
}
