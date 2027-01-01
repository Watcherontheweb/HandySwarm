import { Activity, CheckCircle2, CircleDashed, Clock, Cpu, Eye, ShieldAlert, XCircle } from '../lib/icons'
import { useEffect, useState, type ReactNode } from 'react'
import { Link } from '../lib/router'
import { useStore } from '../store'
import type { Job, JobStatus } from '../lib/types'
import { ago, kTokens } from '../lib/format'
import Avatar from '../components/Avatar'
import { useT } from '../lib/i18n'
import { referenceLabel } from '../lib/referenceLabels'
import { friendlyName } from '../lib/displayLabels'
import { workerHealthText } from '../lib/agentStatusText'
import { jobNoteText, jobPhaseLabel, jobProjectLabel, jobStatusLabel } from '../lib/jobNotes'
import { api, BACKEND } from '../lib/api'
import ToolCallCard from '../components/ToolCallCard'
import { JobCancelButton } from '../components/JobControls'
import SwarmJobsPanel from '../components/SwarmJobsPanel'

/** Columns, and the statuses each one shows (seeded history uses active/review; dispatched jobs the rest). */
const COLS: { id: string; label: string; icon: ReactNode; tone: string; statuses: JobStatus[] }[] = [
  { id: 'active', label: 'Active', icon: <Activity size={15} />, tone: 'text-success', statuses: ['active', 'running'] },
  { id: 'queued', label: 'Queued / held', icon: <Clock size={15} />, tone: 'text-text-1', statuses: ['queued', 'awaiting_approval'] },
  { id: 'review', label: 'In review', icon: <Eye size={15} />, tone: 'text-accent', statuses: ['review'] },
  { id: 'done', label: 'Done', icon: <CheckCircle2 size={15} />, tone: 'text-text-2', statuses: ['done'] },
  { id: 'failed', label: 'Stopped', icon: <XCircle size={15} />, tone: 'text-danger', statuses: ['failed', 'canceled', 'rejected'] },
]
const LABEL: Partial<Record<JobStatus, string>> = { awaiting_approval: 'awaiting approval', canceled: 'canceled', rejected: 'refused', running: 'running', failed: 'failed' }

interface Health { adapter: string; ok: boolean; workers: number; queue: number; detail?: string }

/** The workers' job queue: what each agent is doing, what's waiting, what finished. */
export default function JobQueue() {
  const t = useT()
  const jobs = useStore((s) => s.jobs)
  const users = useStore((s) => s.users)
  const all = Object.values(jobs).sort((a, b) => b.updated_at.localeCompare(a.updated_at))
  const workers = Object.values(users).filter((u) => u.account_type === 'agent')
  const [health, setHealth] = useState<Health | null>(null)
  const [view, setView] = useState<'swarm' | 'queue'>('swarm')
  useEffect(() => {
    if (BACKEND !== 'go') return
    let live = true
    const poll = () => api.get<Health>('/workers/health').then((h) => { if (live) setHealth(h) }, () => { if (live) setHealth(null) })
    void poll()
    const id = setInterval(poll, 15_000)
    return () => { live = false; clearInterval(id) }
  }, [])
  const Card = ({ j }: { j: Job }) => {
    const wkr = j.worker_id ? users[j.worker_id] : undefined
    const req = users[j.requested_by]
    return (
      <div className="rounded-lg border border-line bg-bg-1 p-3 fade-in" data-job={j.id} data-job-status={j.status}>
        <div className="flex items-center gap-2 text-xs text-text-2"><span>{jobProjectLabel(j.project)}</span><span className="ml-auto">{ago(j.updated_at)}</span></div>
        <div className="mt-1 text-[15px] font-semibold leading-snug">{j.title}</div>
        <div className="mt-1 flex items-center gap-1.5 text-xs text-text-2">
          {j.status === 'awaiting_approval' && <ShieldAlert size={12} className="text-warn" />}
          {LABEL[j.status] && <span className="rounded bg-bg-3 px-1.5 py-px font-semibold text-text-1" data-job-label>{jobStatusLabel(LABEL[j.status]!)}</span>}
          {!(LABEL[j.status] && (j.phase === j.status || j.phase === LABEL[j.status])) && <span className="truncate">{jobPhaseLabel(j.phase)}</span>}
          {j.adapter && <span className="ml-auto inline-flex items-center gap-1 rounded bg-bg-3 px-1.5 py-px" title={friendlyName(j.worker)}><Cpu size={11} />{friendlyName(j.adapter)}</span>}
        </div>
        {(j.status === 'active' || j.status === 'running' || j.status === 'review') && (
          <div className="mt-2 h-1.5 rounded-full bg-bg-4 overflow-hidden"><div className={`h-full ${j.status === 'active' ? 'bg-success' : 'bg-accent'}`} style={{ width: `${Math.round(j.progress * 100)}%` }} /></div>
        )}
        {j.note && <div className={`mt-2 rounded bg-bg-3 px-2 py-1 text-xs ${j.status === 'failed' || j.status === 'rejected' ? 'text-danger' : 'text-text-1'}`}>{jobNoteText(j)}</div>}
        {j.status === 'running' && j.tool_calls?.slice(-1).map((c) => <ToolCallCard key={c.id} call={c} />)}
        <div className="mt-2 empty:hidden"><JobCancelButton jobId={j.id} /></div>
        <div className="mt-2.5 flex items-center gap-2 text-xs">
          {wkr ? <Link to={`/agents/${wkr.id}`} className="flex items-center gap-1.5 hover:underline" data-job-worker={wkr.id}><Avatar user={wkr} size={20} presence />{wkr.display_name}</Link> : <span className="flex items-center gap-1 text-text-2"><CircleDashed size={14} />{t('unassigned')}</span>}
          <span className="ml-auto text-text-2" title={t('Tokens in / out')}>{kTokens(j.tokens_in)} / {kTokens(j.tokens_out)}</span>
        </div>
        {req && <div className="mt-1 text-[11px] text-text-2">{t('Requested by {name}', { name: req.display_name })}</div>}
        <details className="mt-1 text-[11px] text-text-2"><summary className="cursor-pointer">{t('Details')}</summary>{referenceLabel('job', j.id)}</details>
      </div>
    )
  }
  return (
    <div className="flex-1 min-w-0 overflow-auto bg-bg-2 px-4 py-5" data-job-queue>
      <div role="tablist" aria-label={t('Jobs views')} className="mb-4 flex flex-wrap gap-1.5 border-b border-line pb-2">
        <button
          type="button"
          role="tab"
          id="jobs-tab-swarm"
          aria-selected={view === 'swarm'}
          onClick={() => setView('swarm')}
          onKeyDown={(e) => { if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') setView('queue') }}
          data-jobs-tab="swarm"
          className={'rounded-lg px-3 py-1.5 text-xs font-semibold transition ' + (view === 'swarm' ? 'bg-text-0 text-bg-0' : 'border border-line bg-bg-1 text-text-1 hover:text-text-0')}
        >
          {t('Jobs across machines')}
        </button>
        <button
          type="button"
          role="tab"
          id="jobs-tab-queue"
          aria-selected={view === 'queue'}
          onClick={() => setView('queue')}
          onKeyDown={(e) => { if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') setView('swarm') }}
          data-jobs-tab="queue"
          className={'rounded-lg px-3 py-1.5 text-xs font-semibold transition ' + (view === 'queue' ? 'bg-text-0 text-bg-0' : 'border border-line bg-bg-1 text-text-1 hover:text-text-0')}
        >
          {t('Worker queue')}
        </button>
      </div>
      {view === 'swarm' ? (
        <SwarmJobsPanel />
      ) : (
      <>
      <div className="flex items-end gap-4">
        <div><h1 className="text-xl font-bold">{t('Job queue')}</h1><p className="text-sm text-text-2">{t('Failures and escalations are queue items, prioritised into an existing worker\'s queue.')}</p></div>
        {health && <span className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold ${health.ok ? 'bg-success/15 text-success' : 'bg-danger/15 text-danger'}`} title={health.detail ? workerHealthText(health.detail) : undefined} data-worker-health={health.ok ? 'ok' : 'down'}><Cpu size={13} />{t('{adapter} workers', { adapter: friendlyName(health.adapter) })} · {health.ok ? t('{n} ready', { n: health.workers }) : t('unavailable')}</span>}
        <div className="ml-auto flex -space-x-1.5">{workers.map((u) => <Link key={u.id} to={`/agents/${u.id}`} title={`${u.display_name} — ${u.activity ?? u.status}`}><Avatar user={u} size={28} presence /></Link>)}</div>
      </div>
      {health && !health.ok && (
        <p className="mt-3 rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm text-text-1" data-worker-health-help>
          {t('No local AI model is answering on this computer right now, so bots cannot do jobs yet.')}{' '}
          <Link to="/models" className="font-semibold text-text-0 underline">{t('Open Model Library to connect a model')}</Link>
        </p>
      )}
      {all.length === 0 && (
        <div className="mt-5 rounded-xl border border-line bg-bg-1 p-5 text-sm text-text-1" data-job-queue-empty>
          <p className="font-semibold text-text-0">{t('No jobs yet')}</p>
          <p className="mt-1">{t('Jobs appear here when a bot is given work to do, such as a task in a room. Nothing needs your attention right now.')}</p>
        </div>
      )}
      <div className="mt-5 grid grid-cols-5 gap-3 min-w-[1100px]">
        {COLS.map((c) => {
          const xs = all.filter((j) => c.statuses.includes(j.status))
          return (
            <div key={c.id} className="min-w-0">
              <h2 className={`mb-2 flex items-center gap-1.5 text-xs font-extrabold uppercase tracking-wider ${c.tone}`}>{c.icon}{t(c.label)} <span className="text-text-2">{xs.length}</span></h2>
              <div className="space-y-2">{xs.map((j) => <Card key={j.id} j={j} />)}</div>
            </div>
          )
        })}
      </div>
      </>
      )}
    </div>
  )
}
