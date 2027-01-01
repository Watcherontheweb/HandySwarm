import { Square } from '../lib/icons'
import { useStore } from '../store'
import { api } from '../lib/api'
import type { Job } from '../lib/types'
import { useT } from '../lib/i18n'

/** A job that can still be stopped: never sent to a worker yet, or running on one. */
export const cancellable = (j: Job | undefined) => !!j?.kind && (j.status === 'queued' || j.status === 'running' || j.status === 'awaiting_approval')

/**
 * Cancel for one job. Shown to its requester, the agent's owner and the workspace owner (the server enforces the
 * same rule and audits refusals). A running job stops on the worker; a held one is withdrawn with its approval.
 */
export function JobCancelButton({ jobId, compact }: { jobId: string; compact?: boolean }) {
  const t = useT()
  const job = useStore((s) => s.jobs[jobId])
  const meId = useStore((s) => s.meId)
  const agentOwner = useStore((s) => (job?.agent_id ? s.users[job.agent_id]?.owner_id : null))
  const guildOwner = useStore((s) => (job?.guild_id ? s.guilds[job.guild_id]?.owner_id : null))
  const pushToast = useStore((s) => s.pushToast)
  if (!job || !cancellable(job) || !meId || (job.requested_by !== meId && agentOwner !== meId && guildOwner !== meId)) return null
  const cancel = async () => {
    try { await api.post(`/jobs/${job.id}/cancel`); pushToast(t('Canceling {id}', { id: job.id })) } catch (e) { pushToast((e as Error).message, 'error') }
  }
  return (
    <button type="button" onClick={() => void cancel()} data-cancel-job={job.id}
      className={`inline-flex items-center gap-1 rounded-md border border-line text-text-1 hover:border-danger hover:text-danger ${compact ? 'mt-1.5 px-2 py-0.5 text-xs' : 'px-2 py-1 text-xs'}`}>
      <Square size={11} />{job.status === 'awaiting_approval' ? t('Withdraw request') : t('Cancel job')}
    </button>
  )
}
