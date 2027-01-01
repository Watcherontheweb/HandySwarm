import { useEffect, useState } from 'react'
import { ShieldCheck, ShieldAlert, ShieldQuestion, LockOpen } from '../lib/icons'
import { fetchDockBadges, fetchDockStatus, type DockInstance } from '../lib/nodeDockApi'
import { useStore } from '../store'
import { useT } from '../lib/i18n'

/**
 * Sandbox mode badges. Always based on the backend's verified_mode for the
 * running process, never on the position of the launch switch.
 */
export type BadgeKind = 'sandboxed' | 'unsandboxed' | 'windows' | 'unknown' | 'stopped_sandboxed' | 'stopped_unsandboxed' | 'stopped'

export function badgeKind(inst: Pick<DockInstance, 'state' | 'verified_mode' | 'last_mode' | 'process_started'>): BadgeKind {
  if (inst.state !== 'running') {
    if (inst.last_mode === 'sandboxed') return 'stopped_sandboxed'
    if (inst.last_mode === 'unsandboxed' || inst.last_mode === 'not_sandboxed_platform') return 'stopped_unsandboxed'
    return 'stopped'
  }
  switch (inst.verified_mode) {
    case 'sandboxed': return 'sandboxed'
    case 'unsandboxed': return 'unsandboxed'
    case 'not_sandboxed_platform': return 'windows'
    default: return 'unknown'
  }
}

export function SandboxBadge({ inst, small }: { inst: Pick<DockInstance, 'state' | 'verified_mode' | 'last_mode' | 'process_started'>; small?: boolean }) {
  const t = useT()
  const kind = badgeKind(inst)
  const size = small ? 12 : 14
  const base = `inline-flex items-center gap-1 rounded-full border px-2 py-0.5 ${small ? 'text-[11px]' : 'text-xs'} font-semibold `
  switch (kind) {
    case 'sandboxed':
      return <span className={base + 'border-success/50 bg-success/15 text-success'} data-sandbox-badge="sandboxed"><ShieldCheck size={size} aria-hidden />{t('Sandboxed')}</span>
    case 'unsandboxed':
      return <span className={base + 'border-warn bg-warn/20 text-warn'} data-sandbox-badge="unsandboxed"><ShieldAlert size={size} aria-hidden />{t('Unsandboxed')}</span>
    case 'windows':
      return <span className={base + 'border-warn bg-warn/20 text-warn'} data-sandbox-badge="windows"><LockOpen size={size} aria-hidden />{t('Not sandboxed (sandbox not available on this system yet)')}</span>
    case 'stopped_sandboxed':
      return <span className={base + 'border-line bg-bg-3 text-text-2'} data-sandbox-badge="stopped_sandboxed"><ShieldCheck size={size} aria-hidden />{t('Stopped (last: Sandboxed)')}</span>
    case 'stopped_unsandboxed':
      return <span className={base + 'border-line bg-bg-3 text-text-2'} data-sandbox-badge="stopped_unsandboxed"><ShieldAlert size={size} aria-hidden />{t('Stopped (last: Unsandboxed)')}</span>
    case 'stopped':
      return <span className={base + 'border-line bg-bg-3 text-text-2'} data-sandbox-badge="stopped">{t('Stopped')}</span>
    default:
      return <span className={base + 'border-line bg-bg-3 text-text-1'} data-sandbox-badge="unknown"><ShieldQuestion size={size} aria-hidden />{t('Mode not confirmed')}</span>
  }
}

/** Shared poll of dock instances for badges outside Agent Dock. */
export function useDockInstances(intervalMs = 5000): DockInstance[] {
  const [list, setList] = useState<DockInstance[]>([])
  const chatOnly = useStore((st) => st.chatAccess.chatOnly)
  useEffect(() => {
    let alive = true
    const load = () => {
      const req = chatOnly ? fetchDockBadges() : fetchDockStatus()
      req.then((s) => { if (alive) setList(s.instances ?? []) }).catch(() => { if (alive) setList([]) })
    }
    load()
    const id = window.setInterval(load, intervalMs)
    return () => { alive = false; window.clearInterval(id) }
  }, [intervalMs, chatOnly])
  return list
}

/** Finds the dock instance for a chat agent by id or display name. */
export function matchDockInstance(list: DockInstance[], agentId: string | undefined, name: string | undefined): DockInstance | undefined {
  if (!agentId && !name) return undefined
  const n = (name ?? '').trim().toLowerCase()
  return list.find((i) => i.instance_id === agentId)
    ?? list.find((i) => n !== '' && i.display_name.trim().toLowerCase() === n)
    ?? list.find((i) => n !== '' && i.adapter_type === n)
}

/** Badge for a chat agent / approval, shown only when the agent is a docked instance. */
export function AgentSandboxBadge({ agentId, name, small }: { agentId?: string; name?: string; small?: boolean }) {
  const list = useDockInstances()
  const inst = matchDockInstance(list, agentId, name)
  if (!inst) return null
  return <SandboxBadge inst={inst} small={small} />
}

export function isUnsandboxedRunning(inst: DockInstance): boolean {
  return inst.state === 'running' && (inst.verified_mode === 'unsandboxed' || inst.verified_mode === 'not_sandboxed_platform' || !inst.verified_mode || inst.verified_mode === 'unknown')
}
