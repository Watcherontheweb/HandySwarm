import { useSyncExternalStore } from 'react'
import { fetchSwarmOverview, type SwarmOverviewMachine } from './nodeSwarmOverviewApi'
import type { AgentInfo, User } from './types'

export type BotMachines = SwarmOverviewMachine[] | null
let machines: BotMachines = null
let inflight: Promise<void> | null = null
let lastFetch = 0
let timer: number | undefined
const listeners = new Set<() => void>()

function refresh(): void {
  if (inflight) return
  inflight = fetchSwarmOverview()
    .then((ov) => { machines = ov.machines ?? [] })
    .catch(() => { machines = [] })
    .finally(() => {
      lastFetch = Date.now()
      inflight = null
      for (const l of listeners) l()
    })
}

function subscribe(l: () => void): () => void {
  listeners.add(l)
  if (listeners.size === 1) {
    if (Date.now() - lastFetch > 1000 || machines === null) refresh()
    timer = window.setInterval(refresh, 10000)
  }
  return () => {
    listeners.delete(l)
    if (listeners.size === 0 && timer !== undefined) {
      window.clearInterval(timer)
      timer = undefined
    }
  }
}

const snapshot = () => machines
const serverSnapshot = () => null

export function useBotMachines(enabled = true): BotMachines {
  return useSyncExternalStore(enabled ? subscribe : noopSubscribe, snapshot, serverSnapshot)
}
function noopSubscribe(): () => void { return () => undefined }

export interface AgentRuntimeState {
  hasRunningModel: boolean
  badgeKey: 'online' | 'idle' | 'offline' | 'no_model' | 'unknown'
}

export function resolveAgentRuntimeState(
  userStatus: User['status'],
  list: BotMachines,
  agentHost?: string,
): AgentRuntimeState {
  if (!list) return { hasRunningModel: false, badgeKey: 'unknown' }
  const host = (agentHost ?? '').trim().toLowerCase()
  const matched = host && host !== 'auto' && host !== 'local' && host !== 'swarm'
    ? list.filter((m) => m.node_id.toLowerCase() === host || m.label.toLowerCase() === host)
    : []
  const pool = matched.length > 0 ? matched : list
  const hasRunningModel = pool.some(
    (m) => m.connection === 'online' && (m.model.kind === 'model' || m.model.kind === 'training' || m.model.kind === 'benchmark'),
  )
  if (!hasRunningModel) return { hasRunningModel: false, badgeKey: 'no_model' }
  return {
    hasRunningModel: true,
    badgeKey: userStatus === 'online' ? 'online' : userStatus === 'idle' ? 'idle' : 'offline',
  }
}

export function useBotRuntime(user: { account_type: string; status?: User['status']; agent?: Pick<AgentInfo, 'host'> }, enabled = true): AgentRuntimeState | null {
  const active = enabled && user.account_type === 'agent'
  const list = useBotMachines(active)
  if (!active) return null
  return resolveAgentRuntimeState(user.status ?? 'offline', list, user.agent?.host)
}
