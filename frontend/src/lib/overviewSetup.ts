import type { SwarmOverviewMachine } from './nodeSwarmOverviewApi'
import type { EnginesResponse } from './nodeEnginesApi'
import type { LocalModelServers } from './modelServersApi'

/** Default catalogue entries are not configured servers until a model or server is connected. */
export function overviewNeedsModel(local: SwarmOverviewMachine, engines: EnginesResponse | null, servers: LocalModelServers | null, downloaded = false): boolean {
  if (local.model && (local.model.kind !== 'none' || local.model.name || (local.model.models ?? []).length > 0)) return false
  if ((local.engines ?? []).some((e) => e.reachable || (e.models ?? []).length > 0)) return false
  if (downloaded || (servers?.profiles ?? []).length > 0) return false
  if (!engines) return false // Unknown configuration: keep the normal Overview.
  if ((engines.engines ?? []).some((e) =>
    !!e.override || !!e.api_key_set || !!((e.custom || e.source) && e.endpoint))) return false
  return true
}
