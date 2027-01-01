import { api } from './api'

/**
 * Overview for /api/node/v1/swarm/overview.
 * Matches backend/cmd/skein-node/swarmoverviewwire.go.
 */

export type SwarmConnection = 'online' | 'offline' | 'degraded' | 'unknown' | string
export type SwarmWorkload = 'idle' | 'busy' | 'benchmarking' | 'training' | 'unknown' | string

export interface SwarmOverviewEngine {
  id: string
  name?: string
  endpoint?: string
  selected: boolean
  reachable: boolean
  models: string[]
  latency_ms: number
}

export interface SwarmQueuedItem {
  kind: string
  id?: string
  label: string
}

export interface SwarmOverviewMachine {
  node_id: string
  label: string
  local: boolean
  sources: string[]
  connection: SwarmConnection
  workload: SwarmWorkload
  last_seen_ms: number | null
  last_seen_note?: string
  model: { kind: 'model' | 'benchmark' | 'training' | 'none' | 'unknown' | string; name?: string; models: string[]; engine?: string; source: string }
  activity: string
  queue: { known: boolean; count: number; items: SwarmQueuedItem[]; note?: string }
  engines?: SwarmOverviewEngine[]
  node_status?: string
  registered_peer: boolean
  hardware?: { gpu_class?: string; runtime?: string; vram_bytes?: number; ram_bytes?: number; cpu_cores?: number }
  visual_seed?: string
  telemetry?: { cpu_temp_c?: number; gpu_temp_c?: number; ram_used_pct?: number; vram_used_pct?: number; load_pct?: number; alert?: string; sampled_ms?: number }
  models_visible?: boolean
  accepts_remote_jobs?: boolean
  free_slots?: number
  device_class?: string
}

export interface SwarmOverviewResponse {
  generated_at_ms: number
  summary: { machines: number; online: number; offline?: number; unknown: number; busy: number; benchmarking: number; training: number; idle: number; queued_items: number }
  machines: SwarmOverviewMachine[]
  notes: string[]
}

export function fetchSwarmOverview(): Promise<SwarmOverviewResponse> {
  return api.get<SwarmOverviewResponse>('/node/v1/swarm/overview')
}

/** Human label for a machine's headline status: workload when busy, else connection. */
export function swarmStatusLabel(m: Pick<SwarmOverviewMachine, 'connection' | 'workload'>): string {
  if (m.workload === 'training') return 'Training'
  if (m.workload === 'benchmarking') return 'Benchmarking'
  if (m.workload === 'busy') return 'Busy'
  if (m.connection === 'online') return m.workload === 'idle' ? 'Online · idle' : 'Online'
  if (m.connection === 'offline') return 'Offline'
  if (m.connection === 'degraded') return 'Degraded'
  return 'Unknown'
}

export interface LanDiscoveredPeer {
  node_id: string
  display_name: string
  addr: string
  peer_port: number
  last_seen_ms: number
  dismissed: boolean
  paired: boolean
}

export interface LanPairedPeer {
  node_id: string
  pub_key_hex: string
  display_name: string
  addr: string
  paired_at_ms: number
}

export interface LanDiscoveryResponse {
  local: {
    node_id: string
    display_name: string
    peer_port: number
    lan_addrs: string[]
    pair_code: string
  }
  discovered: LanDiscoveredPeer[]
  paired: LanPairedPeer[]
  /** False when the signed-in person is not an adult owner or administrator, so pairing controls are hidden. */
  can_manage_pairing?: boolean
}

export function fetchLanDiscovery(): Promise<LanDiscoveryResponse> {
  return api.get<LanDiscoveryResponse>('/node/v1/swarm/lan/discovery')
}

export function pairLanComputer(addr: string, pair_code: string): Promise<{ ok: boolean; peer: LanPairedPeer }> {
  return api.post<{ ok: boolean; peer: LanPairedPeer }>('/node/v1/swarm/lan/pair', { addr, pair_code })
}

export function dismissLanComputer(node_id: string): Promise<{ ok: boolean }> {
  return api.post<{ ok: boolean }>('/node/v1/swarm/lan/dismiss', { node_id })
}

export function unpairLanComputer(node_id: string): Promise<{ ok: boolean }> {
  return api.post<{ ok: boolean }>('/node/v1/swarm/lan/unpair', { node_id })
}

export function rotateLanPairCode(): Promise<{ pair_code: string }> {
  return api.post<{ pair_code: string }>('/node/v1/swarm/lan/rotate-code', {})
}

export interface RemoteJobPeerPermission {
  send_jobs: boolean
  see_models: boolean
  control_models: boolean
}

export interface RemoteJobPeerRow {
  node_id: string
  display_name: string
  addr: string
  permissions: RemoteJobPeerPermission
}

export interface RemoteJobPolicyResponse {
  policy: {
    peers: Record<string, RemoteJobPeerPermission>
    allowed_models?: string[]
    max_concurrent?: number
    max_wall_seconds?: number
  }
  paired_peers: RemoteJobPeerRow[]
  can_manage: boolean
}

export function fetchRemoteJobPolicy(): Promise<RemoteJobPolicyResponse> {
  return api.get<RemoteJobPolicyResponse>('/node/v1/swarm/remote-jobs/policy')
}

export function updateRemoteJobPolicy(body: {
  peer_node_id?: string
  send_jobs?: boolean
  see_models?: boolean
  control_models?: boolean
  allowed_models?: string[]
  set_allowed_models?: boolean
  max_concurrent?: number
}): Promise<{ ok: boolean }> {
  return api.post<{ ok: boolean }>('/node/v1/swarm/remote-jobs/policy', body)
}


export interface RemoteModelProfile {
  worker_id: string
  model_id?: string
  model_family?: string
  estimated_vram_bytes?: number
  estimated_ram_bytes?: number
  estimated_load_sec?: number
  running: boolean
  state: string
  externally_started?: boolean
  handed_over?: boolean
}

export interface RemoteExternalModel {
  model_id: string
  engine_id?: string
  state: string
  handed_over: boolean
}

export interface RemoteModelInventory {
  machine_id: string
  machine_label: string
  online: boolean
  total_vram_bytes?: number
  available_vram_bytes?: number
  total_ram_bytes?: number
  available_ram_bytes?: number
  busy_jobs: number
  queued_jobs: number
  profiles: RemoteModelProfile[]
  external_models?: RemoteExternalModel[]
  updated_at?: string
}

export interface RemoteModelMachineRow {
  machine_id: string
  label: string
  is_local: boolean
  online: boolean
  addr?: string
  permissions?: RemoteJobPeerPermission
  inventory: RemoteModelInventory
  fetch_error?: string
}

export interface RemoteModelsStatusResponse {
  machines: RemoteModelMachineRow[]
  can_manage: boolean
}

export interface RemoteModelActionResult {
  request_id?: string
  action?: string
  status: string
  machine_id?: string
  machine_label?: string
  started_profile?: string
  stopped_profiles?: string[]
  rolled_back_profiles?: string[]
  reason?: string
  error?: string
  duration_ms?: number
}

export function fetchRemoteModelsStatus(): Promise<RemoteModelsStatusResponse> {
  return api.get<RemoteModelsStatusResponse>('/node/v1/swarm/remote-models/status')
}

export function runRemoteModelAction(body: {
  machine_id: string
  action: 'start' | 'stop' | 'swap'
  profile_id?: string
  stop_profile_ids?: string[]
  reason?: string
}): Promise<RemoteModelActionResult> {
  return api.post<RemoteModelActionResult>('/node/v1/swarm/remote-models/action', body)
}

export function setExternalModelHandover(model_id: string, handed_over: boolean): Promise<{ ok: boolean }> {
  return api.post<{ ok: boolean }>('/node/v1/swarm/remote-models/handover', { model_id, handed_over })
}
