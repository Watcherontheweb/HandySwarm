import { api } from './api'

/**
 * Agent Dock multi-agent concurrency & model-pinning client for /api/node/v1/dock/*.
 * Matches backend/cmd/skein-node/dockwire.go and backend/internal/node/dock/instances.go.
 */

export type DockRoutingMode = 'single_dynamic' | 'multi_pinned'

export interface DockAdapterInfo {
  adapter_type: string
  label: string
  description: string
}

export interface DockModelSlot {
  model_id: string
  max_concurrent: number
  in_use: number
  available: boolean
}

export interface DockInstance {
  instance_id: string
  adapter_type: string
  display_name: string
  state: 'running' | 'stopped'
  pinned_model?: string
  effective_routing: 'dynamic_pool' | 'pinned' | string
  profile_dir?: string
  sandbox_dir?: string
  listen?: string
  metadata?: Record<string, string>
  policy_enforced: boolean
  created_at: string
  started_at?: string
  stopped_at?: string
  requested_mode?: DockSandboxMode
  verified_mode?: DockVerifiedMode | ''
  last_mode?: string
  sandbox_backend?: string
  sandbox_blockers?: string[]
  limits?: string
  process_started?: boolean
  mode_changed_by?: string
  mode_changed_at?: string
}

export type DockSandboxMode = 'sandboxed' | 'unsandboxed'
export type DockVerifiedMode = 'sandboxed' | 'unsandboxed' | 'not_sandboxed_platform' | 'unknown'

export interface DockSandboxCapability {
  platform: string
  sandbox_available: boolean
  backend: string
  reason?: string
  blockers?: string[]
  limits?: string
}

export interface DockSandboxStatus {
  capability: DockSandboxCapability
  can_launch_unsandboxed: boolean
  default_mode: DockSandboxMode
}

export type DockInstallState =
  | 'available'
  | 'downloading'
  | 'integrating'
  | 'pending_approval'
  | 'ready'
  | 'failed'

export interface DockAdapterInstallRecord {
  adapter_type: string
  label: string
  description: string
  kind: 'reference' | 'custom' | string
  state: DockInstallState
  stage_message?: string
  entrypoint?: string
  install_dir?: string
  expected_sha256?: string
  verified_sha256?: string
  requested_capabilities?: string[]
  approved_capabilities?: string[]
  approval_signer?: string
  native_ui_enabled: boolean
  policy_enforced: boolean
  last_error?: string
  updated_at?: string
}

export interface DockCustomAgentRequest {
  adapter_type: string
  label: string
  description?: string
  entrypoint: string
  expected_sha256: string
  requested_capabilities?: string[]
}

export interface DockCustomAgentApprovalRequest {
  signer: string
  signature: string
  granted_capabilities?: string[]
}

export interface DockInstallMutationResponse {
  adapter: DockAdapterInstallRecord
  catalog: DockAdapterInstallRecord[]
  status: DockStatusResponse
}

export type DockCustomAgentMode = 'http' | 'cli'

export interface DockEnforcedHookSpec {
  id: string
  description: string
}

export interface DockByoaConfig {
  id?: string
  name: string
  mode: DockCustomAgentMode
  endpoint?: string
  health_path?: string
  api_path_prefix?: string
  command?: string
  args?: string[]
  work_dir?: string
  notes?: string
  instructions?: string
}

export interface DockByoaAgent {
  id: string
  name: string
  mode: DockCustomAgentMode
  endpoint?: string
  health_path?: string
  api_path_prefix?: string
  command?: string
  args?: string[]
  work_dir?: string
  notes?: string
  instructions?: string
  policy_enforced: boolean
  enforced_hooks: DockEnforcedHookSpec[]
  harness_profile_label: string
  harness_profile_hash: string
  model_endpoint_url?: string
  mcp_gateway_url?: string
  created_at: string
  updated_at: string
}

export interface DockByoaHealth {
  id: string
  mode: DockCustomAgentMode
  healthy: boolean
  status: string
  detail: string
  checked_url?: string
  resolved_binary?: string
  status_code?: number
  latency_ms: number
  model_endpoint_url?: string
  policy_enforced: boolean
  checked_at: string
}

export interface DockByoaMutationResponse {
  agent?: DockByoaAgent
  custom_agents: DockByoaAgent[]
  status: DockStatusResponse
}

export interface DockStatusResponse {
  mode: DockRoutingMode
  adapters: DockAdapterInfo[]
  catalog?: DockAdapterInstallRecord[]
  custom_agents?: DockByoaAgent[]
  instances: DockInstance[]
  available_models: string[]
  model_slots?: DockModelSlot[]
  policy_enforced: boolean
  model_endpoint_addr?: string
  mcp_gateway_addr?: string
  sandbox?: DockSandboxCapability
}

export interface DockSpawnRequest {
  adapter_type: string
  instance_id?: string
  display_name?: string
  pinned_model?: string
  auto_start?: boolean
  mode?: DockSandboxMode
  confirm?: string
}

export interface DockInstanceMutationResponse {
  instance: DockInstance
  status: DockStatusResponse
}

export function fetchDockStatus(): Promise<DockStatusResponse> {
  return api.get<DockStatusResponse>('/node/v1/dock/status')
}

/** Minimal dock view for chat sandbox badges, readable by chat-only accounts. */
export function fetchDockBadges(): Promise<{ instances: DockInstance[] }> {
  return api.get<{ instances: DockInstance[] }>('/node/v1/dock/badges')
}

export function setDockMode(mode: DockRoutingMode): Promise<DockStatusResponse> {
  return api.put<DockStatusResponse>('/node/v1/dock/mode', { mode })
}

export function spawnDockInstance(req: DockSpawnRequest): Promise<DockInstanceMutationResponse> {
  return api.post<DockInstanceMutationResponse>('/node/v1/dock/instances', req)
}

export function startDockInstance(instanceId: string, mode: DockSandboxMode = 'sandboxed', confirm?: string): Promise<DockInstanceMutationResponse> {
  return api.post<DockInstanceMutationResponse>('/node/v1/dock/instances/' + encodeURIComponent(instanceId) + '/start', { mode, confirm })
}

export function restartDockInstance(instanceId: string, mode: DockSandboxMode, confirm?: string): Promise<DockInstanceMutationResponse> {
  return api.post<DockInstanceMutationResponse>('/node/v1/dock/instances/' + encodeURIComponent(instanceId) + '/restart', { mode, confirm })
}

export function fetchDockSandbox(): Promise<DockSandboxStatus> {
  return api.get<DockSandboxStatus>('/node/v1/dock/sandbox')
}

export function stopDockInstance(instanceId: string): Promise<DockInstanceMutationResponse> {
  return api.post<DockInstanceMutationResponse>('/node/v1/dock/instances/' + encodeURIComponent(instanceId) + '/stop', {})
}

export function pinDockInstanceModel(instanceId: string, pinnedModel: string): Promise<DockInstanceMutationResponse> {
  return api.put<DockInstanceMutationResponse>('/node/v1/dock/instances/' + encodeURIComponent(instanceId) + '/pin', { pinned_model: pinnedModel })
}

export function removeDockInstance(instanceId: string): Promise<DockStatusResponse> {
  return api.delete<DockStatusResponse>('/node/v1/dock/instances/' + encodeURIComponent(instanceId))
}

export function fetchDockCatalog(): Promise<{ adapters: DockAdapterInstallRecord[]; policy_enforced: boolean }> {
  return api.get<{ adapters: DockAdapterInstallRecord[]; policy_enforced: boolean }>('/node/v1/dock/catalog')
}

export function installReferenceAdapter(adapterType: 'hermes' | 'openclaw' | string): Promise<DockInstallMutationResponse> {
  return api.post<DockInstallMutationResponse>('/node/v1/dock/install', { adapter_type: adapterType })
}

export function submitCustomAgent(req: DockCustomAgentRequest): Promise<DockInstallMutationResponse> {
  return api.post<DockInstallMutationResponse>('/node/v1/dock/custom', req)
}

export function approveCustomAgent(adapterType: string, req: DockCustomAgentApprovalRequest): Promise<DockInstallMutationResponse> {
  return api.post<DockInstallMutationResponse>('/node/v1/dock/custom/' + encodeURIComponent(adapterType) + '/approve', req)
}

export function denyCustomAgent(adapterType: string, reason?: string): Promise<DockInstallMutationResponse> {
  return api.post<DockInstallMutationResponse>('/node/v1/dock/custom/' + encodeURIComponent(adapterType) + '/deny', { reason: reason ?? '' })
}

export function fetchByoaAgents(): Promise<{ custom_agents: DockByoaAgent[]; model_endpoint_url?: string; policy_enforced: boolean }> {
  return api.get<{ custom_agents: DockByoaAgent[]; model_endpoint_url?: string; policy_enforced: boolean }>('/node/v1/dock/custom-agents')
}

export function registerByoaAgent(req: DockByoaConfig): Promise<DockByoaMutationResponse> {
  return api.post<DockByoaMutationResponse>('/node/v1/dock/custom-agents', req)
}

export function updateByoaAgent(id: string, req: DockByoaConfig): Promise<DockByoaMutationResponse> {
  return api.put<DockByoaMutationResponse>('/node/v1/dock/custom-agents/' + encodeURIComponent(id), req)
}

export function removeByoaAgent(id: string): Promise<DockByoaMutationResponse> {
  return api.delete<DockByoaMutationResponse>('/node/v1/dock/custom-agents/' + encodeURIComponent(id))
}

export function checkByoaAgentHealth(id: string): Promise<{ health: DockByoaHealth }> {
  return api.post<{ health: DockByoaHealth }>('/node/v1/dock/custom-agents/' + encodeURIComponent(id) + '/health', {})
}

export interface DockLookupStatus {
  instance_id: string
  granted: boolean
  domains: string[]
  socket_bound: boolean
  proxy_available: boolean
  restart_needed?: boolean
  recent_lookups?: Array<{ seq: number; domain: string; method: string; decision: string; reason?: string }>
}

export function fetchDockLookups(instanceId: string): Promise<DockLookupStatus> {
  return api.get<DockLookupStatus>('/node/v1/dock/instances/' + encodeURIComponent(instanceId) + '/lookups')
}

export function grantDockLookups(instanceId: string, domains: string[]): Promise<DockLookupStatus> {
  return api.post<DockLookupStatus>('/node/v1/dock/instances/' + encodeURIComponent(instanceId) + '/lookups', { domains })
}

export function revokeDockLookups(instanceId: string): Promise<DockLookupStatus> {
  return api.delete<DockLookupStatus>('/node/v1/dock/instances/' + encodeURIComponent(instanceId) + '/lookups')
}
