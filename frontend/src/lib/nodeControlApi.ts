import { api } from './api'

/**
 * Swarm lifecycle/watchdog, local voice, standing grants, app store, and guardrails client
 * for /api/node/v1/swarm/*, /api/node/v1/voice/*, /api/node/v1/tool/standing/*,
 * /api/node/v1/store/*, /api/node/v1/protocols/*, and /api/node/v1/guard/*.
 *
 * Matches backend/cmd/skein-node/swarmwire.go, voicewire.go, standingwire.go, and gate89wire.go.
 */

export interface ModelLaunchProfile {
  worker_id: string
  host_id?: string
  binary_path: string
  base_args?: string[]
  health_url: string
  port?: number
  startup_timeout_sec?: number
  shutdown_grace_sec?: number
  ctx_flag?: string
  parallel_flag?: string
}

export interface RunningModelInfo {
  worker_id: string
  host_id?: string
  pid: number
  state: string
  health_url: string
  port?: number
  started_at: string
  ready_at?: string
  n_ctx?: number
  parallel_slots?: number
  applied_tricks?: string[]
}

export interface SwapAuditEvent {
  timestamp: string
  action: string
  worker_id: string
  host_id?: string
  pid?: number
  duration_ms?: number
  signal?: string
  error?: string
}

export interface SwarmLifecycleStatus {
  profiles: ModelLaunchProfile[]
  running_models: RunningModelInfo[]
  audit_log: SwapAuditEvent[]
}

export interface SwarmLifecycleSwapRequest {
  action: 'start' | 'stop' | 'swap'
  start_worker_id?: string
  stop_worker_ids?: string[]
  settings?: {
    n_ctx?: number
    parallel_slots?: number
    applied_tricks?: string[]
  }
}

export interface SwarmLifecycleSwapResponse {
  action: string
  started?: RunningModelInfo
  stopped?: string[]
  status: SwarmLifecycleStatus
}

export interface WatchdogAlert {
  id?: string
  project_id?: string
  reason?: string
  severity?: string
  message?: string
  [key: string]: unknown
}

export interface WatchdogAlertsResponse {
  active_alerts: WatchdogAlert[]
}

export interface VoiceEntry {
  id: string
  name: string
  engine: string
  language: string
  license: string
  upstream_source: string
  bundled: boolean
  user_fetched: boolean
  byo_compatible: boolean
  description: string
}

export interface VoiceCatalogResponse {
  voices: VoiceEntry[]
  bundled_count: number
  license_note: string
}

export type VoiceListenMode = 'ptt' | 'wake_word' | 'always_on'

export interface VoiceConfig {
  listen_mode: VoiceListenMode | string
  wake_word: string
  muted: boolean
  selected_voice_id: string
  tts_endpoint: string
  stt_endpoint: string
  stt_model?: string
  tts_model?: string
  stt_engine?: 'whisper' | 'tinyasr' | string
  stt_language?: string
  byo_voice_id: string
  byo_headers_redacted: string[]
  allowed_endpoints?: string[]
  updated_at?: string
}

export interface VoiceConfigPatch {
  listen_mode?: VoiceListenMode | string
  wake_word?: string
  muted?: boolean
  selected_voice_id?: string
  tts_endpoint?: string
  stt_endpoint?: string
  stt_model?: string
  tts_model?: string
  stt_engine?: 'whisper' | 'tinyasr' | string
  stt_language?: string
  byo_voice_id?: string
  byo_headers?: Record<string, string>
}

export interface StandingGrantItem {
  id: string
  agent: string
  tool: string
  argv_summary: string[]
  option: string
  calls_left: number
  expires_at_ms: number
  issued_in: string
}

export interface StandingGrantsResponse {
  grants: StandingGrantItem[]
}

export interface StoreListingItem {
  id?: string
  app_id?: string
  name?: string
  version?: string
  summary?: string
  publisher_key_id?: string
  state?: string
  [key: string]: unknown
}

export interface StoreListResponse {
  items: StoreListingItem[]
  installed: Record<string, unknown>
  serial: number
}

export interface StorePrepareRequest {
  kind: 'app.install' | 'app.enable' | 'app.disable' | 'app.remove'
  body: {
    app_id: string
    version?: string
    publisher_key_id?: string
  }
}

export interface StorePrepareResponse {
  entry: Record<string, unknown>
  hash: string
  commit_path: string
}

export interface ProtocolPresetsResponse {
  presets: string[]
}

export interface GuardHaltedResponse {
  run_id: string
  halted: boolean
  incident: Record<string, unknown> | null
}

export interface GuardReleaseRequest {
  incident_id: string
  run_id: string
  action: number
  signer: string
  sig: string
}

export interface GuardReleaseResponse {
  released: boolean
}

export function fetchSwarmLifecycleStatus(): Promise<SwarmLifecycleStatus> {
  return api.get<SwarmLifecycleStatus>('/node/v1/swarm/lifecycle/status')
}

export function registerSwarmProfile(profile: ModelLaunchProfile): Promise<{
  registered: boolean
  profile: ModelLaunchProfile
  status: SwarmLifecycleStatus
}> {
  return api.post('/node/v1/swarm/lifecycle/profiles', { profile })
}

export function swapSwarmModel(req: SwarmLifecycleSwapRequest): Promise<SwarmLifecycleSwapResponse> {
  return api.post<SwarmLifecycleSwapResponse>('/node/v1/swarm/lifecycle/swap', req)
}

export function fetchWatchdogAlerts(): Promise<WatchdogAlertsResponse> {
  return api.post<WatchdogAlertsResponse>('/node/v1/swarm/watchdog/alerts', {})
}

export function fetchVoiceCatalog(): Promise<VoiceCatalogResponse> {
  return api.get<VoiceCatalogResponse>('/node/v1/voice/catalog')
}

export function fetchVoiceConfig(): Promise<VoiceConfig> {
  return api.get<VoiceConfig>('/node/v1/voice/config')
}

export interface TinyASRStatus {
  engine: string
  installed: boolean
  downloading: boolean
  languages: string[]
  model_bytes: number
  download_bytes: number
  license: string
  source: string
  last_error?: string
}

export function fetchTinyASRStatus(): Promise<TinyASRStatus> {
  return api.get<TinyASRStatus>('/node/v1/voice/tinyasr')
}

export function installTinyASR(): Promise<TinyASRStatus> {
  return api.post<TinyASRStatus>('/node/v1/voice/tinyasr/install', {})
}

export function updateVoiceConfig(patch: VoiceConfigPatch): Promise<VoiceConfig> {
  return api.post<VoiceConfig>('/node/v1/voice/config', patch)
}

export function fetchStandingGrants(): Promise<StandingGrantsResponse> {
  return api.post<StandingGrantsResponse>('/node/v1/tool/standing/list', {})
}

export function fetchStoreList(): Promise<StoreListResponse> {
  return api.post<StoreListResponse>('/node/v1/store/list', {})
}

export function prepareStoreEntry(req: StorePrepareRequest): Promise<StorePrepareResponse> {
  return api.post<StorePrepareResponse>('/node/v1/store/prepare', req)
}

export function fetchProtocolPresets(): Promise<ProtocolPresetsResponse> {
  return api.post<ProtocolPresetsResponse>('/node/v1/protocols/presets', {})
}

export function checkGuardHalted(runId: string): Promise<GuardHaltedResponse> {
  return api.post<GuardHaltedResponse>('/node/v1/guard/halted', { run_id: runId })
}

export function releaseGuardHalt(release: GuardReleaseRequest): Promise<GuardReleaseResponse> {
  return api.post<GuardReleaseResponse>('/node/v1/guard/release', { release })
}
