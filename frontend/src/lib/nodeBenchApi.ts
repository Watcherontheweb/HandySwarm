import { api } from './api'

/**
 * Local benchmarker client for /api/node/v1/bench/*.
 * Matches backend/cmd/skein-node/benchwire.go.
 */

export type BenchMode = 'manual_only' | 'idle_only' | 'window'

export interface BenchPolicy {
  mode: BenchMode
  window_start_hour: number
  window_end_hour: number
  enabled: boolean
  max_runs_per_day: number
  max_duration_sec_per_run: number
  max_prompts_per_run: number
  max_tokens_per_run: number
  community_share_opt_in: boolean
  community_share_level: number
  /** Benchmark Lab: manual | idle | daily | weekly (backend fills defaults for older policies). */
  cadence?: 'manual' | 'idle' | 'daily' | 'weekly'
  /** Benchmark Lab: suites selected to run. */
  selected_suites?: string[]
  auto_run_on_new_model?: boolean
}

export type BenchPolicyPatch = Partial<BenchPolicy>

export interface BenchStatus {
  suites: string[]
  builtin_suite_version: string
  builtin_items: number
  private_slice_items: number
  stored_results: number
  realworld_keys: number
  stylefit_keys: number
  audits: number
  active_cheat_flags: number
  runs_today: number
  run_in_progress: boolean
  policy: BenchPolicy
  community_share_opt_in: boolean
  community_auto_send: boolean
  community_transport?: string
  max_opt_active?: boolean
}

export interface BenchScoreWire {
  value: string
  samples: number
}

export interface BenchResultKey {
  model: string
  settings: string
  category: string
  subtype: string
  suite_version: string
  category_list_version: string
}

export interface BenchResultRow {
  key: BenchResultKey
  suite_correctness: BenchScoreWire
  real_world_outcome: BenchScoreWire
  style_fit_suite: BenchScoreWire
  style_fit_real_world: BenchScoreWire
  speed: BenchScoreWire
  memory: BenchScoreWire
}

export interface BenchResultsResponse {
  count: number
  rows: BenchResultRow[]
}

export interface BenchRouteScore {
  model: string
  settings?: string
  category: string
  suite_version: string
  suite_score: number
  cheat_status: string
  cheat_penalty: number
  style_fit: number
  style_fit_samples: number
  routing_score: number
}

export interface BenchRoutingResponse {
  catalog: Record<string, unknown>
  scores: BenchRouteScore[]
  note: string
}

export interface BenchPolicyResponse {
  policy: BenchPolicy
  runs_today: number
}

export interface BenchRunRequest {
  endpoint: string
  model: string
  settings?: string
  source?: 'suite' | 'private'
  machine_state?: 'idle' | 'busy'
  live_job_running?: boolean
  override?: boolean
  max_prompts?: number
  max_tokens_per_reply?: number
}

export interface BenchRunResponse {
  model: string
  suite_version: string
  asked: number
  correct: number
  errors: number
  tokens_used: number
  elapsed_ms: number
  stopped_reason: string
  runs_today: number
  rows: BenchResultRow[]
}

export function fetchBenchStatus(): Promise<BenchStatus> {
  return api.get<BenchStatus>('/node/v1/bench/status')
}

export function fetchBenchResults(): Promise<BenchResultsResponse> {
  return api.get<BenchResultsResponse>('/node/v1/bench/results')
}

export function fetchBenchRouting(): Promise<BenchRoutingResponse> {
  return api.get<BenchRoutingResponse>('/node/v1/bench/routing')
}

export function fetchBenchPolicy(): Promise<BenchPolicyResponse> {
  return api.get<BenchPolicyResponse>('/node/v1/bench/policy')
}

export function updateBenchPolicy(patch: BenchPolicyPatch): Promise<BenchPolicyResponse> {
  return api.post<BenchPolicyResponse>('/node/v1/bench/policy', patch)
}

export function triggerBenchRun(req: BenchRunRequest): Promise<BenchRunResponse> {
  return api.post<BenchRunResponse>('/node/v1/bench/run', req)
}

export interface CommunityScoutTip {
  id: string
  text: string
  status: 'unproven' | 'offer'
  last_idle_ms?: number
  tested_at_ms?: number
}

export interface CommunityScoutResponse {
  tips: CommunityScoutTip[]
  offers: Array<{ ID: string; Text: string }>
}

export interface CommunityOptOption {
  ID: string
  Kind: string
  Label: string
}

export interface CommunityOptDrop {
  ID: string
  Reason: string
}

export interface CommunityOptPick {
  option_id: string
  kind: string
  label: string
  picked_by: string
  at_ms: number
}

export interface CommunityOptimizeResponse {
  options: CommunityOptOption[]
  drops: CommunityOptDrop[]
  picked: CommunityOptPick[]
}

export interface CommunityOptPickResponse {
  applied: boolean
  needs_passkey_approval: boolean
  approval_request?: { OptionID: string; Label: string }
  pick?: CommunityOptPick
}

export interface CommunityMaxOptRecord {
  ID: string
  Key: string
  Previous: string
  HadPrevious: boolean
  Value: string
}

export interface CommunityMaxOptResponse {
  allowlist_version: string
  allowlist: string[]
  allowed_keys: string[]
  enabled: boolean
  level: number
  active: boolean
  admin: string
  values: Record<string, string>
  applied: CommunityMaxOptRecord[]
  pending_model_approvals: Array<{ Key: string; Value: string; Reason: string }>
}

export interface CommunityExportResponse {
  wire_rows: number
  share_level: number
  rows_considered: number
  min_batch: number
  sent: boolean
  note: string
}

export interface CommunitySendResponse {
  sent: boolean
  transport: string
  headers_stripped: boolean
  no_ip_logging_policy: boolean
  share_level: number
  wire_rows: number
  rows_considered: number
}

export function fetchCommunityScout(): Promise<CommunityScoutResponse> {
  return api.get<CommunityScoutResponse>('/node/v1/bench/community/scout')
}

export function intakeScoutTip(id: string, text: string): Promise<{ tip: CommunityScoutTip }> {
  return api.post<{ tip: CommunityScoutTip }>('/node/v1/bench/community/scout/intake', { id, text })
}

export function testScoutTip(tipId: string, idleMs: number, passed: boolean): Promise<{ tip: CommunityScoutTip; promoted: boolean }> {
  return api.post<{ tip: CommunityScoutTip; promoted: boolean }>('/node/v1/bench/community/scout/test', {
    tip_id: tipId,
    idle_ms: idleMs,
    passed,
  })
}

export function fetchCommunityOptimize(): Promise<CommunityOptimizeResponse> {
  return api.get<CommunityOptimizeResponse>('/node/v1/bench/community/optimize')
}

export function pickCommunityOption(optionId: string): Promise<CommunityOptPickResponse> {
  return api.post<CommunityOptPickResponse>('/node/v1/bench/community/optimize/pick', {
    option_id: optionId,
    user_picked: true,
  })
}

export function fetchCommunityMaxOpt(): Promise<CommunityMaxOptResponse> {
  return api.get<CommunityMaxOptResponse>('/node/v1/bench/community/maxopt')
}

export function enableCommunityMaxOpt(enabled: boolean, signedAdmin: boolean): Promise<{ enabled: boolean; active: boolean; admin: string }> {
  return api.post<{ enabled: boolean; active: boolean; admin: string }>('/node/v1/bench/community/maxopt/enable', {
    enabled,
    signed_admin: signedAdmin,
  })
}

export function applyCommunityMaxOpt(key: string, value: string): Promise<{ applied: boolean; record: CommunityMaxOptRecord }> {
  return api.post<{ applied: boolean; record: CommunityMaxOptRecord }>('/node/v1/bench/community/maxopt/apply', {
    tweak: { key, value, verified: false, model: false },
  })
}

export function revertCommunityMaxOpt(id = ''): Promise<{ reverted: boolean; id: string }> {
  return api.post<{ reverted: boolean; id: string }>('/node/v1/bench/community/maxopt/revert', { id })
}

export function exportCommunityBatch(): Promise<CommunityExportResponse> {
  return api.post<CommunityExportResponse>('/node/v1/bench/community/export', {})
}

export function sendCommunityBatch(endpoint: string, useTor = false): Promise<CommunitySendResponse> {
  return api.post<CommunitySendResponse>('/node/v1/bench/community/send', { endpoint, use_tor: useTor })
}
