import { api } from './api'

/**
 * Setup Wizard Final Benchmarking Step client for /api/node/v1/bench/wizard/*.
 * Matches backend/cmd/skein-node/wizardbench.go.
 */

export type WizardBenchStatusKind =
  | 'not_started'
  | 'running'
  | 'completed'
  | 'skipped'
  | 'no_models'
  | 'slot_busy'
  | 'error'

export interface WizardHardwareSummary {
  os_class: string
  arch: string
  cpu_cores: number
  ram_gb: number
  gpu_class: string
  gpu_count: number
  vram_gb: number
  hardware_tier: string
}

export interface WizardDiscoveredModel {
  model_id: string
  endpoint?: string
  source: string
  ready: boolean
}

export interface WizardModelResult {
  model_id: string
  endpoint?: string
  prompts_run: number
  passed: number
  pass_rate: number
  avg_latency_ms: number
  status: string
  message?: string
}

export interface WizardRecommendation {
  id: string
  title: string
  model_class: string
  tuning_note: string
  hardware_tier: string
  source: 'community_verified' | 'community_unverified' | 'tier_baseline' | string
  proven_locally: boolean
}

export interface WizardBenchState {
  status: WizardBenchStatusKind
  completed_at?: string
  skipped_at?: string
  last_run_at?: string
  last_error?: string
  models_tested: WizardModelResult[]
}

export interface WizardBenchStatusResponse {
  framing: string
  wizard: WizardBenchState
  hardware: WizardHardwareSummary
  discovered_models: WizardDiscoveredModel[]
  recommendations: WizardRecommendation[]
  community_share_opt_in: boolean
  run_in_progress: boolean
  privacy_guarantee: string
}

export interface WizardBenchRunRequest {
  models?: WizardDiscoveredModel[]
  max_prompts?: number
  max_tokens_per_reply?: number
  community_share_opt_in?: boolean
  override?: boolean
}

export function fetchWizardBenchStatus(): Promise<WizardBenchStatusResponse> {
  return api.get<WizardBenchStatusResponse>('/node/v1/bench/wizard/status')
}

export function runWizardBenchmark(req: WizardBenchRunRequest = {}): Promise<WizardBenchStatusResponse> {
  return api.post<WizardBenchStatusResponse>('/node/v1/bench/wizard/run', req)
}

export function skipWizardBenchmark(): Promise<WizardBenchStatusResponse> {
  return api.post<WizardBenchStatusResponse>('/node/v1/bench/wizard/skip', {})
}

export function completeWizardBenchmark(): Promise<WizardBenchStatusResponse> {
  return api.post<WizardBenchStatusResponse>('/node/v1/bench/wizard/complete', {})
}
