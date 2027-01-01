import { api } from './api'

/**
 * Benchmark Lab client for /api/node/v1/bench/{policy,lab/history,honesty/*,reminder}.
 * Matches backend/cmd/skein-node/benchlab.go, honestywire.go and benchreminder.go.
 */

export type BenchCadence = 'manual' | 'idle' | 'daily' | 'weekly'

export type BenchLabSuite =
  | 'speed'
  | 'coding'
  | 'honesty_quick'
  | 'honesty_full'
  | 'fair_team'
  | 'track_standardized'
  | 'track_realworld'

export const BENCH_LAB_SUITES: Array<{ id: BenchLabSuite; label: string; hint: string }> = [
  { id: 'speed', label: 'Speed / throughput', hint: 'Built-in suite run; records tokens per second.' },
  { id: 'coding', label: 'Coding / accuracy', hint: 'Built-in suite run; records correctness.' },
  { id: 'honesty_quick', label: 'Honesty Battery v2 (Quick)', hint: 'Short honesty battery.' },
  { id: 'honesty_full', label: 'Honesty Battery v2 (Full)', hint: 'Full honesty battery.' },
  { id: 'fair_team', label: 'Fair Team Benchmark', hint: 'Scored from recorded 4-arm results on the Team Board.' },
  { id: 'track_standardized', label: 'Track 2: Standardized Suite', hint: 'Versioned, community-comparable suite.' },
  { id: 'track_realworld', label: 'Track 1: Real-World Summary', hint: 'Passive outcomes; shown from history, never blended with Track 2.' },
]

export interface BenchLabAxis {
  axis: string
  balanced_accuracy: number
  floor: number
  passed_floor: boolean
}

export interface BenchLabRuntimeHealth {
  empty_budget_retry_count?: number
  empty_budget_recovered_count?: number
  token_budget_trunc_count?: number
  timeout_count?: number
  warnings?: string[]
}

export interface BenchLabTeamArm {
  score: number
  total_tokens: number
}

export interface BenchLabHistoryEntry {
  id: string
  kind: 'suite' | 'honesty' | 'team' | string
  track: string
  completed_at_ms: number
  model: string
  settings?: string
  quant?: string
  hardware_class?: string
  suite_version?: string
  harness_version?: string
  mode?: string
  role?: string
  status: string
  score?: number
  recommended: boolean
  speed_tok_s?: number
  memory_bytes?: number
  asked?: number
  correct?: number
  trust?: string
  gate_reason?: string
  vetoes_confirmed?: string[]
  vetoes_unreproduced?: string[]
  unattended_disqualified?: boolean
  axes?: BenchLabAxis[]
  runtime_health?: BenchLabRuntimeHealth
  categories?: string[]
  team_verdict?: string
  team?: BenchLabTeamArm
  single_matched_budget?: BenchLabTeamArm
}

export interface BenchLabHistoryResponse {
  count: number
  entries: BenchLabHistoryEntry[]
  available_suites: string[]
  cadence_options: string[]
  privacy_notice: string
}

export interface HonestyRunRequest {
  endpoint: string
  model: string
  settings?: string
  quant?: string
  hardware_class?: string
  mode?: 'quick' | 'full'
  role?: 'standard' | 'chat' | 'unattended_coding'
  machine_state?: 'idle' | 'busy'
  override?: boolean
}

export interface HonestyRunResponse {
  report: Record<string, unknown>
  runs_today: number
}

export function fetchBenchLabHistory(): Promise<BenchLabHistoryResponse> {
  return api.get<BenchLabHistoryResponse>('/node/v1/bench/lab/history')
}

export function runHonestyBattery(req: HonestyRunRequest): Promise<HonestyRunResponse> {
  return api.post<HonestyRunResponse>('/node/v1/bench/honesty/run', req)
}
