import { api } from './api'

/**
 * Team Board & Fair Team Benchmark API client.
 * Matches backend/cmd/skein-node/boardwire.go, internal/node/swarmboard,
 * and backend/cmd/skein-node/honestywire.go (/v1/bench/honesty/team).
 */

export type BoardMode = 'evidence_only' | 'structured'
export type SessionStatus = 'pending_approval' | 'active' | 'completed' | 'stopped' | 'cancelled'
export type MemberRole = 'coordinator' | 'worker' | 'verifier'
export type PostKind = 'plan' | 'evidence' | 'challenge' | 'revision' | 'verification'
export type CheckStatus = 'verified' | 'independent_check' | 'not_checked' | 'failed'

export interface EvidenceArtifact {
  kind: string
  summary: string
  ref?: string
  passed?: boolean
}

export interface BoardPost {
  seq: number
  author_id: string
  author_role: MemberRole
  kind: PostKind
  claim: string
  method?: string
  check_status: CheckStatus
  cited_error?: string
  artifact?: EvidenceArtifact
  mentions?: string[]
  tokens_used: number
  created_at: string
}

export interface MemberState {
  agent_id: string
  role: MemberRole
  brief: string
  model?: string
  last_cursor: number
  tokens_used: number
  pending_mentions: number
  last_post_seq: number
  last_active_at: string
  idle_seconds: number
  stalled: boolean
  zero_token_idle: boolean
}

export interface VerifierSignOff {
  signed_off: boolean
  verifier_id?: string
  approved: boolean
  summary?: string
  artifact?: EvidenceArtifact
  signed_at?: string
}

export interface BoardSession {
  id: string
  goal: string
  mode: BoardMode
  status: SessionStatus
  created_at: string
  approved_at?: string
  closed_at?: string
  stop_reason?: string
  token_budget: number
  tokens_used: number
  round_budget: number
  rounds_used: number
  idle_timeout_sec: number
  members: MemberState[]
  posts: BoardPost[]
  sign_off: VerifierSignOff
  rules_source: string
  rules_hash: string
}

export interface TeamRulesConfig {
  version: string
  default_mode: BoardMode
  require_early_plan: boolean
  require_independent_check: boolean
  require_error_to_revise: boolean
  reject_bandwagon_votes: boolean
  require_verifier_gate: boolean
  sections: {
    plan_first: string
    evidence_only: string
    anti_sycophancy: string
    verification: string
    stop_rules: string
  }
}

export interface BoardsListResponse {
  sessions: BoardSession[]
  rules: TeamRulesConfig
  rules_hash: string
  proposed_defaults: {
    mode: BoardMode
    token_budget: number
    round_budget: number
    idle_timeout_sec: number
    require_verifier: boolean
    label: string
  }
}

export interface PlanBoardRequest {
  goal: string
  mode?: BoardMode
  token_budget?: number
  round_budget?: number
  idle_timeout_sec?: number
}

export interface IssuedAgentToken {
  session_id: string
  agent_id: string
  role: MemberRole
  scopes: string[]
  token: string
}

export interface TeamBenchArm {
  label: string
  agents: number
  score: number
  total_tokens: number
  latency_ms?: number
  tasks?: number
}

export type FairTeamVerdict =
  | 'team_justified'
  | 'single_model_preferred'
  | 'inconclusive'
  | 'unfair_budget_comparison'

export interface FairTeamBenchmarkReport {
  run_id: string
  evaluated_at: string
  suite: string
  model: string
  board_mode: string
  team: TeamBenchArm
  single_matched_budget: TeamBenchArm
  independent_parallel: TeamBenchArm
  blind_board_control: TeamBenchArm
  budget_matched: boolean
  budget_ratio_single_to_team: number
  team_vs_single_delta: number
  team_vs_independent_delta: number
  board_reading_gain: number
  team_score_per_1k_tokens: number
  single_score_per_1k_tokens: number
  token_efficiency_ratio: number
  verdict: FairTeamVerdict
  summary: string
  reasons: string[]
}

export interface FairTeamBenchmarkStatus {
  reports: FairTeamBenchmarkReport[]
  latest: FairTeamBenchmarkReport | null
  arms: string[]
}

export const fetchTeamBoards = () => api.get<BoardsListResponse>('/node/v1/swarm/boards')

export const createTeamBoardPlan = (req: PlanBoardRequest) =>
  api.post<{ session: BoardSession }>('/node/v1/swarm/boards/plan', req)

export const approveTeamBoard = (sessionId: string) =>
  api.post<{ session: BoardSession; agent_tokens: IssuedAgentToken[] }>(`/node/v1/swarm/boards/${sessionId}/approve`, {})

export const cancelTeamBoard = (sessionId: string, reason?: string) =>
  api.post<{ session: BoardSession }>(`/node/v1/swarm/boards/${sessionId}/cancel`, { reason: reason ?? '' })

export const signOffTeamBoard = (
  sessionId: string,
  req: { verifier_id: string; approved: boolean; summary: string; artifact?: EvidenceArtifact },
) => api.post<{ session: BoardSession }>(`/node/v1/swarm/boards/${sessionId}/signoff`, req)

export const completeTeamBoard = (sessionId: string) =>
  api.post<{ session: BoardSession }>(`/node/v1/swarm/boards/${sessionId}/complete`, {})

export const fetchFairTeamBenchmarks = () => api.get<FairTeamBenchmarkStatus>('/node/v1/bench/honesty/team')
