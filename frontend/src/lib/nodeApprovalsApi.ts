import { api } from './api'

/** Gate 12 approval engine client for /api/node/v1/approvals/* (wired by cmd/skein-node/approvalwire*.go). */

export type ApprovalMethod = 'rules_only' | 'single_judge' | 'council'
export type BatchDecision = 'approve_all' | 'approve_selected' | 'deny'

export interface ApprovalStatus {
  method: ApprovalMethod
  methods: string[]
  model_may_approve: boolean
  tighten_only: boolean
  ask_cap: number
  open_batches: number
  direction_grants: number
  journal_entries: number
  widenings: number
  approval_keys: number
  judge_configured: boolean
  council_members: number
  journal_local: boolean
}

export interface ApprovalTierRow {
  point: string
  action: string
  level: string
  hard_gate_point: boolean
  widened?: boolean
}

export interface ApprovalWidening {
  Point?: string
  Action?: string
  point?: string
  action?: string
}

export interface ApprovalTiersResponse {
  tiers: ApprovalTierRow[]
  widenings: ApprovalWidening[]
  widening_journal: unknown[]
  hard_gate_points: string[]
}

export interface ApprovalCardOption {
  id: string
  label: string
  deny: boolean
  needs_passkey: boolean
}

export interface ApprovalCard {
  id: string
  what: string
  scope: string
  requested_by: string
  reason_code: string
  model_reason: string
  verdict: string
  verdict_reason: string
  bidi_flagged: boolean
  truncated: boolean
  options: ApprovalCardOption[]
  text: string
}

export interface ApprovalBatchItem {
  ask_id: string
  task: string
  kind: string
  tool: string
  scope: string
  tier: string
  risk: string
  hard_gate: boolean
  card?: ApprovalCard
}

export interface ApprovalBatch {
  batch_id: string
  task: string
  kind: string
  tool: string
  scope: string
  risk: string
  batchable: boolean
  hard_gate: boolean
  needs_signature: boolean
  items: ApprovalBatchItem[]
}

export interface DecidedBatchRecord {
  BatchID?: string
  AskID?: string
  Task?: string
  Decision?: string
  Principal?: string
  Signed?: boolean
  batch_id?: string
  ask_id?: string
  task?: string
  decision?: string
  principal?: string
  signed?: boolean
}

export interface ApprovalBatchesResponse {
  batches: ApprovalBatch[]
  decided: DecidedBatchRecord[]
}

export interface BatchDecideRequest {
  batch_id: string
  decision: BatchDecision
  selected?: string[]
  signature?: string
}

export interface BatchDecideResponse {
  records: Array<{
    batch_id: string
    ask_id: string
    task: string
    decision: string
    principal: string
    signed: boolean
  }>
}

export interface ApprovalDirection {
  grant_id: string
  principal: string
  kind: string
  task_id: string
  project_id: string
  tool: string
  paths: string[] | null
  domain: string
  revoked: boolean
  voided: boolean
  ended: boolean
}

export interface ApprovalDirectionsResponse {
  directions: ApprovalDirection[]
  journal: unknown[]
}

export interface DirectionChangeRequest {
  op: 'grant' | 'revoke' | 'end_task' | 'end_project'
  grant_id?: string
  task_id?: string
  project_id?: string
  principal?: string
  origin?: string
  signature?: string
  card?: {
    id: string
    tool: string
    tier: string
    task_id: string
    project_id?: string
    paths?: string[]
    domain?: string
    tainted?: boolean
  }
  scope?: {
    kind: 'task' | 'project' | 'standing'
    task_id?: string
    project_id?: string
    tool: string
    paths?: string[]
    domain?: string
  }
}

export interface ApprovalJournalRecord {
  ID?: string
  TaskID?: string
  Kind?: string
  Tier?: string
  Method?: string
  Outcome?: string
  Approver?: string
  Reason?: string
  AtMs?: number
  id?: string
  task_id?: string
  kind?: string
  tier?: string
  method?: string
  outcome?: string
  approver?: string
  reason?: string
}

export interface ApprovalJournalResponse {
  records: ApprovalJournalRecord[]
  review: unknown
  summary: Record<string, unknown>
  direction_journal: unknown[]
  widening_journal: unknown[]
  local_only: boolean
  shareable: boolean
}

export interface TierWidenRequest {
  op: 'add' | 'remove'
  point: string
  action: string
  principal?: string
  origin?: string
  signature: string
}

export interface CouncilEndpoint {
  id: string
  family: string
  endpoint: string
}

export interface ApprovalSettingsRequest {
  register_public_key?: string
  method?: ApprovalMethod
  method_signature?: string
  ask_cap?: number
  ask_cap_signature?: string
  judge_endpoint?: string
  council_endpoints?: CouncilEndpoint[]
}

export interface ApprovalSettingsResponse {
  method: string
  ask_cap: number
  model_may_approve: boolean
  judge_configured: boolean
  council_members: number
}

export const fetchApprovalStatus = () => api.get<ApprovalStatus>('/node/v1/approvals/status')
export const fetchApprovalTiers = () => api.get<ApprovalTiersResponse>('/node/v1/approvals/tiers')
export const fetchApprovalBatches = () => api.get<ApprovalBatchesResponse>('/node/v1/approvals/batches')
export const fetchApprovalDirections = () => api.get<ApprovalDirectionsResponse>('/node/v1/approvals/directions')
export const fetchApprovalJournal = (dayMs?: number) =>
  api.get<ApprovalJournalResponse>(dayMs === undefined ? '/node/v1/approvals/journal' : `/node/v1/approvals/journal?day_ms=${dayMs}`)
export const decideApprovalBatch = (req: BatchDecideRequest) =>
  api.post<BatchDecideResponse>('/node/v1/approvals/batches/decide', req)
export const widenApprovalTier = (req: TierWidenRequest) =>
  api.post<{ widenings: ApprovalWidening[]; level: string }>('/node/v1/approvals/tiers/widen', req)
export const changeApprovalDirection = (req: DirectionChangeRequest) =>
  api.post<Record<string, unknown>>('/node/v1/approvals/directions', req)
export const updateApprovalSettings = (req: ApprovalSettingsRequest) =>
  api.post<ApprovalSettingsResponse>('/node/v1/approvals/settings', req)

export interface DesktopQuitRequest {
  id: string
  state: "pending" | "approved" | "denied" | "consumed" | string
  requested_ms: number
  decided_ms?: number
  requested_by?: string
  device?: string
  decided_by?: string
}

export interface DesktopQuitRequestsResponse {
  requests: DesktopQuitRequest[]
  quit_policy: string
}

export const fetchDesktopQuitRequests = () =>
  api.get<DesktopQuitRequestsResponse>("/node/v1/approvals/quit-requests")
export const decideDesktopQuitRequest = (id: string, decision: "approve" | "deny") =>
  api.post<{ request: DesktopQuitRequest }>("/node/v1/approvals/quit-requests/decide", { id, decision })
