import { api } from './api'
import type { SwarmOverviewMachine } from './nodeSwarmOverviewApi'

export type SwarmJobStatus =
  | 'queued'
  | 'planning'
  | 'running'
  | 'recombining'
  | 'checking'
  | 'completed'
  | 'failed'
  | 'canceled'
  | 'interrupted'

export type SwarmUnitStatus =
  | 'pending'
  | 'running'
  | 'verifying'
  | 'retrying'
  | 'completed'
  | 'failed'
  | 'canceled'

export interface SwarmVerificationEvidence {
  check_name: string
  command: string
  exit_code: number
  output_digest?: string
  output_summary: string
  recorded_at: string
}

export interface SwarmJobUnit {
  unit_id: string
  title: string
  status: SwarmUnitStatus
  machine_id: string
  model_id: string
  model_family?: string
  allowed_paths: string[]
  modified_paths?: string[]
  depends_on?: string[]
  branch_name?: string
  worktree_path?: string
  attempts: number
  prompt_tokens?: number
  completion_tokens?: number
  duration_ms?: number
  finish_reason?: string
  failure_reason?: string
  failure_history?: string[]
  verification?: SwarmVerificationEvidence[]
  started_at?: string
  finished_at?: string
}

export interface SwarmActiveSwap {
  machine_id: string
  profile_name: string
  status: 'requested' | 'swapping' | 'ready' | 'refused' | 'rolled_back' | 'failed' | string
  reason?: string
  started_at?: string
  updated_at?: string
}

export interface SwarmRecombineState {
  status: 'pending' | 'merging' | 'verifying' | 'completed' | 'conflict' | 'failed' | string
  merged_branch?: string
  merged_worktree?: string
  overlapping_files?: string[]
  conflict_events?: string[]
  combined_verification?: SwarmVerificationEvidence | null
  detection?: {
    truncations: number
    seam_mismatches: number
    contradictions: number
    total_retries: number
    findings?: string[]
  }
  error?: string
}

export interface SwarmCheckerState {
  status: 'pending' | 'approved' | 'rejected' | 'skipped' | 'error' | string
  machine_id?: string
  model_id?: string
  model_family?: string
  worker_families?: string[]
  summary?: string
  reason?: string
  prompt_tokens?: number
  completion_tokens?: number
  duration_ms?: number
  reviewed_at?: string
}

export interface SwarmJobSummary {
  job_id: string
  status: SwarmJobStatus
  phase: string
  objective: string
  total_units: number
  completed_units: number
  failed_units: number
  created_at: string
  updated_at: string
  finished_at?: string | null
  error?: string
}

export interface SwarmJobState {
  job_id: string
  status: SwarmJobStatus
  phase: string
  objective: string
  pass_condition: string
  task_class?: string
  units: SwarmJobUnit[]
  active_swaps?: SwarmActiveSwap[]
  recombine?: SwarmRecombineState | null
  checker?: SwarmCheckerState | null
  total_prompt_tokens?: number
  total_completion_tokens?: number
  waiting_for_model?: string
  waiting_since?: string | null
  split_reason?: string
  applied_at?: string | null
  error?: string
  created_at: string
  updated_at: string
  finished_at?: string | null
}

export type SwarmJobKind = 'code' | 'research' | 'writing' | 'review' | 'planning'

export interface SwarmJobKindOption {
  id: SwarmJobKind
  label: string
  description: string
  needsProjectFiles: boolean
  supported: boolean
}

/** Registry of job kinds. Only kinds with supported: true are shown in the UI. */
export const SWARM_JOB_KINDS: readonly SwarmJobKindOption[] = [
  { id: 'code', label: 'Coding', description: 'Split code changes across machines and test the combined result', needsProjectFiles: true, supported: true },
  { id: 'research', label: 'Research', description: 'Gather and synthesize findings across sources', needsProjectFiles: false, supported: false },
  { id: 'writing', label: 'Writing', description: 'Draft and combine long-form sections', needsProjectFiles: false, supported: false },
  { id: 'review', label: 'Review', description: 'Review files or documents from multiple angles', needsProjectFiles: true, supported: false },
  { id: 'planning', label: 'Planning', description: 'Break down a larger plan into clear steps', needsProjectFiles: false, supported: false },
]

export function supportedSwarmJobKinds(): SwarmJobKindOption[] {
  return SWARM_JOB_KINDS.filter((k) => k.supported)
}
export interface StartSwarmJobPayload {
  job: {
    objective: string
    pass_condition: string
    task_class?: SwarmJobKind
    repo_dir: string
    base_ref?: string
    files: string[]
    allowed_new_files?: string[]
    verify_command?: string[]
    verify_workdir?: string
    force_decompose?: boolean
    max_retries?: number
    max_conflict_retries?: number
    unit_timeout_sec?: number
    require_checker?: boolean
  }
  sync?: boolean
}

export interface AllowedJobProject {
  id: string
  name: string
  repo_dir: string
  files: string[]
}

export interface MachineEligibility {
  node_id: string
  label: string
  local: boolean
  eligible: boolean
  models: string[]
  reason: string
}

export function isTerminalSwarmJob(status: SwarmJobStatus | string): boolean {
  return status === 'completed' || status === 'failed' || status === 'canceled' || status === 'interrupted'
}

export function parseVerifyCommand(raw: string): string[] {
  const out: string[] = []
  let cur = ''
  let quote: '"' | "'" | null = null
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]
    if (quote) {
      if (ch === quote) quote = null
      else cur += ch
    } else if (ch === '"' || ch === "'") {
      quote = ch
    } else if (/\s/.test(ch)) {
      if (cur) { out.push(cur); cur = '' }
    } else {
      cur += ch
    }
  }
  if (cur) out.push(cur)
  return out
}

/**
 * Classifies only user-paired machines (local or registered_peer) into
 * ready vs unavailable with a plain-English reason key.
 */
export function evaluateMachineEligibility(machines: SwarmOverviewMachine[]): MachineEligibility[] {
  return machines
    .filter((m) => m.local || m.registered_peer)
    .map((m) => {
      const models = Array.from(
        new Set([
          ...(m.model?.name ? [m.model.name] : []),
          ...(m.model?.models ?? []),
        ].filter(Boolean)),
      )
      if (m.connection !== 'online') {
        return { node_id: m.node_id, label: m.label, local: m.local, eligible: false, models, reason: 'Offline or unreachable' }
      }
      if (!m.local && m.accepts_remote_jobs === false) {
        return { node_id: m.node_id, label: m.label, local: m.local, eligible: false, models, reason: 'Remote jobs are turned off on this machine' }
      }
      if (m.workload === 'benchmarking') {
        return { node_id: m.node_id, label: m.label, local: m.local, eligible: false, models, reason: 'Busy running benchmarks' }
      }
      if (m.workload === 'training') {
        return { node_id: m.node_id, label: m.label, local: m.local, eligible: false, models, reason: 'Busy running training' }
      }
      if (models.length === 0) {
        return { node_id: m.node_id, label: m.label, local: m.local, eligible: false, models, reason: 'No model is ready on this machine' }
      }
      return { node_id: m.node_id, label: m.label, local: m.local, eligible: true, models, reason: '' }
    })
}

export async function listSwarmJobs(): Promise<SwarmJobSummary[]> {
  const res = await api.get<{ jobs?: SwarmJobSummary[] }>('/node/v1/swarm/jobs')
  return Array.isArray(res?.jobs) ? res.jobs : []
}

export async function getSwarmJob(jobId: string): Promise<SwarmJobState> {
  const res = await api.get<{ job: SwarmJobState }>('/node/v1/swarm/jobs/' + encodeURIComponent(jobId))
  return res.job
}

export async function startSwarmJob(payload: StartSwarmJobPayload): Promise<SwarmJobState> {
  const res = await api.post<{ job: SwarmJobState }>('/node/v1/swarm/jobs/start', payload)
  return res.job
}

export async function cancelSwarmJob(jobId: string): Promise<SwarmJobState> {
  const res = await api.post<{ job: SwarmJobState }>('/node/v1/swarm/jobs/' + encodeURIComponent(jobId) + '/cancel')
  return res.job
}

export async function applySwarmJob(jobId: string): Promise<{ applied: boolean; message?: string }> {
  return api.post<{ applied: boolean; message?: string }>('/node/v1/swarm/jobs/' + encodeURIComponent(jobId) + '/apply')
}

export async function fetchAllowedJobProjects(): Promise<AllowedJobProject[]> {
  try {
    const res = await api.get<{ projects?: AllowedJobProject[] }>('/node/v1/swarm/jobs/workspaces')
    if (Array.isArray(res?.projects)) return res.projects
  } catch {
    // Endpoint requested in ui-api.md; fall back to /workspaces when unavailable.
  }
  try {
    const res = await api.get<{ workspaces?: Array<{ id: string; name: string; repo_dir?: string; files?: string[] }> }>('/workspaces')
    if (Array.isArray(res?.workspaces)) {
      return res.workspaces.map((w) => ({
        id: w.id,
        name: w.name,
        repo_dir: w.repo_dir || ('workspace://' + w.id),
        files: Array.isArray(w.files) ? w.files : [],
      }))
    }
  } catch {
    // Ignore when node workspace list is unavailable
  }
  return []
}

export interface SwarmJobDiffFile {
  path: string
  status: string
  additions: number
  deletions: number
}

export interface SwarmJobDiffResult {
  job_id: string
  base_ref: string
  merged_branch: string
  diff: string
  files: SwarmJobDiffFile[]
  can_apply: boolean
  cannot_apply_reason?: string
}

export async function getSwarmJobDiff(jobId: string): Promise<SwarmJobDiffResult> {
  return api.get<SwarmJobDiffResult>('/node/v1/swarm/jobs/' + encodeURIComponent(jobId) + '/diff')
}

export async function recheckSwarmJob(jobId: string): Promise<SwarmJobState> {
  const res = await api.post<{ job: SwarmJobState }>('/node/v1/swarm/jobs/' + encodeURIComponent(jobId) + '/recheck')
  return res.job
}
