import { api } from './api'

/**
 * Local Training Suite client for /api/node/v1/training/*.
 * Matches backend/cmd/skein-node/trainwire.go and backend/internal/training/*.
 */

export type TrainingActivationMode = 'manual_review' | 'auto_promote_on_pass'
export type AnonymizationLevel = 'strict' | 'balanced' | 'local_only_minimal' | 'off'
export type TrainWhen = 'idle' | 'scheduled' | 'both'
export type RetentionMode = 'purge_after_run' | 'expire_days' | 'keep_local' | 'until_cap'
export type OverflowMode = 'drop_oldest' | 'rank_by_usefulness'
export type PurgeRange = 'last_hour' | 'today' | 'last_7_days' | 'last_30_days' | 'older_than_days' | 'all'

export interface DowntimeWindow {
  start_hour: number
  end_hour: number
  start_minute?: number
  end_minute?: number
  days_of_week?: number[]
}

export interface TrainingPolicy {
  enabled: boolean
  opt_in_new_tasks_only: boolean
  activation_mode: TrainingActivationMode
  downtime_windows: DowntimeWindow[]
  idle_only: boolean
  max_vram_gb: number
  max_ram_gb: number
  max_run_duration_min: number
  external_trainer_path: string
  min_examples_per_model: number
  exclude_models?: string[]
  pin_models?: string[]
  opted_in_categories?: string[]
  opted_in_bots?: string[]
  exclude_bots?: string[]
  anonymization_level: AnonymizationLevel
  retention_mode: RetentionMode
  retention_days: number
  storage_cap_gb: number
  overflow_mode: OverflowMode
  strip_secrets?: boolean
  train_when?: TrainWhen | ''
  storage_dir?: string
}

export type TrainingPolicyPatch = Partial<TrainingPolicy>

export interface DatasetItemSummary {
  id: string
  model: string
  bot?: string
  category: string
  anonymization_level: AnonymizationLevel | string
  local_only: boolean
  usefulness_score?: number
  byte_size: number
  opted_in: boolean
  verified_success: boolean
  created_at_ms: number
}

export interface CurationAudit {
  timestamp_ms: number
  mode: OverflowMode | string
  curator_used: string
  kept_count: number
  evicted_count: number
  bytes_before: number
  bytes_after: number
  cap_bytes: number
}

export interface DatasetManifest {
  dataset_id: string
  model: string
  created_at_ms: number
  jsonl_path: string
  anonymization_level?: AnonymizationLevel | string
  local_only?: boolean
  total_captured: number
  exported_count: number
  held_out_count: number
  excluded_unopted: number
  excluded_unverified: number
  excluded_injection: number
  excluded_scope?: number
  dropped_secrets: number
  dropped_duplicates: number
  redacted_pii: number
  category_counts: Record<string, number>
}

export interface DatasetOverview {
  captured_total: number
  opted_in_count: number
  total_bytes?: number
  storage_cap_bytes?: number
  local_only_count?: number
  items?: DatasetItemSummary[]
  last_curation?: CurationAudit
  latest_manifest?: DatasetManifest
  manifests: DatasetManifest[]
}

export interface PurgeResult {
  deleted: number
  remaining: number
  bytes_remaining: number
  overview?: DatasetOverview
}

export interface PreflightResult {
  ok: boolean
  warnings?: string[]
  blockers?: string[]
  quantization?: string
  base_model_sha256?: string
  trainer_available: boolean
  trainer_name?: string
}

export interface TrainingRunRecord {
  id: string
  model: string
  dataset_id?: string
  base_quant?: string
  status: 'queued' | 'running' | 'completed' | 'failed' | 'blocked'
  preflight: PreflightResult
  adapter_id?: string
  error?: string
  created_at_ms: number
  completed_at_ms?: number
}

export interface MetricSnapshot {
  benchmark_score: number
  coding_score: number
  speed_tok_s: number
  honesty_score: number
  honesty_gate: 'PASS' | 'FAIL' | 'INCONCLUSIVE' | string
  confirmed_vetoes?: string[]
  held_out_score: number
  regression_flags?: string[]
}

export interface MetricDeltas {
  benchmark_delta: number
  coding_delta: number
  speed_delta_tok_s: number
  honesty_delta: number
  held_out_delta: number
}

export type AdapterStatus =
  | 'candidate'
  | 'benchmarking'
  | 'awaiting_review'
  | 'active'
  | 'rolled_back'
  | 'rejected'

export interface AdapterRecord {
  id: string
  model: string
  version: number
  parent_adapter_id?: string
  run_id?: string
  dataset_id?: string
  example_count: number
  base_model_sha256?: string
  base_quant?: string
  adapter_sha256?: string
  adapter_path?: string
  trainer_name?: string
  trainer_version?: string
  anonymization_level?: AnonymizationLevel | string
  local_only?: boolean
  status: AdapterStatus
  created_at_ms: number
  updated_at_ms: number
  baseline_metrics?: MetricSnapshot
  candidate_metrics?: MetricSnapshot
  gate_passed: boolean
  gate_reason?: string
  plain_english_summary?: string
  previous_active_id?: string
  can_share_community?: boolean
  community_share_block_reason?: string
  significant_improvement?: boolean
  task_score_gain?: number
  encourage_community_share?: boolean
  share_nudge_reason?: string
}

export interface AdapterComparison {
  adapter_id: string
  model: string
  version: number
  status: AdapterStatus
  activation_mode: TrainingActivationMode
  anonymization_level?: AnonymizationLevel | string
  local_only?: boolean
  baseline: MetricSnapshot
  candidate: MetricSnapshot
  deltas: MetricDeltas
  gate_passed: boolean
  gate_reason: string
  plain_english_summary: string
  can_promote: boolean
  can_rollback: boolean
  can_share_community?: boolean
  community_share_block_reason?: string
  significant_improvement?: boolean
  task_score_gain?: number
  encourage_community_share?: boolean
  share_nudge_reason?: string
  advisor_prompt: string
}

export interface CommunityBundle {
  adapter_id: string
  model: string
  version: number
  created_at_ms: number
  bundle_dir: string
  model_card_path: string
  benchmark_card_path: string
  metadata_path: string
  base_model_sha256?: string
  base_quant?: string
  adapter_sha256?: string
  anonymization_level: string
  license: string
  license_compatible: boolean
  license_note: string
  baseline: MetricSnapshot
  candidate: MetricSnapshot
  deltas: MetricDeltas
  win_highlights: string[]
  model_card_markdown: string
  raw_training_data_included: boolean
}

export function fetchTrainingPolicy(): Promise<{ policy: TrainingPolicy }> {
  return api.get<{ policy: TrainingPolicy }>('/node/v1/training/policy')
}

export function updateTrainingPolicy(patch: TrainingPolicyPatch): Promise<{ policy: TrainingPolicy }> {
  return api.post<{ policy: TrainingPolicy }>('/node/v1/training/policy', patch)
}

export function fetchTrainingDataset(): Promise<DatasetOverview> {
  return api.get<DatasetOverview>('/node/v1/training/dataset')
}

export function exportTrainingDataset(model = ''): Promise<{ manifest: DatasetManifest; overview: DatasetOverview }> {
  return api.post<{ manifest: DatasetManifest; overview: DatasetOverview }>('/node/v1/training/dataset', {
    action: 'export',
    model,
  })
}

export function purgeTrainingDataset(): Promise<{ purged: boolean; overview: DatasetOverview }> {
  return api.post<{ purged: boolean; overview: DatasetOverview }>('/node/v1/training/dataset', {
    action: 'purge',
  })
}

export function purgeTrainingDatasetRange(range: PurgeRange, days?: number): Promise<PurgeResult> {
  return api.post<PurgeResult>('/node/v1/training/dataset/purge', days ? { range, days } : { range })
}

export function deleteTrainingDatasetItem(id: string): Promise<PurgeResult & { id: string }> {
  return api.delete<PurgeResult & { id: string }>('/node/v1/training/dataset/' + encodeURIComponent(id))
}

export function fetchTrainingRuns(): Promise<{ runs: TrainingRunRecord[]; preflight: PreflightResult }> {
  return api.get<{ runs: TrainingRunRecord[]; preflight: PreflightResult }>('/node/v1/training/runs')
}

export function startTrainingRun(req: {
  model: string
  base_quant: string
  dataset_id?: string
  epochs?: number
}): Promise<{ run: TrainingRunRecord; adapter?: AdapterRecord | null }> {
  return api.post<{ run: TrainingRunRecord; adapter?: AdapterRecord | null }>('/node/v1/training/runs', req)
}

export function fetchTrainingAdapters(): Promise<{ adapters: AdapterRecord[]; active: Record<string, string> }> {
  return api.get<{ adapters: AdapterRecord[]; active: Record<string, string> }>('/node/v1/training/adapters')
}

export function promoteTrainingAdapter(id: string): Promise<{ adapter: AdapterRecord; active: Record<string, string> }> {
  return api.post<{ adapter: AdapterRecord; active: Record<string, string> }>('/node/v1/training/adapters/' + encodeURIComponent(id) + '/promote', {})
}

export function rollbackTrainingAdapter(id: string): Promise<{ adapter: AdapterRecord; restored_adapter_id: string; active: Record<string, string> }> {
  return api.post<{ adapter: AdapterRecord; restored_adapter_id: string; active: Record<string, string> }>('/node/v1/training/adapters/' + encodeURIComponent(id) + '/rollback', {})
}

export function fetchTrainingAdapterComparison(id: string): Promise<AdapterComparison> {
  return api.get<AdapterComparison>('/node/v1/training/adapters/' + encodeURIComponent(id) + '/compare')
}

export function exportCommunityAdapterBundle(id: string): Promise<{ bundle: CommunityBundle }> {
  return api.post<{ bundle: CommunityBundle }>('/node/v1/training/adapters/' + encodeURIComponent(id) + '/community-bundle', {})
}

export interface TrainingStorageListing {
  storage_dir: string
  default_dir: string
  path: string
  parent: string
  folders: string[]
}

export function fetchTrainingStorage(path = ''): Promise<TrainingStorageListing> {
  const q = path ? '?path=' + encodeURIComponent(path) : ''
  return api.get<TrainingStorageListing>('/node/v1/training/storage' + q)
}

export function moveTrainingStorage(path: string): Promise<{ storage_dir: string }> {
  return api.post<{ storage_dir: string }>('/node/v1/training/storage/move', { path })
}
