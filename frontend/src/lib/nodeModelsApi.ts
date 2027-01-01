import { api } from './api'

/**
 * Models sourcing, verification, hardware inventory, sorter, and sandboxed runner client
 * for /api/node/v1/models/*, /api/node/v1/sorter/*, and /api/node/v1/runner/*.
 *
 * Matches backend/cmd/skein-node/modelwire.go and modelwire_routes.go.
 * D135/D136: no model weights or binaries are bundled; users supply their own sources.
 * Tor is the default egress route and fails closed unless a signed direct policy is active.
 */

export interface FetchPolicy {
  Tor: boolean
  DirectSigned: boolean
}

export interface TorrentSettings {
  Enabled: boolean
  Seeding: boolean
  UpCapBytes: number
  DownCapBytes: number
  DHT: boolean
  ExposureAcknowledged: boolean
}

export interface TorrentCaps {
  UpCapBytes: number
  DownCapBytes: number
}

export interface UserSourceConfig {
  ID: string
  Name: string
  ListURL: string
  AddedBy?: string
  Signed: boolean
}

export interface BundledModelSource {
  ID?: string
  Name?: string
  URL?: string
  [key: string]: unknown
}

export interface ModelsStatus {
  notice: string
  fetch_route: 'tor' | 'direct' | string
  fetch_policy: FetchPolicy
  torrent_settings: TorrentSettings
  torrent_notice: string
  exposure_notice: string
  bundled_sources: BundledModelSource[]
  user_sources_count: number
  machines_count: number
  verify_log_count: number
  sorter_version: string
  sorter_categories: number
  runner_runs_count: number
  runner_blocked: boolean
  runner_blockers: string[]
  runner_bwrap_path: string
  runner_platform?: string
}

export interface ModelsSourcesResponse {
  notice: string
  bundled: BundledModelSource[]
  user_sources: UserSourceConfig[]
  fetch_route: string
  torrent_settings: TorrentSettings
}

export interface ModelsPolicyResponse {
  fetch_policy: FetchPolicy
  fetch_route: string
  torrent_settings: TorrentSettings
  torrent_caps: TorrentCaps
  torrent_notice: string
  exposure_notice: string
}

export interface MachineRecord {
  v: number
  node: string
  label: string
  gpu_class: string
  vram_bytes: number
  ram_bytes: number
  cpu_cores: number
  os_class: string
  runtime: string
  sig: string
}

export interface MachinesResponse {
  machines: MachineRecord[]
}

export interface VerifyApprovalInput {
  file_sha256: string
  approved_unsafe: boolean
  signer_hex: string
  signature_hex: string
}

export interface VerifyResult {
  SHA256: string
  Format: string
  Unsafe: boolean
  Quarantine: boolean
  Reason: string
}

export interface VerifyResponse {
  result: VerifyResult
  loadable: boolean
  error?: string
  licence_warning?: string
}

export interface VerifyRecordResponse {
  recorded: boolean
  sha256: string
  matches?: boolean
}

export interface SorterCategoryList {
  Version: string
  Categories: string[]
}

export interface SorterSubtypeTree {
  Version?: string
  Subtypes?: Record<string, string[]>
  [key: string]: unknown
}

export interface SorterConfigResponse {
  categories: SorterCategoryList
  subtype_tree: SorterSubtypeTree
  subtype_counts: Record<string, number>
}

export interface SorterSortResult {
  Version: string
  Categories: string[]
  Source: string
}

export interface SorterSortResponse {
  result: SorterSortResult
}

export interface RunnerProbeResponse {
  blocked: boolean
  blockers: string[]
  bwrap_path: string
  platform?: string
  backend?: string
}

export interface RunnerConfig {
  workspace_root: string
  allow_env: string[]
  default_egress: boolean
  default_writable_root: boolean
  sandboxed?: boolean
}

export interface RunnerConfigResponse {
  config: RunnerConfig
  runs_count: number
}

export interface RunnerSandboxPreviewResponse {
  argv: string[]
}

export function fetchModelsStatus(): Promise<ModelsStatus> {
  return api.get<ModelsStatus>('/node/v1/models/status')
}

export function fetchModelSources(): Promise<ModelsSourcesResponse> {
  return api.get<ModelsSourcesResponse>('/node/v1/models/sources')
}

export function addModelSource(req: {
  id: string
  name: string
  list_url: string
  signed: boolean
}): Promise<{ added: UserSourceConfig }> {
  return api.post<{ added: UserSourceConfig }>('/node/v1/models/sources/add', req)
}

export function removeModelSource(req: { id: string; signed: boolean }): Promise<{ removed: string }> {
  return api.post<{ removed: string }>('/node/v1/models/sources/remove', req)
}

export function fetchModelsPolicy(): Promise<ModelsPolicyResponse> {
  return api.get<ModelsPolicyResponse>('/node/v1/models/policy')
}

export function updateModelFetchPolicy(req: {
  route: 'tor' | 'direct'
  signed: boolean
}): Promise<{ fetch_policy: FetchPolicy; fetch_route: string }> {
  return api.post<{ fetch_policy: FetchPolicy; fetch_route: string }>('/node/v1/models/policy/fetch', req)
}

export function updateModelTorrentPolicy(req: {
  settings: TorrentSettings
  signed: boolean
}): Promise<{ torrent_settings: TorrentSettings; torrent_caps: TorrentCaps }> {
  return api.post<{ torrent_settings: TorrentSettings; torrent_caps: TorrentCaps }>('/node/v1/models/policy/torrent', req)
}

export function fetchMachines(): Promise<MachinesResponse> {
  return api.get<MachinesResponse>('/node/v1/models/machines')
}

export function saveMachines(machines: MachineRecord[]): Promise<MachinesResponse> {
  return api.post<MachinesResponse>('/node/v1/models/machines', { machines })
}

export function verifyModelFile(req: {
  path: string
  expected_sha256: string
  licence?: string
  approval?: VerifyApprovalInput
}): Promise<VerifyResponse> {
  return api.post<VerifyResponse>('/node/v1/models/verify', req)
}

export function lookupVerifyRecord(sha256: string): Promise<VerifyRecordResponse> {
  return api.get<VerifyRecordResponse>(`/node/v1/models/verify/record?sha256=${encodeURIComponent(sha256)}`)
}

export function fetchSorterConfig(): Promise<SorterConfigResponse> {
  return api.get<SorterConfigResponse>('/node/v1/sorter/config')
}

export function sortJobCategories(req: {
  model_output: string
  override?: string[]
}): Promise<SorterSortResponse> {
  return api.post<SorterSortResponse>('/node/v1/sorter/sort', req)
}

export function fetchRunnerProbe(): Promise<RunnerProbeResponse> {
  return api.get<RunnerProbeResponse>('/node/v1/runner/probe')
}

export function fetchRunnerConfig(): Promise<RunnerConfigResponse> {
  return api.get<RunnerConfigResponse>('/node/v1/runner/config')
}

export function updateRunnerConfig(req: {
  workspace_root: string
  allow_env: string[]
  sandboxed?: boolean
  default_egress?: boolean
  default_writable_root?: boolean
}): Promise<{ config: RunnerConfig }> {
  return api.post<{ config: RunnerConfig }>('/node/v1/runner/config', req)
}

export function previewRunnerSandbox(req: {
  argv: string[]
  root?: string
  egress?: boolean
  writable_root?: boolean
  sandboxed?: boolean
}): Promise<RunnerSandboxPreviewResponse> {
  return api.post<RunnerSandboxPreviewResponse>('/node/v1/runner/sandbox/preview', req)
}
