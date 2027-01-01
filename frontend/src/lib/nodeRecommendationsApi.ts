import { api } from './api'
import { fetchWizardBenchStatus } from './nodeWizardBenchApi'

/**
 * Hardware-fit model recommendations client for GET /api/node/v1/swarm/recommendations.
 * Matches backend/cmd/skein-node/swarmwire.go (serveRecommendations) and
 * backend/internal/node/swarmdecomp/recommendations.go.
 *
 * Licensing (D135/D136): the catalog is metadata only. SkeinWorks ships no weights and
 * downloads nothing; source references are shown as plain, scheme-less text.
 */

export type FitLevel = 'vram_optimal' | 'vram_tight' | 'ram_offload' | 'exceeds_hardware' | string

export interface ModelRecommendationEntry {
  model_id: string
  display_name: string
  capabilities: string[]
  min_vram_mb: number
  recommended_vram_mb: number
  min_ram_mb: number
  quantization_note?: string
  license: string
  quality_tier: number
  source_url: string
  bundled: boolean
  is_moe?: boolean
}

export interface EfficiencyTrickRecommendation {
  trick?: string
  name?: string
  prerequisite?: string
  [k: string]: unknown
}

export interface HardwareFitRecommendation {
  model: ModelRecommendationEntry
  fit_level: FitLevel
  target_host_id?: string
  headroom_mb: number
  fit_reason: string
  runnable: boolean
  recommended_tricks?: EfficiencyTrickRecommendation[]
  native_fit_level?: FitLevel
}

export interface RecommendationHost {
  host_id: string
  available_vram_mb: number
  available_ram_mb?: number
  offline?: boolean
}

export interface RecommendationsResponse {
  recommendation_catalog: { source: string; version?: number; entry_count: number }
  hosts: RecommendationHost[] | null
  host_source: 'registered_hosts' | 'query' | 'none' | string
  trusted_key_count: number
  load_warning?: string
  capability?: string
  recommendations?: HardwareFitRecommendation[]
  entries?: ModelRecommendationEntry[]
  recommendations_by_capability?: Record<string, HardwareFitRecommendation[]>
}

/** The node returns at most 3 per capability unless limit is given (max 50). */
export const RECOMMENDATIONS_LIMIT = 50

export interface RecommendationsQuery {
  capability?: string
  hostVramMb?: number
  hostRamMb?: number
  hostLabel?: 'entered'
  limit?: number
}

export function recommendationsPath(q: RecommendationsQuery = {}): string {
  const p = new URLSearchParams()
  p.set('limit', String(q.limit ?? RECOMMENDATIONS_LIMIT))
  if (q.capability) p.set('capability', q.capability)
  if (q.hostVramMb !== undefined) p.set('host_vram_mb', String(Math.max(0, Math.round(q.hostVramMb))))
  if (q.hostRamMb !== undefined) p.set('host_ram_mb', String(Math.max(0, Math.round(q.hostRamMb))))
  if (q.hostLabel) p.set('host_label', q.hostLabel)
  return '/node/v1/swarm/recommendations?' + p.toString()
}

export const fetchRecommendations = (q: RecommendationsQuery = {}) => api.get<RecommendationsResponse>(recommendationsPath(q))

export interface LoadedRecommendations {
  data: RecommendationsResponse
  /** Where the hardware budget came from, for the plain-English hardware line. */
  hardwareFrom: 'registered_hosts' | 'detected_local' | 'manual' | 'none'
}

/**
 * Loads every capability's recommendations. When the node has no registered swarm
 * hosts, the fit cannot be scored, so the locally detected hardware (the same
 * non-identifying probe the Setup Wizard shows) is passed as host_vram_mb/host_ram_mb.
 */
export async function loadRecommendations(manual?: { vramMb: number; ramMb: number }): Promise<LoadedRecommendations> {
  if (manual) {
    const data = await fetchRecommendations({ hostVramMb: manual.vramMb, hostRamMb: manual.ramMb, hostLabel: 'entered' })
    return { data, hardwareFrom: 'manual' }
  }
  const first = await fetchRecommendations()
  if (first.host_source === 'registered_hosts' && (first.hosts ?? []).some((h) => !h.offline)) {
    return { data: first, hardwareFrom: 'registered_hosts' }
  }
  try {
    const wiz = await fetchWizardBenchStatus()
    const hw = wiz.hardware
    if (hw && (hw.vram_gb > 0 || hw.ram_gb > 0)) {
      const q: RecommendationsQuery = {}
      if (hw.vram_gb > 0) q.hostVramMb = hw.vram_gb * 1024
      if (hw.ram_gb > 0) q.hostRamMb = hw.ram_gb * 1024
      const data = await fetchRecommendations(q)
      return { data, hardwareFrom: 'detected_local' }
    }
  } catch {
    // Hardware probe unavailable: fall through and show the unscored catalog honestly.
  }
  return { data: first, hardwareFrom: 'none' }
}

export const CAPABILITY_ORDER = ['code', 'planner', 'general', 'checker', 'research', 'vision', 'speech_in', 'tts', 'audio_cleanup', 'voice_train', 'media_harvest']

export const CAPABILITY_LABELS: Record<string, string> = {
  code: 'Code',
  planner: 'Planner',
  general: 'General',
  checker: 'Checker',
  research: 'Research',
  vision: 'Vision',
  speech_in: 'Speech-in',
  tts: 'Talk-back (TTS)',
  audio_cleanup: 'Audio cleanup',
  voice_train: 'Voice training',
  media_harvest: 'Media harvest',
}

export function capabilityLabel(c: string): string {
  return CAPABILITY_LABELS[c] ?? c.replace(/_/g, ' ').replace(/^\w/, (m) => m.toUpperCase())
}

/** Capabilities present in the response, in a friendly fixed order. */
export function capabilitiesIn(data: RecommendationsResponse | null): string[] {
  if (!data) return []
  const set = new Set<string>()
  for (const c of Object.keys(data.recommendations_by_capability ?? {})) set.add(c)
  for (const e of data.entries ?? []) for (const c of e.capabilities ?? []) set.add(c)
  if (data.capability) set.add(data.capability)
  const known = CAPABILITY_ORDER.filter((c) => set.has(c))
  const extra = [...set].filter((c) => !CAPABILITY_ORDER.includes(c)).sort()
  return [...known, ...extra]
}

/** Recommendations for one capability (from the by-capability map or a single-capability reply). */
export function recommendationsFor(data: RecommendationsResponse | null, capability: string): HardwareFitRecommendation[] {
  if (!data) return []
  const byCap = data.recommendations_by_capability
  if (byCap && byCap[capability]) return byCap[capability]
  if (data.capability === capability && data.recommendations) return data.recommendations
  return []
}

export interface SplitRecommendations {
  fits: HardwareFitRecommendation[]
  larger: HardwareFitRecommendation[]
}

/** Separates models runnable on the scored hardware from those needing larger hardware. */
export function splitByFit(list: HardwareFitRecommendation[]): SplitRecommendations {
  const fits: HardwareFitRecommendation[] = []
  const larger: HardwareFitRecommendation[] = []
  for (const r of list) {
    if (r.runnable && r.fit_level !== 'exceeds_hardware') fits.push(r)
    else larger.push(r)
  }
  return { fits, larger }
}

export function fitBadge(level: FitLevel): string {
  switch (level) {
    case 'vram_optimal': return 'Fits comfortably'
    case 'vram_tight': return 'Fits (tight)'
    case 'ram_offload': return 'Runs with RAM offload'
    case 'exceeds_hardware': return 'Needs larger hardware'
    default: return level.replace(/_/g, ' ')
  }
}

export function fmtMB(mb: number): string {
  if (!mb || mb <= 0) return '0 GB'
  const gb = mb / 1024
  return gb >= 10 ? Math.round(gb) + ' GB' : gb.toFixed(1).replace(/\.0$/, '') + ' GB'
}

/** Plain-English memory requirement line. */
export function memoryNeed(m: ModelRecommendationEntry): string {
  if (m.min_vram_mb <= 0) return 'Runs on CPU; needs about ' + fmtMB(m.min_ram_mb) + ' RAM'
  const rec = m.recommended_vram_mb > m.min_vram_mb ? ' (recommended ' + fmtMB(m.recommended_vram_mb) + ')' : ''
  return 'Needs at least ' + fmtMB(m.min_vram_mb) + ' GPU memory' + rec
}
