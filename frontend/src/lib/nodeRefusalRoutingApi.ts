import { api } from './api'

/**
 * Safety-refusal-aware routing client for /api/node/v1/swarm/refusal*.
 * Matches backend/cmd/skein-node/refusalwire.go and internal/node/refusalroute.
 */

export type RefusalMode = 'fallback_first' | 'pre_dispatch'

export interface RefusalCounters {
  flagged_by_category: Record<string, number>
  routed_to_slot: number
  refusal_fallbacks: number
  blocked_by_profile: number
}

export interface RefusalRoutingStatus {
  config: {
    enabled: boolean
    slot_models: string[]
    slot_model: string
    mode: RefusalMode
    blocked_ranks: string[]
    model_profiles: Record<string, string>
    show_indicator: boolean
  }
  counters: RefusalCounters
  boundaries: { names: string[]; policy_bypass: boolean; statement: string }
  proposed_defaults: { enabled: boolean; slot_models: string[]; mode: RefusalMode; blocked_ranks: string[]; show_indicator: boolean; label: string }
  modes: RefusalMode[]
  categories: string[]
}

export interface RefusalConfigPatch {
  enabled?: boolean
  slot_models?: string[]
  mode?: RefusalMode
  blocked_ranks?: string[]
  show_indicator?: boolean
}

export interface RefusalDecision {
  chunk_id?: string
  categories: string[]
  refusal_likely: boolean
  route_to_slot: boolean
  slot_model?: string
  reason: string
  indicator: boolean
  policy_bypass: boolean
  boundaries_unchanged: boolean
}

export const fetchRefusalRouting = () => api.get<RefusalRoutingStatus>('/node/v1/swarm/refusal')

export const updateRefusalRouting = (patch: RefusalConfigPatch) =>
  api.post<RefusalRoutingStatus>('/node/v1/swarm/refusal/config', patch)

export const previewRefusalRouting = (text: string, currentModel?: string, hint?: string) =>
  api.post<{ decision: RefusalDecision }>('/node/v1/swarm/refusal/preview', { text, current_model: currentModel ?? '', hint: hint ?? '' })
