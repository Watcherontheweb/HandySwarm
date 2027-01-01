import { api } from './api'

/**
 * Frontman (Ringleader) default v1 role configuration and routing preview for
 * /api/node/v1/frontman/*. Matches backend/cmd/skein-node/frontmanwire.go.
 */

export type SpecialistCategory = 'research' | 'coding' | 'reasoning'

export interface FrontmanBinding {
  engine_id?: string
  model?: string
  system_prompt?: string
}

export interface SpecialistConfig {
  id: string
  label: string
  category: SpecialistCategory
  engine_id?: string
  model?: string
  enabled: boolean
}

export interface RoutingPolicy {
  auto_delegate: boolean
  min_heavy_chars: number
  allow_explicit_override: boolean
  fallback_to_frontman: boolean
  categories: SpecialistCategory[]
}

export interface FrontmanEngineOption {
  id: string
  name: string
}

export interface FrontmanConfigResponse {
  role: 'frontman'
  frontman: FrontmanBinding
  specialists: SpecialistConfig[]
  routing: RoutingPolicy
  selected_engine: string
  engines?: FrontmanEngineOption[]
  saved?: boolean
  notice?: string
}

export interface FrontmanPatch {
  frontman?: Partial<FrontmanBinding>
  specialists?: SpecialistConfig[]
  routing?: Partial<RoutingPolicy>
}

export interface FrontmanDecision {
  handler: 'frontman' | 'specialist'
  role_label: string
  category: string
  delegated: boolean
  fallback?: boolean
  fallback_reason?: string
  override?: string
  specialist_id?: string
  engine_id?: string
  model?: string
  reason: string
}

export interface FrontmanRouteResponse {
  decision: FrontmanDecision
}

export function fetchFrontmanConfig(): Promise<FrontmanConfigResponse> {
  return api.get<FrontmanConfigResponse>('/node/v1/frontman/config')
}

export function saveFrontmanConfig(patch: FrontmanPatch): Promise<FrontmanConfigResponse> {
  return api.put<FrontmanConfigResponse>('/node/v1/frontman/config', patch)
}

export function previewFrontmanRoute(prompt: string): Promise<FrontmanRouteResponse> {
  return api.post<FrontmanRouteResponse>('/node/v1/frontman/route', { prompt })
}
