import { api } from './api'

/**
 * Memory backend settings for /api/node/v1/memory/*.
 * Matches backend/cmd/skein-node/memorywire.go.
 * Built-in memory is the default. External Honcho is optional and is run by
 * the user as a separate server; SkeinWorks bundles no Honcho code.
 */

export type MemoryBackend = 'builtin' | 'honcho_external'
export type MemoryState = 'builtin' | 'connected' | 'fallback' | 'offline'

export interface HonchoSettings {
  endpoint: string
  workspace_id: string
  api_key_set: boolean
  fallback_to_builtin: boolean
  timeout_ms: number
}

export interface MemoryStatus {
  state: MemoryState
  probe: { endpoint: string; reachable: boolean; latency_ms: number; error?: string }
}

export interface MemoryConfigResponse {
  backend: MemoryBackend
  honcho: HonchoSettings
  status?: MemoryStatus
  saved?: boolean
  notice?: string
}

export interface MemoryTestResponse {
  state: MemoryState
  probe: MemoryStatus['probe']
  api_key_set: boolean
}

export interface MemoryPatch {
  backend?: MemoryBackend
  honcho?: {
    endpoint?: string
    workspace_id?: string
    fallback_to_builtin?: boolean
    timeout_ms?: number
    api_key?: string
    clear_api_key?: boolean
  }
}

export function fetchMemoryConfig(): Promise<MemoryConfigResponse> {
  return api.get<MemoryConfigResponse>('/node/v1/memory/config')
}

export function saveMemoryConfig(patch: MemoryPatch): Promise<MemoryConfigResponse> {
  return api.put<MemoryConfigResponse>('/node/v1/memory/config', patch)
}

export function testHonchoConnection(input?: { endpoint?: string; api_key?: string }): Promise<MemoryTestResponse> {
  return api.post<MemoryTestResponse>('/node/v1/memory/honcho/test', input ?? {})
}
