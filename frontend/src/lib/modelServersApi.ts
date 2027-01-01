import { api } from './api'

export interface LocalModelSettings {
  context_size: number
  threads: number
  parallel: number
  batch_size: number
  device: 'cpu' | 'nvidia'
  flash_attention: 'auto' | 'on' | 'off'
  cache_type: 'f16' | 'q8_0' | 'q4_0'
}

export interface LocalModelProfile {
  id: string
  download_id: string
  name: string
  engine: string
  sha256: string
  port: number
  settings: LocalModelSettings
  previous_settings?: LocalModelSettings
  revision: number
  status: string
  error?: string
  log?: string
  endpoint: string
  served_model: string
}

export interface LocalModelServers {
  profiles: LocalModelProfile[]
  defaults: LocalModelSettings
  engine_available: boolean
  engine_message: string
  sandbox: string
  sandbox_available: boolean
  sandbox_message: string
  max_threads: number
}

export const MODEL_SERVERS_CHANGED = 'model-servers-changed'
const base = '/node/v1/models/servers'
export const fetchModelServers = (recheck = false) => api.get<LocalModelServers>(base + (recheck ? '?recheck=1' : ''))
export async function modelServerPost<T = unknown>(action: string, body: unknown): Promise<T> {
  try {
    return await api.post<T>(base + '/' + action, body)
  } finally {
    window.dispatchEvent(new Event(MODEL_SERVERS_CHANGED))
  }
}
