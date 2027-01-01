import { api } from './api'

export type AgentChoiceId = 'direct' | 'hermes' | 'opencode' | 'openclaw'

export interface AgentLinkStatus {
  id: AgentChoiceId
  label: string
  connected: boolean
  detail: string
  address?: string
  configurable?: boolean
}

export interface LineBotStatus {
  bot_id: string
  line: number
  state: 'own' | 'waiting'
}

export interface LineStatus {
  supported: boolean
  total_lines: number
  own_line_bots: LineBotStatus[]
  shared_lines: number[]
  note: string
}

/** Agent software a bot can be answered by, with whether each one is connected right now. */
export async function fetchAgentLinks(): Promise<AgentLinkStatus[]> {
  const r = await api.get<{ agents: AgentLinkStatus[] }>('/agent-links')
  return r.agents ?? []
}

/** Saves where Hermes is listening. The key is write-only: the server never sends it back. */
export async function saveHermesAddress(address: string, apiKey: string): Promise<AgentLinkStatus[]> {
  const r = await api.put<{ agents: AgentLinkStatus[] }>('/agent-links/hermes', { address, api_key: apiKey })
  return r.agents ?? []
}

/** How many lines the model server has and which bots hold one. */
export async function fetchLines(): Promise<LineStatus> {
  return api.get<LineStatus>('/lines')
}

