import { api } from './api'

/** Household, optional guardian, onboarding, nodelink, convsync and freshness client for /api/node/v1/household/*. */

export interface HouseholdStatus {
  household: string
  node_id: string
  active_pins: number
  registered_peers: number
  onboard_offers: number
  guardian_conversations: number
  convsync_conversations: number
  fresh_nonces_tracked: number
}

export interface OnboardStatus {
  local_offers: number
  used_hashes: number
  dump: Record<string, unknown>
}

export interface OnboardMintRequest {
  offer_id: string
  devices: number
  account?: string
  allowed_tiers?: string[]
  expires_at_ms?: number
}

export interface OnboardMintResponse {
  offer_id: string
  codes: string[]
  payloads: string[]
  hashes: string[]
}

export interface OnboardRedeemRequest {
  code: string
  peer_key?: string
  account?: string
  tier?: string
  device?: string
}

export interface OnboardRedeemResponse {
  offer_id: string
  code_hash: string
  account: string
  device: string
  tier: string
  tiers: string[]
  node_time_ms: number
  body: string
}

export interface GuardianConversation {
  conversation: string
  participants: string[]
  policy_ref: string
  commitment: string
  admitted_by: string
  slot_count: number
  guardian_slots: number
}

export interface GuardianConversationsResponse {
  conversations: GuardianConversation[]
}

export interface GuardianKeyRequest {
  principal: string
  kind: 'participant' | 'inspection'
  public_key: string
}

export interface GuardianKeyResponse {
  principal: string
  kind: string
  stored: boolean
}

export interface NodelinkPin {
  node_id: string
  public_key: string
  tailnet_id: string
  addr?: string
}

export interface NodelinkPinsResponse {
  pins: NodelinkPin[]
}

export interface NodelinkPeerRequest {
  node_id: string
  addr: string
}

export interface NodelinkPeerResponse {
  node_id: string
  addr: string
  tailnet_id: string
  pinned: boolean
}

export interface NodelinkVerifyPinRequest {
  node_id: string
  tailnet_id: string
}

export interface NodelinkVerifyPinResponse {
  ok: boolean
  node_id: string
  tailnet_id: string
  public_key: string
}

export interface ConvsyncRegisterRequest {
  id: string
  participants: string[]
}

export interface ConvsyncEntitledResponse {
  conversation?: string
  id?: string
  entitled: string[]
}

export interface FreshChallengeResponse {
  action_id: string
  nonce: string
}

export interface FreshVerifyRequest {
  action_id: string
  nonce: string
  risk?: 'high' | 'medium' | 'medium_process' | 'above_chat'
  requester?: string
  agent?: string
  role?: string
  checkpoints?: unknown[]
}

export interface FreshVerifyResponse {
  ok: boolean
  reason: string
  risk: string
  action_id: string
  quorum_size: number
}

export const fetchHouseholdStatus = () => api.get<HouseholdStatus>('/node/v1/household/status')
export const fetchOnboardStatus = () => api.get<OnboardStatus>('/node/v1/household/onboard/status')
export const mintOnboardCodes = (req: OnboardMintRequest) =>
  api.post<OnboardMintResponse>('/node/v1/household/onboard/mint', req)
export const redeemOnboardCode = (req: OnboardRedeemRequest) =>
  api.post<OnboardRedeemResponse>('/node/v1/household/onboard/redeem', req)
export const fetchGuardianConversations = () =>
  api.get<GuardianConversationsResponse>('/node/v1/household/guardian/conversations')
export const registerGuardianKey = (req: GuardianKeyRequest) =>
  api.post<GuardianKeyResponse>('/node/v1/household/guardian/keys', req)
export const fetchNodelinkPins = () => api.get<NodelinkPinsResponse>('/node/v1/household/nodelink/pins')
export const registerNodelinkPeer = (req: NodelinkPeerRequest) =>
  api.post<NodelinkPeerResponse>('/node/v1/household/nodelink/peers', req)
export const verifyNodelinkPin = (req: NodelinkVerifyPinRequest) =>
  api.post<NodelinkVerifyPinResponse>('/node/v1/household/nodelink/verify-pin', req)
export const registerConvsyncConversation = (req: ConvsyncRegisterRequest) =>
  api.post<ConvsyncEntitledResponse>('/node/v1/household/convsync/conversations', req)
export const checkConvsyncEntitled = (conversation: string) =>
  api.get<ConvsyncEntitledResponse>(`/node/v1/household/convsync/entitled?conversation=${encodeURIComponent(conversation)}`)
export const issueFreshChallenge = (actionId: string) =>
  api.post<FreshChallengeResponse>('/node/v1/household/fresh/challenge', { action_id: actionId })
export const verifyFreshness = (req: FreshVerifyRequest) =>
  api.post<FreshVerifyResponse>('/node/v1/household/fresh/verify', req)
