import { api } from './api'
import { base64url } from './sessionKey'
import { fromBase64url } from './approvalRelay'

export interface ModelDownload {
  id: string
  model_id: string
  name: string
  source: string
  source_model: string
  file: string
  url: string
  size_bytes: number
  received_bytes: number
  sha256: string
  license: string
  status: 'downloading' | 'verifying' | 'paused' | 'cancelled' | 'failed' | 'verified' | 'quarantined'
  error?: string
  notice?: string
  route: string
}

export interface ModelDownloadPreview {
  id: string
  name: string
  source: string
  source_model: string
  source_url: string
  license: string
  catalog_license: string
  route: string
  free_disk_bytes: number
  selected_file: string
  problems: string[]
  warnings: string[]
  files: Array<{ name: string; size_bytes: number; sha256: string; problem?: string; fit: Array<{ Label: string; Verdict: string }> }>
}

export interface ModelDownloadsResponse {
  downloads: ModelDownload[]
  sources: Array<{ id: string; name: string }>
  route: string
}

const base = '/node/v1/models/downloads'
export const MODEL_DOWNLOADS_CHANGED = 'model-downloads-changed'
export const fetchModelDownloads = () => api.get<ModelDownloadsResponse>(base)
export const previewModelDownload = (model_id: string, source = '', source_model = '') =>
  api.post<ModelDownloadPreview>(base + '/preview', { model_id, source, source_model })

export interface PreparedModelDownload { ticket: string; challenge: string; credentials: string[]; reused?: ModelDownload }
export const prepareModelDownload = (preview_id: string, file: string) =>
  api.post<PreparedModelDownload>(base + '/prepare', { preview_id, file })

export async function approveModelDownload(p: PreparedModelDownload): Promise<ModelDownload> {
  if (!navigator.credentials) throw new Error('This browser cannot use a passkey.')
  const cred = await navigator.credentials.get({
    publicKey: {
      challenge: fromBase64url(p.challenge) as BufferSource,
      allowCredentials: p.credentials.map((id) => ({ type: 'public-key' as const, id: fromBase64url(id) as BufferSource })),
      userVerification: 'required',
    },
  }) as PublicKeyCredential | null
  if (!cred) throw new Error('The passkey prompt was dismissed')
  const r = cred.response as AuthenticatorAssertionResponse
  const enc = (b: ArrayBuffer) => base64url(new Uint8Array(b))
  const result = await api.post<ModelDownload>(base + '/start', {
    ticket: p.ticket,
    confirm: true,
    assertion: {
      credential_id: enc(cred.rawId),
      client_data_json: enc(r.clientDataJSON),
      authenticator_data: enc(r.authenticatorData),
      signature: enc(r.signature),
    },
  })
  window.dispatchEvent(new Event(MODEL_DOWNLOADS_CHANGED))
  return result
}

export async function modelDownloadAction(id: string, action: 'pause' | 'resume' | 'cancel') {
  const result = await api.post<ModelDownload>(base + '/action', { id, action })
  window.dispatchEvent(new Event(MODEL_DOWNLOADS_CHANGED))
  return result
}

export function modelBytes(n: number): string {
  if (n < 0) return '?'
  if (n < 1024) return n + ' B'
  const units = ['KB', 'MB', 'GB', 'TB']
  let v = n / 1024
  let i = 0
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++ }
  return v.toFixed(v >= 100 ? 0 : 1) + ' ' + units[i]
}

export const modelButton = 'rounded-lg border border-line bg-bg-1 px-3 py-1.5 text-sm font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50'
export const modelPrimaryButton = 'rounded-lg bg-accent px-3 py-1.5 text-sm font-medium text-white disabled:opacity-50'

