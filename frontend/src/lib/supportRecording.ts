import { useSyncExternalStore } from 'react'
import { api, BACKEND } from './api'
import type { FollowupAnswer, ReportType, SupportDetails } from './support'

export interface ReportDraft {
  type: ReportType
  what: string
  trying: string
  email: string
  includeLog: boolean
  includeShot: boolean
  screen: string
  clientSettings: string
  excluded?: Partial<Record<keyof SupportDetails, boolean>>
  followups?: FollowupAnswer[]
  modelDiagnostics?: string
  askedFor?: string
}

interface RecordingState {
  active: boolean
  stopping: boolean
  log: string
  expired: boolean
  error: string
  draft: ReportDraft | null
}

let state: RecordingState = { active: false, stopping: false, log: '', expired: false, error: '', draft: null }
const listeners = new Set<() => void>()
let client: string[] = []
let timer: number | undefined
let poll: number | undefined
let restore: (() => void) | undefined
let clientOnly = false

function update(next: Partial<RecordingState>) {
  state = { ...state, ...next }
  listeners.forEach((l) => l())
}
export function recordingState(): RecordingState { return state }
export function useRecording(): RecordingState {
  return useSyncExternalStore(
    (l) => { listeners.add(l); return () => { listeners.delete(l) } },
    () => state,
    () => state,
  )
}

export function recordDetailedAppLog(text: string): void {
  if (!state.active) return
  client.push(new Date().toISOString() + ' [app window] ' + text.slice(0, 4000))
  if (client.length > 200) client.splice(0, client.length - 200)
}

function safePath(input: RequestInfo | URL): string {
  try {
    const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
    const u = new URL(raw, window.location.href)
    const parts = u.pathname.split('/').filter(Boolean)
    // Keep the area of the app, not identifiers or query parameters.
    return '/' + parts.slice(0, 2).map((p) => p.length > 40 ? '…' : p).join('/')
  } catch { return '[unknown address]' }
}

function hookFetch(): () => void {
  const original = window.fetch
  const wrapped: typeof window.fetch = async (input, init) => {
    const path = safePath(input)
    const method = init?.method ?? (typeof input !== 'string' && !(input instanceof URL) ? input.method : 'GET')
    const started = Date.now()
    try {
      const response = await original(input, init)
      if (state.active && !path.startsWith('/api/support') && response.status >= 400) {
        recordDetailedAppLog('Request failed: ' + method + ' ' + path + ' -> ' + response.status + ' (' + (Date.now() - started) + ' ms)')
      }
      return response
    } catch (e) {
      if (state.active && !path.startsWith('/api/support')) {
        recordDetailedAppLog('Request could not connect: ' + method + ' ' + path + ' (' + (Date.now() - started) + ' ms)')
      }
      throw e
    }
  }
  window.fetch = wrapped
  return () => { if (window.fetch === wrapped) window.fetch = original }
}

function cleanup() {
  window.clearTimeout(timer)
  window.clearInterval(poll)
  timer = undefined
  poll = undefined
  restore?.()
  restore = undefined
}

interface BackendRecording {
  active: boolean
  expired?: boolean
  log?: string
  client_only?: boolean
  remaining_seconds?: number
}

export async function startLogRecording(draft: ReportDraft, onStopped: () => void): Promise<void> {
  if (state.active || state.stopping) return
  let remaining = 15 * 60
  clientOnly = BACKEND !== 'go'
  if (!clientOnly) {
    const r = await api.post<BackendRecording>('/support/recording', { action: 'start' })
    clientOnly = !!r.client_only
    if (r.remaining_seconds) remaining = r.remaining_seconds
  }
  client = [new Date().toISOString() + ' [app window] Detailed logging started']
  restore = hookFetch()
  update({ active: true, stopping: false, log: '', expired: false, error: '', draft })
  timer = window.setTimeout(() => { void stopLogRecording(true).catch(() => {}).finally(onStopped) }, remaining * 1000)
  if (!clientOnly) {
    poll = window.setInterval(() => {
      void api.post<BackendRecording>('/support/recording', { action: 'status' }).then((r) => {
        if (state.active && !state.stopping && !r.active) {
          void stopLogRecording(true).catch(() => {}).finally(onStopped)
        }
      }).catch(() => { /* The next check or Stop will try again. */ })
    }, 3000)
  }
}

export async function stopLogRecording(expired = false): Promise<void> {
  if (!state.active || state.stopping) return
  update({ stopping: true })
  cleanup()
  const frontend = client.join('\n')
  try {
    let backend = ''
    if (!clientOnly) {
      const r = await api.post<BackendRecording>('/support/recording', { action: 'stop' })
      backend = r.log ?? ''
      expired = expired || !!r.expired
    }
    const log = [backend, frontend].filter(Boolean).join('\n')
    update({ active: false, stopping: false, log, expired })
  } catch (e) {
    // Keep the frontend portion, and report the problem in the form.
    update({ active: false, stopping: false, log: frontend + '\n[app window] Could not retrieve the app service log.', expired, error: e instanceof Error ? e.message : String(e) })
    throw e
  }
}

export function clearLogRecording(): void {
  const wasRunning = state.active || state.stopping
  const had = wasRunning || !!state.log || !!state.draft
  cleanup()
  client = []
  update({ active: false, stopping: false, log: '', expired: false, error: '', draft: null })
  if (had && BACKEND === 'go') {
    void api.post('/support/recording', { action: 'discard' }).catch(() => {})
  }
}

export function resetLogRecordingAfterReportReset(): void {
  if (state.active || state.stopping || state.log || state.draft) clearLogRecording()
}
