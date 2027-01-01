export const SUPPORT_OPEN = 'handyswarm:support-open'
export type SupportView = 'bug' | 'suggestion' | 'contribute'
export type ReportType = 'bug' | 'suggestion'

export const CODE_URL = 'https://github.com/Watcherontheweb/HandySwarm'

export function openSupport(view: SupportView): void {
  window.dispatchEvent(new CustomEvent<SupportView>(SUPPORT_OPEN, { detail: view }))
}

export const BUILD_VERSION = import.meta.env.VITE_HANDYSWARM_VERSION || '0.1.0-alpha'

export function isAlphaVersion(version: string): boolean {
  const match = /^v?(\d+)\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?$/.exec(version.trim())
  if (!match) return true
  return Number(match[1]) < 1
}

export function shouldShowAlphaWarning(version: string, dismissed: boolean): boolean {
  return isAlphaVersion(version) && !dismissed
}

export interface FollowupAnswer { kind?: string; question: string; answer: string }

export interface SupportDetails {
  screen?: string
  environment?: string
  machines?: string
  settings?: string
  recorded_logs?: string
  model_diagnostics?: string
}

export interface BugReport extends SupportDetails {
  category?: string
  followups?: FollowupAnswer[]
  schema: number
  type: ReportType
  what_happened: string
  trying_to_do: string
  email?: string
  log?: string
  screenshot?: string
  app_version: string
  os: string
  gpu: string
}

const recent: string[] = []
let recordingListener: ((text: string) => void) | null = null
export function setRecordingListener(listener: ((text: string) => void) | null): void { recordingListener = listener }
let installed = false

export function recordAppLog(level: string, values: unknown[]): void {
  try {
    const text = values.map((v) => {
      if (v instanceof Error) return v.name + ': ' + v.message
      if (typeof v === 'string') return v
      try { return JSON.stringify(v) ?? String(v) } catch { return String(v) }
    }).join(' ')
    const stack = values.filter((v) => v instanceof Error && v.stack).map((v) => (v as Error).stack).join('\n')
    const full = text.slice(0, 2000) + (stack ? '\n' + stack.slice(0, 4000) : '')
    for (const line of full.split('\n')) recent.push(new Date().toISOString() + ' ' + level + ' ' + line)
    if (recent.length > 200) recent.splice(0, recent.length - 200)
    recordingListener?.(level + ': ' + full)
  } catch { /* Logging must not affect the app. */ }
}

export function installAppLogCapture(): void {
  if (installed || typeof window === 'undefined') return
  installed = true
  for (const level of ['error', 'warn'] as const) {
    const original = console[level].bind(console)
    console[level] = (...values: unknown[]) => {
      recordAppLog(level, values)
      original(...values)
    }
  }
  for (const level of ['debug', 'info'] as const) {
    const original = console[level].bind(console)
    console[level] = (...values: unknown[]) => {
      if (recordingListener) {
        try {
          const text = values.map((v) => typeof v === 'string' ? v : v instanceof Error ? (v.stack || v.message) : JSON.stringify(v) ?? String(v)).join(' ')
          recordingListener(level + ': ' + text.slice(0, 2000))
        } catch { /* Logging must not affect the app. */ }
      }
      original(...values)
    }
  }
  window.addEventListener('error', (e) => recordAppLog('error', [e.error instanceof Error ? e.error : e.message]))
  window.addEventListener('unhandledrejection', (e) => recordAppLog('error', [e.reason]))
}

export function appLog(): string { return recent.join('\n') }

export function browserGPU(): string {
  try {
    const canvas = document.createElement('canvas')
    const gl = canvas.getContext('webgl')
    if (!gl) return 'Unknown'
    const ext = gl.getExtension('WEBGL_debug_renderer_info')
    const value = String(gl.getParameter(ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER) || 'Unknown')
    gl.getExtension('WEBGL_lose_context')?.loseContext()
    return value.slice(0, 500)
  } catch { return 'Unknown' }
}

export function base64Blob(data: string, type: string): Blob {
  const binary = atob(data)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return new Blob([bytes], { type })
}

export function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export async function openCodePage(event: { preventDefault: () => void }): Promise<void> {
  const desktop = (window as unknown as { __skeinDesktopSigning?: boolean }).__skeinDesktopSigning
  if (!desktop) return // The normal link opens a new browser tab.
  event.preventDefault()
  await fetch('/__skein_desktop/open-project', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Skein-Desktop': '1' },
    body: '{}',
  }).then((r) => { if (!r.ok) throw new Error('Could not open browser') })
}
