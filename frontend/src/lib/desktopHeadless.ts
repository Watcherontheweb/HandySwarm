export interface HeadlessState {
  run_headless: boolean
}

export async function fetchHeadlessState(): Promise<HeadlessState> {
  try {
    const r = await fetch('/api/node/v1/desktop/headless', { credentials: 'include' })
    if (!r.ok) return { run_headless: false }
    return (await r.json()) as HeadlessState
  } catch {
    return { run_headless: false }
  }
}

export async function triggerRunHeadless(runHeadless: boolean): Promise<HeadlessState> {
  try {
    const r = await fetch('/api/node/v1/desktop/headless', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ run_headless: runHeadless }),
    })
    if (!r.ok) return { run_headless: runHeadless }
    return (await r.json()) as HeadlessState
  } catch {
    return { run_headless: runHeadless }
  }
}

export interface StartHiddenState {
  desktop: true
  start_hidden: boolean
  background_mode: boolean
}

function parseStartHidden(value: unknown): StartHiddenState | null {
  if (!value || typeof value !== 'object') return null
  const v = value as Record<string, unknown>
  if (v.desktop !== true || typeof v.start_hidden !== 'boolean' || typeof v.background_mode !== 'boolean') return null
  return { desktop: true, start_hidden: v.start_hidden, background_mode: v.background_mode }
}

/** Returns null outside the native desktop app. */
export async function fetchStartHidden(): Promise<StartHiddenState | null> {
  try {
    const r = await fetch('/__skein_desktop/start-hidden', { credentials: 'include', cache: 'no-store' })
    if (!r.ok) return null
    return parseStartHidden(await r.json())
  } catch {
    return null
  }
}

export async function saveStartHidden(hidden: boolean): Promise<StartHiddenState> {
  const r = await fetch('/__skein_desktop/start-hidden', {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', 'X-Skein-Desktop': '1' },
    body: JSON.stringify({ start_hidden: hidden }),
  })
  const body: unknown = await r.json().catch(() => null)
  if (!r.ok) {
    const code = body && typeof body === 'object' ? (body as Record<string, unknown>).error : undefined
    throw new Error(typeof code === 'string' ? code : 'settings_unwritable')
  }
  const state = parseStartHidden(body)
  if (!state) throw new Error('settings_unwritable')
  return state
}
