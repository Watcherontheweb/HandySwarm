import { ApiError } from './apiError'
import { checkSigningHost, signingOrigin, signingScheme, type MessageTarget, type PopupLike } from './passkeySignIn'

/**
 * Idle screen lock per GUI window (G2-50), the page half. The node decides when a window is locked and keeps it
 * locked across restarts; this page only reports user input, notices the lock and runs the unlock.
 *
 *  - User input: passive keyboard, pointer, touch and wheel listeners report at most once every 30 seconds
 *    (POST /api/auth/activity, proved like any API call). Nothing else counts: no focus, visibility, scroll or network
 *    event, and no timer of any kind; a window nobody touches simply stops reporting.
 *  - The lock: a 423 from the GUI backend (the proof nonce request of every passkey call gets one first) or a
 *    {"t":"locked"} gateway frame calls notifyLocked() once. main.tsx then disconnects the gateway, empties the store
 *    and replaces the app with the lock screen. The session and its key stay (a lock is not a sign-out), and so do
 *    other windows.
 *  - Unlock reuses the FX9 popup flow: on a click the page opens a blank popup at once, asks the backend for an unlock
 *    request (POST /api/auth/unlock/start), and points the popup at https://<signing host>/signin/unlock/<id>#nonce=<n>.
 *    The signing page posts {t:"skein-unlock"} or {t:"cancel"} back, accepted only from the exact signing origin, that
 *    popup and that request; then the page asks the backend (GET /api/auth/unlock/result), which asks the node. A
 *    blocked popup gives a "Try again" button, never a navigation of this window.
 *  - G2-50b: lowering the limit goes straight through (PUT /api/settings/idle-lock; the node signs it). Raising it, or
 *    "never", needs the person's passkey: the same popup flow from an unlocked window, started by
 *    POST /api/settings/idle-lock/start, on the same signing page path; the page answers {t:"skein-idle-limit"}, and
 *    GET /api/settings/idle-lock/result says what became of it. An idle-limit answer never unlocks a window, and an
 *    unlock answer never changes a limit.
 */

/** The user-input events the reporter listens to. */
export const ACTIVITY_EVENTS: readonly string[] = ['keydown', 'pointerdown', 'pointermove', 'touchstart', 'wheel']
/** At most one activity report per this many milliseconds. */
export const REPORT_EVERY_MS = 30_000

let locked = false
let lockedHandler: (() => void) | null = null

/** Sets what happens when the window locks (main.tsx). */
export function onLocked(h: () => void) { lockedHandler = h }

/** Marks this window locked; the handler runs once. */
export function notifyLocked() {
  if (locked) return
  locked = true
  lockedHandler?.()
}

export function isLocked(): boolean { return locked }

/** After an unlock the window may lock again. */
export function clearLocked() { locked = false }

/** Test hook. */
export function resetIdleLockForTests() { locked = false; lockedHandler = null }

/** A 423 from the GUI backend means this window is locked. */
export function isLockedError(x: unknown): boolean {
  return x instanceof ApiError && x.status === 423
}

/** Passes p through; a 423 locks the window first. */
export async function guardLocked<T>(p: Promise<T>): Promise<T> {
  try { return await p } catch (x) {
    if (isLockedError(x)) notifyLocked()
    throw x
  }
}

/** The gateway's lock frame. */
export function isLockedFrame(msg: unknown): boolean {
  return !!msg && typeof msg === 'object' && (msg as { t?: unknown }).t === 'locked'
}

/** Requests a locked window must still make, which therefore carry no proof (a locked session gets no nonce). */
export function proofFreeWhileSignedIn(path: string): boolean {
  return path === '/auth/unlock/start' || path === '/auth/unlock/result' || path === '/auth/logout'
}

export interface ActivityTarget {
  addEventListener(type: string, h: () => void, opts?: AddEventListenerOptions): void
  removeEventListener(type: string, h: () => void, opts?: EventListenerOptions): void
}

export interface ReporterDeps {
  target: ActivityTarget
  /** A monotonic clock, only to space the reports (it never grants anything). */
  now: () => number
  report: () => Promise<unknown>
}

/** Starts reporting user input. Returns a stop function. */
export function startActivityReporter(d: ReporterDeps): () => void {
  let last: number | null = null
  const opts = { passive: true, capture: true }
  const h = () => {
    if (locked) return
    const t = d.now()
    if (last !== null && t - last < REPORT_EVERY_MS) return
    last = t
    d.report().catch(() => { /* a 423 already locked the window; anything else waits for the next input */ })
  }
  for (const e of ACTIVITY_EVENTS) d.target.addEventListener(e, h, opts)
  return () => { for (const e of ACTIVITY_EVENTS) d.target.removeEventListener(e, h, { capture: true }) }
}

// ---------------------------------------------------------------- unlock

export interface UnlockStart { signing_host: string; request_id: string; nonce: string }
export interface UnlockExpected { origin: string; requestId: string; nonce: string }
export type UnlockState = 'pending' | 'done' | 'refused' | 'expired'
export interface UnlockAnswer { state: UnlockState; unlocked: boolean }

export const UNLOCK_POPUP_NAME = 'skein-unlock'
export const UNLOCK_POPUP_FEATURES = 'popup,width=480,height=720'
const TOKEN = /^[A-Za-z0-9_-]{1,256}$/

/** The popup's address: https://<signing host>/signin/unlock/<request id>#nonce=<nonce>. */
export function unlockURL(a: UnlockStart): string {
  const host = checkSigningHost(a.signing_host)
  if (!TOKEN.test(a.request_id) || !TOKEN.test(a.nonce)) throw new Error('The unlock request is malformed')
  return signingScheme(host) + host + '/signin/unlock/' + a.request_id + '#nonce=' + a.nonce
}

type Post = <T>(path: string, body: unknown) => Promise<T>
type Get = <T>(path: string) => Promise<T>

export type BeginUnlock = { kind: 'blocked' } | { kind: 'opened'; popup: PopupLike; expected: UnlockExpected } | { kind: 'error'; message: string }

/** The click handler's work: the popup first (synchronously), then the unlock request. Errors close the popup. */
export function beginUnlock(d: { open: (url: string, name: string, features: string) => unknown; post: Post }): Promise<BeginUnlock> {
  const popup = (d.open('about:blank', UNLOCK_POPUP_NAME, UNLOCK_POPUP_FEATURES) as PopupLike | null) ?? null
  if (!popup) return Promise.resolve({ kind: 'blocked' })
  return d.post<UnlockStart>('/auth/unlock/start', {}).then((a): BeginUnlock => {
    const url = unlockURL(a)
    const expected = { origin: signingOrigin(a.signing_host), requestId: a.request_id, nonce: a.nonce }
    popup.location.replace(url)
    return { kind: 'opened', popup, expected }
  }).catch((x: unknown): BeginUnlock => {
    popup.close()
    return { kind: 'error', message: (x as Error).message }
  })
}

/** The popup message's type, or null unless it is from the exact signing origin and popup and names this request. */
function popupMessageType(ev: Pick<MessageEvent, 'origin' | 'source' | 'data'>, popup: PopupLike, exp: UnlockExpected): unknown {
  if (ev.origin !== exp.origin || ev.source !== (popup as unknown)) return null
  const d = ev.data as { t?: unknown; request_id?: unknown; nonce?: unknown } | null
  if (!d || typeof d !== 'object' || d.request_id !== exp.requestId || d.nonce !== exp.nonce) return null
  return d.t
}

/** The popup's answer, or null unless it is from the exact signing origin and popup and names this request. */
export function acceptUnlockMessage(ev: Pick<MessageEvent, 'origin' | 'source' | 'data'>, popup: PopupLike, exp: UnlockExpected): 'unlocked' | 'cancel' | null {
  const t = popupMessageType(ev, popup, exp)
  if (t === 'skein-unlock') return 'unlocked'
  if (t === 'cancel') return 'cancel'
  return null
}

/** Listens for the popup's answer; the first accepted one ends the listening. Returns a stop function. */
export function listenForUnlock(win: MessageTarget, popup: PopupLike, exp: UnlockExpected, onDone: () => void, onCancel: () => void): () => void {
  const h = (ev: MessageEvent) => {
    const a = acceptUnlockMessage(ev, popup, exp)
    if (a === null) return
    win.removeEventListener('message', h)
    if (a === 'unlocked') onDone()
    else onCancel()
  }
  win.addEventListener('message', h)
  return () => win.removeEventListener('message', h)
}

/** Asks what became of the unlock. A failed request counts as no answer. */
export async function checkUnlock(get: Get): Promise<UnlockAnswer | null> {
  try { return await get<UnlockAnswer>('/auth/unlock/result') } catch { return null }
}

export type UnlockAction = { kind: 'unlocked' } | { kind: 'message'; text: string }

export function unlockAction(r: UnlockAnswer | null): UnlockAction {
  if (r?.state === 'done' && r.unlocked) return { kind: 'unlocked' }
  switch (r?.state) {
    case 'pending': return { kind: 'message', text: 'Finish unlocking in the unlock window.' }
    case 'refused': return { kind: 'message', text: 'The unlock was refused. Try again.' }
    case 'expired': return { kind: 'message', text: 'The unlock expired. Start again.' }
    default: return { kind: 'message', text: 'Unlock is unavailable right now. Try again.' }
  }
}

// ---------------------------------------------------------------- setting

/** The limits a person may pick, in minutes (1 to 240). "Never" is offered only in a household of one. */
export const IDLE_CHOICES_MINUTES: readonly number[] = [1, 5, 10, 15, 30, 60, 120, 240]

export interface IdleSetting { limit_ms: number; never: boolean; never_allowed: boolean }

export function idleChoices(neverAllowed: boolean): { value: string; label: string }[] {
  const out = IDLE_CHOICES_MINUTES.map((m) => ({ value: String(m), label: m < 60 ? m + (m === 1 ? ' minute' : ' minutes') : m / 60 + (m === 60 ? ' hour' : ' hours') }))
  return neverAllowed ? [...out, { value: 'never', label: 'Never' }] : out
}

/** The select's value for a setting. */
export function settingValue(s: IdleSetting): string {
  return s.never ? 'never' : String(Math.round(s.limit_ms / 60_000))
}

/** The request body for a choice: whole minutes from 1 to 240, or "never". */
export function limitBody(value: string): { limit_ms: number; never: boolean } {
  if (value === 'never') return { limit_ms: 0, never: true }
  if (!/^\d{1,3}$/.test(value) || Number(value) < 1 || Number(value) > 240) throw new Error('Choose whole minutes from 1 to 240')
  return { limit_ms: Number(value) * 60_000, never: false }
}

/** Whether a choice lowers the current limit (straight through), raises it (passkey), or changes nothing. */
export function limitChangeKind(current: IdleSetting, value: string): 'lower' | 'raise' | 'same' {
  const next = limitBody(value)
  if (next.never) return current.never ? 'same' : 'raise'
  if (current.never) return 'lower'
  if (next.limit_ms === current.limit_ms) return 'same'
  return next.limit_ms < current.limit_ms ? 'lower' : 'raise'
}

/**
 * Saves a lower limit through the node (PUT). "never", or a raise the backend refuses with 409, answers
 * 'needs_passkey' and saves nothing: the caller offers the passkey popup.
 */
export async function saveIdleSetting(put: Post, value: string): Promise<'saved' | 'needs_passkey'> {
  const body = limitBody(value)
  if (body.never) return 'needs_passkey'
  try {
    await put('/settings/idle-lock', body)
  } catch (x) {
    if (x instanceof ApiError && x.status === 409) return 'needs_passkey'
    throw x
  }
  return 'saved'
}

// ---------------------------------------------------------------- raising the limit (G2-50b)

export const LIMIT_POPUP_NAME = 'skein-idle-limit'
export interface LimitAnswer { state: UnlockState }

/** The confirm button's work: the popup first (synchronously), then the limit change request. Errors close the popup. */
export function beginLimitChange(d: { open: (url: string, name: string, features: string) => unknown; post: Post }, value: string): Promise<BeginUnlock> {
  const popup = (d.open('about:blank', LIMIT_POPUP_NAME, UNLOCK_POPUP_FEATURES) as PopupLike | null) ?? null
  if (!popup) return Promise.resolve({ kind: 'blocked' })
  return Promise.resolve().then(() => d.post<UnlockStart>('/settings/idle-lock/start', limitBody(value))).then((a): BeginUnlock => {
    const url = unlockURL(a)
    const expected = { origin: signingOrigin(a.signing_host), requestId: a.request_id, nonce: a.nonce }
    popup.location.replace(url)
    return { kind: 'opened', popup, expected }
  }).catch((x: unknown): BeginUnlock => {
    popup.close()
    return { kind: 'error', message: (x as Error).message }
  })
}

/** The popup's answer to a limit change, under the same rules as an unlock answer. */
export function acceptLimitMessage(ev: Pick<MessageEvent, 'origin' | 'source' | 'data'>, popup: PopupLike, exp: UnlockExpected): 'done' | 'cancel' | null {
  const t = popupMessageType(ev, popup, exp)
  if (t === 'skein-idle-limit') return 'done'
  if (t === 'cancel') return 'cancel'
  return null
}

/** Listens for the limit popup's answer; the first accepted one ends the listening. Returns a stop function. */
export function listenForLimitChange(win: MessageTarget, popup: PopupLike, exp: UnlockExpected, onDone: () => void, onCancel: () => void): () => void {
  const h = (ev: MessageEvent) => {
    const a = acceptLimitMessage(ev, popup, exp)
    if (a === null) return
    win.removeEventListener('message', h)
    if (a === 'done') onDone()
    else onCancel()
  }
  win.addEventListener('message', h)
  return () => win.removeEventListener('message', h)
}

/** Asks what became of the limit change. A failed request counts as no answer. */
export async function checkLimitChange(get: Get): Promise<LimitAnswer | null> {
  try { return await get<LimitAnswer>('/settings/idle-lock/result') } catch { return null }
}

export function limitChangeAction(r: LimitAnswer | null): { kind: 'changed' } | { kind: 'message'; text: string } {
  switch (r?.state) {
    case 'done': return { kind: 'changed' }
    case 'pending': return { kind: 'message', text: 'Finish confirming in the passkey window.' }
    case 'refused': return { kind: 'message', text: 'The change was refused. Try again.' }
    case 'expired': return { kind: 'message', text: 'The change expired. Start again.' }
    default: return { kind: 'message', text: 'Changing the idle lock is unavailable right now. Try again.' }
  }
}
