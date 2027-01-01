import { api } from './api'

function goBackend() {
  return import.meta.env.VITE_SKEIN_BACKEND === 'go'
}
import { currentSessionKey, dropSessionKey, hasStoredKey, indexedDBPersistence, restoreSessionKey } from './sessionKey'
import { isLockedError, notifyLocked, startActivityReporter } from './idleLock'

/**
 * Go-mode sign-in state. The session itself is an HttpOnly cookie that JS never sees; this module asks the server
 * whether one exists, whether the server still needs its first owner, and (development builds only) whether the
 * password-less persona sign-in is on. Every successful sign-in reloads, so all state belongs to the new session.
 */
export interface Persona { id: string; display_name: string; avatar_color: string; is_minor: boolean }
/** A pending break-glass owner recovery (shown to signed-out browsers and adults, never to minors). */
export interface PendingRecovery { pending: boolean; opens_at: string; expires_at: string }
/** locked: this window's passkey session is idle-locked (G2-50); the page shows the lock screen and nothing else. */
export interface Probe { user_id: string | null; needs_bootstrap: boolean; direct_bootstrap?: boolean; dev_login: boolean; recovery?: PendingRecovery | null; locked?: boolean; has_passkeys?: boolean }
export const session: { probe: Probe; devPersonas: Persona[] | null } = { probe: { user_id: null, needs_bootstrap: false, dev_login: false, recovery: null }, devPersonas: null }

/** Always a 200 from the server, so a signed-out browser logs no errors. Personas are only asked for when on. */
export async function probeSession(): Promise<boolean> {
  await restorePersonalKey()
  await reportReload()
  try {
    session.probe = await api.get<Probe>('/auth/session')
  } catch (x) {
    if (!isLockedError(x)) throw x
    session.probe = { user_id: null, needs_bootstrap: false, dev_login: false, recovery: null, locked: true }
  }
  if (session.probe.locked) { notifyLocked(); session.devPersonas = null; return false }
  session.devPersonas = session.probe.dev_login && !session.probe.user_id ? await api.get<Persona[]>('/auth/dev-personas') : null
  return !!session.probe.user_id
}

export async function signIn(username: string, password: string) {
  // A cancelled or unfinished passkey sign-in can leave a personal-device key behind while this page is signed out.
  // Password sign-in does not use that key. If it stays, later requests ask for a proof nonce that a password
  // session does not issue, so drop it before the password is checked.
  await dropSessionKey(await hasStoredKey() ? indexedDBPersistence() : undefined)
  await api.post('/auth/login', { username, password })
  location.reload()
}

/** First-run owner setup. setup_code comes from `skein-shim bootstrap-owner` on the server (single use, 15 min). */
export async function bootstrapOwner(b: { setup_code?: string; username: string; display_name: string; password: string; workspace_name?: string }) {
  await api.post('/auth/bootstrap', b)
  location.reload()
}

/** Completes a break-glass recovery (code from `skein-shim recover-owner`, works at once, until its window ends). */
export async function recoverOwner(b: { recovery_code: string; password: string }) {
  await api.post('/auth/recover', b)
  location.reload()
}

export async function redeemInvite(b: { invite_token: string; username: string; display_name: string; password: string }) {
  await api.post('/auth/enroll', b)
  location.replace('/') // drop any ?invite= from the address bar
}

/** Switch persona (development builds only). */
export async function devSignIn(userId: string) {
  await api.post('/auth/dev-login', { user_id: userId })
  location.reload()
}

/** Signs out and drops the passkey session key from the page (and from IndexedDB on a personal device). */
export async function signOut() {
  await api.post('/auth/logout')
  await dropSessionKey(await hasStoredKey() ? indexedDBPersistence() : undefined)
  location.reload()
}

/** A personal device takes its stored key handle back after a reload. A shared device has none: nothing is opened. */
async function restorePersonalKey() {
  if (!goBackend() || currentSessionKey() || !(await hasStoredKey())) return
  try { await restoreSessionKey(indexedDBPersistence()) } catch { /* no key: the reload report follows */ }
}

let reloadReported = false

/**
 * Reload report (G2-44 item 3a): once per page load, when the page holds no session key, tell the backend. On a
 * shared device that ends the old tab-scoped session, whose key went with the old page. The answer needs no handling:
 * the probe that follows shows the sign-in screen.
 */
async function reportReload() {
  if (reloadReported || !goBackend() || currentSessionKey()) return
  reloadReported = true
  try { await api.post('/auth/passkey/reload') } catch { /* nothing to do: the probe decides what to show */ }
}

/** Test hook: allow another reload report. */
export function resetReloadReportForTests() { reloadReported = false }

/**
 * Proof-of-possession headers for an HTTP request that returns non-public data, or {} when the page has no passkey
 * session key (password sessions). The nonce is fetched fresh for each request and used once.
 */
export { passkeyProofHeaders } from './proofHeaders'

let stopReporter: (() => void) | null = null

/**
 * Starts the idle-lock activity reporter (G2-50) for a passkey session: user input, at most every 30 seconds, is
 * reported to the backend. Password sessions and the mock have no idle lock.
 */
export function startIdleLockReporter() {
  if (!goBackend() || !currentSessionKey() || stopReporter || typeof window === 'undefined') return
  stopReporter = startActivityReporter({ target: window, now: () => performance.now(), report: () => api.post('/auth/activity') })
}

export function stopIdleLockReporter() { stopReporter?.(); stopReporter = null }
