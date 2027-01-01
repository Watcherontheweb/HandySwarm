import { base64url, dropSessionKey, exportPublicKey, keepSessionKey, makeSessionKey, type DeviceTier, type KeyPersistence } from './sessionKey'

/**
 * Passkey sign-in (plan 3.6, G2-43, popup flow of G2-FX9). The GUI page never navigates away:
 *  1. On the user's click the page opens a blank popup at once (a popup opened later, after an await, is blocked).
 *     A blocked popup gives a retry button, never a fallback to navigating the page.
 *  2. It makes the session key, keeps it by the tier the user picked (personal: IndexedDB handle; shared: page memory
 *     only), and asks the GUI backend to open a sign-in with the public key and the tier.
 *  3. It points the popup at https://<signing host>/signin/<request id>#nonce=<nonce>&key=<public key>. The nonce and
 *     the key travel only in the fragment, which no server or log sees.
 *  4. The signing page posts {t:"skein-signin", request_id, nonce, cert} back to window.opener, addressed to this
 *     exact GUI origin. The page accepts it only from the exact signing origin, from that popup window, with the
 *     request id and nonce it opened; everything else is ignored.
 *     A cancel in the popup posts {t:"cancel", request_id, nonce} the same way; it passes the same checks and only
 *     resets the pending sign-in so the user can try again (never a sign-out).
 *  5. The certificate goes to the GUI backend (POST /api/auth/passkey/result), which has the node check it.
 * The GUI keeps the popup's opener because it sends COOP same-origin-allow-popups and the signing hostname sends
 * unsafe-none on /signin/ (backend/internal/server/security.go, backend/internal/node/signing/signin_popup.go).
 * No timers and no cookies.
 */
export interface StartAnswer { signing_host: string; request_id: string; nonce: string }
export type ResultState = 'pending' | 'done' | 'refused' | 'expired' | 'waiting'
export interface ResultAnswer { signed_in: boolean; state: ResultState }

/** The popup window, as far as the sign-in needs it. */
export interface PopupLike { location: { replace(url: string): void }; close(): void; closed?: boolean }
/** What the opener expects back: the exact signing origin, request id and nonce. */
export interface Expected { origin: string; requestId: string; nonce: string }

type Post = <T>(path: string, body: unknown) => Promise<T>

export const POPUP_NAME = 'skein-signin'
export const POPUP_FEATURES = 'popup,width=480,height=720'
const TOKEN = /^[A-Za-z0-9_-]{1,256}$/
const B64U = /^[A-Za-z0-9_-]+$/
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/

/**
 * Checks the signing hostname the backend returned: a lower case DNS name of at least two labels (a tailnet name),
 * optionally with a port. An IP literal, a scheme, a path, credentials or anything else is refused.
 */
export function checkSigningHost(host: string): string {
  const m = /^([^:]+)(?::(\d{1,5}))?$/.exec(host)
  if (!m) throw new Error('The signing hostname is not a tailnet name')
  const [, name, port] = m
  const labels = name.split('.')
  const local = name === 'localhost'
  if (!local && (labels.length < 2 || !labels.every((l) => LABEL.test(l)) || /^\d+$/.test(labels[labels.length - 1]))) {
    throw new Error('The signing hostname is not a tailnet name')
  }
  if (port !== undefined && (Number(port) < 1 || Number(port) > 65535)) throw new Error('The signing hostname is not a tailnet name')
  return host
}

/** True only in a build made for the single-machine development node (npm run build:devnode). */
export const DEVNODE_BUILD: boolean = import.meta.env.VITE_SKEIN_DEVNODE === '1'

/**
 * The scheme of the signing page. Always https, except in a development-node build, where a signing host under
 * .localhost is reached over plain http: browsers resolve those names to this machine only and treat them as secure
 * contexts, so passkeys work without a certificate. Release builds never take that branch.
 */
export function signingScheme(host: string, devnode: boolean = DEVNODE_BUILD): string {
  const name = checkSigningHost(host).replace(/:\d+$/, '')
  if (name === 'localhost' || (devnode && name.endsWith('.localhost'))) return 'http://'
  return 'https://'
}

/** The exact origin the signing page's messages come from. */
export function signingOrigin(host: string, devnode: boolean = DEVNODE_BUILD): string {
  return new URL(signingScheme(host, devnode) + checkSigningHost(host)).origin
}

/** The popup's address: https://<host>/signin/<request id>#nonce=<nonce>&key=<session public key>. */
export function signInURL(a: StartAnswer, sessionPub: string): string {
  const host = checkSigningHost(a.signing_host)
  if (!TOKEN.test(a.request_id) || !TOKEN.test(a.nonce) || !B64U.test(sessionPub)) throw new Error('The sign-in request is malformed')
  return signingScheme(host) + host + '/signin/' + a.request_id + '#nonce=' + a.nonce + '&key=' + sessionPub
}

/** Opens the blank sign-in popup. Call it synchronously in the click handler. Null means the browser blocked it. */
export function openSignInPopup(open: (url: string, name: string, features: string) => unknown): PopupLike | null {
  return (open('about:blank', POPUP_NAME, POPUP_FEATURES) as PopupLike | null) ?? null
}

export interface StartDeps { post: Post; popup: PopupLike; tier: DeviceTier; persist?: KeyPersistence; subtle?: SubtleCrypto }

/** Makes and keeps the session key, opens the sign-in at the backend, and points the popup at the signing page. */
export async function startPasskeySignIn(d: StartDeps): Promise<Expected> {
  const pair = await makeSessionKey(d.subtle)
  const pub = base64url(await exportPublicKey(pair, d.subtle))
  await keepSessionKey(pair, d.tier, d.persist)
  const answer = await d.post<StartAnswer>('/auth/passkey/start', { session_pub: pub, tier: d.tier })
  const url = signInURL(answer, pub)
  const origin = signingOrigin(answer.signing_host)
  lastSignInURL = url
  d.popup.location.replace(url)
  return { origin, requestId: answer.request_id, nonce: answer.nonce }
}

/** What the popup may answer: the certificate, or a cancel ({t:"cancel", request_id, nonce}, G2-FX12). */
export type PopupAnswer = { kind: 'cert'; cert: string } | { kind: 'cancel' }

/**
 * The popup's answer in a message event, or null unless it comes from the exact signing origin and that popup window
 * and names the request id and nonce this page opened. A cancel passes the same checks as a certificate.
 */
export function acceptPopupMessage(ev: Pick<MessageEvent, 'origin' | 'source' | 'data'>, popup: PopupLike, exp: Expected): PopupAnswer | null {
  if (ev.origin !== exp.origin || ev.source !== (popup as unknown)) return null
  const d = ev.data as { t?: unknown; request_id?: unknown; nonce?: unknown; cert?: unknown } | null
  if (!d || typeof d !== 'object' || d.request_id !== exp.requestId || d.nonce !== exp.nonce) return null
  if (d.t === 'cancel') return { kind: 'cancel' }
  if (d.t !== 'skein-signin') return null
  return typeof d.cert === 'string' && B64U.test(d.cert) ? { kind: 'cert', cert: d.cert } : null
}

/** The certificate in a message event, or null unless it is exactly the expected popup's answer. */
export function acceptSignInMessage(ev: Pick<MessageEvent, 'origin' | 'source' | 'data'>, popup: PopupLike, exp: Expected): string | null {
  const a = acceptPopupMessage(ev, popup, exp)
  return a?.kind === 'cert' ? a.cert : null
}

export interface MessageTarget {
  addEventListener(type: 'message', h: (ev: MessageEvent) => void): void
  removeEventListener(type: 'message', h: (ev: MessageEvent) => void): void
}

/**
 * Listens for the popup's answer; the first accepted certificate or cancel ends the listening. A cancel only resets the
 * pending sign-in (onCancel): it is not a sign-out and touches no session or key. Returns a stop function.
 */
export function listenForCertificate(win: MessageTarget, popup: PopupLike, exp: Expected, onCert: (cert: string) => void, onCancel?: () => void): () => void {
  const h = (ev: MessageEvent) => {
    const a = acceptPopupMessage(ev, popup, exp)
    if (a === null || (a.kind === 'cancel' && !onCancel)) return
    win.removeEventListener('message', h)
    if (a.kind === 'cert') onCert(a.cert)
    else onCancel?.()
  }
  win.addEventListener('message', h)
  return () => win.removeEventListener('message', h)
}

/** Hands the certificate to the GUI backend. A failed request counts as no answer. */
export async function finishWithCertificate(post: Post, cert: string): Promise<ResultAnswer | null> {
  try { return await post<ResultAnswer>('/auth/passkey/result', { cert }) } catch { return null }
}

/** Asks what became of the sign-in ("I finished signing in"). A failed request counts as no answer. */
export async function checkPasskeyResult(get: <T>(path: string) => Promise<T>): Promise<ResultAnswer | null> {
  try { return await get<ResultAnswer>('/auth/passkey/result') } catch { return null }
}

/** What the page shows after the popup reports a cancel: try again; the existing session and key stay. */
export function onCancelled(): { kind: 'message'; text: string } {
  return { kind: 'message', text: 'The sign-in was cancelled. You can try again.' }
}

export type ReturnAction = { kind: 'enter' } | { kind: 'message'; text: string }

export function onResult(r: ResultAnswer | null): ReturnAction {
  if (r?.signed_in && r.state === 'done') return { kind: 'enter' }
  switch (r?.state) {
    case 'refused': return { kind: 'message', text: 'The sign-in was refused. Try again.' }
    case 'pending': return { kind: 'message', text: 'Finish signing in in the sign-in window.' }
    case 'waiting': return { kind: 'message', text: 'Your account is still being set up here. Try again in a moment.' }
    case 'expired': return { kind: 'message', text: 'The sign-in expired. Start again.' }
    default: return { kind: 'message', text: 'Sign-in is unavailable right now. Try again.' }
  }
}

export type BeginResult = { kind: 'blocked' } | { kind: 'opened'; popup: PopupLike; expected: Expected } | { kind: 'error'; message: string; tierMismatch: boolean }

export interface BeginDeps {
  open: (url: string, name: string, features: string) => unknown
  post: Post
  tier: DeviceTier
  persist?: KeyPersistence
  subtle?: SubtleCrypto
}

/** The click handler's work: the popup first (synchronously), then the sign-in. Errors close the popup and drop the key. */
export function beginPasskeySignIn(d: BeginDeps): Promise<BeginResult> {
  const popup = openSignInPopup(d.open)
  if (!popup) return Promise.resolve({ kind: 'blocked' })
  return startPasskeySignIn({ post: d.post, popup, tier: d.tier, persist: d.persist, subtle: d.subtle }).then(
    (expected): BeginResult => ({ kind: 'opened', popup, expected }),
    async (x: unknown): Promise<BeginResult> => {
      popup.close()
      await dropSessionKey(d.persist)
      return { kind: 'error', message: (x as Error).message, tierMismatch: (x as { code?: string }).code === 'tier_mismatch' }
    })
}

/** The signing address of the sign-in this page last opened, so a closed tab can be opened again. */
let lastSignInURL = ''

/**
 * Opens the pending sign-in address again, under the same popup name. In a browser that reuses the named
 * popup, or opens one if the person closed it. In the desktop app the same address is handed to the system
 * browser again. Does nothing before a sign-in has been opened. Does not create a new nonce or request.
 */
export function reopenSignInPopup(open: (url: string, name: string, features: string) => unknown): PopupLike | null {
  if (!lastSignInURL) return null
  return (open(lastSignInURL, POPUP_NAME, POPUP_FEATURES) as PopupLike | null) ?? null
}
