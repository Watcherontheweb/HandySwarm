/**
 * The turn stream and its Cancel (G4-11). The GUI backend proxies the node's turn API under /api/turn/*: POST
 * /turn/request starts a turn, POST /turn/{id}/stream is NDJSON (one event per line: started, chunk, done, failed or
 * canceled, with the fields type, text and error), and POST /turn/{id}/cancel ends it. The page signs every call with
 * its session key, but over the NODE's method and path (POST and /v1/turn/...), not the /api path: the server only
 * relays the nonce and signature and the node checks them against its own route. signedTurnPost and openTurnStream do it.
 *
 * Nothing here waits: there is no timer, no debounce and no confirm step, so Cancel acts the moment it is called.
 */
export const TURN_REQUEST_PATH = '/turn/request'

const TURN_ID = /^[A-Za-z0-9_-]{1,128}$/

function turnId(id: string): string {
  if (!TURN_ID.test(id)) throw new Error('Bad turn id')
  return id
}

export const turnStreamPath = (id: string) => '/turn/' + turnId(id) + '/stream'
export const turnCancelPath = (id: string) => '/turn/' + turnId(id) + '/cancel'

export type TurnEventType = 'started' | 'chunk' | 'card' | 'done' | 'failed' | 'canceled'
export interface TurnRouteMeta {
  handler: 'frontman' | 'specialist'
  role_label: string
  category: string
  delegated: boolean
  fallback?: boolean
  fallback_reason?: string
  engine_id?: string
  model?: string
  reason?: string
  capability?: CapabilityReport
}

export interface CapabilityGap {
  capability: string
  message: string
  recommendation: string
  alternatives?: string[]
  setup_offer?: string
}

export interface CapabilityReport {
  needs: string[]
  chosen_engine?: string
  routed_engine?: string
  gaps?: CapabilityGap[]
  plain_summary?: string
  setup_needs_you?: boolean
}
export interface TurnEvent { type: TurnEventType; text?: string; error?: string; route?: TurnRouteMeta }
/** The page's own action when the request was accepted; the stream may take a moment to say "started". */
export interface TurnRequested { type: 'requested' }

// 'card' (G5-27b): a new tool proposal waits; it changes nothing about the turn itself.
const EVENT_TYPES: readonly string[] = ['started', 'chunk', 'card', 'done', 'failed', 'canceled']

/** One stream line as an event, or null for a blank line, bad JSON or a type outside the five. Only the three fields are kept. */
export function parseTurnLine(line: string): TurnEvent | null {
  const s = line.trim()
  if (!s) return null
  let v: unknown
  try { v = JSON.parse(s) } catch { return null }
  if (typeof v !== 'object' || v === null) return null
  const o = v as Record<string, unknown>
  if (typeof o.type !== 'string' || !EVENT_TYPES.includes(o.type)) return null
  const ev: TurnEvent = { type: o.type as TurnEventType }
  if (typeof o.text === 'string') ev.text = o.text
  if (typeof o.error === 'string') ev.error = o.error
  if (typeof o.route === 'object' && o.route !== null) {
    const r = o.route as Record<string, unknown>
    if ((r.handler === 'frontman' || r.handler === 'specialist') && typeof r.role_label === 'string' && typeof r.category === 'string' && typeof r.delegated === 'boolean') {
      ev.route = {
        handler: r.handler,
        role_label: r.role_label,
        category: r.category,
        delegated: r.delegated,
        ...(typeof r.fallback === 'boolean' ? { fallback: r.fallback } : {}),
        ...(typeof r.fallback_reason === 'string' ? { fallback_reason: r.fallback_reason } : {}),
        ...(typeof r.engine_id === 'string' ? { engine_id: r.engine_id } : {}),
        ...(typeof r.model === 'string' ? { model: r.model } : {}),
        ...(typeof r.reason === 'string' ? { reason: r.reason } : {}),
        ...(r.capability && typeof r.capability === 'object' ? { capability: r.capability as CapabilityReport } : {}),
      }
    }
  }
  return ev
}

export type TurnStatus = 'idle' | 'running' | 'done' | 'failed' | 'canceled'
export interface TurnState { status: TurnStatus; chunks: string[]; error: string | null; route?: TurnRouteMeta }
export const initialTurn: TurnState = { status: 'idle', chunks: [], error: null }

/** Folds one event into the state. Once a turn has ended nothing changes it, so a late chunk never reopens it. */
export function turnReduce(s: TurnState, ev: TurnEvent | TurnRequested): TurnState {
  if (s.status === 'done' || s.status === 'failed' || s.status === 'canceled') return s
  switch (ev.type) {
    case 'requested':
      return { ...s, status: 'running' }
    case 'started':
      return { ...s, status: 'running', ...(ev.route ? { route: ev.route } : {}) }
    case 'chunk':
      return { ...s, status: 'running', chunks: ev.text ? [...s.chunks, ev.text] : s.chunks }
    case 'done':
      return { ...s, status: 'done' }
    case 'failed':
      return { ...s, status: 'failed', error: ev.error ?? 'The turn failed' }
    case 'canceled':
      return { ...s, status: 'canceled' }
    default:
      // 'card' (G5-27b) says a new tool proposal waits; the turn's own state does not change.
      return s
  }
}

/** Cancel is offered only while a turn runs. */
export const cancelVisible = (s: TurnState): boolean => s.status === 'running'

/** Reads NDJSON events from a response body as each network chunk arrives; a last line with no newline still counts. */
export async function* readTurnEvents(body: ReadableStream<Uint8Array>): AsyncGenerator<TurnEvent> {
  const reader = body.getReader()
  const dec = new TextDecoder()
  let buf = ''
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (value) buf += dec.decode(value, { stream: !done })
      let nl: number
      while ((nl = buf.indexOf('\n')) >= 0) {
        const ev = parseTurnLine(buf.slice(0, nl))
        buf = buf.slice(nl + 1)
        if (ev) yield ev
      }
      if (done) break
    }
    const last = parseTurnLine(buf + dec.decode())
    if (last) yield last
  } finally {
    reader.releaseLock()
  }
}

type Post = (path: string, body: unknown) => Promise<unknown>

/** Starts a turn and returns its id. */
export async function requestTurn(post: Post, body: { conversation: string; prompt: string }): Promise<string> {
  const a = (await post(TURN_REQUEST_PATH, body)) as { id?: unknown } | null
  if (!a || typeof a.id !== 'string' || !TURN_ID.test(a.id)) throw new Error('The node did not start the turn')
  return a.id
}

/** Cancels at once: the call is made before this returns. */
export function cancelTurn(post: Post, id: string): Promise<unknown> {
  return post(turnCancelPath(id), {})
}

/** The node path a page path maps to. The page signs this path, because the node checks the target against its route. */
export const nodeTurnTarget = (path: string): string => '/v1' + path

/** One signed POST to the turn proxy. The proof headers carry a fresh node nonce and the signature over POST and the node path. */
async function signedTurnFetch(path: string, body: unknown, signal?: AbortSignal): Promise<Response> {
  const { currentSessionKey } = await import('./sessionKey')
  const { popHeaders } = await import('./pop')
  const { api } = await import('./api')
  const key = currentSessionKey()
  if (!key) throw new Error('No session key to sign with')
  const proof = await popHeaders(key.privateKey, async () => (await api.get<{ nonce: string }>('/auth/pop-nonce')).nonce, 'POST', nodeTurnTarget(path))
  const headers = { 'X-Skein-Request': '1', 'Content-Type': 'application/json', ...proof }
  return fetch('/api' + path, { method: 'POST', headers, credentials: 'same-origin', body: JSON.stringify(body), signal })
}

/** The Post for requestTurn and cancelTurn: a signed POST that answers the JSON body. */
export async function signedTurnPost(path: string, body: unknown): Promise<unknown> {
  const res = await signedTurnFetch(path, body)
  if (!res.ok) throw new Error(await refusalOf(res))
  return res.json()
}

const TURN_FALLBACK_OPEN = 'The turn stream could not be opened'

/** Opens the stream of turn id: a signed POST whose answer is NDJSON. */
export async function openTurnStream(id: string, signal?: AbortSignal): Promise<ReadableStream<Uint8Array>> {
  const res = await signedTurnFetch(turnStreamPath(id), {}, signal)
  if (!res.ok || !res.body) throw new Error(res.ok ? TURN_FALLBACK_OPEN : await refusalOf(res))
  return res.body
}

// ---------------------------------------------------------------- refusal sentences (G4-30)

/**
 * One plain sentence for each refusal the node can give a turn (api/turn.go turnCode and the convErr codes, and the
 * turn service's own refusals). The person sees the sentence, never the code, and nothing about the model host.
 * A code that is not listed falls back to the last sentence.
 */
export const TURN_FALLBACK = 'The turn could not be run.'

const REFUSALS: Readonly<Record<string, string>> = Object.freeze({
  superseded: 'A newer request replaced this one.',
  lease_superseded: 'A newer request replaced this one.',
  stale_lease: 'A newer request replaced this one.',
  session_ended: 'Your session has ended. Please sign in again.',
  unknown_session: 'Your session has ended. Please sign in again.',
  credential_revoked: 'Your session has ended. Please sign in again.',
  pop_refused: 'Your session could not be confirmed. Please sign in again.',
  gateway_not_ready: 'The assistant is not available right now.',
  turns_off: 'The assistant is not available right now.',
  unavailable: 'The assistant is not available right now.',
  pool_full: 'The assistant is busy; please ask again in a moment.',
  consumed: 'This request was already answered.',
  not_entitled: 'You do not have permission to ask the assistant here.',
  no_lease: 'This conversation is not ready for a request yet.',
  tools_not_allowed: 'The assistant could not do that.',
  bad_request: 'The request could not be understood.',
  not_found: 'That turn is no longer available.',
  refused: TURN_FALLBACK,
  method_not_allowed: TURN_FALLBACK,
})

/** The sentence for a refusal code (or for the error text of a failed stream); anything unknown is the fallback. */
export function turnRefusalMessage(code: string | null | undefined): string {
  if (typeof code !== 'string') return TURN_FALLBACK
  return Object.prototype.hasOwnProperty.call(REFUSALS, code) ? REFUSALS[code] : TURN_FALLBACK
}

/** The sentence a status stands for when the answer carries no code of the node's: the GUI server relays its own fixed text. */
function statusCode(status: number): string {
  switch (status) {
    case 409: return 'stale_lease'
    case 404: return 'not_found'
    case 503: return 'unavailable'
    case 400: case 413: return 'bad_request'
    case 401: case 403: return 'pop_refused'
    default: return ''
  }
}

/**
 * The sentence for a refused turn call: the node's code in the answer when it is there, else what the status stands for.
 * Reads the answer once; it never retries.
 */
export async function refusalOf(res: Response): Promise<string> {
  let code = ''
  try {
    const body = (await res.json()) as { error?: unknown } | null
    if (body && typeof body.error === 'string') code = body.error
  } catch { /* no body, or not JSON */ }
  if (typeof code === 'string' && Object.prototype.hasOwnProperty.call(REFUSALS, code)) return REFUSALS[code]
  return turnRefusalMessage(statusCode(res.status))
}
