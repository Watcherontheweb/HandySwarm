import type { GatewayEvent } from './types'
import { currentSessionKey } from './sessionKey'
import { wsConnectFrame, wsFramePoP } from './pop'
import { isLockedFrame, notifyLocked } from './idleLock'
import { api } from './api'
import { ApiError } from './apiError'
import { startIdleLockReporter, stopIdleLockReporter } from './session'

/**
 * Gateway for real-time events. It handles the event subset declared as GatewayEvent.
 *
 *  - mock: events come from the in-page mock gateway (src/mock/gateway.ts). MOCKED.
 *  - go:   `ws(s)://<same host>/ws`, authenticated by the same HttpOnly session cookie the browser sends on the
 *          upgrade request. HARDENED: no `?token=` in the URL, because proxies
 *          and access logs keep query strings. The Go server must check the Origin header on upgrade.
 */
type Handler = (ev: GatewayEvent) => void

/** The gateway URL for a page location: wss:// on an https page (TLS), ws:// on plain loopback http. */
export function gatewayURL(loc: { protocol: string; host: string }): string {
  return `${loc.protocol === 'https:' ? 'wss' : 'ws'}://${loc.host}/ws`
}
let stop: (() => void) | null = null

/**
 * Whether this page must use the HTTP long-poll gateway instead of a WebSocket. The Windows desktop window serves
 * the page from the embedded browser's asset origin (http://wails.localhost), and that browser engine never hands
 * WebSocket connections to the app, so ws://wails.localhost/ws never reaches the node and READY never arrives.
 * Ordinary HTTP requests do reach the node, so those windows poll POST /api/gateway/poll for the same events.
 */
export function usesPollGateway(loc: { hostname: string }): boolean {
  return loc.hostname === 'wails.localhost'
}

interface PollAnswer { cursor: string; events: GatewayEvent[]; closed?: string }

/**
 * Long-poll gateway loop: opens a subscription (the first answer carries READY), then keeps asking for the next
 * events. A dead cursor ("ended"/"resync") or a failed request opens a fresh subscription after a short backoff.
 */
export function startPollGateway(onEvent: Handler, post: (cursor: string) => Promise<PollAnswer>, wait: (ms: number) => Promise<void> = (ms) => new Promise((r) => setTimeout(r, ms))) {
  let closed = false
  const run = async () => {
    let cursor = ''
    let backoff = 0
    while (!closed) {
      let ans: PollAnswer
      try {
        ans = await post(cursor)
      } catch (e) {
        if (closed) return
        if (e instanceof ApiError && e.status === 423) { closed = true; notifyLocked(); return }
        if (e instanceof ApiError && e.status === 401) cursor = ''
        await wait(Math.min(30_000, 500 * 2 ** backoff++))
        continue
      }
      if (closed) return
      backoff = 0
      for (const ev of ans.events ?? []) {
        if (isLockedFrame(ev)) { closed = true; notifyLocked(); return }
        onEvent(ev)
      }
      if (ans.closed) {
        cursor = ''
        if (ans.closed === 'ended') await wait(1000)
        continue
      }
      cursor = ans.cursor
    }
  }
  void run()
  return () => { closed = true }
}

export async function connectGateway(onEvent: Handler): Promise<void> {
  if (stop) return
  if (import.meta.env.VITE_SKEIN_BACKEND !== 'go') { // literal check so the Go build drops the mock chunk
    const { connect } = await import('../mock/gateway')
    stop = connect(onEvent)
    return
  }
  if (usesPollGateway(location)) {
    // Passkey sessions prove possession on every poll through the ordinary API proof headers (api.post adds them).
    const stopPoll = startPollGateway(onEvent, (cursor) => api.post<PollAnswer>('/gateway/poll', { cursor }))
    startIdleLockReporter()
    stop = () => { stopPoll(); stopIdleLockReporter() }
    return
  }
  let socket: WebSocket | null = null
  let retry = 0
  let closed = false
  const open = () => {
    const s = new WebSocket(gatewayURL(location))
    socket = s
    const key = currentSessionKey()
    const pop = key ? popChannel(key.privateKey) : null
    s.onopen = () => { retry = 0; for (const f of pop?.open() ?? []) s.send(JSON.stringify(f)) }
    s.onmessage = async (m) => {
      let msg: unknown
      try { msg = JSON.parse(String(m.data)) } catch { return /* ignore malformed frame */ }
      if (isLockedFrame(msg)) { closed = true; notifyLocked(); return } // idle lock (G2-50): no reconnect, no more events
      if (pop) {
        const r = await pop.receive(msg as PopMessage)
        for (const f of r.send) s.send(JSON.stringify(f))
        if (r.consumed) return
      }
      onEvent(msg as GatewayEvent)
    }
    s.onclose = (ev) => {
      if (ev?.reason === 'locked') { closed = true; notifyLocked(); return }
      if (!closed) setTimeout(open, Math.min(30_000, 500 * 2 ** retry++))
    }
  }
  open()
  startIdleLockReporter()
  stop = () => { closed = true; socket?.close(); stopIdleLockReporter() }
}

export function disconnectGateway() { stop?.(); stop = null }

type PopMessage = { t?: string; nonce?: string }
export interface PopChannel {
  /** Frames to send when the socket opens: a request for the connect nonce. */
  open(): object[]
  /** Handles a frame from the server; consumed frames are the proof exchange's, not events. */
  receive(msg: PopMessage): Promise<{ consumed: boolean; send: object[] }>
  /** Queues a state-changing frame and returns the nonce request to send for it. */
  frame(f: { t: string; [k: string]: unknown }): object[]
}

/**
 * Proof of possession over the gateway (G2-44): nonces are answered in order, so the first {"t":"pop_nonce"} answer
 * is spent on the connect proof ({"t":"pop"} over WS/ws.connect) and each later one on the oldest waiting frame,
 * which goes out as {...frame, "pop":{nonce,sig}} over WS/<frame type>. Each nonce is used once.
 */
export function popChannel(key: CryptoKey, subtle?: SubtleCrypto): PopChannel {
  let proved = false
  const waiting: { t: string; [k: string]: unknown }[] = []
  return {
    open: () => [{ t: 'pop_nonce' }],
    async receive(msg) {
      if (msg?.t !== 'pop_nonce' || typeof msg.nonce !== 'string') return { consumed: false, send: [] }
      if (!proved) { proved = true; return { consumed: true, send: [await wsConnectFrame(key, msg.nonce, subtle)] } }
      const f = waiting.shift()
      if (!f) return { consumed: true, send: [] }
      return { consumed: true, send: [{ ...f, pop: await wsFramePoP(key, msg.nonce, f.t, subtle) }] }
    },
    frame(f) { waiting.push(f); return [{ t: 'pop_nonce' }] },
  }
}
