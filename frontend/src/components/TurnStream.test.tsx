import { rawGlob } from '../testRaw'
import { describe, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import {
  TURN_REQUEST_PATH, turnStreamPath, turnCancelPath, parseTurnLine, initialTurn, turnReduce, cancelVisible,
  readTurnEvents, requestTurn, cancelTurn, nodeTurnTarget, type TurnState,
} from '../lib/turnApi'
import { TurnStreamView } from './TurnStream'

// G4-11: the turn stream view and the Cancel button. The pure parts (lines, reducer, paths) are tested as functions;
// the view is rendered to markup. Nothing here uses a timer: cancel must act the moment it is pressed.

const sources = rawGlob(import.meta.url, ['../lib/turnApi.ts', './TurnStream.tsx'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>
const code = (s: string) => s.replace(/^\s*(\/\/|\*|\/\*\*).*$/gm, '')

const run = (...evs: Parameters<typeof turnReduce>[1][]): TurnState => evs.reduce(turnReduce, initialTurn)
const view = (state: TurnState, onCancel: () => void = () => {}) =>
  renderToStaticMarkup(<TurnStreamView state={state} onCancel={onCancel} t={(s) => s} />)

describe('turn api (G4-11)', () => {
  it('TestG4TurnApi_PathsAreTheProxyRoutes', () => {
    expect(TURN_REQUEST_PATH).toBe('/turn/request')
    expect(turnStreamPath('turn-1')).toBe('/turn/turn-1/stream')
    expect(turnCancelPath('turn-1')).toBe('/turn/turn-1/cancel')
    expect(() => turnStreamPath('../x')).toThrow()
    expect(() => turnCancelPath('a/b')).toThrow()
  })

  it('TestG4TurnApi_ParsesOnlyTheFiveEventTypes', () => {
    expect(parseTurnLine('{"type":"started"}')).toEqual({ type: 'started' })
    expect(parseTurnLine('{"type":"chunk","text":"Hi"}')).toEqual({ type: 'chunk', text: 'Hi' })
    expect(parseTurnLine('{"type":"failed","error":"boom"}')).toEqual({ type: 'failed', error: 'boom' })
    expect(parseTurnLine('{"type":"done"}')).toEqual({ type: 'done' })
    expect(parseTurnLine('{"type":"canceled"}')).toEqual({ type: 'canceled' })
    expect(parseTurnLine('{"type":"shell","text":"rm"}')).toBeNull()
    expect(parseTurnLine('not json')).toBeNull()
    expect(parseTurnLine('')).toBeNull()
    expect(parseTurnLine('{"type":"chunk","text":"a","extra":1}')).toEqual({ type: 'chunk', text: 'a' })
  })

  it('TestG4TurnApi_ReducerFollowsTheStream', () => {
    expect(initialTurn.status).toBe('idle')
    expect(run({ type: 'requested' }).status).toBe('running')
    const s = run({ type: 'requested' }, { type: 'started' }, { type: 'chunk', text: 'Hel' }, { type: 'chunk', text: 'lo' })
    expect(s.status).toBe('running')
    expect(s.chunks).toEqual(['Hel', 'lo'])
    expect(run({ type: 'requested' }, { type: 'chunk', text: 'a' }, { type: 'done' }).status).toBe('done')
    const f = run({ type: 'requested' }, { type: 'failed', error: 'boom' })
    expect(f.status).toBe('failed')
    expect(f.error).toBe('boom')
    expect(run({ type: 'requested' }, { type: 'canceled' }).status).toBe('canceled')
  })

  it('TestG4TurnApi_NothingAfterAnEndChangesIt', () => {
    const ended = run({ type: 'requested' }, { type: 'chunk', text: 'a' }, { type: 'canceled' })
    expect(turnReduce(ended, { type: 'chunk', text: 'late' })).toEqual(ended)
    expect(turnReduce(ended, { type: 'started' })).toEqual(ended)
    expect(turnReduce(ended, { type: 'done' })).toEqual(ended)
  })

  it('TestG4TurnApi_CancelIsOnlyOfferedWhileRunning', () => {
    expect(cancelVisible(initialTurn)).toBe(false)
    expect(cancelVisible(run({ type: 'requested' }))).toBe(true)
    expect(cancelVisible(run({ type: 'requested' }, { type: 'chunk', text: 'a' }))).toBe(true)
    for (const end of [{ type: 'done' }, { type: 'failed', error: 'x' }, { type: 'canceled' }] as const) {
      expect(cancelVisible(run({ type: 'requested' }, end))).toBe(false)
    }
  })

  it('TestG4TurnApi_EventsArriveAsEachChunkArrives', async () => {
    // A pull-based stream: the next network chunk is only produced once the reader asks for it, so an event that comes
    // out before the stream closes proves the reader does not buffer the whole body.
    const parts = ['{"type":"started"}\n{"type":"chu', 'nk","text":"A"}\n', '{"type":"done"}']
    let i = 0
    const body = new ReadableStream<Uint8Array>({
      pull(c) { if (i < parts.length) c.enqueue(new TextEncoder().encode(parts[i++])); else c.close() },
    }, { highWaterMark: 0 })
    const got: string[] = []
    for await (const ev of readTurnEvents(body)) got.push(ev.type + ':' + (ev.text ?? '') + ':' + i)
    expect(got).toEqual(['started::1', 'chunk:A:2', 'done::3'])
  })

  it('TestG4TurnApi_RequestReturnsTheTurnId', async () => {
    const post = vi.fn(async () => ({ id: 'turn-9' }))
    expect(await requestTurn(post, { conversation: 'conv-1', prompt: 'hello' })).toBe('turn-9')
    expect(post).toHaveBeenCalledWith('/turn/request', { conversation: 'conv-1', prompt: 'hello' })
    await expect(requestTurn(async () => ({}), { conversation: 'c', prompt: 'p' })).rejects.toThrow()
  })

  it('TestG4TurnApi_CancelCallsAtOnceWithNoDelay', () => {
    const post = vi.fn(async () => ({}))
    cancelTurn(post, 'turn-9') // not awaited: the call has to have been made by the time this returns
    expect(post).toHaveBeenCalledTimes(1)
    expect(post).toHaveBeenCalledWith('/turn/turn-9/cancel', {})
  })
})

describe('turn stream view (G4-11)', () => {
  it('TestG4TurnStream_ShowsChunksAsTheyArrive', () => {
    const html = view(run({ type: 'requested' }, { type: 'chunk', text: 'Hel' }, { type: 'chunk', text: 'lo <b>x</b>' }))
    expect(html).toContain('Hello &lt;b&gt;x&lt;/b&gt;')
    expect(html).not.toContain('<b>x</b>')
  })

  it('TestG4TurnStream_CancelButtonOnlyWhileRunning', () => {
    expect(view(run({ type: 'requested' }))).toContain('data-turn-cancel')
    expect(view(initialTurn)).not.toContain('data-turn-cancel')
    expect(view(run({ type: 'requested' }, { type: 'done' }))).not.toContain('data-turn-cancel')
    expect(view(run({ type: 'requested' }, { type: 'failed', error: 'boom' }))).not.toContain('data-turn-cancel')
    expect(view(run({ type: 'requested' }, { type: 'canceled' }))).not.toContain('data-turn-cancel')
  })

  it('TestG4TurnStream_EndedTurnsSaySo', () => {
    expect(view(run({ type: 'requested' }, { type: 'failed', error: 'boom' }))).toContain('The turn could not be run.') // G4-30: an unknown failure text is shown as the plain fallback
    expect(view(run({ type: 'requested' }, { type: 'canceled' }))).toContain('Canceled')
    expect(view(run({ type: 'requested' }, { type: 'done' }))).toContain('data-turn-done')
  })

  it('TestG4TurnStream_CancelHasNoConfirmAndNoDelay', () => {
    const text = Object.values(sources).map(code).join('\n')
    expect(text).not.toMatch(/setTimeout|setInterval|debounce|throttle|requestAnimationFrame|Date\.now|new Date/)
    expect(text).not.toMatch(/confirm\(|window\.confirm|alert\(|prompt\(|<dialog|role="(alert)?dialog"/)
  })
})

describe('the page signs the node route (G4-11)', () => {
  it('maps every page path to the node path the node checks the target against', () => {
    expect(nodeTurnTarget(TURN_REQUEST_PATH)).toBe('/v1/turn/request')
    expect(nodeTurnTarget(turnStreamPath('t-1'))).toBe('/v1/turn/t-1/stream')
    expect(nodeTurnTarget(turnCancelPath('t-1'))).toBe('/v1/turn/t-1/cancel')
  })
})

describe('turn stream failure sentences (G4-30)', () => {
  it('TestG4TurnStream_AFailedEventShowsAPlainSentenceNotTheCode', () => {
    for (const c of ['superseded', 'session_ended', 'pool_full', 'gateway_not_ready', 'model refused', 'model error', 'The node sent something unexpected', 'The stream ended early']) {
      const html = view(run({ type: 'requested' }, { type: 'failed', error: c }))
      expect(html).toContain('data-turn-failed')
      expect(html).not.toContain(c)
      expect(html).not.toContain('_')
    }
    expect(view(run({ type: 'requested' }, { type: 'failed', error: 'superseded' }))).toContain('A newer request replaced this one.')
    expect(view(run({ type: 'requested' }, { type: 'failed', error: 'session_ended' }))).toContain('Your session has ended. Please sign in again.')
    expect(view(run({ type: 'requested' }, { type: 'failed', error: 'pool_full' }))).toContain('The assistant is busy; please ask again in a moment.')
    expect(view(run({ type: 'requested' }, { type: 'failed' }))).toContain('The turn could not be run.')
  })

  it('TestG4TurnStream_SourceUsesTheSentencesAndNeverRetries', () => {
    const src = code(sources['./TurnStream.tsx'])
    expect(src).toContain('turnRefusalMessage')
    for (const bad of ['setTimeout', 'setInterval', 'requestAnimationFrame', 'Date.now', 'new Date']) expect(src).not.toContain(bad)
  })
})

describe('turn stream reports its events to the chat (G5-27b)', () => {
  const src = () => code(sources['./TurnStream.tsx'])

  it('TestG5bTurnStream_ReportsEveryEventItReads', async () => {
    const { forwardTurnEvents } = await import('./TurnStream')
    const { onTurnEvent } = await import('../lib/toolProposals')
    async function* lines() { yield { type: 'started' as const }; yield { type: 'chunk' as const, text: 'a' }; yield { type: 'done' as const } }
    const heard: string[] = []
    const stop = onTurnEvent((ev) => heard.push(ev.type))
    const got: string[] = []
    for await (const ev of forwardTurnEvents(lines())) got.push(ev.type)
    stop()
    expect(got).toEqual(['started', 'chunk', 'done'])
    expect(heard).toEqual(['started', 'chunk', 'done'])
  })

  it('TestG5bTurnStream_ALostStreamIsReportedAsFailed', async () => {
    const { forwardTurnEvents } = await import('./TurnStream')
    const { onTurnEvent } = await import('../lib/toolProposals')
    async function* broken() { yield { type: 'started' as const }; throw new Error('lost') }
    const heard: string[] = []
    const stop = onTurnEvent((ev) => heard.push(ev.type))
    const got: string[] = []
    await expect((async () => { for await (const ev of forwardTurnEvents(broken())) got.push(ev.type) })()).rejects.toThrow('lost')
    stop()
    expect(got).toEqual(['started'])
    expect(heard).toEqual(['started', 'failed'])
  })

  it('TestG5bTurnStream_TheStreamUsesTheForwarderAndNoTimer', () => {
    expect(src()).toContain('forwardTurnEvents(')
    for (const bad of ['setInterval', 'setTimeout', 'requestAnimationFrame']) expect(src()).not.toContain(bad)
  })

  // The node can write a "card" line, but turnApi.ts readTurnEvents drops any line whose type it does not know
  // (parseTurnLine accepts only started, chunk, done, failed and canceled), and the GUI proxy
  // (backend/internal/server/turn_proxy.go, turnKnown) ends the stream with "failed" on an unknown type. Neither file
  // is owned by G5-27b, so a card event cannot reach the page yet.
  it('TestG5bTurnStream_CardEventReachesThePage', async () => {
    const { parseTurnLine, readTurnEvents, turnReduce, initialTurn } = await import('../lib/turnApi')
    expect(parseTurnLine('{"type":"card"}')).toEqual({ type: 'card' })
    const body = new Response('{"type":"started"}\n{"type":"card"}\n{"type":"done"}\n').body!
    const got: string[] = []
    for await (const ev of readTurnEvents(body)) got.push(ev.type)
    expect(got).toEqual(['started', 'card', 'done'])
    // A card leaves the turn's own state as it was.
    const running = turnReduce(initialTurn, { type: 'started' })
    expect(turnReduce(running, { type: 'card' })).toEqual(running)
  })
})
