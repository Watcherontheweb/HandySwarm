import { rawGlob } from '../testRaw'
import { describe, expect, it } from 'vitest'
import { refusalOf, turnRefusalMessage } from './turnApi'

// G4-30: every turn refusal the node can give becomes one plain sentence. No code, no internals, nothing about the model
// host reaches the person.

const sources = rawGlob(import.meta.url, ['./turnApi.ts'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>
const code = (s: string) => s.replace(/^\s*(\/\/|\*|\/\*\*).*$/gm, '')

// Every code the node's turn routes answer with (api/turn.go: turnCode and the convErr codes) and the turn service's
// own refusals (cmd/skein-node: turns off, gateway not ready, pool full).
export const NODE_CODES = [
  'stale_lease', 'tools_not_allowed', 'consumed', 'superseded', 'lease_superseded', 'session_ended', 'credential_revoked',
  'not_entitled', 'no_lease', 'refused', 'unavailable', 'method_not_allowed', 'not_found', 'bad_request', 'pop_refused',
  'unknown_session', 'turns_off', 'gateway_not_ready', 'pool_full',
]

describe('turn refusal sentences (G4-30)', () => {
  it('TestG4Refusal_Superseded', () => {
    expect(turnRefusalMessage('superseded')).toBe('A newer request replaced this one.')
  })

  it('TestG4Refusal_SessionEndedAsksToSignInAgain', () => {
    for (const c of ['session_ended', 'unknown_session', 'credential_revoked']) {
      expect(turnRefusalMessage(c)).toBe('Your session has ended. Please sign in again.')
    }
  })

  it('TestG4Refusal_GatewayNotReadyOrTurnsOff', () => {
    for (const c of ['gateway_not_ready', 'turns_off', 'unavailable']) {
      expect(turnRefusalMessage(c)).toBe('The assistant is not available right now.')
    }
  })

  it('TestG4Refusal_PoolFull', () => {
    expect(turnRefusalMessage('pool_full')).toBe('The assistant is busy; please ask again in a moment.')
  })

  it('TestG4Refusal_StaleLease', () => {
    expect(turnRefusalMessage('stale_lease')).toBe('A newer request replaced this one.')
  })

  it('TestG4Refusal_LeaseSuperseded', () => {
    expect(turnRefusalMessage('lease_superseded')).toBe('A newer request replaced this one.')
  })

  it('TestG4Refusal_Consumed', () => {
    expect(turnRefusalMessage('consumed')).toBe('This request was already answered.')
  })

  it('TestG4Refusal_NotEntitled', () => {
    expect(turnRefusalMessage('not_entitled')).toBe('You do not have permission to ask the assistant here.')
  })

  it('TestG4Refusal_NoLease', () => {
    expect(turnRefusalMessage('no_lease')).toBe('This conversation is not ready for a request yet.')
  })

  it('TestG4Refusal_ToolsNotAllowed', () => {
    expect(turnRefusalMessage('tools_not_allowed')).toBe('The assistant could not do that.')
  })

  it('TestG4Refusal_BadRequest', () => {
    expect(turnRefusalMessage('bad_request')).toBe('The request could not be understood.')
  })

  it('TestG4Refusal_MethodNotAllowed', () => {
    expect(turnRefusalMessage('method_not_allowed')).toBe('The turn could not be run.')
  })

  it('TestG4Refusal_NotFound', () => {
    expect(turnRefusalMessage('not_found')).toBe('That turn is no longer available.')
  })

  it('TestG4Refusal_PopRefused', () => {
    expect(turnRefusalMessage('pop_refused')).toBe('Your session could not be confirmed. Please sign in again.')
  })

  it('TestG4Refusal_Refused', () => {
    expect(turnRefusalMessage('refused')).toBe('The turn could not be run.')
  })

  it('TestG4Refusal_UnknownCodeFallsBack', () => {
    for (const c of [undefined, null, '', 'something_new', 'model refused', 'model error', 'The turn failed', 'The stream ended early', 'gateway: completion failed', '__proto__', 'constructor', 'toString']) {
      expect(turnRefusalMessage(c as string | undefined | null)).toBe('The turn could not be run.')
    }
  })

  it('TestG4Refusal_NoRawCodeShown', () => {
    for (const c of [...NODE_CODES, 'something_new', 'model refused', 'anything at all']) {
      const s = turnRefusalMessage(c)
      expect(s).not.toContain(c)
      expect(s).not.toContain('_')
      expect(s).toMatch(/^[A-Z].*\.$/)
      expect(s.toLowerCase()).not.toMatch(/gateway|\bpool\b|\blease\b|\bhost\b|model|\bnode\b|token|\bcode\b/)
    }
  })

  it('TestG4Refusal_RefusalOfReadsTheNodeAnswerAndStatus', async () => {
    // the node's own body names the code
    expect(await refusalOf(new Response(JSON.stringify({ error: 'superseded' }), { status: 400 }))).toBe('A newer request replaced this one.')
    // the GUI server relays a fixed sentence and the status only
    expect(await refusalOf(new Response(JSON.stringify({ error: 'The turn is not in a state that takes this' }), { status: 409 }))).toBe('A newer request replaced this one.')
    expect(await refusalOf(new Response(JSON.stringify({ error: 'the node is not answering' }), { status: 503 }))).toBe('The assistant is not available right now.')
    expect(await refusalOf(new Response(JSON.stringify({ error: 'No such turn' }), { status: 404 }))).toBe('That turn is no longer available.')
    expect(await refusalOf(new Response('not json', { status: 400 }))).toBe('The request could not be understood.')
    expect(await refusalOf(new Response('', { status: 418 }))).toBe('The turn could not be run.')
    expect(await refusalOf(new Response(JSON.stringify({ error: 7 }), { status: 500 }))).toBe('The turn could not be run.')
  })

  it('TestG4Refusal_SourceHasNoTimerPollingOrRetry', () => {
    const src = code(sources['./turnApi.ts'])
    for (const bad of ['setTimeout', 'setInterval', 'requestAnimationFrame', 'Date.now', 'new Date']) expect(src).not.toContain(bad)
  })
})
