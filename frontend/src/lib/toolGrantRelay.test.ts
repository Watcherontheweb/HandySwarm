import { rawGlob } from '../testRaw'
import { describe, expect, it } from 'vitest'
import {
  PREPARE_GRANT_PATH, DECIDE_GRANT_PATH, NODE_PREPARE_GRANT_TARGET, NODE_DECIDE_GRANT_TARGET, GRANT_OPTIONS, MAX_MINUTES,
  prepareToolGrant, decideToolGrant, validMinutes, type GrantEnv,
} from './toolGrantRelay'

// G5-09: the page's two relay calls for a tool grant. Each carries a fresh node nonce and the session key's proof for POST
// and the node's own path. Nothing waits or retries.

const sources = rawGlob(import.meta.url, ['./toolGrantRelay.ts'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>
const code = (s: string) => s.replace(/^\s*(\/\/|\*|\/\*\*).*$/gm, '')
const digest = async (d: Uint8Array) => new Uint8Array(await crypto.subtle.digest('SHA-256', d as BufferSource))
const prepared = { prepare_id: 'prep-1', entry_hash: 'hash-1', challenge: 'Y2hhbGxlbmdl', credential_id: 'Y3JlZC0x' }

interface Sent { path: string; headers: Record<string, string>; body: unknown }
function env(answer: unknown = prepared) {
  const sent: Sent[] = []
  const signed: string[] = []
  let n = 0
  const e: GrantEnv = {
    getNonce: async () => 'nonce-' + ++n,
    signPoP: async (nonce, method, target) => { signed.push(nonce + '|' + method + '|' + target); return 'sig-' + nonce },
    post: async (path, headers, body) => { sent.push({ path, headers, body }); return answer },
    digest,
  }
  return { e, sent, signed }
}

describe('tool grant relay (G5-09)', () => {
  it('TestG5GrantRelay_PathsAndOptions', () => {
    expect(PREPARE_GRANT_PATH).toBe('/tool-grant/prepare')
    expect(DECIDE_GRANT_PATH).toBe('/tool-grant/decide')
    expect(NODE_PREPARE_GRANT_TARGET).toBe('/v1/tool-grant/prepare')
    expect(NODE_DECIDE_GRANT_TARGET).toBe('/v1/tool-grant/decide')
    expect([...GRANT_OPTIONS]).toEqual(['once', 'time', 'always', 'modified', 'deny'])
    expect(MAX_MINUTES).toBe(15)
  })

  it('TestG5GrantRelay_PrepareSignsTheNodePathAndPostsTheProposal', async () => {
    const { e, sent, signed } = env()
    expect(await prepareToolGrant(e, { proposal_id: 'p-1', option: 'once' })).toEqual(prepared)
    expect(signed).toEqual(['nonce-1|POST|/v1/tool-grant/prepare'])
    expect(sent).toEqual([{ path: '/tool-grant/prepare', headers: { 'X-Skein-Pop-Nonce': 'nonce-1', 'X-Skein-Pop-Sig': 'sig-nonce-1' }, body: { proposal_id: 'p-1', option: 'once' } }])
  })

  it('TestG5GrantRelay_TimeOptionCarriesTheMinutes', async () => {
    const { e, sent } = env()
    await prepareToolGrant(e, { proposal_id: 'p-1', option: 'time', minutes: 15 })
    expect(sent[0].body).toEqual({ proposal_id: 'p-1', option: 'time', minutes: 15 })
  })

  it('TestG5GrantRelay_PrepareRefusesBadAsksBeforeAnyCall', async () => {
    const bad = [
      { proposal_id: '', option: 'once' }, { proposal_id: 'p-1', option: 'deny' }, { proposal_id: 'p-1', option: 'other' },
      { proposal_id: 'p-1', option: 'time' }, { proposal_id: 'p-1', option: 'time', minutes: 0 }, { proposal_id: 'p-1', option: 'time', minutes: 16 },
      { proposal_id: 'p-1', option: 'time', minutes: 2.5 }, { proposal_id: 'p-1', option: 'once', minutes: 3 },
    ]
    for (const b of bad) {
      const { e, sent } = env()
      await expect(prepareToolGrant(e, b as never)).rejects.toThrow()
      expect(sent).toEqual([])
    }
    expect(validMinutes(1)).toBe(true)
    expect(validMinutes(15)).toBe(true)
    expect(validMinutes(16)).toBe(false)
    expect(validMinutes(0)).toBe(false)
  })

  it('TestG5GrantRelay_PrepareRefusesAnAnswerThatIsNotAPreparedEntry', async () => {
    for (const bad of [null, {}, { ...prepared, prepare_id: '' }, { ...prepared, challenge: 7 }, { ...prepared, credential_id: undefined }, { ...prepared, entry_hash: '' }]) {
      await expect(prepareToolGrant(env(bad).e, { proposal_id: 'p-1', option: 'once' })).rejects.toThrow()
    }
  })

  it('TestG5GrantRelay_DecideUsesAFreshNonceAndTheDecidePath', async () => {
    const { e, sent, signed } = env({ entry_hash: 'hash-1' })
    const body = { prepare_id: 'prep-1', proposal_id: 'p-1', option: 'once' as const, assertion: { credential_id: 'a', authenticator_data: 'b', client_data_json: 'c', signature: 'd' } }
    expect(await decideToolGrant(e, body)).toBe('hash-1')
    expect(signed).toEqual(['nonce-1|POST|/v1/tool-grant/decide'])
    expect(sent).toEqual([{ path: '/tool-grant/decide', headers: { 'X-Skein-Pop-Nonce': 'nonce-1', 'X-Skein-Pop-Sig': 'sig-nonce-1' }, body }])
  })

  it('TestG5GrantRelay_AFailureIsNotSwallowed', async () => {
    const { e } = env()
    e.post = async () => { throw new Error('409') }
    await expect(prepareToolGrant(e, { proposal_id: 'p-1', option: 'once' })).rejects.toThrow()
    await expect(decideToolGrant(e, { prepare_id: 'x', proposal_id: 'p-1', option: 'once', assertion: { credential_id: 'a', authenticator_data: 'b', client_data_json: 'c', signature: 'd' } })).rejects.toThrow()
    await expect(decideToolGrant(env({}).e, { prepare_id: 'x', proposal_id: 'p-1', option: 'once', assertion: { credential_id: 'a', authenticator_data: 'b', client_data_json: 'c', signature: 'd' } })).rejects.toThrow()
  })

  it('TestG5GrantRelay_SourceHasNoTimers', () => {
    const src = code(sources['./toolGrantRelay.ts'])
    for (const bad of ['setTimeout', 'setInterval', 'requestAnimationFrame', 'Date.now', 'new Date']) expect(src).not.toContain(bad)
  })
})
