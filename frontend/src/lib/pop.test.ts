import { rawGlob } from '../testRaw'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { CONNECT_METHOD, CONNECT_PATH, FRAME_METHOD, FRAME_PREFIX, POP_LABEL, popHeaders, popPath, popPreimage, signPoP, wsConnectFrame, wsFramePoP } from './pop'
import { popChannel } from './ws'
import { keepSessionKey, makeSessionKey, resetSessionKeyForTests } from './sessionKey'

// The golden vectors the Go side checks too (backend/internal/server/passkey_fx9_test.go).
const fixture = JSON.parse(Object.values(rawGlob(import.meta.url, './pop-vectors.json', { query: '?raw', import: 'default', eager: true }) as Record<string, string>)[0]) as {
  label: string; seed_hex: string; public_key: string; connect: { method: string; path: string }; frame: { method: string; prefix: string }
  vectors: { nonce: string; method: string; path: string; preimage_hex: string; sig: string }[]
}
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')
const fromHex = (h: string) => Uint8Array.from(h.match(/../g)!.map((x) => parseInt(x, 16)))

afterEach(() => { resetSessionKeyForTests(); vi.unstubAllGlobals(); vi.unstubAllEnvs() })

const dec = (b: Uint8Array) => new TextDecoder().decode(b)
const unb64 = (s: string) => Uint8Array.from(atob(s.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0))
const verify = (pub: CryptoKey, sig: string, msg: string) => crypto.subtle.verify({ name: 'Ed25519' }, pub, unb64(sig), new TextEncoder().encode(msg))

describe('proof of possession', () => {
  it('TestG2GuiPasskey_PoPInputIsTheG227LabelledBytes', () => {
    // Fixed vectors, byte for byte the Go session.PopPreimage format.
    expect(dec(popPreimage('n0nce-A', 'GET', '/api/auth/session'))).toBe('skein-pop-v1|n0nce-A|GET|/api/auth/session')
    expect(dec(popPreimage('n0nce-A', 'GET', 'ws/connect'))).toBe('skein-pop-v1|n0nce-A|GET|ws/connect')
    expect(dec(popPreimage('n0nce-A', 'FRAME', 'frame/message.send'))).toBe('skein-pop-v1|n0nce-A|FRAME|frame/message.send')
    const base = dec(popPreimage('n1', 'GET', '/api/x'))
    expect(dec(popPreimage('n2', 'GET', '/api/x'))).not.toBe(base)
    expect(dec(popPreimage('n1', 'POST', '/api/x'))).not.toBe(base)
    expect(dec(popPreimage('n1', 'GET', '/api/y'))).not.toBe(base)
    expect(popPath('/api/jobs?x=1#f')).toBe('/api/jobs')
  })

  it('TestG2GuiPasskey_PoPSignaturesVerify', async () => {
    const pair = await makeSessionKey(crypto.subtle)
    const sig = await signPoP(pair.privateKey, 'n1', 'GET', '/api/x')
    expect(sig).toMatch(/^[A-Za-z0-9_-]{86}$/)
    expect(await verify(pair.publicKey, sig, 'skein-pop-v1|n1|GET|/api/x')).toBe(true)
    expect(await verify(pair.publicKey, sig, 'skein-pop-v1|n1|GET|/api/y')).toBe(false)

    let fetched = 0
    const h = await popHeaders(pair.privateKey, async () => { fetched++; return 'fresh-1' }, 'get', '/api/jobs?page=2')
    expect(fetched).toBe(1)
    expect(h['X-Skein-Pop-Nonce']).toBe('fresh-1')
    expect(await verify(pair.publicKey, h['X-Skein-Pop-Sig'], 'skein-pop-v1|fresh-1|GET|/api/jobs')).toBe(true)

    const c = await wsConnectFrame(pair.privateKey, 'w1')
    expect(c.t).toBe('pop')
    expect(await verify(pair.publicKey, c.sig, 'skein-pop-v1|w1|GET|ws/connect')).toBe(true)
    const f = await wsFramePoP(pair.privateKey, 'w2', 'message.send')
    expect(await verify(pair.publicKey, f.sig, 'skein-pop-v1|w2|FRAME|frame/message.send')).toBe(true)
  })

  it('TestG2GuiPasskey_WebsocketProvesAtConnectAndPerStateChangingFrame', async () => {
    const pair = await makeSessionKey(crypto.subtle)
    const ch = popChannel(pair.privateKey)
    expect(ch.open()).toEqual([{ t: 'pop_nonce' }])
    // Events before the proof are not the handshake's.
    expect(await ch.receive({ t: 'message.created' })).toEqual({ consumed: false, send: [] })
    const first = await ch.receive({ t: 'pop_nonce', nonce: 'c1' })
    expect(first.consumed).toBe(true)
    const proof = first.send[0] as { t: string; nonce: string; sig: string }
    expect(proof.t).toBe('pop')
    expect(proof.nonce).toBe('c1')
    expect(await verify(pair.publicKey, proof.sig, 'skein-pop-v1|c1|GET|ws/connect')).toBe(true)

    // A state-changing frame asks for a fresh nonce, then goes out with its own proof.
    expect(ch.frame({ t: 'message.send', body: 'hi' })).toEqual([{ t: 'pop_nonce' }])
    const out = await ch.receive({ t: 'pop_nonce', nonce: 'f1' })
    const sent = out.send[0] as { t: string; body: string; pop: { nonce: string; sig: string } }
    expect(sent.t).toBe('message.send')
    expect(sent.body).toBe('hi')
    expect(sent.pop.nonce).toBe('f1')
    expect(await verify(pair.publicKey, sent.pop.sig, 'skein-pop-v1|f1|FRAME|frame/message.send')).toBe(true)
    // A stray nonce with nothing waiting sends nothing.
    expect(await ch.receive({ t: 'pop_nonce', nonce: 'f2' })).toEqual({ consumed: true, send: [] })
  })

  it('TestG2FX9_PopLabelsMatchTheSharedFixture', async () => {
    expect(POP_LABEL).toBe(fixture.label)
    expect([CONNECT_METHOD, CONNECT_PATH]).toEqual([fixture.connect.method, fixture.connect.path])
    expect([FRAME_METHOD, FRAME_PREFIX]).toEqual([fixture.frame.method, fixture.frame.prefix])
    const pkcs8 = new Uint8Array([...fromHex('302e020100300506032b657004220420'), ...fromHex(fixture.seed_hex)])
    const key = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, false, ['sign'])
    expect(fixture.vectors.length).toBeGreaterThanOrEqual(4)
    for (const v of fixture.vectors) {
      expect(hex(popPreimage(v.nonce, v.method, v.path)), v.nonce).toBe(v.preimage_hex)
      expect(await signPoP(key, v.nonce, v.method, v.path), v.nonce).toBe(v.sig)
    }
    const c = await wsConnectFrame(key, 'n-0003')
    expect(c.sig).toBe(fixture.vectors.find((v) => v.nonce === 'n-0003')!.sig)
    const f = await wsFramePoP(key, 'n-0004', 'message.send')
    expect(f.sig).toBe(fixture.vectors.find((v) => v.nonce === 'n-0004')!.sig)
  })

  it('TestG2FX9_ApiAttachesProofHeadersToDataRequests', async () => {
    vi.stubEnv('VITE_SKEIN_BACKEND', 'go')
    const calls: { url: string; headers: Record<string, string> }[] = []
    vi.stubGlobal('fetch', async (url: string, init: { headers: Record<string, string> }) => {
      calls.push({ url, headers: init.headers })
      const body = url === '/api/auth/pop-nonce' ? { nonce: 'nonce-' + calls.length } : { ok: true }
      return { ok: true, status: 200, statusText: 'OK', text: async () => JSON.stringify(body) }
    })
    const { api } = await import('./api')
    // No key: no proof, no nonce request.
    await api.get('/jobs')
    expect(calls.map((c) => c.url)).toEqual(['/api/jobs'])
    expect(calls[0].headers['X-Skein-Pop-Sig']).toBeUndefined()
    calls.length = 0
    const pair = await makeSessionKey(crypto.subtle)
    await keepSessionKey(pair, 'shared')
    await api.get('/jobs?page=2')
    expect(calls.map((c) => c.url)).toEqual(['/api/auth/pop-nonce', '/api/jobs?page=2'])
    const h = calls[1].headers
    expect(h['X-Skein-Pop-Nonce']).toBe('nonce-1')
    expect(await verify(pair.publicKey, h['X-Skein-Pop-Sig'], 'skein-pop-v1|nonce-1|GET|/api/jobs')).toBe(true)
    // Sign-in routes and the nonce route itself carry no proof.
    calls.length = 0
    await api.post('/auth/passkey/start', {})
    await api.post('/auth/passkey/result', {})
    expect(calls.map((c) => c.url)).toEqual(['/api/auth/passkey/start', '/api/auth/passkey/result'])
  })
})
