import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { base64url, currentSessionKey, dropSessionKey, exportPublicKey, keepSessionKey, makeSessionKey, resetSessionKeyForTests, restoreSessionKey, UNSUPPORTED_KEY, type KeyPersistence } from './sessionKey'

import { api } from './api'

const originalGet = api.get
const originalPost = api.post


/** A fake SubtleCrypto that records what it was asked for. */
function fakeSubtle(opts: { fail?: boolean; extractable?: boolean } = {}) {
  const calls: unknown[][] = []
  const pub = { type: 'public', extractable: true, usages: ['verify'], algorithm: { name: 'Ed25519' } } as unknown as CryptoKey
  const subtle = {
    generateKey: async (...a: unknown[]) => {
      calls.push(a)
      if (opts.fail) throw new DOMException('Unrecognized name', 'NotSupportedError')
      const priv = { type: 'private', extractable: opts.extractable ?? a[1], usages: ['sign'], algorithm: { name: 'Ed25519' } } as unknown as CryptoKey
      return { privateKey: priv, publicKey: pub }
    },
    exportKey: async () => new Uint8Array(32).fill(7).buffer,
  } as unknown as SubtleCrypto
  return { subtle, calls }
}

/** Storage stubs that record every write. */
function instrumentedStorage() {
  const writes: string[] = []
  const store = (name: string) => ({ setItem: (k: string) => { writes.push(name + ':' + k) }, getItem: () => null, removeItem: () => {}, clear: () => {}, key: () => null, length: 0 })
  const idb = { open: () => { writes.push('indexedDB'); throw new Error('no') } }
  return { writes, localStorage: store('local'), sessionStorage: store('session'), indexedDB: idb }
}

function recordingPersistence(): KeyPersistence & { puts: number; clears: number; held: CryptoKeyPair | null } {
  const p = { puts: 0, clears: 0, held: null as CryptoKeyPair | null,
    put: async (k: CryptoKeyPair) => { p.puts++; p.held = k },
    get: async () => p.held,
    clear: async () => { p.clears++; p.held = null } }
  return p
}

afterEach(() => { resetSessionKeyForTests(); vi.unstubAllGlobals() })

describe('session key', () => {
  beforeEach(() => { vi.stubEnv('VITE_SKEIN_BACKEND', 'go') })
beforeEach(() => {
  api.get = vi.fn(async () => ({ user_id: null, needs_bootstrap: false, dev_login: false })) as typeof api.get
  api.post = vi.fn(async () => undefined) as typeof api.post
})
afterEach(() => { api.get = originalGet; api.post = originalPost })
  it('TestG2GuiPasskey_SessionKeyIsNonExtractableAndSignOnly', async () => {
    const { subtle, calls } = fakeSubtle()
    const pair = await makeSessionKey(subtle)
    expect(calls[0]).toEqual([{ name: 'Ed25519' }, false, ['sign', 'verify']])
    expect(pair.privateKey.extractable).toBe(false)
    expect(pair.privateKey.usages).toEqual(['sign'])
    // A real browser-grade key (Node's WebCrypto) behaves the same.
    const real = await makeSessionKey(crypto.subtle)
    expect(real.privateKey.extractable).toBe(false)
    expect(real.privateKey.usages).toEqual(['sign'])
    await expect(crypto.subtle.exportKey('pkcs8', real.privateKey)).rejects.toThrow()
  })

  it('TestG2GuiPasskey_PublicKeyExportIsStable', async () => {
    const pair = await makeSessionKey(crypto.subtle)
    const a = await exportPublicKey(pair, crypto.subtle)
    const b = await exportPublicKey(pair, crypto.subtle)
    expect(a.length).toBe(32)
    expect(base64url(a)).toBe(base64url(b))
    expect(base64url(a)).toMatch(/^[A-Za-z0-9_-]{43}$/)
  })

  it('TestG2GuiPasskey_NoEd25519IsRefusedWithAPlainMessage', async () => {
    await expect(makeSessionKey(fakeSubtle({ fail: true }).subtle)).rejects.toThrow(UNSUPPORTED_KEY)
    await expect(makeSessionKey(fakeSubtle({ extractable: true }).subtle)).rejects.toThrow(UNSUPPORTED_KEY)
  })

  it('TestG2GuiPasskey_SharedTierKeepsTheKeyInMemoryOnly', async () => {
    const st = instrumentedStorage()
    vi.stubGlobal('localStorage', st.localStorage)
    vi.stubGlobal('sessionStorage', st.sessionStorage)
    vi.stubGlobal('indexedDB', st.indexedDB)
    const persist = recordingPersistence()
    const pair = await makeSessionKey(crypto.subtle)
    await keepSessionKey(pair, 'shared', persist)
    expect(currentSessionKey()).toBe(pair)
    expect(persist.puts).toBe(0)
    expect(st.writes).toEqual([])
  })

  it('TestG2GuiPasskey_PersonalTierMayStoreTheHandle', async () => {
    const persist = recordingPersistence()
    const pair = await makeSessionKey(crypto.subtle)
    await keepSessionKey(pair, 'personal', persist)
    expect(persist.puts).toBe(1)
    resetSessionKeyForTests()
    expect(await restoreSessionKey(persist)).toBe(pair)
  })

  it('TestG2GuiPasskey_SignOutDropsTheKey', async () => {
    vi.stubGlobal('location', { reload: vi.fn() })
    const { signOut } = await import('./session')
    const { api } = await import('./api')
    const pair = await makeSessionKey(crypto.subtle)
    await keepSessionKey(pair, 'shared')
    await signOut()
    expect(api.post).toHaveBeenCalledWith('/auth/logout')
    expect(currentSessionKey()).toBeNull()
    const persist = recordingPersistence()
    await keepSessionKey(pair, 'personal', persist)
    await dropSessionKey(persist)
    expect(persist.held).toBeNull()
    expect(currentSessionKey()).toBeNull()
  })

  it('TestG2GuiPasskey_ReloadReportIsSentOnceWithoutAKey', async () => {
    const { probeSession, resetReloadReportForTests } = await import('./session')
    const { api } = await import('./api')
    const post = vi.mocked(api.post)
    post.mockClear()
    resetReloadReportForTests()
    await probeSession()
    await probeSession()
    expect(post.mock.calls.filter((c) => c[0] === '/auth/passkey/reload')).toHaveLength(1)
    // With a key in memory the page does not report a reload.
    post.mockClear()
    resetReloadReportForTests()
    await keepSessionKey(await makeSessionKey(crypto.subtle), 'shared')
    await probeSession()
    expect(post.mock.calls.filter((c) => c[0] === '/auth/passkey/reload')).toHaveLength(0)
  })
})
