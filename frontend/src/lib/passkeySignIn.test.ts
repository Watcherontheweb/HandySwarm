import { rawGlob } from '../testRaw'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { acceptPopupMessage, acceptSignInMessage, beginPasskeySignIn, onCancelled, checkSigningHost, finishWithCertificate, listenForCertificate, onResult, openSignInPopup, signInURL, signingOrigin, startPasskeySignIn, type Expected, type PopupLike, type StartAnswer } from './passkeySignIn'
import { currentSessionKey, keepSessionKey, makeSessionKey, resetSessionKeyForTests, type KeyPersistence } from './sessionKey'
import { ApiError } from './apiError'

const sources = rawGlob(import.meta.url, ['./sessionKey.ts', './passkeySignIn.ts', './pop.ts', './session.ts', './ws.ts', './api.ts', '../components/PasskeySignIn.tsx', '../components/Login.tsx'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>
const newSources = ['./sessionKey.ts', './passkeySignIn.ts', './pop.ts', '../components/PasskeySignIn.tsx']
const code = (s: string) => s.replace(/^\s*(\/\/|\*|\/\*\*).*$/gm, '')

afterEach(() => { resetSessionKeyForTests(); vi.unstubAllGlobals() })

const answer: StartAnswer = { signing_host: 'signer.tailnet-example', request_id: 'req_ABC-123', nonce: 'NoNcE_xyz-9' }

function fakePopup(): PopupLike & { urls: string[]; closes: number } {
  const p = { urls: [] as string[], closes: 0, closed: false, location: { replace: (u: string) => { p.urls.push(u) } }, close: () => { p.closes++; p.closed = true } }
  return p
}

function recordingPersistence(): KeyPersistence & { puts: number; clears: number } {
  const p = { puts: 0, clears: 0, put: async () => { p.puts++ }, get: async () => null, clear: async () => { p.clears++ } }
  return p
}

/** A window-like event target for the opener side. */
function fakeWindow() {
  const handlers = new Set<(ev: MessageEvent) => void>()
  return {
    handlers,
    addEventListener: (_t: 'message', h: (ev: MessageEvent) => void) => { handlers.add(h) },
    removeEventListener: (_t: 'message', h: (ev: MessageEvent) => void) => { handlers.delete(h) },
    fire: (ev: unknown) => { for (const h of Array.from(handlers)) h(ev as MessageEvent) },
  }
}

describe('passkey sign-in in a popup', () => {
  it('TestG2GuiPasskey_StartSendsThePublicKeyAndTierAndNoPassword', async () => {
    const post = vi.fn(async () => answer as never)
    await startPasskeySignIn({ post, popup: fakePopup(), tier: 'shared', subtle: crypto.subtle })
    const [path, body] = post.mock.calls[0] as unknown as [string, Record<string, unknown>]
    expect(path).toBe('/auth/passkey/start')
    expect(Object.keys(body).sort()).toEqual(['session_pub', 'tier'])
    expect(body.tier).toBe('shared')
    expect(body.session_pub).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(JSON.stringify(body)).not.toMatch(/password/i)
  })

  it('TestG2FX9_PopupGetsTheSignInURLWithTheKeyOnlyInTheFragment', async () => {
    const popup = fakePopup()
    const exp = await startPasskeySignIn({ post: async () => answer as never, popup, tier: 'shared', subtle: crypto.subtle })
    expect(popup.urls).toHaveLength(1)
    const url = new URL(popup.urls[0])
    const pub = new Uint8Array(await crypto.subtle.exportKey('raw', currentSessionKey()!.publicKey))
    const pubText = btoa(String.fromCharCode(...pub)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
    expect(url.protocol).toBe('https:')
    expect(url.pathname).toBe('/signin/req_ABC-123')
    expect(url.search).toBe('')
    expect(url.hash).toBe('#nonce=NoNcE_xyz-9&key=' + pubText)
    expect(url.pathname + url.search).not.toContain(pubText)
    expect(exp).toEqual({ origin: 'https://signer.tailnet-example', requestId: 'req_ABC-123', nonce: 'NoNcE_xyz-9' })
    expect(signingOrigin('signer.tailnet-example:443')).toBe('https://signer.tailnet-example')
    expect(signingOrigin('signer.tailnet-example:8443')).toBe('https://signer.tailnet-example:8443')
  })

  it('TestG2FX9_ThePageNeverNavigatesAway', () => {
    // Only the popup is pointed anywhere (popup.location.replace); the page's own location is never changed.
    for (const f of [...newSources, './api.ts', '../components/Login.tsx']) {
      expect(code(sources[f]), f).not.toMatch(/(?<![\w.])location\.(assign|replace)\(|location\.href\s*=|window\.location\s*=|<iframe|createElement\(['"]iframe/)
    }
    expect(code(sources['./passkeySignIn.ts'])).toMatch(/popup\.location\.replace\(url\)/)
    expect(code(sources['./passkeySignIn.ts'])).toMatch(/open\('about:blank'/)
  })

  it('TestG2GuiPasskey_BadSigningHostsAreRefused', async () => {
    for (const bad of ['192.0.2.10', '192.0.2.10:443', '[2001:db8::1]', '2001:db8::1', 'https://signer.example', 'javascript:alert(1)',
      'signer', 'signer.example/evil', 'user@' + 'signer.example', 'SIGNER.example', '', 'signer.example:99999', 'a..b']) {
      expect(() => checkSigningHost(bad), bad).toThrow()
      const popup = fakePopup()
      await expect(startPasskeySignIn({ post: async () => ({ ...answer, signing_host: bad }) as never, popup, tier: 'shared', subtle: crypto.subtle })).rejects.toThrow()
      expect(popup.urls).toHaveLength(0)
    }
    expect(() => signInURL({ ...answer, request_id: '../sign/x' }, 'k')).toThrow()
    expect(() => signInURL({ ...answer, nonce: 'a#b' }, 'k')).toThrow()
  })

  it('TestG2FX9_OpenerAcceptsOnlyTheExactPopupMessage', () => {
    const popup = fakePopup()
    const other = fakePopup()
    const exp: Expected = { origin: 'https://signer.tailnet-example', requestId: 'req_1', nonce: 'nonce_1' }
    const data = { t: 'skein-signin', request_id: 'req_1', nonce: 'nonce_1', cert: 'Y2VydA' }
    const ok = { origin: exp.origin, source: popup, data }
    expect(acceptSignInMessage(ok as never, popup, exp)).toBe('Y2VydA')
    for (const [name, ev] of Object.entries({
      'wrong origin': { ...ok, origin: 'https://evil.tailnet-example' },
      'origin with path': { ...ok, origin: exp.origin + '/' },
      'http origin': { ...ok, origin: 'http://signer.tailnet-example' },
      'wrong source': { ...ok, source: other },
      'no source': { ...ok, source: null },
      'wrong nonce': { ...ok, data: { ...data, nonce: 'nonce_2' } },
      'wrong request': { ...ok, data: { ...data, request_id: 'req_2' } },
      'wrong type': { ...ok, data: { ...data, t: 'other' } },
      'bad cert': { ...ok, data: { ...data, cert: 'a b' } },
      'string data': { ...ok, data: JSON.stringify(data) },
    })) expect(acceptSignInMessage(ev as never, popup, exp), name).toBeNull()

    const win = fakeWindow()
    const got: string[] = []
    listenForCertificate(win, popup, exp, (c) => { got.push(c) })
    win.fire({ ...ok, origin: 'https://evil.example' })
    win.fire({ ...ok, source: other })
    win.fire({ ...ok, data: { ...data, nonce: 'x' } })
    expect(got).toEqual([])
    expect(win.handlers.size).toBe(1)
    win.fire(ok as never)
    win.fire(ok as never)
    expect(got).toEqual(['Y2VydA'])
    expect(win.handlers.size).toBe(0)
  })

  it('TestG2FX9_BlockedPopupOffersARetryAndNeverNavigates', async () => {
    const post = vi.fn()
    expect(openSignInPopup(() => null)).toBeNull()
    const r = await beginPasskeySignIn({ open: () => null, post, tier: 'shared', subtle: crypto.subtle })
    expect(r).toEqual({ kind: 'blocked' })
    expect(post).not.toHaveBeenCalled()
    expect(currentSessionKey()).toBeNull()
    const tsx = sources['../components/PasskeySignIn.tsx']
    expect(tsx).toContain('data-passkey-retry')
    // The popup is opened synchronously on the click, before any await.
    const opened: string[][] = []
    const popup = fakePopup()
    await beginPasskeySignIn({ open: (...a: string[]) => { opened.push(a); return popup as never }, post: async () => answer as never, tier: 'shared', subtle: crypto.subtle })
    expect(opened).toEqual([['about:blank', 'skein-signin', 'popup,width=480,height=720']])
  })

  it('TestG2FX9_TierMismatchIsRefusedAndDropsTheKey', async () => {
    const popup = fakePopup()
    const persist = recordingPersistence()
    const post = async () => { throw new ApiError(403, 'This device is not registered as a personal device', 'tier_mismatch') }
    const r = await beginPasskeySignIn({ open: () => popup as never, post, tier: 'personal', persist, subtle: crypto.subtle })
    expect(r.kind).toBe('error')
    expect(r.kind === 'error' && r.tierMismatch).toBe(true)
    expect(popup.closes).toBe(1)
    expect(currentSessionKey()).toBeNull()
    expect(persist.clears).toBe(1)
  })

  it('TestG2FX9_PersonalStoresTheKeySharedStoresNothing', async () => {
    const persist = recordingPersistence()
    const r = await beginPasskeySignIn({ open: () => fakePopup() as never, post: async () => answer as never, tier: 'personal', persist, subtle: crypto.subtle })
    expect(r.kind).toBe('opened')
    expect(persist.puts).toBe(1)
    resetSessionKeyForTests()
    const writes: string[] = []
    const store = (n: string) => ({ setItem: (k: string) => { writes.push(n + k) }, getItem: () => null, removeItem: () => {}, clear: () => {}, key: () => null, length: 0 })
    vi.stubGlobal('localStorage', store('local:'))
    vi.stubGlobal('sessionStorage', store('session:'))
    vi.stubGlobal('indexedDB', { open: () => { writes.push('indexedDB'); throw new Error('no') }, databases: async () => [] })
    const shared = recordingPersistence()
    const r2 = await beginPasskeySignIn({ open: () => fakePopup() as never, post: async () => answer as never, tier: 'shared', persist: shared, subtle: crypto.subtle })
    expect(r2.kind).toBe('opened')
    expect(shared.puts).toBe(0)
    expect(writes).toEqual([])
    expect(currentSessionKey()).not.toBeNull()
  })

  it('TestG2FX9_TheCertificateGoesToTheBackend', async () => {
    const post = vi.fn(async () => ({ signed_in: true, state: 'done' }) as never)
    expect(await finishWithCertificate(post, 'Y2VydA')).toEqual({ signed_in: true, state: 'done' })
    expect(post).toHaveBeenCalledWith('/auth/passkey/result', { cert: 'Y2VydA' })
    const failing = vi.fn(async () => { throw new Error('offline') })
    expect(await finishWithCertificate(failing, 'Y2VydA')).toBeNull()
  })

  it('TestG2GuiPasskey_ReturnHandlesSuccessRefusalAndMissing', () => {
    expect(onResult({ signed_in: true, state: 'done' })).toEqual({ kind: 'enter' })
    expect(onResult({ signed_in: false, state: 'refused' }).kind).toBe('message')
    expect(onResult({ signed_in: false, state: 'expired' }).kind).toBe('message')
    expect(onResult(null).kind).toBe('message')
    expect(onResult({ signed_in: false, state: 'pending' }).kind).toBe('message')
  })

  it('TestG2GuiPasskey_NeverTouchesDocumentCookie', () => {
    for (const [f, src] of Object.entries(sources)) expect(src, f).not.toMatch(/document\s*\.\s*cookie/)
  })

  it('TestG2GuiPasskey_NewSourcesHaveNoTimers', () => {
    for (const f of newSources) expect(sources[f], f).not.toMatch(/setInterval|setTimeout/)
  })

  it('TestG2GuiPasskey_PasswordFormStillWorks', () => {
    const login = sources['../components/Login.tsx']
    expect(login).toContain('data-field="password"')
    expect(login).toContain('signIn(f.username, f.password)')
    expect(login).toContain('PasskeySignIn')
    expect(sources['./session.ts']).toMatch(/api\.post\('\/auth\/login', \{ username, password \}\)/)
  })

  it('TestG2FX9_TierIsPickedOnTheGUIDefaultingToShared', () => {
    const tsx = sources['../components/PasskeySignIn.tsx']
    expect(tsx).toMatch(/useState<DeviceTier>\('shared'\)/)
    expect(tsx).toContain('data-passkey-tier="shared"')
    expect(tsx).toContain('data-passkey-tier="personal"')
  })
})

describe('G2-FX12: a cancel from the popup', () => {
  const exp: Expected = { origin: 'https://signer.tailnet-example', requestId: 'req_1', nonce: 'nonce_1' }
  const cancel = { t: 'cancel', request_id: 'req_1', nonce: 'nonce_1' }
  const certData = { t: 'skein-signin', request_id: 'req_1', nonce: 'nonce_1', cert: 'Y2VydA' }

  it('TestG2FX12_CancelIsAcceptedOnlyAfterTheSameChecksAsTheCertificate', () => {
    const popup = fakePopup()
    const other = fakePopup()
    const ok = { origin: exp.origin, source: popup, data: cancel }
    expect(acceptPopupMessage(ok as never, popup, exp)).toEqual({ kind: 'cancel' })
    expect(acceptPopupMessage({ ...ok, data: certData } as never, popup, exp)).toEqual({ kind: 'cert', cert: 'Y2VydA' })
    expect(acceptSignInMessage(ok as never, popup, exp)).toBeNull()
    for (const [name, ev] of Object.entries({
      'wrong origin': { ...ok, origin: 'https://evil.tailnet-example' },
      'origin with path': { ...ok, origin: exp.origin + '/' },
      'wrong source': { ...ok, source: other },
      'no source': { ...ok, source: null },
      'wrong nonce': { ...ok, data: { ...cancel, nonce: 'nonce_2' } },
      'no nonce': { ...ok, data: { t: 'cancel', request_id: 'req_1' } },
      'wrong request': { ...ok, data: { ...cancel, request_id: 'req_2' } },
      'string data': { ...ok, data: JSON.stringify(cancel) },
    })) expect(acceptPopupMessage(ev as never, popup, exp), name).toBeNull()
  })

  it('TestG2FX12_ListenerResetsOnCancelAndIgnoresForgedCancels', () => {
    const popup = fakePopup()
    const win = fakeWindow()
    const certs: string[] = []
    let cancels = 0
    listenForCertificate(win, popup, exp, (c) => { certs.push(c) }, () => { cancels++ })
    win.fire({ origin: 'https://evil.example', source: popup, data: cancel })
    win.fire({ origin: exp.origin, source: popup, data: { ...cancel, nonce: 'forged' } })
    win.fire({ origin: exp.origin, source: fakePopup(), data: cancel })
    expect(cancels).toBe(0)
    expect(win.handlers.size).toBe(1)
    win.fire({ origin: exp.origin, source: popup, data: cancel })
    expect(cancels).toBe(1)
    expect(win.handlers.size).toBe(0)
    win.fire({ origin: exp.origin, source: popup, data: certData })
    expect(certs).toEqual([])
  })

  it('TestG2FX12_CancelIsNotASignOut', async () => {
    const persist = recordingPersistence()
    const pair = await makeSessionKey()
    await keepSessionKey(pair, 'personal', persist)
    const post = vi.fn()
    const popup = fakePopup()
    const win = fakeWindow()
    let cancels = 0
    listenForCertificate(win, popup, exp, () => { post('/auth/passkey/result') }, () => { cancels++ })
    win.fire({ origin: exp.origin, source: popup, data: cancel })
    expect(cancels).toBe(1)
    expect(currentSessionKey()).toBe(pair)
    expect(persist.clears).toBe(0)
    expect(post).not.toHaveBeenCalled()
    expect(onCancelled()).toEqual({ kind: 'message', text: 'The sign-in was cancelled. You can try again.' })
  })

  it('TestG2FX12_TheComponentsCancelPathNeverSignsOut', () => {
    const src = code(sources['../components/PasskeySignIn.tsx'])
    expect(src).toContain('onCancelled')
    expect(src).not.toMatch(/dropSessionKey|\/auth\/logout|signOut|logout\(/)
  })
})

describe('cancel closes the sign-in popup', () => {
  it('TestPasskeyCancelClosesThePopup', () => {
    const sign = sources['../components/PasskeySignIn.tsx']
    const lock = (rawGlob(import.meta.url, ['../components/LockScreen.tsx'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>)['../components/LockScreen.tsx']
    const idle = (rawGlob(import.meta.url, ['../components/IdleLockSetting.tsx'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>)['../components/IdleLockSetting.tsx']
    for (const [name, src] of [['sign-in', sign], ['unlock', lock], ['idle-limit', idle]] as const) {
      const cancelAt = src.indexOf('stop.current = null')
      expect(cancelAt, name).toBeGreaterThan(-1)
      expect(src, name).toMatch(/try \{ \(?popup\.current \?\? r\.popup\)?\.close\(\)|try \{ r\.popup\.close\(\)/)
    }
  })
})
