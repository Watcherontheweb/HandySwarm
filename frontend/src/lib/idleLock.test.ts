import { rawGlob } from '../testRaw'
import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  ACTIVITY_EVENTS, IDLE_CHOICES_MINUTES, REPORT_EVERY_MS, acceptUnlockMessage, beginUnlock, checkUnlock, guardLocked, idleChoices, isLocked,
  isLockedError, isLockedFrame, listenForUnlock, notifyLocked, onLocked, proofFreeWhileSignedIn, resetIdleLockForTests, saveIdleSetting,
  startActivityReporter, unlockAction, unlockURL, type UnlockExpected,
  LIMIT_POPUP_NAME, acceptLimitMessage, beginLimitChange, checkLimitChange, limitChangeAction, limitChangeKind, limitBody, listenForLimitChange,
} from './idleLock'
import { ApiError } from './apiError'
import type { PopupLike } from './passkeySignIn'

const sources = rawGlob(import.meta.url, ['./idleLock.ts', '../components/LockScreen.tsx', '../components/IdleLockSetting.tsx', './session.ts', './proofHeaders.ts', './ws.ts', '../main.tsx'],
  { query: '?raw', import: 'default', eager: true }) as Record<string, string>
const code = (s: string) => s.replace(/^\s*(\/\/|\*|\/\*\*).*$/gm, '')

afterEach(() => { resetIdleLockForTests(); vi.unstubAllGlobals() })

const answer = { signing_host: 'signer.tailnet-example', request_id: 'unl_ABC-123', nonce: 'NoNcE_xyz-9' }

function fakePopup(): PopupLike & { urls: string[]; closes: number } {
  const p = { urls: [] as string[], closes: 0, closed: false, location: { replace: (u: string) => { p.urls.push(u) } }, close: () => { p.closes++; p.closed = true } }
  return p
}

function fakeTarget() {
  const handlers = new Map<string, { h: () => void; opts: unknown }[]>()
  return {
    handlers,
    addEventListener: (t: string, h: () => void, opts?: unknown) => { handlers.set(t, [...(handlers.get(t) ?? []), { h, opts }]) },
    removeEventListener: (t: string, h: () => void) => { handlers.set(t, (handlers.get(t) ?? []).filter((x) => x.h !== h)) },
    fire: (t: string) => { for (const x of handlers.get(t) ?? []) x.h() },
  }
}

function fakeWindow() {
  const handlers = new Set<(ev: MessageEvent) => void>()
  return {
    handlers,
    addEventListener: (_t: 'message', h: (ev: MessageEvent) => void) => { handlers.add(h) },
    removeEventListener: (_t: 'message', h: (ev: MessageEvent) => void) => { handlers.delete(h) },
    fire: (ev: unknown) => { for (const h of Array.from(handlers)) h(ev as MessageEvent) },
  }
}

describe('idle lock', () => {
  it('TestG2IdleLock_ActivityCountsOnlyUserInput', async () => {
    const target = fakeTarget()
    let now = 1_000_000
    const report = vi.fn(async () => undefined)
    const stop = startActivityReporter({ target, now: () => now, report })
    expect([...target.handlers.keys()].sort()).toEqual([...ACTIVITY_EVENTS].sort())
    for (const [, hs] of target.handlers) for (const x of hs) expect(x.opts).toEqual({ passive: true, capture: true })
    target.fire('keydown')
    expect(report).toHaveBeenCalledTimes(1)
    now += REPORT_EVERY_MS - 1
    target.fire('pointerdown'); target.fire('wheel')
    expect(report).toHaveBeenCalledTimes(1)
    now += 1
    target.fire('touchstart')
    expect(report).toHaveBeenCalledTimes(2)
    expect(REPORT_EVERY_MS).toBe(30_000)
    // Nothing but these events reports: no visibility, focus, scroll or network event.
    for (const t of ['visibilitychange', 'focus', 'scroll', 'message', 'online']) expect(ACTIVITY_EVENTS).not.toContain(t)
    // A locked window reports nothing.
    notifyLocked()
    now += REPORT_EVERY_MS
    target.fire('keydown')
    expect(report).toHaveBeenCalledTimes(2)
    stop()
    for (const [, hs] of target.handlers) expect(hs).toHaveLength(0)
  })

  it('TestG2IdleLock_ReportErrorsAreQuietAndA423Locks', async () => {
    const target = fakeTarget()
    const locked = vi.fn()
    onLocked(locked)
    startActivityReporter({ target, now: () => 0, report: () => guardLocked(Promise.reject(new ApiError(423, 'locked'))) })
    target.fire('keydown')
    await Promise.resolve(); await Promise.resolve(); await Promise.resolve()
    expect(locked).toHaveBeenCalledTimes(1)
    expect(isLocked()).toBe(true)
  })

  it('TestG2IdleLock_LockHandlerFiresOnce', async () => {
    const h = vi.fn()
    onLocked(h)
    expect(isLockedError(new ApiError(423, 'locked'))).toBe(true)
    expect(isLockedError(new ApiError(401, 'Session ended'))).toBe(false)
    expect(isLockedError(new Error('x'))).toBe(false)
    await expect(guardLocked(Promise.reject(new ApiError(503, 'down')))).rejects.toThrow('down')
    expect(h).not.toHaveBeenCalled()
    await expect(guardLocked(Promise.reject(new ApiError(423, 'locked')))).rejects.toThrow('locked')
    notifyLocked()
    expect(h).toHaveBeenCalledTimes(1)
    await expect(guardLocked(Promise.resolve(7))).resolves.toBe(7)
  })

  it('TestG2IdleLock_WebsocketStopsContent', () => {
    expect(isLockedFrame({ t: 'locked' })).toBe(true)
    for (const m of [null, 'locked', { t: 'READY' }, { type: 'locked' }]) expect(isLockedFrame(m)).toBe(false)
    const ws = code(sources['./ws.ts'])
    expect(ws).toMatch(/isLockedFrame\(msg\)/)
    expect(ws).toMatch(/notifyLocked\(\)/)
  })

  it('TestG2IdleLock_UnlockAndSignOutNeedNoProof', () => {
    for (const p of ['/auth/unlock/start', '/auth/unlock/result', '/auth/logout']) expect(proofFreeWhileSignedIn(p)).toBe(true)
    for (const p of ['/auth/activity', '/jobs', '/settings/idle-lock', '/auth/unlock', '/auth/unlock/startx/../x', '/auth/session']) expect(proofFreeWhileSignedIn(p), p).toBe(false)
    const s = code(sources['./proofHeaders.ts'])
    expect(s).toMatch(/proofFreeWhileSignedIn\(path\)/)
    expect(s).toMatch(/guardLocked\(/)
    expect(s).toMatch(/locked/)
  })

  it('TestG2IdleLock_UnlockURL', () => {
    expect(unlockURL(answer)).toBe('https://signer.tailnet-example/signin/unlock/unl_ABC-123#nonce=NoNcE_xyz-9')
    for (const bad of [{ ...answer, signing_host: '192.0.2.10' }, { ...answer, signing_host: 'https://x.example' }, { ...answer, request_id: 'a/b' },
      { ...answer, nonce: 'n&key=x' }, { ...answer, request_id: '' }]) expect(() => unlockURL(bad)).toThrow()
  })

  it('TestG2IdleLock_UnlockReusesThePopupFlow', async () => {
    const order: string[] = []
    const popup = fakePopup()
    const open = vi.fn((u: string, n: string) => { order.push('open ' + u + ' ' + n); return popup })
    const post = vi.fn(async (p: string) => { order.push('post ' + p); return answer as never })
    const r = await beginUnlock({ open, post })
    expect(order).toEqual(['open about:blank skein-unlock', 'post /auth/unlock/start'])
    expect(r.kind).toBe('opened')
    if (r.kind !== 'opened') return
    expect(popup.urls).toEqual([unlockURL(answer)])
    expect(r.expected).toEqual({ origin: 'https://signer.tailnet-example', requestId: answer.request_id, nonce: answer.nonce })
    // Blocked: nothing posted, no navigation.
    const post2 = vi.fn()
    expect(await beginUnlock({ open: () => null, post: post2 })).toEqual({ kind: 'blocked' })
    expect(post2).not.toHaveBeenCalled()
    // A failed start closes the popup.
    const p3 = fakePopup()
    const r3 = await beginUnlock({ open: () => p3, post: async () => { throw new ApiError(503, 'Unlock is unavailable') } })
    expect(r3).toEqual({ kind: 'error', message: 'Unlock is unavailable' })
    expect(p3.closes).toBe(1)
  })

  it('TestG2IdleLock_PopupMessagesNeedTheExactOriginPopupAndRequest', () => {
    const popup = fakePopup()
    const exp: UnlockExpected = { origin: 'https://signer.tailnet-example', requestId: answer.request_id, nonce: answer.nonce }
    const good = { origin: exp.origin, source: popup, data: { t: 'skein-unlock', request_id: exp.requestId, nonce: exp.nonce } }
    expect(acceptUnlockMessage(good as never, popup, exp)).toBe('unlocked')
    expect(acceptUnlockMessage({ ...good, data: { ...good.data, t: 'cancel' } } as never, popup, exp)).toBe('cancel')
    for (const ev of [{ ...good, origin: 'https://evil.example' }, { ...good, source: fakePopup() }, { ...good, data: { ...good.data, nonce: 'x' } },
      { ...good, data: { ...good.data, request_id: 'x' } }, { ...good, data: { ...good.data, t: 'skein-signin' } }, { ...good, data: null }]) {
      expect(acceptUnlockMessage(ev as never, popup, exp)).toBeNull()
    }
    const win = fakeWindow()
    const done = vi.fn(); const cancel = vi.fn()
    listenForUnlock(win, popup, exp, done, cancel)
    win.fire({ ...good, origin: 'https://evil.example' })
    expect(done).not.toHaveBeenCalled()
    win.fire(good)
    win.fire(good)
    expect(done).toHaveBeenCalledTimes(1)
    expect(win.handlers.size).toBe(0)
  })

  it('TestG2IdleLock_ResultActions', async () => {
    expect(unlockAction({ state: 'done', unlocked: true })).toEqual({ kind: 'unlocked' })
    expect(unlockAction({ state: 'done', unlocked: false }).kind).toBe('message')
    for (const s of ['pending', 'refused', 'expired'] as const) expect(unlockAction({ state: s, unlocked: false }).kind).toBe('message')
    expect(unlockAction(null)).toEqual({ kind: 'message', text: 'Unlock is unavailable right now. Try again.' })
    expect(await checkUnlock(async () => { throw new Error('x') })).toBeNull()
    const get = vi.fn(async () => ({ state: 'done', unlocked: true }) as never)
    expect(await checkUnlock(get)).toEqual({ state: 'done', unlocked: true })
    expect(get).toHaveBeenCalledWith('/auth/unlock/result')
  })

  it('TestG2IdleLock_NeverOnlyInSoloMode', async () => {
    expect(IDLE_CHOICES_MINUTES).toEqual([1, 5, 10, 15, 30, 60, 120, 240])
    expect(idleChoices(false).map((c) => c.value)).toEqual(['1', '5', '10', '15', '30', '60', '120', '240'])
    expect(idleChoices(true).map((c) => c.value)).toContain('never')
    expect(idleChoices(false).map((c) => c.value)).not.toContain('never')
    const put = vi.fn(async () => undefined as never)
    expect(await saveIdleSetting(put, '5')).toBe('saved')
    expect(put).toHaveBeenLastCalledWith('/settings/idle-lock', { limit_ms: 300_000, never: false })
    // G2-50b: never never goes through the node path; it needs the passkey.
    expect(await saveIdleSetting(put, 'never')).toBe('needs_passkey')
    for (const bad of ['0', '241', '2.5', '', 'forever']) await expect(saveIdleSetting(put, bad)).rejects.toThrow()
    expect(put).toHaveBeenCalledTimes(1)
    // The backend refusing a raise on the node path (409) sends the person to the passkey.
    const put409 = vi.fn(async () => { throw new ApiError(409, 'Raising the limit needs your passkey') })
    expect(await saveIdleSetting(put409, '60')).toBe('needs_passkey')
    await expect(saveIdleSetting(async () => { throw new ApiError(403, 'no') }, '60')).rejects.toThrow('no')
  })

  it('TestG2IdleLock50b_LowerGoesStraightThroughRaiseNeedsThePasskey', () => {
    const at15 = { limit_ms: 900_000, never: false, never_allowed: true }
    expect(limitChangeKind(at15, '5')).toBe('lower')
    expect(limitChangeKind(at15, '15')).toBe('same')
    expect(limitChangeKind(at15, '60')).toBe('raise')
    expect(limitChangeKind(at15, 'never')).toBe('raise')
    const atNever = { limit_ms: 0, never: true, never_allowed: true }
    expect(limitChangeKind(atNever, '240')).toBe('lower')
    expect(limitChangeKind(atNever, 'never')).toBe('same')
    expect(limitBody('60')).toEqual({ limit_ms: 3_600_000, never: false })
    expect(limitBody('never')).toEqual({ limit_ms: 0, never: true })
    for (const bad of ['0', '241', 'x']) expect(() => limitBody(bad)).toThrow()
  })

  it('TestG2IdleLock50b_RaiseOpensThePasskeyPopup', async () => {
    const order: string[] = []
    const popup = fakePopup()
    const open = vi.fn((u: string, n: string) => { order.push('open ' + u + ' ' + n); return popup })
    const post = vi.fn(async (p: string, b: unknown) => { order.push('post ' + p + ' ' + JSON.stringify(b)); return answer as never })
    const r = await beginLimitChange({ open, post }, '60')
    expect(order).toEqual(['open about:blank ' + LIMIT_POPUP_NAME, 'post /settings/idle-lock/start {"limit_ms":3600000,"never":false}'])
    expect(r.kind).toBe('opened')
    if (r.kind !== 'opened') return
    expect(popup.urls).toEqual([unlockURL(answer)])
    expect(r.expected).toEqual({ origin: 'https://signer.tailnet-example', requestId: answer.request_id, nonce: answer.nonce })
    await beginLimitChange({ open: () => fakePopup(), post }, 'never')
    expect(post).toHaveBeenLastCalledWith('/settings/idle-lock/start', { limit_ms: 0, never: true })
    // Blocked: nothing posted, and this window never navigates (the caller shows "Try again").
    const post2 = vi.fn()
    expect(await beginLimitChange({ open: () => null, post: post2 }, '60')).toEqual({ kind: 'blocked' })
    expect(post2).not.toHaveBeenCalled()
    // A refused start or a bad value closes the popup.
    const p3 = fakePopup()
    expect(await beginLimitChange({ open: () => p3, post: async () => { throw new ApiError(403, 'Never is only for a household of one') } }, 'never'))
      .toEqual({ kind: 'error', message: 'Never is only for a household of one' })
    expect(p3.closes).toBe(1)
    const p4 = fakePopup(); const post4 = vi.fn()
    expect((await beginLimitChange({ open: () => p4, post: post4 }, '999')).kind).toBe('error')
    expect(post4).not.toHaveBeenCalled()
    expect(p4.closes).toBe(1)
  })

  it('TestG2IdleLock50b_LimitPopupMessagesNeedTheExactOriginPopupAndRequest', () => {
    const popup = fakePopup()
    const exp: UnlockExpected = { origin: 'https://signer.tailnet-example', requestId: answer.request_id, nonce: answer.nonce }
    const good = { origin: exp.origin, source: popup, data: { t: 'skein-idle-limit', request_id: exp.requestId, nonce: exp.nonce } }
    expect(acceptLimitMessage(good as never, popup, exp)).toBe('done')
    expect(acceptLimitMessage({ ...good, data: { ...good.data, t: 'cancel' } } as never, popup, exp)).toBe('cancel')
    for (const ev of [{ ...good, origin: 'https://evil.example' }, { ...good, source: fakePopup() }, { ...good, data: { ...good.data, nonce: 'x' } },
      { ...good, data: { ...good.data, request_id: 'x' } }, { ...good, data: { ...good.data, t: 'skein-unlock' } }, { ...good, data: null }]) {
      expect(acceptLimitMessage(ev as never, popup, exp)).toBeNull()
    }
    // And an idle-limit answer never unlocks a window.
    expect(acceptUnlockMessage(good as never, popup, exp)).toBeNull()
    const win = fakeWindow()
    const done = vi.fn(); const cancel = vi.fn()
    listenForLimitChange(win, popup, exp, done, cancel)
    win.fire({ ...good, data: { ...good.data, t: 'skein-unlock' } })
    expect(done).not.toHaveBeenCalled()
    win.fire(good)
    win.fire(good)
    expect(done).toHaveBeenCalledTimes(1)
    expect(win.handlers.size).toBe(0)
  })

  it('TestG2IdleLock50b_LimitResultActions', async () => {
    expect(limitChangeAction({ state: 'done' })).toEqual({ kind: 'changed' })
    for (const s of ['pending', 'refused', 'expired'] as const) expect(limitChangeAction({ state: s }).kind).toBe('message')
    expect(limitChangeAction(null).kind).toBe('message')
    expect(await checkLimitChange(async () => { throw new Error('x') })).toBeNull()
    const get = vi.fn(async () => ({ state: 'done' }) as never)
    expect(await checkLimitChange(get)).toEqual({ state: 'done' })
    expect(get).toHaveBeenCalledWith('/settings/idle-lock/result')
  })

  it('TestG2IdleLock_SourcesHaveNoTimersCookiesOrNavigation', () => {
    for (const f of ['./idleLock.ts', '../components/LockScreen.tsx', '../components/IdleLockSetting.tsx']) {
      const src = code(sources[f])
      expect(src, f).not.toMatch(/setInterval|setTimeout|document\s*\.\s*cookie|localStorage|sessionStorage|innerHTML|dangerouslySetInnerHTML/)
      expect(src, f).not.toMatch(/(?<![\w.])location\.(assign|replace|reload)\(|location\.href\s*=|window\.location\s*=|<iframe/)
    }
    expect(code(sources['./idleLock.ts'])).toMatch(/open\('about:blank'/)
    const lock = code(sources['../components/LockScreen.tsx'])
    for (const s of ['Unlock with passkey', 'Sign out', 'Try again', 'I finished unlocking']) expect(lock).toContain(s)
    expect(code(sources['../main.tsx'])).toMatch(/LockScreen/)
    const setting = code(sources['../components/IdleLockSetting.tsx'])
    for (const s of ['beginLimitChange', 'Confirm with passkey', 'Try again', 'I finished']) expect(setting).toContain(s)
  })
})
