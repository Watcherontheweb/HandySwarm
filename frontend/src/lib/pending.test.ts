import { rawGlob } from '../testRaw'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import {
  APPROVE_FROM_PHONE, PENDING_METHOD, PENDING_PATH, ageText, fetchPending, pendingBody, rowActions, viewPending, type PendingAnswer,
} from './pending'
import { PendingChangesView } from '../components/PendingChanges'
import { popPreimage } from './pop'

const sources = rawGlob(import.meta.url, ['./pending.ts', '../components/PendingChanges.tsx'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>
const code = (s: string) => s.replace(/^\s*(\/\/|\*|\/\*\*).*$/gm, '')

const answer = (shared: boolean): PendingAnswer => ({
  changes: [
    { entry: 'e1', kind: 'peer.depart', author: 'adult-2', subject: 'adult-1', offers_since: 0 },
    { entry: 'e2', kind: 'credential.add', author: 'adult-3', subject: 'adult-1', offers_since: 1 },
    { entry: 'e3', kind: 'sheet.rotate', author: 'adult-3', subject: 'adult-1', offers_since: 7 },
  ],
  notices: [{ id: 'n1', kind: 'removed', text: 'A passkey was removed.', banner: true }, { id: 'n2', kind: 'info', text: 'Another note.', banner: false }],
  shared_device: shared,
})

describe('pending changes panel (G3-58f)', () => {
  it('TestG3Pending_AgeIsACountNeverATime', () => {
    expect(ageText(0)).toBe('0 offers since')
    expect(ageText(1)).toBe('1 offer since')
    expect(ageText(7)).toBe('7 offers since')
    for (const n of [0, 1, 2, 59, 60, 3600, 86400, 1_000_000]) {
      expect(ageText(n)).not.toMatch(/second|minute|hour|day|week|month|year|\bago\b|\bms\b|:\d\d/i)
    }
    for (const r of viewPending(answer(false)).rows) expect(r.age).toMatch(/^\d+ offers? since$/)
  })

  it('TestG3Pending_SharedTierShowsPhoneTextAndNoApproveButton', () => {
    const v = viewPending(answer(true))
    expect(v.shared).toBe(true)
    for (const r of v.rows) expect(rowActions(v, r)).toEqual({ kind: 'phone', text: APPROVE_FROM_PHONE })
    const html = renderToStaticMarkup(createElement(PendingChangesView, { view: v, onApprove: () => {}, onDecline: () => {}, t: (s: string) => s }))
    expect(html).toContain('approve from your phone')
    expect(html).not.toContain('data-pending-approve')
    expect(html).not.toContain('data-pending-decline')
  })

  it('TestG3Pending_PersonalTierShowsApproveAndDecline', () => {
    const v = viewPending(answer(false))
    for (const r of v.rows) expect(rowActions(v, r)).toEqual({ kind: 'buttons' })
    const html = renderToStaticMarkup(createElement(PendingChangesView, { view: v, onApprove: () => {}, onDecline: () => {}, t: (s: string) => s }))
    expect((html.match(/data-pending-approve/g) ?? []).length).toBe(3)
    expect((html.match(/data-pending-decline/g) ?? []).length).toBe(3)
    expect(html).not.toContain('approve from your phone')
    expect(html).toContain('7 offers since')
  })

  it('TestG3Pending_NoticesShownAndBannersFirst', () => {
    const v = viewPending(answer(false))
    expect(v.notices.map((n) => n.id)).toEqual(['n1', 'n2'])
    expect(v.banners.map((n) => n.id)).toEqual(['n1'])
    const html = renderToStaticMarkup(createElement(PendingChangesView, { view: v, onApprove: () => {}, onDecline: () => {}, t: (s: string) => s }))
    expect(html).toContain('A passkey was removed.')
    expect(html).toContain('data-pending-banner')
  })

  it('TestG3Pending_EmptyListSaysNothingIsWaiting', () => {
    const v = viewPending({ changes: [], notices: [], shared_device: false })
    expect(v.rows).toEqual([])
    const html = renderToStaticMarkup(createElement(PendingChangesView, { view: v, onApprove: () => {}, onDecline: () => {}, t: (s: string) => s }))
    expect(html).toContain('Nothing is waiting for you.')
  })

  it('TestG3Pending_RequestCarriesAProofForThePendingPath', async () => {
    const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']) as CryptoKeyPair
    const body = await pendingBody(pair.privateKey, 'sess-1', async () => 'nonce-9')
    expect(body.session_id).toBe('sess-1')
    expect(body.nonce).toBe('nonce-9')
    const sig = Uint8Array.from(atob(body.sig.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))
    expect(PENDING_METHOD).toBe('pending')
    expect(PENDING_PATH).toBe('/v1/pending/list')
    const ok = await crypto.subtle.verify({ name: 'Ed25519' }, pair.publicKey, sig, popPreimage('nonce-9', PENDING_METHOD, PENDING_PATH) as BufferSource)
    expect(ok).toBe(true)
  })

  it('TestG3Pending_FetchPostsToThePendingEndpointOnly', async () => {
    const calls: { path: string; body: unknown }[] = []
    const out = await fetchPending(async (path, body) => { calls.push({ path, body }); return answer(false) }, { session_id: 's', nonce: 'n', sig: 'g' })
    expect(calls).toHaveLength(1)
    expect(calls[0].path).toBe(PENDING_PATH)
    expect(out.changes).toHaveLength(3)
  })

  it('TestG3Pending_SourceHasNoTimerNoClockNoNavigation', () => {
    const text = Object.values(sources).map(code).join('\n')
    expect(text).not.toMatch(/setTimeout|setInterval|Date\.now|new Date|performance\.now|window\.location|location\.(assign|replace|href)/)
  })
})
