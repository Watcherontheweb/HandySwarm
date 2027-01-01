import { rawGlob } from '../testRaw'
import { describe, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import {
  UV_FLAG, SigningRefused, userVerified, browserAssertion, signApproval, runApproval, popupReduce, pressAllowed, pendingProofWith,
  SigningPopupView, type SigningEnv, type PopupState, type Assertion,
} from './SigningPopup'
import { PENDING_METHOD, PENDING_PATH } from '../lib/pending'
import { popPreimage } from '../lib/pop'

// G4-21 (D119): the signing popup asks the node to prepare the approval entry, signs the node's entry-hash challenge with
// the approver's passkey (user verification required) and sends the assertion back. The page never computes or signs an
// entry. Any refusal or failure shows "Not approved", nothing is retried, and nothing is approved without a human press.

const sources = rawGlob(import.meta.url, ['./SigningPopup.tsx'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>
const code = (s: string) => s.replace(/^\s*(\/\/|\*|\/\*\*).*$/gm, '')
const digest = async (d: Uint8Array) => new Uint8Array(await crypto.subtle.digest('SHA-256', d as BufferSource))
const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const unb64 = (s: string) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))

const HASH1_CHALLENGE = '7tSK_9yzkDgYsWc_0jLlvVsHx4yggcgOVx7tfH61LpM' // the entry-sign challenge of "hash-1"
const CRED = new Uint8Array([9, 8, 7])
const prepared = { prepare_id: 'prep-1', entry_hash: 'hash-1', challenge: HASH1_CHALLENGE, credential_id: b64(CRED), rp_id: 'gui.example' }
const req = { entry: 'e-1', decision: 'approve' as const }

const authData = (flags: number) => { const a = new Uint8Array(37); a[32] = flags; return a }
const goodAssertion = (flags = 0x05): Assertion => ({ credentialId: CRED, authenticatorData: authData(flags), clientDataJSON: new Uint8Array([3]), signature: new Uint8Array([4, 5]) })

interface Call { kind: string; detail?: unknown }
function fakeEnv(over: { prepare?: unknown; approve?: unknown; prepareThrows?: boolean; approveThrows?: boolean; assertion?: Assertion | null | 'throw' } = {}) {
  const calls: Call[] = []
  let n = 0
  const env: SigningEnv = {
    getNonce: async () => { calls.push({ kind: 'nonce' }); return 'nonce-' + ++n },
    signPoP: async (nonce, method, target) => { calls.push({ kind: 'sign', detail: nonce + '|' + method + '|' + target }); return 'sig-' + nonce },
    post: async (path, headers, body) => {
      calls.push({ kind: 'post', detail: { path, headers, body } })
      if (path === '/pending/prepare') {
        if (over.prepareThrows) throw new Error('403')
        return over.prepare ?? prepared
      }
      if (over.approveThrows) throw new Error('409')
      return over.approve ?? { entry_hash: 'hash-1' }
    },
    digest,
    getAssertion: async (a) => {
      calls.push({ kind: 'assert', detail: a })
      if (over.assertion === 'throw') throw new Error('nope')
      return over.assertion === undefined ? goodAssertion() : over.assertion
    },
  }
  return { env, calls, count: (k: string) => calls.filter((c) => c.kind === k).length }
}

describe('approval signing (G4-21)', () => {
  it('TestG4Approval_TheHappyPathSignsTheNodesChallengeAndSendsTheAssertion', async () => {
    const { env, calls } = fakeEnv()
    const end = await runApproval(req, env)
    expect(end).toEqual({ status: 'sent' })
    expect(calls.map((c) => c.kind)).toEqual(['nonce', 'sign', 'post', 'assert', 'nonce', 'sign', 'post'])
    const a = calls.find((c) => c.kind === 'assert')!.detail as { challenge: Uint8Array; credentialId: Uint8Array; rpId?: string }
    expect(Array.from(a.challenge)).toEqual(Array.from(unb64(HASH1_CHALLENGE)))
    expect(Array.from(a.credentialId)).toEqual(Array.from(CRED))
    expect(a.rpId).toBe('gui.example')
    const posts = calls.filter((c) => c.kind === 'post').map((c) => c.detail as { path: string; body: Record<string, unknown> })
    expect(posts[1].path).toBe('/pending/approve')
    expect(posts[1].body).toEqual({
      prepare_id: 'prep-1', entry: 'e-1', decision: 'approve',
      assertion: { credential_id: b64(CRED), authenticator_data: b64(authData(0x05)), client_data_json: b64(new Uint8Array([3])), signature: b64(new Uint8Array([4, 5])) },
    })
  })

  it('TestG4Approval_TwoNoncesAreUsed', async () => {
    const { env, calls, count } = fakeEnv()
    await runApproval(req, env)
    expect(count('nonce')).toBe(2)
    const signs = calls.filter((c) => c.kind === 'sign').map((c) => c.detail)
    expect(signs).toEqual(['nonce-1|POST|/v1/pending/prepare', 'nonce-2|POST|/v1/pending/decide'])
    const posts = calls.filter((c) => c.kind === 'post').map((c) => (c.detail as { headers: Record<string, string> }).headers)
    expect(posts[0]).toEqual({ 'X-Skein-Pop-Nonce': 'nonce-1', 'X-Skein-Pop-Sig': 'sig-nonce-1' })
    expect(posts[1]).toEqual({ 'X-Skein-Pop-Nonce': 'nonce-2', 'X-Skein-Pop-Sig': 'sig-nonce-2' })
  })

  it('TestG4Approval_ChallengeMismatchRefused', async () => {
    for (const challenge of ['AAAA', b64(new Uint8Array(32)), HASH1_CHALLENGE + 'A', '']) {
      const { env, count } = fakeEnv({ prepare: { ...prepared, challenge } })
      const end = await runApproval(req, env)
      expect(end.status).toBe('refused')
      expect(count('assert')).toBe(0) // refused before the passkey prompt
      expect(count('post')).toBe(1) // only the prepare; nothing is sent to approve
    }
  })

  it('TestG4Approval_TheChallengeOfAnotherPurposeIsRefused', async () => {
    // the node's answer names hash-1 but carries the challenge of a different entry hash
    const other = (await digest(new TextEncoder().encode('skein-chal-v1:entry-sign\0hash-2')))
    const { env, count } = fakeEnv({ prepare: { ...prepared, challenge: b64(other) } })
    expect((await runApproval(req, env)).status).toBe('refused')
    expect(count('assert')).toBe(0)
  })

  it('TestG4Approval_UserVerificationRequired', async () => {
    const get = vi.fn(async (_o: unknown) => ({
      rawId: CRED.buffer, response: { authenticatorData: authData(0x05).buffer, clientDataJSON: new Uint8Array([3]).buffer, signature: new Uint8Array([4]).buffer },
    }))
    const creds = { get } as unknown as CredentialsContainer
    const challenge = unb64(HASH1_CHALLENGE)
    const a = await browserAssertion(creds, { challenge, credentialId: CRED, rpId: 'gui.example' })
    expect(a?.credentialId).toEqual(CRED)
    const opts = get.mock.calls[0][0] as { publicKey: Record<string, unknown>; mediation?: unknown }
    expect(opts.publicKey.userVerification).toBe('required')
    expect(opts.publicKey.allowCredentials).toEqual([{ type: 'public-key', id: CRED }])
    expect(Array.from(opts.publicKey.challenge as Uint8Array)).toEqual(Array.from(challenge))
    expect(opts.publicKey.rpId).toBe('gui.example')
    expect(opts.mediation).toBeUndefined()
  })

  it('TestG4Approval_AnAssertionWithoutUserVerificationIsRefusedAndNotSent', async () => {
    expect(userVerified(authData(UV_FLAG))).toBe(true)
    expect(userVerified(authData(0x01))).toBe(false)
    const { env, count } = fakeEnv({ assertion: goodAssertion(0x01) })
    expect((await runApproval(req, env)).status).toBe('refused')
    expect(count('post')).toBe(1)
    expect(count('nonce')).toBe(1)
  })

  it('TestG4Approval_ADismissedOrFailedPasskeyIsRefused', async () => {
    for (const assertion of [null, 'throw' as const]) {
      const { env, count } = fakeEnv({ assertion })
      expect((await runApproval(req, env)).status).toBe('refused')
      expect(count('post')).toBe(1)
    }
  })

  it('TestG4Approval_PrepareRefusedShowsNotApproved', async () => {
    const { env, count } = fakeEnv({ prepareThrows: true })
    const end = await runApproval(req, env)
    expect(end.status).toBe('refused')
    expect(count('assert')).toBe(0)
    expect(count('post')).toBe(1)
    const html = renderToStaticMarkup(<SigningPopupView request={req} state={end} onPress={() => {}} onClose={() => {}} t={(s) => s} />)
    expect(html).toContain('Not approved')
    expect(html).toContain('data-signing-refused')
    expect(html).not.toContain('data-signing-sent')
  })

  it('TestG4Approval_AnAnswerThatIsNotAPreparedEntryIsRefused', async () => {
    const { env, count } = fakeEnv({ prepare: { prepare_id: 'p' } })
    expect((await runApproval(req, env)).status).toBe('refused')
    expect(count('assert')).toBe(0)
  })

  it('TestG4Approval_ApproveRefusedShowsNotApprovedAndIsNotRetried', async () => {
    const { env, calls } = fakeEnv({ approveThrows: true })
    const end = await runApproval(req, env)
    expect(end.status).toBe('refused')
    expect(calls.filter((c) => c.kind === 'post').length).toBe(2) // one prepare, one approve, no retry
    expect(calls.filter((c) => c.kind === 'assert').length).toBe(1)
    const html = renderToStaticMarkup(<SigningPopupView request={req} state={end} onPress={() => {}} onClose={() => {}} t={(s) => s} />)
    expect(html).toContain('Not approved')
    // an approve answer with no entry hash is not an approval either
    const none = fakeEnv({ approve: {} })
    expect((await runApproval(req, none.env)).status).toBe('refused')
  })

  it('TestG4Approval_DeclineMakesNoNetworkCall', async () => {
    const { env, calls } = fakeEnv()
    const end = await runApproval({ entry: 'e-1', decision: 'decline' }, env)
    expect(end).toEqual({ status: 'declined' })
    expect(calls).toEqual([])
    const html = renderToStaticMarkup(<SigningPopupView request={{ entry: 'e-1', decision: 'decline' }} state={{ status: 'ready' }} onPress={() => {}} onClose={() => {}} t={(s) => s} />)
    expect(html).toContain('data-signing-popup')
    expect(html).toContain('data-signing-close')
    expect(html).not.toContain('data-signing-press')
  })

  it('TestG4Approval_SignApprovalNeverCallsTheNetworkAfterARefusal', async () => {
    const { env, count } = fakeEnv({ prepare: { ...prepared, credential_id: '***' } })
    await expect(signApproval(req, env)).rejects.toBeInstanceOf(SigningRefused)
    expect(count('assert')).toBe(0)
  })

  it('TestG4Approval_ThePopupStillNeedsAHumanPress', () => {
    expect(pressAllowed({ isTrusted: true })).toBe(true)
    expect(pressAllowed({ isTrusted: false })).toBe(false)
    const ready = renderToStaticMarkup(<SigningPopupView request={req} state={{ status: 'ready' }} onPress={() => {}} onClose={() => {}} t={(s) => s} />)
    expect(ready).toContain('data-signing-press')
    const idle: PopupState = { status: 'ready' }
    expect(popupReduce(idle, { type: 'sent' })).toBe(idle)
    expect(popupReduce(idle, { type: 'refused', reason: 'x' })).toBe(idle)
    expect(popupReduce(idle, { type: 'press' })).toEqual({ status: 'signing' })
  })

  it('TestG4Approval_NoApprovalChallengeLeft', () => {
    const src = code(sources['./SigningPopup.tsx'])
    for (const bad of ['approvalChallenge', 'APPROVE_LABEL', 'skein-approve-v1', 'APPROVE_METHOD', 'pop_sig']) expect(src).not.toContain(bad)
  })

  it('TestG4Approval_SourceHasNoTimerNoWindowNoScriptedClick', () => {
    const src = code(sources['./SigningPopup.tsx'])
    for (const bad of ['setTimeout', 'setInterval', 'requestAnimationFrame', 'Date.now', 'new Date', 'window.open', 'location', 'mediation', 'conditional']) expect(src).not.toContain(bad)
    expect(src).not.toMatch(/\.click\(|dispatchEvent/)
  })
})

describe('pending list proof (G4-12, unchanged)', () => {
  it('TestG4Pending_ProofIsForThePendingLabelAndPath', async () => {
    const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']) as CryptoKeyPair
    const out = await pendingProofWith(pair.privateKey, async () => 'n-1')
    expect(out.nonce).toBe('n-1')
    const sig = unb64(out.sig)
    expect(await crypto.subtle.verify({ name: 'Ed25519' }, pair.publicKey, sig as BufferSource, popPreimage('n-1', PENDING_METHOD, PENDING_PATH) as BufferSource)).toBe(true)
  })
})
