import { rawGlob } from '../testRaw'
import { describe, expect, it } from 'vitest'
import {
  APPROVE_RELAY_PATH, PREPARE_PATH, NODE_PREPARE_TARGET, NODE_DECIDE_TARGET, entrySignChallenge, prepareApproval, sendApproval,
  type ProofEnv, type Prepared,
} from './approvalRelay'

// G4-21 (D119): the page's two relayed calls. Each carries a fresh node nonce and the session key's proof for POST and the
// node's own path in the proof headers; the page never computes or signs an entry.

const sources = rawGlob(import.meta.url, ['./approvalRelay.ts'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>
const code = (s: string) => s.replace(/^\s*(\/\/|\*|\/\*\*).*$/gm, '')
const digest = async (d: Uint8Array) => new Uint8Array(await crypto.subtle.digest('SHA-256', d as BufferSource))

// SHA-256("skein-chal-v1:entry-sign" 0x00 "hash-1"), base64url without padding; the same value wauthn.Challenge gives the node.
const HASH1_CHALLENGE = '7tSK_9yzkDgYsWc_0jLlvVsHx4yggcgOVx7tfH61LpM'

const prepared: Prepared = { prepare_id: 'prep-1', entry_hash: 'hash-1', challenge: HASH1_CHALLENGE, credential_id: 'Y3JlZC0x', rp_id: 'gui.example' }

interface Sent { path: string; headers: Record<string, string>; body: unknown }
function proofEnv(answer: unknown = prepared) {
  const sent: Sent[] = []
  const signed: string[] = []
  let n = 0
  const env: ProofEnv = {
    getNonce: async () => 'nonce-' + ++n,
    signPoP: async (nonce, method, target) => { signed.push(nonce + '|' + method + '|' + target); return 'sig-' + nonce },
    post: async (path, headers, body) => { sent.push({ path, headers, body }); return answer },
    digest,
  }
  return { env, sent, signed }
}

describe('approval relay (G4-21)', () => {
  it('TestG4ApprovalRelay_PathsAndTargets', () => {
    expect(PREPARE_PATH).toBe('/pending/prepare')
    expect(APPROVE_RELAY_PATH).toBe('/pending/approve')
    expect(NODE_PREPARE_TARGET).toBe('/v1/pending/prepare')
    expect(NODE_DECIDE_TARGET).toBe('/v1/pending/decide')
  })

  it('TestG4ApprovalRelay_TheChallengeIsTheEntrySignChallengeOfTheEntryHash', async () => {
    expect(await entrySignChallenge(digest, 'hash-1')).toBe(HASH1_CHALLENGE)
    expect(await entrySignChallenge(digest, 'hash-2')).not.toBe(HASH1_CHALLENGE)
  })

  it('TestG4ApprovalRelay_PrepareSignsTheNodePathAndPostsTheEntry', async () => {
    const { env, sent, signed } = proofEnv()
    const p = await prepareApproval(env, 'e-1')
    expect(p).toEqual(prepared)
    expect(signed).toEqual(['nonce-1|POST|/v1/pending/prepare'])
    expect(sent).toEqual([{ path: '/pending/prepare', headers: { 'X-Skein-Pop-Nonce': 'nonce-1', 'X-Skein-Pop-Sig': 'sig-nonce-1' }, body: { entry: 'e-1', decision: 'approve' } }])
  })

  it('TestG4ApprovalRelay_PrepareRefusesAnAnswerThatIsNotAPreparedEntry', async () => {
    for (const bad of [null, {}, { ...prepared, prepare_id: '' }, { ...prepared, challenge: 7 }, { ...prepared, credential_id: undefined }, { ...prepared, entry_hash: '' }]) {
      await expect(prepareApproval(proofEnv(bad).env, 'e-1')).rejects.toThrow()
    }
  })

  it('TestG4ApprovalRelay_SendUsesAFreshNonceAndTheDecidePath', async () => {
    const { env, sent, signed } = proofEnv({ entry_hash: 'hash-1' })
    const body = { prepare_id: 'prep-1', entry: 'e-1', decision: 'approve' as const, assertion: { credential_id: 'a', authenticator_data: 'b', client_data_json: 'c', signature: 'd' } }
    expect(await sendApproval(env, body)).toBe('hash-1')
    expect(signed).toEqual(['nonce-1|POST|/v1/pending/decide'])
    expect(sent).toEqual([{ path: '/pending/approve', headers: { 'X-Skein-Pop-Nonce': 'nonce-1', 'X-Skein-Pop-Sig': 'sig-nonce-1' }, body }])
  })

  it('TestG4ApprovalRelay_AFailureIsNotSwallowed', async () => {
    const { env } = proofEnv()
    env.post = async () => { throw new Error('409') }
    await expect(prepareApproval(env, 'e-1')).rejects.toThrow()
    await expect(sendApproval(env, { prepare_id: 'p', entry: 'e', decision: 'approve', assertion: { credential_id: 'a', authenticator_data: 'b', client_data_json: 'c', signature: 'd' } })).rejects.toThrow()
    const none = proofEnv({}).env
    await expect(sendApproval(none, { prepare_id: 'p', entry: 'e', decision: 'approve', assertion: { credential_id: 'a', authenticator_data: 'b', client_data_json: 'c', signature: 'd' } })).rejects.toThrow()
  })

  it('TestG4ApprovalRelay_SourceHasNoSigningOfEntriesAndNoTimers', () => {
    const src = code(sources['./approvalRelay.ts'])
    for (const bad of ['approvalChallenge', 'skein-approve-v1', 'pop_sig', 'setTimeout', 'setInterval', 'Date.now', 'new Date', 'window.open', 'location']) expect(src).not.toContain(bad)
  })
})
