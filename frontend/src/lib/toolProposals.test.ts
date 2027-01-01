import { rawGlob } from '../testRaw'
import { describe, expect, it, vi } from 'vitest'
import {
  PROPOSALS_PATH, DENY_PATH, PROPOSALS_METHOD, NODE_PROPOSALS_TARGET, NODE_DENY_TARGET, PROPOSALS_ERROR,
  fetchProposals, denyProposalOnNode, proposalsChangedBy, dropProposal, proposalsErrorText, type ProposalsEnv,
} from './toolProposals'

// G5-27: the page reads the open tool proposals and denies one. Each call carries a fresh node nonce and the session
// key's proof for the method "proposals" and the node's own path. Nothing polls, waits or retries.

const sources = rawGlob(import.meta.url, ['./toolProposals.ts', '../components/ChatView.tsx'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>
const code = (s: string) => s.replace(/^\s*(\/\/|\*|\/\*\*).*$/gm, '')

const p1 = { proposal_id: 'p-1', agent: 'agent-1', tool: 'rm', argv: ['-rf', 'x'], class: 'high', reasons: ['write_outside_root'], diff: [], marks: [1], options: ['once', 'deny'] }
const p2 = { ...p1, proposal_id: 'p-2', agent: 'agent-2' }

interface Sent { path: string; headers: Record<string, string>; body: unknown }
function env(answer: unknown = { proposals: [p1, p2] }) {
  const sent: Sent[] = []
  const signed: string[] = []
  let n = 0
  const e: ProposalsEnv = {
    getNonce: async () => 'nonce-' + ++n,
    signPoP: async (nonce, method, target) => { signed.push(nonce + '|' + method + '|' + target); return 'sig-' + nonce },
    post: async (path, headers, body) => { sent.push({ path, headers, body }); return answer },
  }
  return { e, sent, signed }
}

describe('tool proposals (G5-27)', () => {
  it('TestG5Proposals_PathsAndMethod', () => {
    expect(PROPOSALS_PATH).toBe('/tool-proposals')
    expect(DENY_PATH).toBe('/tool-proposals/deny')
    expect(PROPOSALS_METHOD).toBe('proposals')
    expect(NODE_PROPOSALS_TARGET).toBe('/v1/tool/proposals')
    expect(NODE_DENY_TARGET).toBe('/v1/tool/proposals/deny')
  })

  it('TestG5Proposals_FetchSignsTheProposalsMethodAndNodePath', async () => {
    const { e, sent, signed } = env()
    expect(await fetchProposals(e)).toEqual([p1, p2])
    expect(signed).toEqual(['nonce-1|proposals|/v1/tool/proposals'])
    expect(sent).toEqual([{ path: '/tool-proposals', headers: { 'X-Skein-Pop-Nonce': 'nonce-1', 'X-Skein-Pop-Sig': 'sig-nonce-1' }, body: {} }])
  })

  it('TestG5Proposals_FetchDropsWhatIsNotAProposal', async () => {
    expect(await fetchProposals(env({ proposals: [] }).e)).toEqual([])
    const mixed = await fetchProposals(env({ proposals: [p1, null, { proposal_id: '' }, { proposal_id: 'p-3' }, 'x'] }).e)
    expect(mixed).toEqual([p1])
    for (const bad of [null, {}, { proposals: 'x' }, []]) {
      await expect(fetchProposals(env(bad).e)).rejects.toThrow()
    }
  })

  it('TestG5Proposals_DenyPostsTheProposalId', async () => {
    const { e, sent, signed } = env({ dropped: true })
    await denyProposalOnNode(e, 'p-1')
    expect(signed).toEqual(['nonce-1|proposals|/v1/tool/proposals/deny'])
    expect(sent).toEqual([{ path: '/tool-proposals/deny', headers: { 'X-Skein-Pop-Nonce': 'nonce-1', 'X-Skein-Pop-Sig': 'sig-nonce-1' }, body: { proposal_id: 'p-1' } }])
    await expect(denyProposalOnNode(env().e, '')).rejects.toThrow()
  })

  it('TestG5Proposals_AFailureIsNotSwallowed', async () => {
    const { e } = env()
    e.post = async () => { throw new Error('503') }
    await expect(fetchProposals(e)).rejects.toThrow()
    await expect(denyProposalOnNode(e, 'p-1')).rejects.toThrow()
  })

  it('TestG5Proposals_TurnEventsThatChangeTheCards', () => {
    for (const t of ['done', 'failed', 'canceled', 'card']) expect(proposalsChangedBy({ type: t })).toBe(true)
    for (const t of ['started', 'chunk', 'requested', '', 'other']) expect(proposalsChangedBy({ type: t })).toBe(false)
  })

  it('TestG5Proposals_DropProposal', () => {
    expect(dropProposal([p1, p2] as never, 'p-1')).toEqual([p2])
    expect(dropProposal([p1, p2] as never, 'nope')).toEqual([p1, p2])
  })

  it('TestG5Proposals_RelayErrorShowsFixedText', () => {
    expect(PROPOSALS_ERROR).toBe('The requests waiting for your approval could not be loaded.')
    for (const x of [new Error('pop_refused'), new Error('503'), 'stale_lease', null, { error: 'x' }]) {
      const s = proposalsErrorText(x)
      expect(s).toBe(PROPOSALS_ERROR)
      expect(s).not.toContain('_')
    }
  })

  it('TestG5Proposals_NoFetchTimerExists', async () => {
    vi.useFakeTimers()
    try {
      const { e, sent } = env()
      await fetchProposals(e)
      vi.advanceTimersByTime(60 * 60 * 1000)
      expect(sent.length).toBe(1)
    } finally {
      vi.useRealTimers()
    }
    const lib = code(sources['./toolProposals.ts'])
    for (const bad of ['setInterval', 'setTimeout', 'requestAnimationFrame', 'queueMicrotask']) expect(lib).not.toContain(bad)
    // ChatView keeps one old interval that only redraws the typing line; it must not fetch anything
    const chat = code(sources['../components/ChatView.tsx'])
    for (const bad of ['setTimeout', 'requestAnimationFrame', 'queueMicrotask']) expect(chat).not.toContain(bad)
    expect(chat.match(/setInterval/g)?.length).toBe(1)
    expect(chat).toContain('setInterval(() => tick(')
    expect(chat).not.toMatch(/setInterval\([^)]*(Proposals|proposal|fetch)/)
  })
})
