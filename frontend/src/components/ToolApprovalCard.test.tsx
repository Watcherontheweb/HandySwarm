import { rawGlob } from '../testRaw'
import { describe, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import {
  ToolApprovalCardView, agentName, minutesChoices, validMinutes, optionState, reasonSentence, onSigningHost, runToolGrant, denyProposal,
  type ToolProposal, type CardState,
} from './ToolApprovalCard'
import { browserAssertion, pressAllowed, pressEvent, type Assertion } from './SigningPopup'
import type { GrantEnv } from '../lib/toolGrantRelay'

// G5-09: the tool approval card. Summary first, with the asking agent's name and the red marks; the diff and reasons are
// behind a reveal, in plain sentences. Approve needs the passkey with user verification; Deny is one tap and asks nothing.

vi.mock('../lib/i18n', async (orig) => ({ ...(await orig<typeof import('../lib/i18n')>()), useT: () => (s: string) => s }))

const sources = rawGlob(import.meta.url, ['./ToolApprovalCard.tsx'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>
const code = (s: string) => s.replace(/^\s*(\/\/|\*|\/\*\*).*$/gm, '')
const t = (s: string) => s
const digest = async (d: Uint8Array) => new Uint8Array(await crypto.subtle.digest('SHA-256', d as BufferSource))
const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const unb64 = (s: string) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))
const HASH1_CHALLENGE = '7tSK_9yzkDgYsWc_0jLlvVsHx4yggcgOVx7tfH61LpM' // entry-sign challenge of "hash-1"
const CRED = new Uint8Array([9, 8, 7])

const members = { 'agent-1': { display_name: 'Butler' }, 'agent-2': { display_name: 'Gardener' } }

const proposal = (over: Partial<ToolProposal> = {}): ToolProposal => ({
  proposal_id: 'p-1', agent: 'agent-1', tool: 'rm', argv: ['-rf', 'garden', 'shed'], class: 'high',
  reasons: ['destructive', 'not_in_message'], diff: [{ index: 2, was: 'lawn', now: 'shed' }], marks: [1, 2],
  options: ['once', 'time', 'always', 'modified', 'deny'], ...over,
} as ToolProposal)

const view = (p: ToolProposal, state: CardState = { status: 'ready' }, reveal = false, minutes = 5) =>
  renderToStaticMarkup(<ToolApprovalCardView proposal={p} members={members} state={state} reveal={reveal} minutes={minutes} onReveal={() => {}} onMinutes={() => {}} onApprove={() => {}} onDeny={() => {}} t={t} />)

describe('tool approval card (G5-09)', () => {
  it('TestG5Card_SummaryNamesTheAgent', () => {
    const html = view(proposal())
    expect(html).toContain('Butler wants to run rm')
    expect(html).not.toContain('agent-1')
    expect(agentName('agent-1', members)).toBe('Butler')
    // an agent the members list does not know is never named by its id
    expect(agentName('agent-9', members)).toBe('An agent')
    const unknown = renderToStaticMarkup(<ToolApprovalCardView proposal={proposal({ agent: 'agent-9' })} members={members} state={{ status: 'ready' }} reveal={false} minutes={5} onReveal={() => {}} onMinutes={() => {}} onApprove={() => {}} onDeny={() => {}} t={t} />)
    expect(unknown).not.toContain('agent-9')
    expect(unknown).toContain('An agent wants to run rm')
  })

  it('TestG5Card_TwoAgentsDistinct', () => {
    const a = view(proposal({ agent: 'agent-1' }))
    const b = view(proposal({ proposal_id: 'p-2', agent: 'agent-2' }))
    expect(a).toContain('Butler wants to run')
    expect(a).not.toContain('Gardener')
    expect(b).toContain('Gardener wants to run')
    expect(b).not.toContain('Butler')
  })

  it('TestG5Card_RedMarksShown', () => {
    const html = view(proposal())
    const marked = html.match(/data-tool-arg-marked="(\d+)"/g) ?? []
    expect(marked).toEqual(['data-tool-arg-marked="1"', 'data-tool-arg-marked="2"'])
    expect(html).toMatch(/data-tool-arg-marked="1"[^>]*text-danger|text-danger[^>]*data-tool-arg-marked="1"/)
    expect(html).toContain('data-tool-arg="0"')
    expect(html).not.toMatch(/data-tool-arg-marked="0"/)
    // no marks: nothing is red
    expect(view(proposal({ marks: [] }))).not.toContain('data-tool-arg-marked')
  })

  it('TestG5Card_SummaryFirstAndTheDiffAndReasonsAreBehindAReveal', () => {
    const closed = view(proposal())
    expect(closed).toContain('data-tool-reveal')
    expect(closed).not.toContain('data-tool-details')
    expect(closed).not.toContain('lawn')
    const open = view(proposal(), { status: 'ready' }, true)
    expect(open).toContain('data-tool-details')
    expect(open).toContain('lawn')
    expect(open).toContain('shed')
  })

  it('TestG5Card_NoRawCodeShown', () => {
    const codes = ['destructive', 'not_in_message', 'network', 'unknown_tool', 'made_up_code']
    const html = view(proposal({ reasons: codes }), { status: 'ready' }, true)
    for (const c of codes) expect(html).not.toContain(c)
    expect(html).not.toContain('_')
    for (const c of codes) {
      const s = reasonSentence(c)
      expect(s).not.toContain(c)
      expect(s).not.toContain('_')
      expect(s).toMatch(/^[A-Z].*\.$/)
    }
  })

  it('TestG5Card_FourApproveButtonsAndDeny', () => {
    const html = view(proposal())
    for (const o of ['once', 'time', 'always', 'modified']) expect(html).toContain('data-tool-approve="' + o + '"')
    expect(html).toContain('data-tool-deny')
    expect(html).toContain('Approve once')
    expect(html).toContain('For a while')
    expect(html).toContain('Always')
    expect(html).toContain('Approve with changes')
    expect(html).not.toContain('disabled=""')
  })

  it('TestG5Card_TaintedOffersOnlyOnceAndDeny', () => {
    const html = view(proposal({ options: ['once', 'deny'] }))
    for (const o of ['time', 'always', 'modified']) {
      const tag = html.match(new RegExp('<button[^>]*data-tool-approve="' + o + '"[^>]*>'))?.[0] ?? ''
      expect(tag).toContain('disabled=""')
    }
    const once = html.match(/<button[^>]*data-tool-approve="once"[^>]*>/)?.[0] ?? ''
    expect(once).not.toBe('')
    expect(once).not.toContain('disabled=""')
    expect(html.match(/data-tool-why=/g)?.length).toBe(3)
    expect(optionState(proposal({ options: ['once', 'deny'] }), 'always')).toEqual({ enabled: false, why: expect.any(String) })
    expect(optionState(proposal({ options: ['once', 'deny'] }), 'always').why).not.toBe('')
    expect(optionState(proposal(), 'always')).toEqual({ enabled: true, why: '' })
  })

  it('TestG5Card_FifteenMinuteCap', () => {
    expect(minutesChoices()).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])
    expect(validMinutes(15)).toBe(true)
    expect(validMinutes(16)).toBe(false)
    const html = view(proposal())
    expect(html).toContain('data-tool-minutes')
    expect(html).toContain('value="15"')
    expect(html).not.toContain('value="16"')
  })
})

// ---------------------------------------------------------------- the approve sequence

interface Call { kind: string; detail?: unknown }
function fakeEnv(over: { prepare?: unknown; decide?: unknown; prepareThrows?: boolean; decideThrows?: boolean; assertion?: Assertion | null | 'throw' } = {}) {
  const calls: Call[] = []
  let n = 0
  const prepared = { prepare_id: 'prep-1', entry_hash: 'hash-1', challenge: HASH1_CHALLENGE, credential_id: b64(CRED), rp_id: 'gui.example' }
  const env: GrantEnv & { getAssertion(a: unknown): Promise<Assertion | null> } = {
    getNonce: async () => { calls.push({ kind: 'nonce' }); return 'nonce-' + ++n },
    signPoP: async (nonce, method, target) => { calls.push({ kind: 'sign', detail: nonce + '|' + method + '|' + target }); return 'sig-' + nonce },
    post: async (path, headers, body) => {
      calls.push({ kind: 'post', detail: { path, headers, body } })
      if (path === '/tool-grant/prepare') {
        if (over.prepareThrows) throw new Error('403')
        return over.prepare ?? prepared
      }
      if (over.decideThrows) throw new Error('409')
      return over.decide ?? { entry_hash: 'hash-1' }
    },
    digest,
    getAssertion: async (a) => {
      calls.push({ kind: 'assert', detail: a })
      if (over.assertion === 'throw') throw new Error('nope')
      return over.assertion === undefined ? good() : over.assertion
    },
  }
  return { env, calls, count: (k: string) => calls.filter((c) => c.kind === k).length }
}
const authData = (flags: number) => { const a = new Uint8Array(37); a[32] = flags; return a }
const good = (flags = 0x05): Assertion => ({ credentialId: CRED, authenticatorData: authData(flags), clientDataJSON: new Uint8Array([3]), signature: new Uint8Array([4, 5]) })

describe('tool grant signing (G5-09)', () => {
  it('TestG5Card_TheHappyPathPreparesSignsTheNodesChallengeAndDecides', async () => {
    const { env, calls } = fakeEnv()
    const end = await runToolGrant(proposal(), 'once', undefined, env)
    expect(end).toEqual({ status: 'approved' })
    expect(calls.map((c) => c.kind)).toEqual(['nonce', 'sign', 'post', 'assert', 'nonce', 'sign', 'post'])
    const a = calls.find((c) => c.kind === 'assert')!.detail as { challenge: Uint8Array; credentialId: Uint8Array; rpId?: string }
    expect(Array.from(a.challenge)).toEqual(Array.from(unb64(HASH1_CHALLENGE)))
    expect(Array.from(a.credentialId)).toEqual(Array.from(CRED))
    expect(calls.filter((c) => c.kind === 'sign').map((c) => c.detail)).toEqual(['nonce-1|POST|/v1/tool-grant/prepare', 'nonce-2|POST|/v1/tool-grant/decide'])
    const posts = calls.filter((c) => c.kind === 'post').map((c) => c.detail as { path: string; body: Record<string, unknown> })
    expect(posts[0]).toMatchObject({ path: '/tool-grant/prepare', body: { proposal_id: 'p-1', option: 'once' } })
    expect(posts[1].path).toBe('/tool-grant/decide')
    expect(posts[1].body).toEqual({
      prepare_id: 'prep-1', proposal_id: 'p-1', option: 'once',
      assertion: { credential_id: b64(CRED), authenticator_data: b64(authData(0x05)), client_data_json: b64(new Uint8Array([3])), signature: b64(new Uint8Array([4, 5])) },
    })
  })

  it('TestG5Card_TimeGrantCarriesTheMinutesAndNeverMoreThanFifteen', async () => {
    const ok = fakeEnv()
    expect(await runToolGrant(proposal(), 'time', 15, ok.env)).toEqual({ status: 'approved' })
    expect((ok.calls.find((c) => c.kind === 'post')!.detail as { body: unknown }).body).toEqual({ proposal_id: 'p-1', option: 'time', minutes: 15 })
    for (const m of [16, 0, 2.5, undefined]) {
      const bad = fakeEnv()
      expect((await runToolGrant(proposal(), 'time', m, bad.env)).status).toBe('refused')
      expect(bad.calls).toEqual([])
    }
  })

  it('TestG5Card_AnOptionTheNodeDidNotOfferIsRefusedBeforeAnyCall', async () => {
    const { env, calls } = fakeEnv()
    expect((await runToolGrant(proposal({ options: ['once', 'deny'] }), 'always', undefined, env)).status).toBe('refused')
    expect(calls).toEqual([])
  })

  it('TestG5Card_ChallengeMismatchRefused', async () => {
    for (const challenge of ['AAAA', b64(new Uint8Array(32)), HASH1_CHALLENGE + 'A', '']) {
      const { env, count } = fakeEnv({ prepare: { prepare_id: 'prep-1', entry_hash: 'hash-1', challenge, credential_id: b64(CRED) } })
      expect((await runToolGrant(proposal(), 'once', undefined, env)).status).toBe('refused')
      expect(count('assert')).toBe(0)
      expect(count('post')).toBe(1)
    }
    const other = b64(await digest(new TextEncoder().encode('skein-chal-v1:entry-sign\0hash-2')))
    const { env, count } = fakeEnv({ prepare: { prepare_id: 'prep-1', entry_hash: 'hash-1', challenge: other, credential_id: b64(CRED) } })
    expect((await runToolGrant(proposal(), 'once', undefined, env)).status).toBe('refused')
    expect(count('assert')).toBe(0)
  })

  it('TestG5Card_UserVerificationRequired', async () => {
    const get = vi.fn(async (_o: unknown) => ({
      rawId: CRED.buffer, response: { authenticatorData: authData(0x05).buffer, clientDataJSON: new Uint8Array([3]).buffer, signature: new Uint8Array([4]).buffer },
    }))
    await browserAssertion({ get } as unknown as CredentialsContainer, { challenge: unb64(HASH1_CHALLENGE), credentialId: CRED })
    const opts = get.mock.calls[0][0] as { publicKey: Record<string, unknown>; mediation?: unknown }
    expect(opts.publicKey.userVerification).toBe('required')
    expect(opts.mediation).toBeUndefined()
    // the card signs through the same passkey call
    expect(code(sources['./ToolApprovalCard.tsx'])).toContain('browserAssertion')
    // an assertion without user verification is refused and never sent
    const { env, count } = fakeEnv({ assertion: good(0x01) })
    expect((await runToolGrant(proposal(), 'once', undefined, env)).status).toBe('refused')
    expect(count('post')).toBe(1)
  })

  it('TestG5Card_RefusalsShowNotApprovedAndAreNotRetried', async () => {
    const p = fakeEnv({ prepareThrows: true })
    expect((await runToolGrant(proposal(), 'once', undefined, p.env)).status).toBe('refused')
    expect(p.count('post')).toBe(1)
    const d = fakeEnv({ decideThrows: true })
    expect((await runToolGrant(proposal(), 'once', undefined, d.env)).status).toBe('refused')
    expect(d.count('post')).toBe(2)
    expect(d.count('assert')).toBe(1)
    const none = fakeEnv({ decide: {} })
    expect((await runToolGrant(proposal(), 'once', undefined, none.env)).status).toBe('refused')
    const html = view(proposal(), { status: 'refused', reason: 'The node did not accept the approval' })
    expect(html).toContain('Not approved')
    expect(html).toContain('data-tool-refused')
  })

  it('TestG5Card_DenyMakesNoPasskeyCall', () => {
    const told: string[] = []
    denyProposal(proposal(), (id) => told.push(id))
    expect(told).toEqual(['p-1'])
    const src = code(sources['./ToolApprovalCard.tsx'])
    const start = src.indexOf('export function denyProposal')
    const deny = src.slice(start, src.indexOf('\n}', start))
    for (const bad of ['fetch', 'post(', 'getAssertion', 'credentials', 'prepareToolGrant', 'decideToolGrant']) expect(deny).not.toContain(bad)
  })

  it('TestG5Card_OpensOnlyOnTheSigningHostname', () => {
    expect(onSigningHost('sign.example', 'sign.example')).toBe(true)
    expect(onSigningHost('SIGN.example', 'sign.example')).toBe(true)
    expect(onSigningHost('gui.example', 'sign.example')).toBe(false)
    expect(onSigningHost('sign.example', '')).toBe(false)
    expect(onSigningHost('', 'sign.example')).toBe(false)
  })

  it('TestG5Card_SourceHasNoTimerPollingRetryOrScriptedClick', () => {
    const src = code(sources['./ToolApprovalCard.tsx'])
    for (const bad of ['setTimeout', 'setInterval', 'requestAnimationFrame', 'Date.now', 'new Date', 'window.open', 'mediation', 'conditional']) expect(src).not.toContain(bad)
    expect(src).not.toMatch(/\.click\(|dispatchEvent/)
  })
})

// G5-22: the real reason codes of the node (toolpolicy/risk.go), one plain sentence each.
export const REAL_REASONS: Record<string, string> = {
  network_use: 'This call uses the network.',
  sends_out: 'This call sends something out.',
  write_outside_root: 'This call writes outside the workspace.',
  write_inside_root: 'This call writes inside the workspace.',
  write_vcs_config: 'This call writes to the version control configuration.',
  write_gitdir_pointer: 'This call writes to a version control pointer file.',
  write_worktree_metadata: 'This call writes to version control worktree information.',
  write_nested_repository: 'This call writes inside a nested repository.',
  interpreter_or_build_tool: 'This call runs an interpreter or a build tool, which can run other commands.',
  vcs_tool_not_pinned: 'This call uses a version control tool in a form that is not pinned to a safe shape.',
  vcs_pinned_form: 'This call uses a version control tool in a pinned, safe form.',
  process_unsafe_context: 'This call runs a program in a workspace or context that is not trusted or not clean.',
  read_outside_root: 'This call reads outside the workspace.',
  allowlisted_execution: 'This call runs a program from the allowed list.',
}
const FALLBACK = 'This request needs your approval.'

describe('real reason codes (G5-22)', () => {
  for (const [c, sentence] of Object.entries(REAL_REASONS)) {
    it('TestG5Reason_' + c, () => {
      expect(reasonSentence(c)).toBe(sentence)
      const html = view(proposal({ reasons: [c] }), { status: 'ready' }, true)
      expect(html).toContain(sentence)
      expect(html).not.toContain(c)
    })
  }

  it('TestG5Reason_NoRawCodeShown', () => {
    const codes = [...Object.keys(REAL_REASONS), 'destructive', 'not_in_message', 'unknown_tool', 'made_up_code', 'stale_session'] // the old placeholder "network" is an ordinary English word that a sentence may use
    const html = view(proposal({ reasons: codes }), { status: 'ready' }, true)
    // a code is a token of its own; the sentence of network_use rightly says "the network", so a bare word is matched as a whole word
    for (const c of codes) expect(html).not.toMatch(new RegExp('(^|[^A-Za-z])' + c + '([^A-Za-z]|$)'))
    expect(html).not.toContain('_')
    for (const c of codes) {
      const s = reasonSentence(c)
      expect(s).not.toContain('_')
      expect(s).toMatch(/^[A-Z].*\.$/)
    }
  })

  it('TestG5Reason_TheOldPlaceholdersFallBack', () => {
    for (const c of ['destructive', 'not_in_message', 'network', 'unknown_tool']) expect(reasonSentence(c)).toBe(FALLBACK)
  })

  it('TestG5Reason_UnknownFallsBack', () => {
    for (const c of ['', 'made_up_code', 'stale_session', 'NETWORK_USE', ' network_use', '__proto__', 'constructor', 'toString', 'hasOwnProperty']) {
      expect(reasonSentence(c)).toBe(FALLBACK)
    }
  })
})

describe('approve click uses the browser event', () => {
  it('TestApproveOnce_NativeClickIsTrustedWithoutNativeEvent', () => {
    const native = { isTrusted: true }
    expect(pressAllowed(pressEvent(native))).toBe(true)
    expect(pressAllowed(pressEvent({ isTrusted: false }))).toBe(false)
    expect(pressAllowed(pressEvent({ nativeEvent: { isTrusted: true } }))).toBe(true)
    expect(pressAllowed(pressEvent(undefined))).toBe(false)
    const src = code(sources['./ToolApprovalCard.tsx'])
    expect(src).toContain('pressEvent(e)')
    expect(src).not.toContain('e.nativeEvent')
  })

  it('renders chat-tools requester, preview, outside influence, and hides approve buttons for a child', () => {
    const p = proposal({
      requester_id: 'u-secret-id',
      requester_name: 'Alex',
      for_minor: true,
      action_preview: 'Write grocery list to notes.txt',
      write_bytes: 2048,
      outside_influence: true,
    })
    const adultHtml = renderToStaticMarkup(
      <ToolApprovalCardView proposal={p} members={members} state={{ status: 'ready' }} reveal={false} minutes={5}
        onReveal={() => {}} onMinutes={() => {}} onApprove={() => {}} onDeny={() => {}} viewerIsMinor={false} t={t} />,
    )
    expect(adultHtml).toContain('Asked by Alex')
    expect(adultHtml).not.toContain('u-secret-id')
    expect(adultHtml).toContain('Requested for a child account.')
    expect(adultHtml).toContain('Write grocery list to notes.txt')
    expect(adultHtml).toContain('Writes 2.0 KB')
    expect(adultHtml).toContain('Outside text influenced this request.')
    expect(adultHtml).toContain('data-tool-approve="once"')

    const childHtml = renderToStaticMarkup(
      <ToolApprovalCardView proposal={p} members={members} state={{ status: 'ready' }} reveal={false} minutes={5}
        onReveal={() => {}} onMinutes={() => {}} onApprove={() => {}} onDeny={() => {}} viewerIsMinor={true} t={t} />,
    )
    expect(childHtml).not.toContain('data-tool-approve=')
    expect(childHtml).toContain('A child account cannot approve tool requests.')
  })
})
