import { rawGlob } from '../testRaw'
import { describe, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { ToolProposalCards, initialProposals, proposalsReduce, loadProposals, type ProposalsState } from './ChatView'
import { onTurnEvent, reportTurnEvent, type ProposalsEnv } from '../lib/toolProposals'

// G5-27: the chat shows one approval card per open tool proposal. Cards come from the list the page fetched; a card is
// dropped when it is answered, and a failed fetch shows a fixed sentence.

vi.mock('../lib/i18n', async (orig) => ({ ...(await orig<typeof import('../lib/i18n')>()), useT: () => (s: string) => s }))

const sources = rawGlob(import.meta.url, ['./ChatView.tsx'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>
const code = (s: string) => s.replace(/^\s*(\/\/|\*|\/\*\*).*$/gm, '')
const t = (s: string) => s
const members = { 'agent-1': { display_name: 'Butler' }, 'agent-2': { display_name: 'Gardener' } }
const p1 = { proposal_id: 'p-1', agent: 'agent-1', tool: 'rm', argv: ['-rf', 'x'], class: 'high' as const, reasons: ['write_outside_root'], diff: [], marks: [1], options: ['once', 'deny'] as ('once' | 'deny')[] }
const p2 = { ...p1, proposal_id: 'p-2', agent: 'agent-2', tool: 'curl' }

const cards = (state: ProposalsState) =>
  renderToStaticMarkup(<ToolProposalCards state={state} members={members} currentHost="gui.example" onDenied={() => {}} onClosed={() => {}} t={t} />)

function env(answer: unknown) {
  const sent: string[] = []
  const e: ProposalsEnv = { getNonce: async () => 'n', signPoP: async () => 's', post: async (path) => { sent.push(path); return answer } }
  return { e, sent }
}

describe('chat tool proposal cards (G5-27)', () => {
  it('TestG5Chat_FetchOnOpen', async () => {
    const { e, sent } = env({ proposals: [p1] })
    const got = await loadProposals(e)
    expect(sent).toEqual(['/tool-proposals'])
    expect(got).toEqual({ status: 'ready', proposals: [p1], error: null, signingHost: '' })
    expect(code(sources['./ChatView.tsx'])).toMatch(/useEffect\([^]*loadProposals/)
  })

  it('TestG5Chat_FetchOnACardEvent', () => {
    const src = code(sources['./ChatView.tsx'])
    expect(src).toContain('proposalsChangedBy')
  })

  it('TestG5Chat_OneCardPerOpenProposalNamingItsAgent', () => {
    const html = cards({ status: 'ready', proposals: [p1, p2] as never, error: null, signingHost: 'gui.example' })
    expect(html.match(/data-tool-approval/g)?.length).toBe(2)
    expect(html).toContain('Butler wants to run rm')
    expect(html).toContain('Gardener wants to run curl')
  })

  it('TestG5Chat_NothingShownWhenThereIsNothingToShow', () => {
    expect(cards(initialProposals)).toBe('')
    expect(cards({ status: 'ready', proposals: [], error: null, signingHost: 'gui.example' })).toBe('')
  })

  it('TestG5Chat_CardsOnlyOnTheSigningHost', () => {
    const html = renderToStaticMarkup(<ToolProposalCards state={{ status: 'ready', proposals: [p1] as never, error: null, signingHost: 'sign.example' }} members={members} currentHost="gui.example" onDenied={() => {}} onClosed={() => {}} t={t} />)
    expect(html).not.toContain('data-tool-approval')
  })

  it('TestG5Chat_CardRemovedAfterDecide', () => {
    const s: ProposalsState = { status: 'ready', proposals: [p1, p2] as never, error: null, signingHost: 'gui.example' }
    const after = proposalsReduce(s, { type: 'answered', proposalId: 'p-1' })
    expect(after.proposals.map((p) => p.proposal_id)).toEqual(['p-2'])
    const html = cards(after)
    expect(html.match(/data-tool-approval/g)?.length).toBe(1)
    expect(html).not.toContain('Butler wants to run')
  })

  it('TestG5Chat_RelayErrorShowsFixedText', async () => {
    const { e } = env(null)
    e.post = async () => { throw new Error('pop_refused') }
    const got = await loadProposals(e)
    expect(got.status).toBe('error')
    expect(got.error).toBe('The requests waiting for your approval could not be loaded.')
    const html = cards(got)
    expect(html).toContain('The requests waiting for your approval could not be loaded.')
    expect(html).not.toContain('pop_refused')
    expect(html).toContain('data-tool-proposals-error')
  })

  it('TestG5Chat_NoTimerPollingOrRetry', () => {
    const src = code(sources['./ChatView.tsx'])
    expect(src).not.toMatch(/setInterval\([^)]*proposal/i)
    for (const bad of ['setTimeout', 'requestAnimationFrame']) expect(src).not.toContain(bad)
  })

  it('TestG5Chat_ReportedTurnEndIsHeardByTheChat', () => {
    const heard: string[] = []
    const stop = onTurnEvent((ev) => heard.push(ev.type))
    reportTurnEvent({ type: 'done' })
    stop()
    reportTurnEvent({ type: 'failed' })
    expect(heard).toEqual(['done'])
    expect(code(sources['./ChatView.tsx'])).toContain('onTurnEvent(')
  })

  // BUG: the turn stream (TurnStream.tsx, inside TurnLauncher.tsx) keeps its events to itself and has no callback, and
  // the node stream has no card-verdict event (types: started, chunk, done, failed, canceled). Neither file is owned by
  // G5-27, so until the stream reports its events through reportTurnEvent, the chat reads the list on open and after a
  // card is answered, but not when a turn ends.
  it('TestG5Chat_TurnStreamReportsItsEvents', () => {
    const stream = (rawGlob(import.meta.url, ['./TurnStream.tsx', './TurnLauncher.tsx'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>)
    expect(Object.values(stream).some((src) => src.includes('reportTurnEvent'))).toBe(true)
  })

  it('TestG5Chat_SigningHostComesFromTheNode', async () => {
    const got = await loadProposals(env({ proposals: [p1], signing_host: 'sign.example' }).e)
    expect(got.signingHost).toBe('sign.example')
    const none = await loadProposals(env({ proposals: [p1] }).e)
    expect(none.signingHost).toBe('')
  })

  it('TestG5Chat_NoServerSigningHostShowsNoCard', () => {
    const html = renderToStaticMarkup(<ToolProposalCards state={{ status: 'ready', proposals: [p1] as never, error: null, signingHost: '' }} members={members} currentHost="gui.example" onDenied={() => {}} onClosed={() => {}} t={t} />)
    expect(html).toBe('')
  })

  it('TestG5Chat_PageLocationIsNeverTheSigningHost', () => {
    const src = code(sources['./ChatView.tsx'])
    expect(src).not.toMatch(/signingHost=\{[^}]*location/)
    expect(src).not.toContain('signingHost={typeof location')
  })
})
