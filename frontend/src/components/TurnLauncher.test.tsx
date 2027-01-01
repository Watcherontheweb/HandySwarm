import { rawGlob } from '../testRaw'
import { describe, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import TurnLauncher, { askTurn, TurnLauncherView } from './TurnLauncher'

// The i18n hook reads an external store, which a static render has no snapshot for; tests use the identity translation.
vi.mock('../lib/i18n', async (orig) => ({ ...(await orig<typeof import('../lib/i18n')>()), useT: () => (s: string) => s }))

// G4-14: how a person starts a turn from a chat. A turn starts only when the person presses Ask; nothing here waits.

const lsources = rawGlob(import.meta.url, ['./TurnLauncher.tsx', './ChatView.tsx'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>
const lcode = (s: string) => s.replace(/^\s*(\/\/|\*|\/\*\*).*$/gm, '')
const t = (s: string) => s

describe('turn launcher (G4-14)', () => {
  it('TestG4TurnLauncher_AskPostsTheConversationAndPromptOnly', async () => {
    const calls: { path: string; body: unknown }[] = []
    const id = await askTurn(async (path, body) => { calls.push({ path, body }); return { id: 'turn-1' } }, 'c-1', '  hello  ')
    expect(id).toBe('turn-1')
    expect(calls).toEqual([{ path: '/turn/request', body: { conversation: 'c-1', prompt: 'hello' } }])
  })

  it('TestG4TurnLauncher_AnEmptyPromptStartsNothing', async () => {
    let n = 0
    await expect(askTurn(async () => { n++; return { id: 'x' } }, 'c-1', '   ')).rejects.toThrow()
    expect(n).toBe(0)
  })

  it('TestG4TurnLauncher_ABadAnswerIsAnError', async () => {
    await expect(askTurn(async () => ({}), 'c-1', 'hi')).rejects.toThrow()
  })

  it('TestG4TurnLauncher_ViewHasAnAskButtonThatNeedsAPrompt', () => {
    const empty = renderToStaticMarkup(<TurnLauncherView draft="" turnId={null} error={null} busy={false} onDraft={() => {}} onAsk={() => {}} t={t} />)
    expect(empty).toContain('data-turn-ask')
    expect(empty).toContain('disabled=""')
    const filled = renderToStaticMarkup(<TurnLauncherView draft="hi" turnId={null} error={null} busy={false} onDraft={() => {}} onAsk={() => {}} t={t} />)
    expect(filled).not.toContain('disabled=""')
    expect(filled).not.toContain('data-turn-stream')
  })

  it('TestG4TurnLauncher_ViewShowsTheStreamOfTheTurnItStarted', () => {
    const html = renderToStaticMarkup(<TurnLauncherView draft="" turnId="turn-1" error={null} busy={false} onDraft={() => {}} onAsk={() => {}} t={t} />)
    expect(html).toContain('data-turn-stream')
    const err = renderToStaticMarkup(<TurnLauncherView draft="hi" turnId={null} error="The node did not start the turn" busy={false} onDraft={() => {}} onAsk={() => {}} t={t} />)
    expect(err).toContain('The node did not start the turn')
  })

  it('TestG4TurnLauncher_RendersNothingOutsideTheGoBackend', () => {
    expect(renderToStaticMarkup(<TurnLauncher conversation="c-1" />)).toBe('')
  })

  it('TestG4TurnLauncher_ChatViewMountsItAndNothingWaits', () => {
    const chat = lcode(lsources['./ChatView.tsx'])
    expect(chat).toContain('data-composer')
    expect(chat).not.toMatch(/<TurnLauncher\b/)
    const own = lcode(lsources['./TurnLauncher.tsx'])
    for (const bad of ['setTimeout', 'setInterval', 'requestAnimationFrame', 'Date.now', 'new Date', 'window.open', 'location']) expect(own).not.toContain(bad)
    expect(own).not.toMatch(/\.click\(|dispatchEvent/)
  })
})

describe('turn launcher refusal sentences (G4-30)', () => {
  it('TestG4TurnLauncher_ShowsTheSentenceOfTheRefusal', () => {
    const html = renderToStaticMarkup(<TurnLauncherView draft="hi" turnId={null} error="A newer request replaced this one." busy={false} onDraft={() => {}} onAsk={() => {}} t={(s) => s} />)
    expect(html).toContain('A newer request replaced this one.')
    expect(html).toContain('data-turn-error')
  })

  it('TestG4TurnLauncher_SourceShowsTheRefusalSentenceAndNeverRetries', () => {
    const src = lcode(lsources['./TurnLauncher.tsx'])
    expect(src).toContain('launcherRefusal')
    expect(src).not.toContain("'The node did not start the turn'")
    for (const bad of ['setTimeout', 'setInterval', 'requestAnimationFrame', 'Date.now', 'new Date']) expect(src).not.toContain(bad)
  })
})
