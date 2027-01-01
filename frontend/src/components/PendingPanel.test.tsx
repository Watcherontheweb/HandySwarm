import { rawGlob } from '../testRaw'
import { describe, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { PendingPanelBody } from './PendingPanel'
import { viewPending } from '../lib/pending'

// The i18n hook reads an external store, which a static render has no snapshot for; tests use the identity translation.
vi.mock('../lib/i18n', async (orig) => ({ ...(await orig<typeof import('../lib/i18n')>()), useT: () => (s: string) => s }))

// G4-14: approve and decline on a pending row open the signing popup (G4-12). The popup needs a person's press; nothing
// here approves, dismisses or retries by itself.

const sources = rawGlob(import.meta.url, ['./PendingPanel.tsx'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>
const code = (s: string) => s.replace(/^\s*(\/\/|\*|\/\*\*).*$/gm, '')
const t = (s: string) => s

const view = viewPending({ changes: [{ entry: 'e-1', kind: 'peer.depart', author: 'adult-2', subject: 'adult-1', offers_since: 0 }], notices: [], shared_device: false })
const body = (active: { entry: string; decision: 'approve' | 'decline' } | null) =>
  renderToStaticMarkup(<PendingPanelBody view={view} active={active} onApprove={() => {}} onDecline={() => {}} onClose={() => {}} t={t} />)

describe('pending panel signing popup (G4-14)', () => {
  it('TestG4PendingPanel_NoPopupUntilAPersonPressesApproveOrDecline', () => {
    const html = body(null)
    expect(html).toContain('data-pending-row="e-1"')
    expect(html).not.toContain('data-signing-popup')
  })

  it('TestG4PendingPanel_ApproveOpensThePopupForThatEntry', () => {
    const html = body({ entry: 'e-1', decision: 'approve' })
    expect(html).toContain('data-signing-popup')
    expect(html).toContain('data-signing-status="ready"')
    expect(html).toContain('e-1')
    expect(html).toContain('data-signing-press')
  })

  it('TestG4PendingPanel_DeclineOpensItToo', () => {
    const html = body({ entry: 'e-1', decision: 'decline' })
    expect(html).toContain('data-signing-popup')
    expect(html).toContain('Decline')
  })

  it('TestG4PendingPanel_SourceUsesThePopupAndNeverWaits', () => {
    const src = code(sources['./PendingPanel.tsx'])
    expect(src).toContain('SigningPopup')
    expect(src).not.toContain('relayApproval')
    expect(src).not.toContain('panelNote')
    for (const bad of ['setTimeout', 'setInterval', 'requestAnimationFrame', 'Date.now', 'new Date', 'window.open', 'location']) expect(src).not.toContain(bad)
    expect(src).not.toMatch(/\.click\(|dispatchEvent/)
  })
})
