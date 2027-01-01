import { describe, expect, it, afterEach } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { DockLookupGrantView } from './DockLookupGrant'
import { setLocale, SUPPORTED_LOCALES } from '../lib/i18n'

const noop = () => {}
const base = { instanceId: 'agent-1', domains: '', msg: '', onDomains: noop, onAllow: noop, onRevoke: noop }

describe('DockLookupGrant Revoke control', () => {
  afterEach(() => setLocale('en'))

  it('shows Revoke web lookups only when a grant exists', () => {
    const granted = renderToStaticMarkup(
      <DockLookupGrantView {...base} st={{ instance_id: 'agent-1', granted: true, domains: ['example.com'], socket_bound: true, proxy_available: true }} />
    )
    expect(granted).toContain('data-dock-lookups-revoke="agent-1"')
    expect(granted).toContain('Revoke web lookups')
    expect(granted).toContain('example.com')
    const off = renderToStaticMarkup(
      <DockLookupGrantView {...base} st={{ instance_id: 'agent-1', granted: false, domains: [], socket_bound: false, proxy_available: true }} />
    )
    expect(off).not.toContain('data-dock-lookups-revoke')
    expect(off).toContain('data-dock-lookups-allow="agent-1"')
  })

  it('explains that a revoked running agent loses its lookup connection on restart', () => {
    const html = renderToStaticMarkup(
      <DockLookupGrantView {...base} revokedPending st={{ instance_id: 'agent-1', granted: false, domains: [], socket_bound: true, proxy_available: true }} />
    )
    expect(html).toContain('data-dock-lookups-revoked-pending')
  })

  it('translates the Revoke button in all 7 languages', () => {
    const seen = new Set<string>()
    for (const l of SUPPORTED_LOCALES) {
      setLocale(l.code)
      const html = renderToStaticMarkup(
        <DockLookupGrantView {...base} st={{ instance_id: 'agent-1', granted: true, domains: ['example.com'], socket_bound: false, proxy_available: true }} />
      )
      const m = html.match(/data-dock-lookups-revoke="agent-1"[^>]*>([^<]+)</)
      expect(m, l.code).toBeTruthy()
      expect((m as RegExpMatchArray)[1].trim().length).toBeGreaterThan(0)
      seen.add((m as RegExpMatchArray)[1].trim())
    }
    expect(seen.size).toBe(SUPPORTED_LOCALES.length)
  })
})
