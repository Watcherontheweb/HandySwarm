import { describe, expect, it } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import Login from './Login'
import { session } from '../lib/session'

describe('fresh-state first load', () => {
  it('renders the setup form when the node has no accounts yet', () => {
    const prevProbe = session.probe
    const g = globalThis as unknown as { location?: { hostname: string; protocol: string } }
    const prevLocation = g.location
    g.location = { hostname: '127.0.0.1', protocol: 'http:' }
    session.probe = {
      user_id: null,
      needs_bootstrap: true,
      direct_bootstrap: true,
      dev_login: false,
      has_passkeys: false,
      recovery: null,
    }
    try {
      const html = renderToStaticMarkup(<Login />)
      expect(html).toContain('data-login="setup"')
      expect(html).toContain('Create owner account')
    } finally {
      session.probe = prevProbe
      g.location = prevLocation
    }
  })
})
