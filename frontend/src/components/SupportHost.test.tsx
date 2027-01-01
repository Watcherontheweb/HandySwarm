import { afterEach, describe, expect, it } from 'vitest'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { isAlphaVersion, shouldShowAlphaWarning, CODE_URL, recordAppLog, appLog } from '../lib/support'
import { ContributePage } from './SupportHost'
import { getLocale, setLocale } from '../lib/i18n'
import source from './SupportHost.tsx?raw'
import main from '../main.tsx?raw'

const previous = getLocale()
const g = globalThis as unknown as Record<string, unknown>
afterEach(() => {
  setLocale(previous)
  delete g.document
})

describe('alpha warning', () => {
  it('appears only before 1.0.0 and only until dismissed', () => {
    for (const v of ['0.1.0-alpha', '0.2.0', 'v0.9.9', 'dev']) expect(isAlphaVersion(v)).toBe(true)
    for (const v of ['1.0.0', 'v1.0.0', '1.0.0+build', '1.1.0', '2.0.0']) expect(isAlphaVersion(v)).toBe(false)
    expect(shouldShowAlphaWarning('0.1.0-alpha', false)).toBe(true)
    expect(shouldShowAlphaWarning('0.1.0-alpha', true)).toBe(false)
    expect(shouldShowAlphaWarning('1.0.0', false)).toBe(false)
  })

  it('keeps the tour unmounted until the warning is dismissed', () => {
    expect(main).toContain('<SupportHost><FeatureTour /></SupportHost>')
    expect(source).toContain("{gate === 'done' && children}")
    expect(source).toContain("alpha_warning_dismissed: true")
  })
})

describe('in-app contribution page', () => {
  it('keeps feedback in the app and links out only to the code', () => {
    setLocale('en')
    // Render the portal into a stand-in document during this server-side render.
    g.document = {}
    let html = ''
    try {
      html = renderToStaticMarkup(createElement(ContributePage, { onClose: () => {} }))
    } catch (e) {
      // React server rendering does not support portals in every version.
      throw e
    }
    expect(html).toContain('Help make HandySwarm better')
    expect(html).toContain('Report a bug')
    expect(html).toContain('Share a suggestion')
    const links = [...html.matchAll(/<a [^>]*href="([^"]+)"/g)].map((m) => m[1])
    expect(links).toEqual([CODE_URL])
  })
})

describe('app diagnostic log', () => {
  it('retains only recent diagnostic entries', () => {
    for (let i = 0; i < 205; i++) recordAppLog('error', ['entry-' + i])
    const lines = appLog().split('\n')
    expect(lines.length).toBe(200)
    expect(lines[199]).toContain('entry-204')
  })
})
