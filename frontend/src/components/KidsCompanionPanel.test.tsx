import { describe, expect, it, afterEach } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { DigestOverridesSection } from './KidsCompanionPanel'
import { setLocale } from '../lib/i18n'

describe('KidsCompanionPanel Daily Digest offline parent unlocks', () => {
  afterEach(() => {
    setLocale('en')
  })

  it('renders both refused wrong-code attempts and accepted unlocks without any plaintext code', () => {
    const html = renderToStaticMarkup(
      <DigestOverridesSection
        modeLabel={(m) => (m === 'play' ? 'Play Mode' : 'School Mode')}
        overrides={[
          { seq: 1, start_utc: '2026-12-25T10:00:00Z', mode: 'school', minutes: 0, status: 'refused', outcome: 'rejected_wrong_code' },
          { seq: 2, start_utc: '2026-12-25T10:05:00Z', mode: 'play', minutes: 30, status: 'accepted', outcome: 'accepted: 30 min, Play Mode (hub_code)' },
        ]}
      />
    )
    expect(html).toContain('Offline parent unlocks')
    expect(html).toContain('data-digest-override="refused"')
    expect(html).toContain('Refused (wrong offline parent code)')
    expect(html).toContain('data-digest-override="accepted"')
    expect(html).toContain('Unlocked (30 min, Play Mode)')
  })

  it('translates offline parent unlocks into Spanish cleanly', () => {
    setLocale('es')
    const html = renderToStaticMarkup(
      <DigestOverridesSection
        modeLabel={() => 'Juego'}
        overrides={[
          { seq: 1, start_utc: '2026-12-25T10:05:00Z', mode: 'play', minutes: 15, status: 'accepted', outcome: 'accepted: 15 min, Play Mode (hub_code)' },
        ]}
      />
    )
    expect(html).toContain('Desbloqueos parentales sin conexión')
    expect(html).toContain('Desbloqueado (15 min, Juego)')
  })
})
