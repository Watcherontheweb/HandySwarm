import { describe, expect, it } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { IdleLockSettingView } from './IdleLockSetting'

// NOTE: vitest.config.ts includes only src/**/*.test.ts, so this file runs only once that pattern also takes .tsx
// (G2-50 NEEDS). The same choices are covered in src/lib/idleLock.test.ts.
const view = (s: { limit_ms: number; never: boolean; never_allowed: boolean }) =>
  renderToStaticMarkup(<IdleLockSettingView setting={s} error={null} busy={false} onChange={() => {}} t={(s) => s} />)

describe('idle lock setting', () => {
  it('TestG2IdleLock_SettingShowsTheLimit', () => {
    const html = view({ limit_ms: 900_000, never: false, never_allowed: false })
    expect(html).toContain('Lock this window after')
    expect(html).toMatch(/<option value="15" selected="">15 minutes<\/option>/)
    expect(html).toContain('4 hours')
  })

  it('TestG2IdleLock50b_RaiseWaitsForThePasskey', () => {
    const s = { limit_ms: 900_000, never: false, never_allowed: true }
    const html = renderToStaticMarkup(<IdleLockSettingView setting={s} error={null} busy={false} pending={{ value: '60', label: '1 hour' }} blocked note={null} onChange={() => {}} t={(x) => x} />)
    expect(html).toContain('Confirm with passkey')
    expect(html).toContain('1 hour')
    expect(html).toContain('data-idle-lock-retry')
    expect(html).toMatch(/<select[^>]*disabled=""/)
    expect(view(s)).not.toContain('Confirm with passkey')
  })

  it('TestG2IdleLock_NeverOnlyInSoloMode', () => {
    expect(view({ limit_ms: 900_000, never: false, never_allowed: false })).not.toContain('value="never"')
    expect(view({ limit_ms: 0, never: true, never_allowed: true })).toMatch(/<option value="never" selected="">Never<\/option>/)
  })
})
