import { describe, expect, it, afterEach } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { WeeklyDigestSection, type WeeklyDigest } from './KidsCompanionPanel'
import { setLocale, SUPPORTED_LOCALES } from '../lib/i18n'

const weekly: WeeklyDigest = {
  start_date: '2026-12-19',
  end_date: '2026-12-25',
  records: 3,
  days: [{ date: '2026-12-24', play_used_min: 20, earned_min: 5 }, { date: '2026-12-25', play_used_min: 10, earned_min: 8 }],
  apps: [{ name: 'Khan Academy', minutes: 30 }],
  games: [{ name: 'minecraft-demo', minutes: 30 }],
  sites: [],
  mode_minutes: { school: 60, play: 30 },
  play_used_min: 30,
  earned_min: 13,
  requests: [{ request_id: 'q1', minutes: 15, reason: 'homework done', status: 'approved', date: '2026-12-24' }],
  bonuses: [{ grant_id: 'b1', minutes: 10, reason: 'chores', date: '2026-12-25' }],
  overrides: [{ seq: 5, start_utc: '2026-12-24T10:00:00Z', mode: 'play', minutes: 15, status: 'accepted', outcome: 'accepted', date: '2026-12-24' }],
  balance: { known: true, balance_min: 22 },
}

describe('Parent-only weekly digest', () => {
  afterEach(() => setLocale('en'))

  it('rolls up the week: minutes, apps, games, requests, bonuses, offline unlocks, balance and day by day', () => {
    const html = renderToStaticMarkup(<WeeklyDigestSection weekly={weekly} modeLabel={(m) => (m === 'play' ? 'Play' : 'School')} />)
    expect(html).toContain('data-companion-weekly-body="2026-12-19_2026-12-25"')
    expect(html).toContain('Play time used: 30 min')
    expect(html).toContain('Time earned: 13 min')
    expect(html).toContain('data-weekly-game="minecraft-demo"')
    expect(html).toContain('data-weekly-app="Khan Academy"')
    expect(html).toContain('+15 min request: Approved')
    expect(html).toContain('+10 min bonus')
    expect(html).toContain('data-weekly-override="accepted"')
    expect(html).toContain('22 min left in total')
    expect(html).toContain('data-weekly-day="2026-12-24"')
  })

  it('has a translated weekly title in all 7 UI languages', () => {
    const seen = new Set<string>()
    for (const l of SUPPORTED_LOCALES) {
      setLocale(l.code)
      const html = renderToStaticMarkup(<WeeklyDigestSection weekly={weekly} modeLabel={(m) => m ?? ''} />)
      const m = html.match(/data-companion-weekly-body/)
      expect(m).not.toBeNull()
      seen.add(html)
    }
    expect(seen.size).toBe(7)
    setLocale('de')
    expect(renderToStaticMarkup(<WeeklyDigestSection weekly={weekly} modeLabel={(m) => m ?? ''} />)).toContain('Tag für Tag')
  })
})
