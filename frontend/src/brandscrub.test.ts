import { describe, expect, it } from 'vitest'
import { APP_NAME, STORAGE_PREFIX } from './lib/brand'
import { DM_SEEDS, GUILDS, JOBS, LAYOUT, SEED_MESSAGES, USERS } from './mock/data'

const SKEIN = /skein/i

/**
 * Internal leftovers that stay on purpose (HS-UX-P0-04 report). These are persisted or contractual, so they are NOT
 * renamed and are NOT user-visible copy:
 *
 *   frontend:  STORAGE_PREFIX 'skein.'            localStorage key prefix (UI preferences only, never tokens)
 *              guild id 'g-skein'                 mock workspace id; the visible name is 'HandySwarm'
 *              route '/channels/g-skein/...'      internal route id
 *              env var VITE_SKEIN_BACKEND         build-time switch that selects the Go backend
 *   backend:   database file skein.db             persisted state file
 *              binaries skein-node, skein-shim    executable names (also named in the sign-in hints, which tell the
 *                                                 host which command to run)
 *              Go module path skeinworks/shim     import path
 *              cookie skein_session, header X-Skein-Request, TLS dir skein-tls, worker env SKEIND_TOKEN
 *              signing domains 'skein-*-v1'       signed preimage domains, contractual
 *   desktop:   binary skeinworks-desktop, single-instance id org.skeinworks.desktop, Linux program name,
 *              and the persisted config/cache directory 'SkeinWorks' (renaming it would orphan existing settings)
 *
 * Everything a person can read in the UI says HandySwarm.
 */

/** Every string this mock renders in the UI. */
function visibleStrings(): string[] {
  const out: string[] = []
  for (const g of GUILDS) out.push(g.name)
  for (const u of USERS) {
    out.push(u.display_name, u.username)
    if (u.activity) out.push(u.activity)
    if (u.agent) out.push(u.agent.title, u.agent.model, u.agent.host)
  }
  for (const j of JOBS) out.push(j.title, j.project, j.phase)
  for (const item of LAYOUT) if ('name' in item) out.push(item.name)
  for (const msgs of Object.values(SEED_MESSAGES)) for (const m of msgs) out.push(m.content)
  for (const dm of DM_SEEDS) for (const m of dm.messages) out.push(m.content)
  return out
}

describe('brand scrub (HS-UX-P0-04)', () => {
  it('TestG3BrandScrub_appName', () => {
    expect(APP_NAME).toBe('HandySwarm')
  })

  it('TestG3BrandScrub_workspaceNamedHandySwarm', () => {
    const corporate = GUILDS.find((g) => g.id === 'g-skein')
    expect(corporate?.name).toBe('HandySwarm')
    for (const g of GUILDS) expect(SKEIN.test(g.name)).toBe(false)
  })

  it('TestG3BrandScrub_renderedStringsContainNoSkein', () => {
    const strings = visibleStrings()
    expect(strings.length).toBeGreaterThan(20)
    const bad = strings.filter((s) => SKEIN.test(s))
    expect(bad).toEqual([])
  })

  it('TestG3BrandScrub_welcomeCopyNamesTheProduct', () => {
    const general = SEED_MESSAGES['g-skein'] ?? []
    const welcome = general.find((m) => m.channel === 'general' && m.author === 'u-owner')
    expect(welcome?.content).toContain('HandySwarm')
    expect(SKEIN.test(welcome?.content ?? '')).toBe(false)
  })

  it('TestG3BrandScrub_internalKeysStayUnchanged', () => {
    // Documented internal leftovers: renaming these would break persisted state or the wire contract.
    expect(STORAGE_PREFIX).toBe('skein.')
    expect(GUILDS.map((g) => g.id)).toContain('g-skein')
  })
})
