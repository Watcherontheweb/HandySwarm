import { describe, expect, it } from 'vitest'
import appSource from './App.tsx?raw'
import railSource from './components/Rail.tsx?raw'

describe('Secondary sidebar visibility', () => {
  it('shows the secondary sidebar only inside a workspace', () => {
    expect(appSource).not.toContain('HomeSidebar')
    expect(appSource).toContain('path="/office"')
    expect(appSource).toContain('<GuildSidebar guildId={guildId} />')
    const homeRoutes = [...appSource.matchAll(/<Route path="([^"]+)" element=\{([^\n]+)\}/g)]
    for (const [, path, element] of homeRoutes) {
      if (path.startsWith('/channels/:guildId') || path.startsWith('/settings/:guildId')) {
        expect(element.includes('GuildRoute') || element.includes('GuildSettingsRoute')).toBe(true)
      } else {
        expect(element.includes('GuildSidebar')).toBe(false)
      }
    }
  })

  it('keeps direct bot chats reachable from New bot', () => {
    expect(railSource).toContain('data-bots-link')
    expect(railSource).toContain("guildId !== '@me'")
  })
})
