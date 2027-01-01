import { describe, expect, it } from 'vitest'
import { botPermitted, chatAccessFromReady, chatOnlyHome, chatOnlyPathAllowed } from './chatOnly'
import railSource from '../components/Rail.tsx?raw'
import appSource from '../App.tsx?raw'
import sidebarSource from '../components/Sidebar.tsx?raw'
import settingsSource from '../pages/RolesSettings.tsx?raw'
import type { Channel } from './types'

describe('chat-only access for people who are not administrators', () => {
  it('reads the server flag', () => {
    expect(chatAccessFromReady({}).chatOnly).toBe(false)
    expect(chatAccessFromReady({ chat_only: true, bots_limited: true, allowed_bots: ['a-aide'] })).toEqual({ chatOnly: true, botsLimited: true, allowedBots: ['a-aide'] })
  })

  it('routes: only chat pages are allowed', () => {
    for (const p of ['/channels/@me', '/channels/@me/dm-1', '/channels/g-home/c-1']) expect(chatOnlyPathAllowed(p)).toBe(true)
    for (const p of ['/office', '/swarm', '/models', '/settings/g-home/members', '/settings/g-home/chat', '/permissions', '/jobs', '/approvals', '/household', '/routing', '/voice', '/bench', '/training', '/setup', '/agents/a-aide'])
      expect(chatOnlyPathAllowed(p)).toBe(false)
    expect(appSource).toContain('<ChatOnlyGate>')
    expect(appSource).toContain("chatOnly ? <ChatHome />")
  })

  it('lands on the first allowed room, else the bot chats', () => {
    const room = { id: 'c-2', guild_id: 'g-home', kind: 'text', position: 1 } as Channel
    expect(chatOnlyHome({ 'c-2': room }, { 'g-home': {} })).toBe('/channels/g-home/c-2')
    expect(chatOnlyHome({}, {})).toBe('/channels/@me')
  })

  it('bots: only permitted bots', () => {
    const limited = { chatOnly: true, botsLimited: true, allowedBots: ['a-aide'] }
    expect(botPermitted(limited, { id: 'a-aide' })).toBe(true)
    expect(botPermitted(limited, { id: 'a-coder-1' })).toBe(false)
    expect(botPermitted({ chatOnly: true, botsLimited: false, allowedBots: [] }, { id: 'a-coder-1' })).toBe(true)
    expect(botPermitted({ chatOnly: false, botsLimited: true, allowedBots: [] }, { id: 'a-coder-1' })).toBe(true)
    expect(sidebarSource).toContain("botPermitted(chatAccess, u)")
  })

  it('menu: Windows & Tools, Overview, new bot, settings and add workspace are hidden for chat-only people', () => {
    expect(railSource).toContain('{!chatOnly && <div className="flex flex-col items-center"><NavLink to="/office"')
    expect(railSource).toContain('{!chatOnly && <div className="flex flex-col items-center"><NavLink to="/bots"')
    expect(railSource).toContain('{!chatOnly && <div className="relative flex flex-col items-center">')
    expect(railSource).toContain('{!chatOnly && onCreateWorkspace && (')
    expect(railSource).toContain("{!chatOnly && <button type=\"button\" onClick={() => setSettingsOpen(true)}")
  })

  it('administrators get a Chat access tab in the workspace settings', () => {
    expect(settingsSource).toContain("{tab === 'chat' && <ChatAccessTab w={w} />}")
  })
})
