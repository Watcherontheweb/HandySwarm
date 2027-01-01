import { afterEach, describe, expect, it } from 'vitest'
import { directConversations, type DirectContact } from './directMessages'
import { TOUR_STEPS, placeTourCard, tourModelNext, shouldStartTour, tourStepOpened, tourSteps } from './featureTour'
import type { Channel, User } from './types'
import rail from '../components/Rail.tsx?raw'
import tour from '../components/FeatureTour.tsx?raw'
import { setLocale, t, SUPPORTED_LOCALES } from './i18n'

const channel = (id: string, recipients: string[], kind: Channel['kind'] = 'dm'): Channel => ({
  id, guild_id: null, name: '', kind, parent_id: null, position: 0, recipients,
})

describe('Direct Messages', () => {
  afterEach(() => setLocale('en'))

  it('lists only permitted one-on-one chats of the signed-in user', () => {
    const contacts: DirectContact[] = [
      { id: 'person', display_name: 'Alice', avatar_color: '#000', account_type: 'human' },
      { id: 'bot', display_name: 'Helper', avatar_color: '#000', account_type: 'agent' },
    ]
    const channels = {
      a: channel('a', ['me', 'person']),
      b: channel('b', ['bot', 'me']),
      c: channel('c', ['me', 'blocked']),
      d: channel('d', ['person', 'bot']),
      e: channel('e', ['me', 'person'], 'text'),
      f: channel('f', ['me', 'person', 'bot']),
    }
    expect(directConversations(channels, {} as Record<string, User>, 'me', contacts).map((c) => c.channel.id)).toEqual(['a', 'b'])
    expect(directConversations(channels, {}, null, contacts)).toEqual([])
  })

  it('puts Swarm chat directly under Direct Messages and lists workspaces under a Workspaces button', () => {
    const direct = rail.indexOf('<DirectMessagesRail />')
    const chat = rail.indexOf('data-swarm-chat-link')
    const overview = rail.indexOf('data-home-link')
    const workspaces = rail.indexOf('data-rail-workspaces')
    const add = rail.indexOf('data-rail-add-workspace')
    expect(chat).toBeGreaterThan(-1)
    expect(overview).toBeLessThan(direct)
    expect(chat).toBeGreaterThan(direct)
    expect(workspaces).toBeGreaterThan(chat)
    expect(add).toBeGreaterThan(workspaces)
    expect(rail).toContain("t('Workspaces')")
    expect(rail).toContain("t('Add new workspace')")
    expect(rail).not.toContain('<WorkspaceSwitcher ')
    expect(rail).toContain("<RailLabel>{t('Bot Control')}</RailLabel>")
    expect(rail).not.toContain("<RailLabel>{t('Bots')}</RailLabel>")
  })
})

describe('First-time feature tour', () => {
  afterEach(() => setLocale('en'))

  it('starts only when the user has not completed or skipped it', () => {
    expect(shouldStartTour({ feature_tour: '' })).toBe(true)
    expect(shouldStartTour({ feature_tour: 'completed' })).toBe(false)
    expect(shouldStartTour({ feature_tour: 'skipped' })).toBe(false)
    expect(shouldStartTour(null)).toBe(false)
    expect(shouldStartTour({})).toBe(false)
  })

  it('covers the main features and gives limited users fewer steps', () => {
    const ids = tourSteps(false).map((s) => s.id)
    for (const id of ['overview', 'bots', 'bot-chat', 'tools', 'workspaces', 'direct', 'swarm', 'add-computer', 'routing', 'web-bots', 'images', 'settings', 'help']) {
      expect(ids).toContain(id)
    }
    expect(tourSteps(true).map((s) => s.id)).toEqual(['direct', 'direct-info', 'workspaces', 'help', 'finish'])
  })

  it('detects when the requested destination opens and keeps tour controls', () => {
    const steps = tourSteps(false)
    const direct = steps.find((s) => s.id === 'direct')!
    expect(tourStepOpened(direct, '/', () => false)).toBe(false)
    expect(tourStepOpened(direct, '/', (s) => s === '[data-direct-messages-menu]')).toBe(true)
    const bot = steps.find((s) => s.id === 'bot-chat')!
    expect(tourStepOpened(bot, '/bots/a', () => true)).toBe(false)
    expect(tourStepOpened(bot, '/channels/@me/dm-1', () => true)).toBe(true)
    expect(tour).toContain('data-tour-next')
    expect(tour).toContain('data-tour-skip')
    expect(tour).toContain('data-tour-back')
  })

  it('starts on Overview, finishes that screen, then sets up a model on this computer', () => {
    const all = tourSteps(false)
    expect(all[0].id).toBe('overview')
    expect(all[0].open).toBe('/office')
    const order = all.map((s) => s.id)
    expect(order.slice(0, 4)).toEqual(['overview', 'overview-computer', 'overview-details', 'model-choice'])
    expect(order.indexOf('model-test')).toBeLessThan(order.indexOf('bots'))
    expect(all[all.length - 1].text).toBe('Ask your AI to help with anything else.')
    const screens = all.map((s) => s.open ?? s.page ?? '').filter(Boolean)
    // Consecutive steps belong to the same screen; a later screen is not revisited.
    const grouped = screens.filter((s, i) => i === 0 || s !== screens[i - 1])
    expect(new Set(grouped).size).toBe(grouped.length)
  })

  it('branches between scanning for existing servers and setting up a new one', () => {
    expect(tourModelNext('model-choice', 'scan')).toBe('model-existing')
    expect(tourModelNext('model-choice', 'setup')).toBe('model-new')
    expect(tourModelNext('model-existing', 'chosen')).toBe('model-test')
    expect(tourModelNext('model-existing', 'setup')).toBe('model-new')
    expect(tourModelNext('model-new', 'chosen')).toBe('model-start')
    expect(tourModelNext('model-start', 'started')).toBe('model-test')
    expect(tourModelNext('model-test', 'tested')).toBe('bots')
    expect(tourModelNext('overview', 'scan')).toBeNull()
  })

  it('keeps the card inside a small window', () => {
    for (const rect of [null, { left: 0, top: 0, right: 80, bottom: 80 }, { left: 0, top: 0, right: 360, bottom: 640 }, { left: 300, top: 600, right: 360, bottom: 640 }]) {
      const p = placeTourCard(rect, 320, 190, 360, 640)
      expect(p.left >= 8).toBe(true)
      expect(p.top >= 8).toBe(true)
      expect(p.left + 320 <= 352).toBe(true)
      expect(p.top + 190 <= 632).toBe(true)
    }
  })

  it('translates the tour and navigation into every language', () => {
    for (const { code } of SUPPORTED_LOCALES) {
      if (code === 'en') continue
      setLocale(code)
      for (const s of TOUR_STEPS) expect(t(s.text), code + ': ' + s.text).not.toBe(s.text)
      for (const k of ['Bot Control', 'Direct Messages', 'New direct message', 'Skip tour', 'Restart the tour', 'Start hidden every time', 'Hide now']) {
        expect(t(k), code + ': ' + k).not.toBe(k)
      }
    }
  })
})
