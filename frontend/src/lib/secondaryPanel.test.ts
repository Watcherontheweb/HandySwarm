import { describe, expect, it } from 'vitest'
import {
  endSecondaryTour, initSecondaryPanel, normalizeSecondaryPanel, restoreSecondaryPanel,
  secondaryRevision, setSecondaryPanel, stageSecondaryPanel, toggleSecondaryPanel,
} from './secondaryPanel'
import rail from '../components/Rail.tsx?raw'
import direct from '../components/DirectMessagesRail.tsx?raw'
import collapse from '../components/CollapsePanelButton.tsx?raw'

describe('Docked secondary navigation', () => {
  it('renders docked columns instead of floating popups', () => {
    for (const source of [rail, direct]) expect(source).not.toContain('fixed start-[92px]')
    expect(rail).toContain('data-secondary-dock')
    expect(collapse).toContain('data-secondary-collapse')
    for (const source of [rail, direct]) expect(source).toContain("import { CollapsePanelButton } from './CollapsePanelButton'")
  })

  it('toggles, saves per user, and restores choices after the tour', () => {
    const alice: string[] = []
    const bob: string[] = []
    initSecondaryPanel('test-alice', (p) => alice.push(p))
    toggleSecondaryPanel('workspaces')
    toggleSecondaryPanel('workspaces')
    expect(alice).toEqual(['workspaces', ''])
    setSecondaryPanel('direct')
    stageSecondaryPanel(true)
    setSecondaryPanel('tools')
    expect(alice).toEqual(['workspaces', '', 'direct'])
    endSecondaryTour()
    setSecondaryPanel('direct')
    expect(alice).toEqual(['workspaces', '', 'direct'])
    initSecondaryPanel('test-bob', (p) => bob.push(p))
    restoreSecondaryPanel('test-bob', secondaryRevision(), 'tools', true)
    const rev = secondaryRevision()
    setSecondaryPanel('')
    restoreSecondaryPanel('test-bob', rev, 'direct', true)
    setSecondaryPanel('')
    expect(bob).toEqual([''])
    expect(normalizeSecondaryPanel('closed')).toBe('')
    expect(normalizeSecondaryPanel('unknown')).toBeNull()
  })
})
