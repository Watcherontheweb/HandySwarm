import { rawGlob } from '../testRaw'
import { describe, expect, it } from 'vitest'
import { PENDING_LIST_PATH, panelState } from './pendingPanel'
import type { PendingAnswer } from './pending'

const sources = rawGlob(import.meta.url, ['./pendingPanel.ts', '../components/PendingPanel.tsx'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>
const code = (s: string) => s.replace(/^\s*(\/\/|\*|\/\*\*).*$/gm, '')

const answer = (changes: number, notices: number, shared = false): PendingAnswer => ({
  changes: Array.from({ length: changes }, (_, i) => ({ entry: 'e' + i, kind: 'peer.depart', author: 'adult-2', subject: 'adult-1', offers_since: i })),
  notices: Array.from({ length: notices }, (_, i) => ({ id: 'n' + i, kind: 'info', text: 'Note ' + i, banner: i === 0 })),
  shared_device: shared,
})

describe('pending panel mount (G3-58m)', () => {
  it('TestG3PendingPanel_HiddenWhileLoadingAndOnError', () => {
    expect(panelState({ status: 'loading' })).toEqual({ kind: 'hidden' })
    expect(panelState({ status: 'error' })).toEqual({ kind: 'hidden' })
  })

  it('TestG3PendingPanel_HiddenWhenNothingIsWaiting', () => {
    expect(panelState({ status: 'ready', answer: answer(0, 0) })).toEqual({ kind: 'hidden' })
  })

  it('TestG3PendingPanel_ShowsChangesAndNotices', () => {
    const s = panelState({ status: 'ready', answer: answer(2, 1) })
    expect(s.kind).toBe('view')
    if (s.kind === 'view') {
      expect(s.view.rows).toHaveLength(2)
      expect(s.view.banners).toHaveLength(1)
      expect(s.view.shared).toBe(false)
    }
    expect(panelState({ status: 'ready', answer: answer(0, 1) }).kind).toBe('view')
  })

  it('TestG3PendingPanel_SharedTierKeepsThePhoneText', () => {
    const s = panelState({ status: 'ready', answer: answer(1, 0, true) })
    expect(s.kind === 'view' && s.view.shared).toBe(true)
  })

  it('TestG3PendingPanel_ListPath', () => {
    expect(PENDING_LIST_PATH).toBe('/pending/list')
  })

  it('TestG3PendingPanel_SourceHasNoTimerNoWindowNoNavigation', () => {
    const text = Object.values(sources).map(code).join('\n')
    expect(text).not.toMatch(/setTimeout|setInterval|Date\.now|new Date|window\.open|window\.location|location\.(assign|replace|href)/)
  })
})
