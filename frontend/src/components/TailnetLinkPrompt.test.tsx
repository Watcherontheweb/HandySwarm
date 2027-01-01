import { describe, expect, it } from 'vitest'
import { shouldShowTailnetPrompt } from './TailnetLinkPrompt'

describe('Tailnet link prompt', () => {
  it('shows for an administrator while the node is local-only', () => {
    expect(shouldShowTailnetPrompt(false, true, false)).toBe(true)
  })
  it('is hidden after dismiss', () => {
    expect(shouldShowTailnetPrompt(false, true, true)).toBe(false)
  })
  it('is hidden when the node is linked to a tailnet', () => {
    expect(shouldShowTailnetPrompt(false, false, false)).toBe(false)
  })
  it('is hidden for chat-only Standard Users and Kids', () => {
    expect(shouldShowTailnetPrompt(true, true, false)).toBe(false)
  })
})

  it('is hidden when a LAN peer is paired', () => {
    expect(shouldShowTailnetPrompt(false, true, false, true)).toBe(false)
  })
