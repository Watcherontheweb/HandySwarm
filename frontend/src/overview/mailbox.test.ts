import { describe, expect, it } from 'vitest'
import worldSource from './OverviewWorld.tsx?raw'
import cssSource from './overview.css?raw'
import artSource from './Art.tsx?raw'
import pageSource from '../pages/SwarmOfficePage.tsx?raw'

describe('Overview without mail', () => {
  it('renders Overview with no mailbox, mailman, or letter controls', () => {
    for (const source of [worldSource, cssSource, artSource, pageSource]) {
      expect(source).not.toContain('data-mailbox')
      expect(source).not.toContain('data-mail-carrier')
      expect(source).not.toContain('data-send-mail')
      expect(source).not.toContain('Send a letter')
      expect(source).not.toContain('ov-mailbox')
      expect(source).not.toContain('ov-carrier')
      expect(source).not.toContain('MailCarrier')
    }
    expect(worldSource).toContain('data-overview-drawer')
    expect(worldSource).toContain('FrameArt')
  })
})
