import { afterEach, describe, expect, it } from 'vitest'
import { setLocale, t } from './i18n'
import { localizedPreview, localizedReply } from './systemReplies'
import { jobNoteText } from './jobNotes'
import overview from '../overview/OverviewWorld.tsx?raw'

const stopped = 'the model server stopped before the reply finished. Start it again, then send the message again.'

describe('temperature labels and stopped model server', () => {
  afterEach(() => setLocale('en'))
  it('translates temperature labels and the dropped model error in every language', () => {
    for (const locale of ['zh', 'fr', 'ja', 'ko', 'es', 'de'] as const) {
      setLocale(locale)
      for (const key of ['CPU temp', 'GPU temp', 'Unknown', stopped]) {
        expect(t(key) !== key && t(key).trim() !== '', locale + ': ' + key).toBe(true)
      }
      const reply = 'Partial reply\n\n_(failed: ' + stopped + ')_'
      const shown = localizedReply(reply, true)
      expect(shown.startsWith('Partial reply\n\n')).toBe(true)
      expect(shown).toContain(t(stopped))
      expect(shown).not.toContain(stopped)
      expect(localizedReply(reply, false)).toBe(reply)
      expect(localizedPreview('_(failed: ' + stopped + ')_')).toContain(t(stopped))
      expect(jobNoteText({ note: 'unexpected EOF', status: 'failed', phase: 'failed' })).toContain(t(stopped))
    }
  })
  it('labels processor and graphics temperatures and keeps Load separate', () => {
    expect(overview).toContain("<b>{t('CPU temp')}</b>")
    expect(overview).toContain("<b>{t('GPU temp')}</b>")
    expect(overview).toContain("<b>{t('Load')}</b>")
    setLocale('ko')
    expect(t('Load')).toBe('부하')
  })
})
