import { describe, expect, it } from 'vitest'
import { EN_MESSAGES, LOCALE_CATALOGUES, type LocaleCode } from './locales'
import { ZH_EXTRA } from './localeZhExtra'
import { LOCALE_EXTRA } from './localeExtra'

function placeholders(text: string): string[] {
  return (text.match(/\{[^}]+\}/g) ?? []).sort()
}

describe('translation placeholders', () => {
  it('match the English source in every bundled language', () => {
    const failures: string[] = []
    for (const locale of ['zh', 'fr', 'ja', 'ko', 'es', 'de'] as LocaleCode[]) {
      const catalogue = LOCALE_CATALOGUES[locale] as Record<string, string>
      const extra: Record<string, string> = locale === 'zh' ? ZH_EXTRA : (LOCALE_EXTRA[locale] ?? {})
      const keys = new Set([...Object.keys(EN_MESSAGES), ...Object.keys(catalogue), ...Object.keys(extra)])
      for (const key of keys) {
        const existing = catalogue[key]
        const shown = existing !== undefined && existing !== key ? existing : (extra[key] ?? existing ?? key)
        const english = (EN_MESSAGES as Record<string, string>)[key] ?? key
        if (placeholders(shown).join('|') !== placeholders(english).join('|')) {
          failures.push(locale + ': ' + key + ' => ' + shown)
        }
      }
    }
    expect(failures).toEqual([])
  })
})
