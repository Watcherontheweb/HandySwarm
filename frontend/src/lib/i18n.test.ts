import { describe, expect, it, afterEach } from 'vitest'
import { EN_MESSAGES, LOCALE_CATALOGUES, SUPPORTED_LOCALES, type LocaleCode } from './locales'
import { getLocale, setLocale, t } from './i18n'

describe('Official 7 launch languages localization', () => {
  afterEach(() => {
    setLocale('en')
  })

  it('registers all 7 official launch languages', () => {
    const codes = SUPPORTED_LOCALES.map((l) => l.code)
    expect(codes).toEqual(['en', 'zh', 'fr', 'ja', 'ko', 'es', 'de'])
  })

  it('has 100% key completeness and non-empty translations across all 7 languages', () => {
    const masterKeys = Object.keys(EN_MESSAGES)
    expect(masterKeys.length).toBeGreaterThan(80)
    for (const info of SUPPORTED_LOCALES) {
      const cat = LOCALE_CATALOGUES[info.code as LocaleCode] as Record<string, string>
      for (const k of masterKeys) {
        expect(cat[k], `Missing key "${k}" in locale "${info.code}"`).toBeDefined()
        expect(cat[k].trim().length, `Empty translation for "${k}" in locale "${info.code}"`).toBeGreaterThan(0)
      }
    }
  })

  it('switches language and interpolates variables cleanly', () => {
    setLocale('ja')
    expect(getLocale()).toBe('ja')
    expect(t('Overview')).toBe('概要')
    expect(t('Delete {name}?', { name: 'Helper' })).toContain('Helper')

    setLocale('de')
    expect(t('Task Routing')).toBe('Aufgaben-Routing')

    setLocale('es')
    expect(t('Run Headless')).toBe('Modo en segundo plano')
  })
})

describe('i18n html lang & Chinese Overview Load label', () => {
  const original = getLocale()

  afterEach(() => {
    setLocale(original)
  })

  it('syncs document.documentElement.lang when locale changes and translates Load in Chinese', () => {
    const fakeDoc = { documentElement: { lang: 'en' } }
    const prevDoc = (globalThis as { document?: unknown }).document
    ;(globalThis as { document?: unknown }).document = fakeDoc
    try {
      setLocale('zh')
      expect(fakeDoc.documentElement.lang).toBe('zh')
      expect(t('Load')).toBe('负载')

      setLocale('fr')
      expect(fakeDoc.documentElement.lang).toBe('fr')

      setLocale('en')
      expect(fakeDoc.documentElement.lang).toBe('en')
      expect(t('Load')).toBe('Load')
    } finally {
      if (prevDoc === undefined) {
        delete (globalThis as { document?: unknown }).document
      } else {
        ;(globalThis as { document?: unknown }).document = prevDoc
      }
    }
  })
})
