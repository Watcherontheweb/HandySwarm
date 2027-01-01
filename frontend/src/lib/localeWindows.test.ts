import { afterEach, describe, expect, it } from 'vitest'
import { setLocale, t } from './i18n'
import { LOCALE_WINDOWS } from './localeWindows'

describe('Windows fix translations', () => {
  afterEach(() => setLocale('en'))
  it('shows a translation for every Windows fix label in every language', () => {
    const keys = [
  "Not available on Windows (Linux-only sandbox)",
  "Not available on Windows",
  "The tool sandbox relies on Linux isolation features that Windows does not provide, so sandboxed tool runs stay blocked on this computer.",
  "Unknown",
  "No model loaded",
  "Show full",
  "Show less",
  "Copy",
  "Copied",
  "Copy {label}",
  "Node ID",
  "Tailnet ID",
  "Public Key",
  "Load",
  "Blocked"
]
    for (const locale of ['zh', 'fr', 'ja', 'ko', 'es', 'de'] as const) {
      setLocale(locale)
      for (const key of keys) {
        const value = LOCALE_WINDOWS[locale]?.[key]
        expect(typeof value === 'string' && value.trim() !== '' && value !== key, locale + ': ' + key).toBe(true)
        expect((value ?? '').includes('{label}')).toBe(key.includes('{label}'))
        const shown = t(key, key.includes('{label}') ? { label: 'X' } : undefined)
        expect(shown).toBe((value ?? '').replace('{label}', 'X'))
      }
    }
  })
})
