import { useSyncExternalStore } from 'react'
import { STORAGE_PREFIX } from './brand'
import { ZH_EXTRA } from './localeZhExtra'
import { LOCALE_EXTRA } from './localeExtra'
import { WORKSPACE_LINES_EXTRA } from './localeWorkspaceLines'
import { MODEL_LINES_EXTRA } from './localeModelLines'
import { TOUR_SETUP_EXTRA } from './localeTourSetup'
import { SUPPORT_EXTRA } from './localeSupport'
import { NAV_CHAT_EXTRA } from './localeNavChat'
import { CLOUD_SETUP_EXTRA } from './localeCloudSetup'
import { LOCALE_CATALOGUES, SUPPORTED_LOCALES, type LocaleCode, type MessageKey } from './locales'

export { SUPPORTED_LOCALES, type LocaleCode, type LocaleInfo } from './locales'

const LANG_KEY = `${STORAGE_PREFIX}lang`
const VALID_CODES = new Set<string>(SUPPORTED_LOCALES.map((l) => l.code))

function normalizeLocale(raw: string | null | undefined): LocaleCode {
  if (!raw) return 'en'
  const base = raw.trim().toLowerCase().split(/[-_]/)[0] ?? 'en'
  return (VALID_CODES.has(base) ? base : 'en') as LocaleCode
}

function loadInitialLocale(): LocaleCode {
  try {
    if (typeof localStorage !== 'undefined') {
      const saved = localStorage.getItem(LANG_KEY)
      if (saved) return normalizeLocale(saved)
    }
  } catch { /* ignore */ }
  if (typeof navigator !== 'undefined' && navigator.language) {
    return normalizeLocale(navigator.language)
  }
  return 'en'
}

function syncHtmlLang(code: LocaleCode): void {
  if (typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.lang = code
  }
}

let currentLocale: LocaleCode = loadInitialLocale()
syncHtmlLang(currentLocale)
let version = 0
const listeners = new Set<() => void>()

export function getLocale(): LocaleCode {
  return currentLocale
}

export function locale(): string {
  return currentLocale
}

export function setLocale(code: LocaleCode): void {
  const next = normalizeLocale(code)
  syncHtmlLang(next)
  if (next === currentLocale) return
  currentLocale = next
  version++
  try {
    if (typeof localStorage !== 'undefined') localStorage.setItem(LANG_KEY, next)
  } catch { /* ignore */ }
  for (const l of listeners) l()
}

export function t(key: string, vars?: Record<string, string | number>): string {
  const dict = LOCALE_CATALOGUES[currentLocale] as Record<string, string>
  const fallback = LOCALE_CATALOGUES.en as Record<string, string>
  const extraTable = currentLocale === 'zh' ? ZH_EXTRA : LOCALE_EXTRA[currentLocale]
  const extra = extraTable && Object.prototype.hasOwnProperty.call(extraTable, key) ? extraTable[key] : WORKSPACE_LINES_EXTRA[currentLocale]?.[key] ?? MODEL_LINES_EXTRA[currentLocale]?.[key] ?? TOUR_SETUP_EXTRA[currentLocale]?.[key] ?? SUPPORT_EXTRA[currentLocale]?.[key] ?? NAV_CHAT_EXTRA[currentLocale]?.[key] ?? CLOUD_SETUP_EXTRA[currentLocale]?.[key]
  const existing = Object.prototype.hasOwnProperty.call(dict, key) ? dict[key as MessageKey] : undefined
  const fallbackValue = Object.prototype.hasOwnProperty.call(fallback, key) ? fallback[key as MessageKey] : undefined
  let out = (existing !== undefined && existing !== key ? existing : extra ?? existing) ?? fallbackValue ?? key
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      out = out.replaceAll(`{${k}}`, String(v))
    }
  }
  return out
}

export function useLocale(): LocaleCode {
  return useSyncExternalStore(
    (l) => { listeners.add(l); return () => listeners.delete(l) },
    () => currentLocale,
    () => currentLocale,
  )
}

export function useT(): typeof t {
  useSyncExternalStore(
    (l) => { listeners.add(l); return () => listeners.delete(l) },
    () => version,
    () => version,
  )
  return t
}
