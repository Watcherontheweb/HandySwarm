import { useSyncExternalStore } from 'react'
import { STORAGE_PREFIX } from './brand'

/**
 * Dark and light theme. The `data-theme` attribute on <html> re-skins the Tailwind
 * tokens in index.css. Dark is the default; the choice is per user and kept in localStorage (a UI preference only).
 * In the Go build this should sync to the user's settings row instead.
 */
export type Theme = 'dark' | 'light'
const KEY = `${STORAGE_PREFIX}theme`
let current: Theme = (() => { try { return localStorage.getItem(KEY) === 'light' ? 'light' : 'dark' } catch { return 'dark' } })()
const listeners = new Set<() => void>()

function apply() {
  const el = document.documentElement
  el.dataset.theme = current
  el.classList.toggle('dark', current === 'dark')
}
export function initTheme() { apply() }
export function setTheme(t: Theme) {
  current = t
  try { localStorage.setItem(KEY, t) } catch { /* private mode: still applies for this session */ }
  apply()
  listeners.forEach((l) => l())
}
export const toggleTheme = () => setTheme(current === 'dark' ? 'light' : 'dark')
export function useTheme(): Theme {
  return useSyncExternalStore((l) => { listeners.add(l); return () => listeners.delete(l) }, () => current)
}
