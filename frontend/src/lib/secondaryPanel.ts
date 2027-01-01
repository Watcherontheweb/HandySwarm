import { useSyncExternalStore } from 'react'
import { STORAGE_PREFIX } from './brand'

export type SecondaryPanel = '' | 'tools' | 'workspaces' | 'direct' | 'rooms'

let panel: SecondaryPanel = ''
let saved: SecondaryPanel = ''
let host: HTMLElement | null = null
let user = ''
let touring = false
let revision = 0
const listeners = new Set<() => void>()

export function normalizeSecondaryPanel(v: unknown): SecondaryPanel | null {
  if (v === 'closed' || v === '') return ''
  if (v === 'tools' || v === 'workspaces' || v === 'direct' || v === 'rooms') return v
  return null
}

export function subscribeSecondary(fn: () => void): () => void {
  listeners.add(fn)
  return () => { listeners.delete(fn) }
}
function emit() { for (const fn of listeners) fn() }

let persist: ((p: SecondaryPanel) => void) | null = null

export function localSecondaryPanel(id: string): SecondaryPanel | null {
  try { return normalizeSecondaryPanel(localStorage.getItem(STORAGE_PREFIX + 'secondaryPanel.' + id)) } catch { return null }
}

export function initSecondaryPanel(id: string, save: (p: SecondaryPanel) => void): void {
  user = id
  persist = save
  saved = localSecondaryPanel(id) ?? ''
  if (!touring) panel = saved
  revision++
  emit()
}

export function secondaryRevision(): number { return revision }

export function restoreSecondaryPanel(id: string, rev: number, remote: unknown, initial: boolean): void {
  if (id !== user || revision !== rev || !initial) return
  const p = normalizeSecondaryPanel(remote)
  if (p === null) return
  saved = p
  if (!touring) panel = p
  cache()
  emit()
}

function cache() {
  if (!user) return
  try { localStorage.setItem(STORAGE_PREFIX + 'secondaryPanel.' + user, saved || 'closed') } catch { /* storage unavailable */ }
}

export function setSecondaryPanel(next: SecondaryPanel): void {
  if (touring) {
    if (panel !== next) { panel = next; emit() }
    return
  }
  if (panel === next && saved === next) return
  panel = saved = next
  revision++
  cache()
  persist?.(next)
  emit()
}

export function toggleSecondaryPanel(which: Exclude<SecondaryPanel, ''>): void {
  setSecondaryPanel(panel === which ? '' : which)
}

export function stageSecondaryPanel(launcher: boolean): void {
  touring = true
  panel = launcher ? 'tools' : ''
  emit()
}

export function endSecondaryTour(): void {
  if (!touring) return
  touring = false
  panel = saved
  emit()
}

export function setSecondaryHost(el: HTMLElement | null): void {
  if (host === el) return
  host = el
  emit()
}

export function useSecondaryPanel(): SecondaryPanel {
  return useSyncExternalStore(subscribeSecondary, () => panel, () => '')
}
export function useSecondaryHost(): HTMLElement | null {
  return useSyncExternalStore(subscribeSecondary, () => host, () => null)
}

/** Compatibility adapter: setting a panel to false closes it only if that panel is showing. */
export type PanelUpdate = boolean | ((open: boolean) => boolean)
export function usePanelState(which: Exclude<SecondaryPanel, ''>): [boolean, (v: PanelUpdate) => void] {
  const current = useSecondaryPanel()
  return [current === which, (v: PanelUpdate) => {
    const open = typeof v === 'function' ? v(panel === which) : v
    if (open) setSecondaryPanel(which)
    else if (panel === which) setSecondaryPanel('')
  }]
}
