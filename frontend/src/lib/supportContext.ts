import { useStore } from '../store'
import { getLocale } from './i18n'

export interface SupportContext {
  screen: string
  settings: string
}

function visible(el: Element): boolean {
  if (el.closest('[data-support-overlay], [data-support-recording], [data-private], [data-sensitive]')) return false
  return el.getClientRects().length > 0
}

function label(el: Element, max = 160): string {
  const aria = el.getAttribute('aria-label')
  return (aria || el.textContent || '').replace(/\s+/g, ' ').trim().slice(0, max)
}

// A single snapshot of the screen the user was viewing. No history is kept.
export function captureSupportContext(): SupportContext {
  if (typeof document === 'undefined') return { screen: '', settings: '' }
  const lines: string[] = []
  const path = window.location.pathname || '/'
  lines.push('Screen: ' + path)
  const parts = path.split('/').filter(Boolean)
  const state = useStore.getState()
  if (parts[0] === 'channels' || parts[0] === 'settings') {
    const guild = state.guilds[parts[1] ?? '']
    if (guild) lines.push('Selected workspace: ' + guild.name)
    const channel = state.channels[parts[2] ?? '']
    if (parts[0] === 'channels' && channel) lines.push('Selected channel: ' + channel.name + ' (' + channel.kind + ')')
    if (parts[0] === 'settings' && parts[2]) lines.push('Settings tab: ' + parts[2])
  }

  const headings = Array.from(document.querySelectorAll('h1, h2')).filter(visible).slice(0, 3).map((e) => label(e)).filter(Boolean)
  if (headings.length) lines.push('Page heading: ' + headings.join(' | '))

  const tabs = Array.from(document.querySelectorAll('[role="tab"][aria-selected="true"], [aria-current="page"], [data-active-tab="true"]'))
    .filter(visible).slice(0, 8).map((e) => label(e, 100)).filter(Boolean)
  if (tabs.length) lines.push('Selected tab or section: ' + Array.from(new Set(tabs)).join(' | '))

  const dialogs = Array.from(document.querySelectorAll('[role="dialog"], dialog[open]')).filter(visible).slice(0, 4)
  for (const d of dialogs) {
    const name = d.getAttribute('aria-label') || (d.querySelector('h1, h2, h3') ? label(d.querySelector('h1, h2, h3')!) : '')
    if (name) lines.push('Open panel: ' + name)
  }

  const marked = Array.from(document.querySelectorAll('[data-selected="true"], [data-selected]:not([data-selected="false"])'))
    .filter((e) => visible(e) && !(e instanceof HTMLInputElement) && !(e instanceof HTMLTextAreaElement)).slice(0, 5)
  for (const e of marked) {
    const text = label(e, 120)
    if (text) lines.push('Selected item: ' + text)
  }

  // Only collect selectors that describe a model, workspace, or channel.
  for (const select of Array.from(document.querySelectorAll('select'))) {
    if (!visible(select)) continue
    const enclosing = select.closest('label')
    const labelled = enclosing ? Array.from(enclosing.childNodes).filter((n) => n.nodeType === Node.TEXT_NODE).map((n) => n.textContent ?? '').join(' ') : ''
    const name = select.getAttribute('aria-label') || select.name || labelled
    if (/model|workspace|channel|engine|computer|machine/i.test(name)) {
      const option = select.selectedOptions[0]
      if (option) lines.push('Selected ' + name.trim().slice(0, 80) + ': ' + (option.textContent ?? '').trim().slice(0, 120))
    }
  }

  const errors = Array.from(document.querySelectorAll('[role="alert"], [data-error-banner], [data-toast-kind="error"], [data-toast-kind="warning"]'))
    .filter(visible).slice(0, 10).map((e) => label(e, 500)).filter(Boolean)
  if (errors.length) {
    for (const e of Array.from(new Set(errors))) lines.push('Error shown: ' + e)
  } else {
    lines.push('Error shown: none')
  }

  const jobs = Object.values(state.jobs ?? []) as Array<{ status?: string; state?: string }>
  const failed = jobs.filter((j) => (j.status ?? j.state) === 'failed').length
  if (jobs.length) lines.push('Jobs known to this window: ' + jobs.length + '; failed: ' + failed)

  const settings = [
    'Language: ' + getLocale(),
    'Theme: ' + (document.documentElement.dataset.theme || 'dark'),
    'Window size: ' + window.innerWidth + '×' + window.innerHeight,
    'App navigation: ' + (state.membersOpen ? 'members panel open' : 'members panel closed'),
  ]
  return { screen: lines.join('\n'), settings: settings.join('\n') }
}
