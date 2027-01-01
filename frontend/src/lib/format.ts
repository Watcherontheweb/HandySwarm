import { locale, t } from './i18n'

function clock(iso: string): string {
  return new Date(iso).toLocaleTimeString(locale(), { hour: 'numeric', minute: '2-digit' })
}

function sameDay(a: Date, b: Date): boolean {
  return a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate()
}

/** Message timestamp: today, yesterday, or a numeric date plus the clock time. */
export function formatTime(iso: string): string {
  const when = new Date(iso)
  const now = new Date()
  const yesterday = new Date(now.getTime())
  yesterday.setDate(now.getDate() - 1)
  const time = clock(iso)
  if (sameDay(when, now)) return t('Today at {time}', { time })
  if (sameDay(when, yesterday)) return t('Yesterday at {time}', { time })
  const day = when.toLocaleDateString(locale(), { month: '2-digit', day: '2-digit', year: 'numeric' })
  return day + ' ' + time
}

export function formatShortTime(iso: string): string {
  return clock(iso)
}

export function ago(iso: string): string {
  const seconds = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000)
  if (locale() !== 'en') {
    const format = new Intl.RelativeTimeFormat(locale(), { numeric: 'auto', style: 'short' })
    if (seconds < 60) return format.format(0, 'second')
    if (seconds < 3600) return format.format(-Math.round(seconds / 60), 'minute')
    if (seconds < 86400) return format.format(-Math.round(seconds / 3600), 'hour')
    return format.format(-Math.round(seconds / 86400), 'day')
  }
  if (seconds < 60) return 'just now'
  if (seconds < 3600) return String(Math.round(seconds / 60)) + 'm ago'
  if (seconds < 86400) return String(Math.round(seconds / 3600)) + 'h ago'
  return String(Math.round(seconds / 86400)) + 'd ago'
}

export function initials(name: string): string {
  const cleaned = name.replace(/^(Mr|Mrs|Ms)\s+/, '')
  const parts = cleaned.split(/\s+/).filter((part) => part.length > 0)
  if (parts.length > 1) return (parts[0][0] + parts[1][0]).toUpperCase()
  return name.slice(0, 2).toUpperCase()
}

export function kTokens(n: number): string {
  if (n < 1000) return String(n)
  const digits = n >= 10_000 ? 0 : 1
  return (n / 1000).toFixed(digits) + 'k'
}
