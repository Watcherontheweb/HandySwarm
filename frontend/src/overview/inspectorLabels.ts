import { getLocale, t } from '../lib/i18n'
import type { FrameStyle } from './frames'

export function frameDescription(frame: FrameStyle): string {
  if (getLocale() === 'en') return 'Frame DNA: ' + frame.readout
  return t('Frame DNA') + (['zh', 'ja'].includes(getLocale()) ? '：' : getLocale() === 'fr' ? ' : ' : ': ') + [
    t(frame.finish),
    t(frame.patternName),
    t('Cut #{n}', { n: String(frame.cutIndex).padStart(3, '0') }),
    t(frame.condition),
  ].join(' · ')
}

export function inspectorConnection(connection: string): string {
  const labels: Record<string, string> = { online: 'Online', offline: 'Offline', degraded: 'Degraded', unknown: 'Unknown' }
  return getLocale() !== 'en' ? t(labels[connection] ?? connection) : connection
}

export function inspectorActivity(activity: string): string {
  if (getLocale() === 'en') return activity
  if (activity.startsWith('Training ')) return t('Training model {name}', { name: activity.slice(9) })
  const workloads: Record<string, string> = { idle: 'Idle', busy: 'Busy', training: 'Training', benchmarking: 'Benchmarking', unknown: 'Unknown' }
  return t(workloads[activity] ?? activity)
}

export function figureDescription(provenance: string): string {
  if (getLocale() === 'en') return provenance
  let m = provenance.match(/^Figure: Day-One Newcomer \((.*) · #(\d+)\)$/)
  if (m) return t('Figure: Day-One Newcomer ({title} · #{n})', { title: t(m[1]), n: m[2] })
  m = provenance.match(/^Figure: (.*) · #(\d+)$/)
  if (m) return t('Figure: {title} · #{n}', { title: t(m[1]), n: m[2] })
  return t(provenance)
}
