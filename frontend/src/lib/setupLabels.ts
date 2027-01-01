import { getLocale, t } from './i18n'

const USES: Record<string, string> = {
  'everyday chat': 'Everyday chat',
  'writing and research': 'Writing and research',
  'coding': 'Coding',
  'creative projects': 'Creative projects',
}
const SPECIALIST_NAMES: Record<string, string> = {
  research: 'Research Specialist',
  coding: 'Coding Specialist',
  reasoning: 'Deep Reasoning Specialist',
}

export function setupReviewValue(id: string, value: string): string {
  if (getLocale() === 'en') return value
  if (id === 'engine') return value
  if (id === 'use_cases') return value.split(', ').map((v) => t(USES[v] ?? v)).join(getLocale() === 'zh' || getLocale() === 'ja' ? '、' : ', ')
  if (id === 'frontman') {
    const m = value.match(/^(?:Frontman|Your lead model) answers everyday questions; harder tasks go to these specialists: (.*)\.$/)
    if (m) {
      const names = m[1].split(', ').map((v) => t(SPECIALIST_NAMES[v] ?? v)).join(getLocale() === 'zh' || getLocale() === 'ja' ? '、' : ', ')
      return t('Your lead model handles everyday questions. Harder tasks go to {names}.', { names })
    }
  }
  if (id === 'memory') {
    const m = value.match(/^Your own external Honcho server \((.*)\), falling back to built-in memory if it is offline\.$/)
    if (m) return t('Your own Honcho server ({address}). If it is offline, built-in memory is used instead.', { address: m[1] })
  }
  return t(value)
}
