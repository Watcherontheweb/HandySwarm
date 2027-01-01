import { t } from './i18n'

/** Human-readable reference. Stored identifiers are base-36 sequence numbers. */
export function referenceLabel(kind: 'job' | 'run', id: string): string {
  const sample = id.match(/^run-demo-halt-([0-9]+)$/)
  if (kind === 'run' && sample) return t('Sample safety check number {n}', { n: String(Number(sample[1])) })

  const training = id.match(/^run-([0-9]+)$/)
  if (kind === 'run' && training) return t('Run number {n}', { n: training[1] })

  const m = id.match(kind === 'job' ? /^job-([0-9a-z]+)$/ : /^run-([0-9a-z]+)$/)
  if (m) {
    const n = parseInt(m[1], 36)
    if (Number.isSafeInteger(n)) return t(kind === 'job' ? 'Job number {n}' : 'Run number {n}', { n })
  }

  // Any other identifier still gets a stable number without exposing the raw code.
  let hash = 2166136261
  for (let i = 0; i < id.length; i++) {
    hash ^= id.charCodeAt(i)
    hash = Math.imul(hash, 16777619)
  }
  const n = (hash >>> 0) % 1000000
  return t(kind === 'job' ? 'Job reference number {n}' : 'Run reference number {n}', { n })
}
