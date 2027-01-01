import { t } from './i18n'
import { readableMessage } from './displayLabels'

export interface JobNoteSource {
  note?: string
  note_code?: string
  note_args?: Record<string, string>
  status: string
  phase: string
}

const NO_MODEL = 'No AI model is running on this computer or any paired device right now. Load a model in Model Library or connect a cloud provider to chat.'

function cut(s: string, prefix: string, suffix: string): string | null {
  if (s.startsWith(prefix) && s.endsWith(suffix) && s.length >= prefix.length + suffix.length) return s.slice(prefix.length, s.length - suffix.length)
  return null
}

/** Same classification as the server, for jobs saved before codes existed. */
export function classifyNote(note: string, status: string, phase: string): { code: string; args: Record<string, string> } | null {
  const n = note.trim()
  if (!n) return null
  const exact: Record<string, string> = {
    [NO_MODEL]: 'no_model',
    'No local inference engine is configured yet. Open Setup Wizard or Model Library to connect a local model server.': 'no_engine',
    'Worker stream ended without a result': 'stream_ended',
    'interrupted by a server restart (not re-run automatically)': 'restarted',
    'interrupted by a server restart': 'restarted',
    'This reply would use a paid AI service, and this Kid account is not allowed to spend credits. A parent or guardian can allow Spend Credits or switch to a free local model.': 'spend_kid',
    'This reply would use a paid AI service, and your account does not have Spend Credits. An administrator can grant Spend Credits or switch to a free local model.': 'spend_account',
    'skeind sent a malformed event': 'skeind_malformed',
    'job exceeded the maximum duration': 'max_duration',
    'failed to encode chat request': 'encode_failed',
    'Canceled': 'canceled',
    'Canceled.': 'canceled',
  }
  if (exact[n]) return { code: exact[n], args: {} }
  let v = cut(n, "I couldn't reach your local model engine at ", ' right now. Make sure your local inference server is running and try again.')
  if (v !== null) return { code: 'engine_unreachable', args: { endpoint: v } }
  v = cut(n, 'Lost connection to the local model engine at ', ' while generating a reply.')
  if (v !== null) return { code: 'engine_lost', args: { endpoint: v } }
  v = cut(n, 'The local model (', ') returned an empty response. Try sending your message again.')
  if (v !== null) return { code: 'empty_response', args: { model: v } }
  if (n.startsWith('Worker refused the job: ')) return { code: 'worker_refused', args: { detail: n.slice(24) } }
  v = cut(n, 'skeind sent nothing for ', ': worker timed out')
  if (v !== null) return { code: 'skeind_timeout', args: { duration: v } }
  v = cut(n, 'Canceled by ', ' before it ran')
  if (v !== null) return { code: 'canceled_by', args: { name: v } }
  if (n.startsWith('Approved by ')) return { code: 'approved_by', args: { name: n.slice(12) } }
  v = cut(n, 'Denied by ', '; it never ran')
  if (v !== null) return { code: 'denied_by', args: { name: v } }
  if (n.startsWith('Waiting for ')) {
    const rest = n.slice(12)
    const i = rest.indexOf(': ')
    return i >= 0 ? { code: 'waiting_for', args: { name: rest.slice(0, i), detail: rest.slice(i + 2) } } : { code: 'waiting_for', args: { name: rest } }
  }
  if (phase === 'refused by the guardrails' || status === 'rejected') return { code: 'guardrails_refused', args: { detail: n } }
  if (status === 'failed') return { code: 'failed_detail', args: { detail: n } }
  return null
}

/** Localized job note, chosen by the server's reason code. */
export function jobNoteText(j: JobNoteSource): string {
  const note = j.note ?? ''
  const found = j.note_code ? { code: j.note_code, args: j.note_args ?? {} } : classifyNote(note, j.status, j.phase)
  if (!found) return note ? readableMessage(note) : ''
  const a = found.args
  const detail = a.detail ? readableMessage(a.detail) : ''
  switch (found.code) {
    case 'no_model': return t(NO_MODEL)
    case 'no_engine': return t('No local inference engine is configured yet. Open Setup Wizard or Model Library to connect a local model server.')
    case 'engine_unreachable': return t("I couldn't reach your local model engine at {endpoint} right now. Make sure your local inference server is running and try again.", { endpoint: a.endpoint ?? '' })
    case 'engine_lost': return t('Lost connection to the local model engine at {endpoint} while generating a reply.', { endpoint: a.endpoint ?? '' })
    case 'empty_response': return t('The local model ({model}) returned an empty response. Try sending your message again.', { model: a.model ?? '' })
    case 'worker_refused': return t('The worker refused the job: {detail}', { detail })
    case 'stream_ended': return t('The worker stopped without sending a result.')
    case 'restarted': return t('Interrupted by a server restart. It was not run again automatically.')
    case 'spend_kid': return t('This reply would use a paid AI service, and this Kid account is not allowed to spend credits. A parent or guardian can allow Spend Credits or switch to a free local model.')
    case 'spend_account': return t('This reply would use a paid AI service, and your account does not have Spend Credits. An administrator can grant Spend Credits or switch to a free local model.')
    case 'skeind_malformed': return t('The worker sent a response that could not be read.')
    case 'skeind_timeout': return t('The worker sent nothing for {duration} and timed out.', { duration: a.duration ?? '' })
    case 'max_duration': return t('The job ran longer than the maximum allowed time.')
    case 'encode_failed': return t('The chat request could not be prepared.')
    case 'canceled': return t('Canceled')
    case 'canceled_by': return t('Canceled by {name} before it ran.', { name: a.name ?? '' })
    case 'approved_by': return t('Approved by {name}.', { name: a.name ?? '' })
    case 'denied_by': return t('Denied by {name}; it never ran.', { name: a.name ?? '' })
    case 'waiting_for': return detail ? t('Waiting for {name}: {detail}', { name: a.name ?? '', detail }) : t('Waiting for {name}.', { name: a.name ?? '' })
    case 'guardrails_refused': return t('Refused by the guardrails: {detail}', { detail })
    case 'failed_detail': {
      const lower = (a.detail ?? '').toLowerCase()
      if (['unexpected eof', 'connection refused', 'connection reset', 'broken pipe'].some((s) => lower.includes(s))) {
        return t('Failed: {detail}', { detail: t('the model server stopped before the reply finished. Start it again, then send the message again.') })
      }
      return t('Failed: {detail}', { detail })
    }
    default: return note ? readableMessage(note) : ''
  }
}

/** Localized project label. "Agent jobs" is set by the server for every dispatched job. */
export function jobProjectLabel(project: string): string {
  return project === 'Agent jobs' ? t('Agent jobs') : project
}

const PHASES: Record<string, string> = {
  'refused by the guardrails': 'Refused by the guardrails',
  'awaiting approval': 'Awaiting approval',
  failed: 'Failed',
  canceled: 'Canceled',
  denied: 'Denied',
  queued: 'Queued',
  done: 'Done',
  model_busy: 'Model is busy — waiting for a free slot',
  peer_model_busy: 'Paired computer’s model is busy — waiting for a free slot',
  waiting_for_model: 'Waiting for the model to start replying',
}

export function jobPhaseLabel(phase: string): string {
  return PHASES[phase] ? t(PHASES[phase]) : readableMessage(phase)
}

export function jobStatusLabel(label: string): string {
  const map: Record<string, string> = { failed: 'Failed', 'awaiting approval': 'Awaiting approval', canceled: 'Canceled', refused: 'Refused', running: 'Running' }
  return t(map[label] ?? label)
}
