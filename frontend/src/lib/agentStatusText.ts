import { t } from './i18n'

type Pattern = [RegExp, string, string[]]

const DETAIL_PATTERNS: Pattern[] = [
  [/^Can't reach Hermes at (.+)\. Start Hermes with its API server turned on \(API_SERVER_ENABLED, plus a key of 16\+ characters\), or change the address\.$/, "Can't reach Hermes at {address}. Start Hermes with its API server turned on (API_SERVER_ENABLED, plus a key of 16+ characters), or change the address.", ['address']],
  [/^Hermes answered at (.+)\.$/, 'Hermes answered at {address}.', ['address']],
  [/^Hermes is running at (.+) but rejected the key\. Enter the key from its API_SERVER_KEY setting\.$/, 'Hermes is running at {address} but rejected the key. Enter the key from its API_SERVER_KEY setting.', ['address']],
  [/^Hermes at (.+) answered with an unexpected status \((\d+)\)\.$/, 'Hermes at {address} answered with an unexpected status ({status}).', ['address', 'status']],
  [/^OpenCode is installed \((.+)\)\. Each bot gets its own private OpenCode folder and can only read and edit files inside it\.$/, 'OpenCode is installed ({program}). Each bot gets its own private OpenCode folder and can only read and edit files inside it.', ['program']],
  [/^(.+)\. Install it from the Agent Dock, then choose it for a bot\.$/, '{detail} Install it from the Agent Dock, then choose it for a bot.', ['detail']],
]

/** Translate a connection detail written by the server; unknown text stays as sent. */
export function agentDetailText(detail: string): string {
  const direct = t(detail)
  if (direct !== detail) return direct
  for (const [re, key, names] of DETAIL_PATTERNS) {
    const m = detail.match(re)
    if (m) {
      const vars: Record<string, string> = {}
      names.forEach((n, i) => { vars[n] = n === 'detail' ? t(m[i + 1]) : m[i + 1] })
      return t(key, vars)
    }
  }
  return detail
}

export function linesNoteText(note: string): string {
  return note ? t(note) : ''
}

const HEALTH_REASONS: Record<string, string> = {
  'not running': 'not running',
  'timed out': 'timed out',
  'invalid endpoint': 'invalid endpoint',
  unreachable: 'unreachable',
  'no address set': 'no address set',
}

/** Worker health detail from the server, e.g. "llama.cpp at http://127.0.0.1:8080 (not running)". */
export function workerHealthText(detail: string): string {
  const m = detail.match(/^(\S+) at (\S+?)(?: \((.+)\))?$/)
  if (!m) return t(detail)
  const reason = m[3] ? (HEALTH_REASONS[m[3]] ? t(HEALTH_REASONS[m[3]]) : m[3]) : ''
  return t('{engine} at {endpoint}', { engine: m[1], endpoint: m[2] }) + (reason ? ' (' + reason + ')' : '')
}

/** Server error sentences that reach the screen as-is; translated when a translation exists. */
export function serverMessageText(message: string): string {
  return message ? t(message) : message
}
