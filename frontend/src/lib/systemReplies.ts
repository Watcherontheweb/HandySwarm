import { t } from './i18n'

export const NO_MODEL_REPLY = 'No AI model is running on this computer or any paired device right now. Load a model in Model Library or connect a cloud provider to chat.'

const SYSTEM_REPLIES = [
  NO_MODEL_REPLY,
  'No local inference engine is configured yet. Open Setup Wizard or Model Library to connect a local model server.',
]

const SYSTEM_PATTERNS: [RegExp, string, string[]][] = [
  [/^I couldn't reach your local model engine at (.+) right now\. Make sure your local inference server is running and try again\.$/, "I couldn't reach your local model engine at {endpoint} right now. Make sure your local inference server is running and try again.", ['endpoint']],
  [/^Lost connection to the local model engine at (.+) while generating a reply\.$/, 'Lost connection to the local model engine at {endpoint} while generating a reply.', ['endpoint']],
  [/^Hi! I'm (.+?) \((.+)\)\. How can I help\?$/, "Hi! I'm {name} ({title}). How can I help?", ['name', 'title']],
  [/^The local model \((.+)\) returned an empty response\. Try sending your message again\.$/, 'The local model ({model}) returned an empty response. Try sending your message again.', ['model']],
]

function translateSystem(text: string): string | null {
  if (SYSTEM_REPLIES.includes(text)) return t(text)
  for (const [re, key, names] of SYSTEM_PATTERNS) {
    const m = text.match(re)
    if (m) {
      const vars: Record<string, string> = {}
      names.forEach((n, i) => { vars[n] = n === 'title' ? t(m[i + 1]) : m[i + 1] })
      return t(key, vars)
    }
  }
  return null
}

const MODEL_STOPPED = 'the model server stopped before the reply finished. Start it again, then send the message again.'
const MODEL_STOPPED_SUFFIX = '_(failed: ' + MODEL_STOPPED + ')_'

function translateStopped(content: string): string | null {
  if (content === MODEL_STOPPED) return t(MODEL_STOPPED)
  if (!content.endsWith(MODEL_STOPPED_SUFFIX)) return null
  const prefix = content.slice(0, content.length - MODEL_STOPPED_SUFFIX.length)
  if (prefix && !prefix.endsWith('\n\n')) return null
  return prefix + '_(' + t('Failed: {detail}', { detail: t(MODEL_STOPPED) }) + ')_'
}

/** Translate only the system's fixed replies, leaving people's own messages unchanged. */
export function localizedReply(content: string, isAgent: boolean): string {
  if (!isAgent) return content
  return translateStopped(content) ?? translateSystem(content) ?? content
}

/**
 * History previews and titles are shortened by the server (cut off with "…"), and do not say who
 * wrote the last message. Translate them when they are, or are the start of, a fixed system reply.
 */
export function localizedPreview(text: string): string {
  const stopped = translateStopped(text)
  if (stopped !== null) {
    if (text === MODEL_STOPPED) return stopped
    const prefix = text.slice(0, text.length - MODEL_STOPPED_SUFFIX.length)
    return prefix.replace(/\n\n$/, ' ') + '(' + t('Failed: {detail}', { detail: t(MODEL_STOPPED) }) + ')'
  }
  const full = translateSystem(text)
  if (full !== null) return full
  if (text.endsWith('…')) {
    const start = text.slice(0, -1).trimEnd()
    if (start.length >= 12) {
      const reply = SYSTEM_REPLIES.find((r) => r.startsWith(start))
      if (reply) {
        const translated = t(reply)
        const keep = Math.max(12, Math.round(translated.length * (start.length / reply.length)))
        return translated.length > keep ? translated.slice(0, keep).trimEnd() + '…' : translated
      }
    }
  }
  return text
}

/** Server default thread title "Chat with <bot>". */
export function localizedThreadTitle(title: string): string {
  if (title.startsWith('Chat with ')) return t('Chat with {name}', { name: title.slice(10) })
  return localizedPreview(title)
}
