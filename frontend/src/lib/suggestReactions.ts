import type { Message } from './types'
import { frequentEmoji } from './recentEmoji'

/** Word cues checked in order. The first matching cue wins its emoji. */
const CUES: [RegExp, string][] = [
  [/\b(lol|lmao|rofl|haha+|hehe|funny|😂|🤣)\b/i, '😂'],
  [/\b(thanks|thank you|thx|ty|appreciate)\b/i, '🙏'],
  [/\b(congrats|congratulations|grats|birthday|bday|hbd|celebrat|won|win|shipped|released?)\b/i, '🎉'],
  [/\b(love|lovely|cute|adorable|❤️|<3)\b/i, '❤️'],
  [/\b(fire|lit|insane|amazing|awesome|incredible|hype)\b/i, '🔥'],
  [/\b(sad|sorry|unfortunately|rip|miss you|condolences)\b/i, '😢'],
  [/\b(wow|whoa|omg|no way|really\?)\b/i, '😮'],
  [/\b(agree|yes|yep|yeah|sounds good|ok|okay|sure|done|great|nice|good)\b/i, '👍'],
  [/\?\s*$/, '🤔'],
  [/\b(look|see|check (this|it) out|watch)\b/i, '👀'],
]

function addUnique(list: string[], emoji: string): void {
  if (list.indexOf(emoji) === -1) list.push(emoji)
}

/** Reactions likely to fit a message, then the viewer's most used emoji. */
export function suggestReactions(m: Pick<Message, 'content'>, n = 3, maxHints = n): string[] {
  const hints: string[] = []
  const text = m.content ?? ''
  for (const [pattern, emoji] of CUES) {
    if (pattern.test(text)) addUnique(hints, emoji)
  }
  const pictured = text.match(/\p{Extended_Pictographic}️?/gu) ?? []
  for (const emoji of pictured) addUnique(hints, emoji)
  const out = hints.slice(0, maxHints)
  for (const emoji of frequentEmoji(n + maxHints)) addUnique(out, emoji)
  return out.slice(0, n)
}
