import { STORAGE_PREFIX } from './brand'

const RECENT_KEY = STORAGE_PREFIX + 'recentEmoji'
const FAV_KEY = STORAGE_PREFIX + 'favEmoji'
const FALLBACK = ['❤️', '👍', '😂', '🔥', '👀', '🎉']

function readCounts(): Record<string, number> {
  try {
    const parsed = JSON.parse(localStorage.getItem(RECENT_KEY) ?? '{}')
    return parsed && typeof parsed === 'object' ? parsed : {}
  } catch {
    return {}
  }
}

/** Remember an emoji was used (reactions, composer picker) so the hover bar can offer it. */
export function recordEmoji(emoji: string): void {
  const counts = readCounts()
  counts[emoji] = (counts[emoji] ?? 0) + 1
  try { localStorage.setItem(RECENT_KEY, JSON.stringify(counts)) } catch { /* storage may be unavailable */ }
}

/** The most-used emoji, padded with defaults when there are not enough. */
export function frequentEmoji(n = 3): string[] {
  const counts = readCounts()
  const ranked = Object.keys(counts).sort((a, b) => counts[b] - counts[a])
  const chosen: string[] = []
  for (const emoji of ranked.concat(FALLBACK)) {
    if (chosen.indexOf(emoji) !== -1) continue
    chosen.push(emoji)
    if (chosen.length === n) break
  }
  return chosen
}

/** Favourite emoji (star them in the picker), in the order they were added. */
export function favoriteEmoji(): string[] {
  try {
    const parsed = JSON.parse(localStorage.getItem(FAV_KEY) ?? '[]')
    return Array.isArray(parsed) ? parsed : []
  } catch {
    return []
  }
}

export function toggleFavoriteEmoji(emoji: string): string[] {
  const current = favoriteEmoji()
  const next = current.indexOf(emoji) === -1 ? current.concat([emoji]) : current.filter((item) => item !== emoji)
  try { localStorage.setItem(FAV_KEY, JSON.stringify(next)) } catch { /* storage may be unavailable */ }
  return next
}
