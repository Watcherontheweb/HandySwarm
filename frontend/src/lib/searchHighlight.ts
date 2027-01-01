/**
 * Paint search matches with the CSS Custom Highlight API. The rendered message
 * text is left unchanged. Browsers without that API leave results unmarked.
 */

/** Words and quoted phrases from a query, ignoring filters such as from: or has:. */
export function searchTerms(query: string): string[] {
  const found: string[] = []
  const rest = query.replace(/"([^"]+)"/g, (_match, phrase: string) => {
    found.push(phrase.trim())
    return ' '
  })
  for (const word of rest.split(/\s+/)) {
    if (!word || /^-?[a-z-]+:/i.test(word)) continue
    const bare = word.replace(/^[-+]/, '')
    if (bare.length >= 2) found.push(bare)
  }
  const unique: string[] = []
  for (const term of found) {
    const lower = term.toLowerCase()
    if (lower && unique.indexOf(lower) === -1) unique.push(lower)
  }
  return unique
}

/** Case-insensitive [start, end) ranges, preferring longer terms when ranges overlap. */
export function findTerms(text: string, terms: string[]): [number, number][] {
  const haystack = text.toLowerCase()
  const ranges: [number, number][] = []
  const ordered = terms.slice().sort((a, b) => b.length - a.length)
  for (const term of ordered) {
    if (!term) continue
    let at = haystack.indexOf(term)
    while (at >= 0) {
      const end = at + term.length
      const overlaps = ranges.some(([start, stop]) => at < stop && end > start)
      if (!overlaps) ranges.push([at, end])
      at = haystack.indexOf(term, at + term.length)
    }
  }
  return ranges.sort((a, b) => a[0] - b[0])
}

type HighlightRegistry = { set(name: string, h: unknown): void; delete(name: string): void }

function registry(): HighlightRegistry | null {
  if (typeof CSS === 'undefined' || !('highlights' in CSS) || typeof Highlight === 'undefined') return null
  return (CSS as unknown as { highlights: HighlightRegistry }).highlights
}

/** Mark terms inside elements matching selector. Returns the number of ranges painted. */
export function highlightTerms(root: HTMLElement | null, selector: string, terms: string[]): number {
  const reg = registry()
  if (!reg) return 0
  reg.delete('search-hit')
  if (!root || terms.length === 0) return 0
  const ranges: Range[] = []
  const boxes = root.querySelectorAll<HTMLElement>(selector)
  for (const box of boxes) {
    const walker = document.createTreeWalker(box, NodeFilter.SHOW_TEXT)
    let node = walker.nextNode()
    while (node) {
      for (const [start, end] of findTerms(node.nodeValue ?? '', terms)) {
        const range = new Range()
        range.setStart(node, start)
        range.setEnd(node, end)
        ranges.push(range)
      }
      node = walker.nextNode()
    }
  }
  if (ranges.length) reg.set('search-hit', new Highlight(...ranges))
  return ranges.length
}

export function clearHighlights(): void {
  registry()?.delete('search-hit')
}
