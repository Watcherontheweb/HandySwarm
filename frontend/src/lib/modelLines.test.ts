import { describe, expect, it } from 'vitest'
import { lineSizeParts, maxModelLines, removedAssignments, splitWarnings, type ModelLinesServer, type ModelLineTarget } from './modelLines'
import { MODEL_LINES_EXTRA } from './localeModelLines'

const server: ModelLinesServer = {
  id: 's', name: 'Test', managed: true, status: 'running', lines: 3,
  context_per_line: 10922, total_context: 32768, revision: 0,
  assignments: [{ assignment: 'bot:code' }, { assignment: '' }, { assignment: 'person:p' }],
}
const targets: ModelLineTarget[] = [{ id: 'bot:code', name: 'Coder', kind: 'bot', required_context: 16384 }]

describe('model server lines', () => {
  it('describes sizes and limits splits to what fits', () => {
    expect(lineSizeParts(49152)).toEqual({ tokens: '48K', pages: 92 })
    expect(lineSizeParts(49152).tokens).toBe('48K')
    expect(maxModelLines(512)).toBe(1)
    expect(maxModelLines(2048)).toBe(4)
    expect(maxModelLines(131072)).toBe(8)
  })
  it('warns about small lines, bot needs and removed reservations', () => {
    expect(splitWarnings(server, 1, targets).bots).toEqual([])
    const w = splitWarnings(server, 4, targets)
    expect(w.size).toBe(8192)
    expect(w.bots.map((b) => b.name)).toEqual(['Coder'])
    expect(splitWarnings(server, 8, targets).small).toBe(true)
    expect(removedAssignments(server, 2).map((a) => a.assignment)).toEqual(['person:p'])
  })
  it('includes every non-English language', () => {
    const keys = Object.keys(MODEL_LINES_EXTRA.zh).sort()
    for (const l of ['zh', 'fr', 'ja', 'ko', 'es', 'de']) {
      expect(Object.keys(MODEL_LINES_EXTRA[l]).sort()).toEqual(keys)
    }
  })
})
