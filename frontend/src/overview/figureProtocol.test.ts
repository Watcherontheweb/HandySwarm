import { describe, expect, it } from 'vitest'
import { resolveFigure } from './figureProtocol'
import worldSource from './OverviewWorld.tsx?raw'

describe('figure protocol', () => {
  it('prefers a custom figure pack, then the handcrafted roster, then a day-one newcomer, then an empty room', () => {
    const custom = [{ modelId: 'qwen-4-compact', living: '/figures/qwen-living.webp', greet: '/figures/qwen.webp' }]
    expect(resolveFigure('qwen-4-compact', custom).source).toBe('custom')
    expect(resolveFigure('qwen-4-compact').source).toBe('roster')
    expect(resolveFigure('kimi-k2-pro').source).toBe('newcomer')
    expect(resolveFigure('').source).toBe('empty')
    expect(resolveFigure('none').source).toBe('empty')
    expect(resolveFigure('unloaded').source).toBe('empty')
  })

  it('keeps the same model identical and varies two newcomers from one company', () => {
    const a = resolveFigure('kimi-k2-lite')
    const b = resolveFigure('kimi-k2-lite')
    const c = resolveFigure('kimi-k2-pro')
    expect(a).toEqual(b)
    expect(a.provenance).toContain('Day-One Newcomer')
    expect(a.edition + a.base + a.hueShift + a.editionTitle).not.toBe(c.edition + c.base + c.hueShift + c.editionTitle)
    const q1 = resolveFigure('qwen-4-compact')
    const q2 = resolveFigure('qwen-4-coder')
    expect(q1.source).toBe('roster')
    expect(q2.source).toBe('roster')
    expect(q1.edition).not.toBe(q2.edition)
  })

  it('leaves an unloaded room without a character sprite', () => {
    expect(resolveFigure('').livingSrc).toBe('')
    expect(worldSource).toContain("figure.source === 'empty'")
    expect(worldSource).toContain('Room ready — load a model to welcome a resident')
    expect(worldSource).not.toContain('Resting · no model loaded')
  })
})
