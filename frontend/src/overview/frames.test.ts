import { describe, expect, it } from 'vitest'
import { CORNERS, PALETTES, PATTERNS, frameFromSeed, localVisualSeed } from './frames'
import framesSource from './frames.ts?raw'
import artSource from './FrameArt.tsx?raw'

const BANNED = ['case' + ' hardened', 'crimson' + ' web', 'minimal' + ' wear', 'factory' + ' new', 'dop' + 'pler', 'asi' + 'imov', 'slaugh' + 'ter', 'stat' + 'trak', 'fa' + 'de', 'mar' + 'ble', 'flo' + 'at']

describe('procedural frames', () => {
  it('keeps the same machine and model on the same frame', async () => {
    const a = await localVisualSeed(['gpu-a', 'cuda', '16000', '8', 'machine', 'llama-4'])
    const b = await localVisualSeed(['gpu-a', 'cuda', '16000', '8', 'machine', 'llama-4'])
    expect(a).toBe(b)
    expect(frameFromSeed(a)).toEqual(frameFromSeed(b))
  })

  it('rerolls the frame when the loaded model changes', async () => {
    const a = await localVisualSeed(['gpu-a', 'cuda', '16000', '8', 'machine', 'llama-4'])
    const b = await localVisualSeed(['gpu-a', 'cuda', '16000', '8', 'machine', 'deepseek-r1'])
    expect(a).not.toBe(b)
    const fa = frameFromSeed(a)
    const fb = frameFromSeed(b)
    expect(fa.finish + fa.pattern + fa.cornerId + fa.cutIndex).not.toBe(fb.finish + fb.pattern + fb.cornerId + fb.cutIndex)
  })

  it('spreads 24 machine and model pairs across many finishes, patterns, and corners', async () => {
    const specs = []
    for (let i = 0; i < 24; i++) {
      const seed = await localVisualSeed(['host-' + i, 'runtime', String(8000 + i * 512), String(4 + (i % 8)), 'machine', 'model-' + (i % 9)])
      specs.push(frameFromSeed(seed))
    }
    const finishes = new Set(specs.map((s) => s.finish))
    const patterns = new Set(specs.map((s) => s.pattern))
    const corners = new Set(specs.map((s) => s.cornerId))
    expect(PALETTES.length).toBeGreaterThanOrEqual(24)
    expect(PATTERNS.length).toBeGreaterThanOrEqual(12)
    expect(CORNERS.length).toBeGreaterThanOrEqual(7)
    expect(finishes.size).toBeGreaterThanOrEqual(10)
    expect(patterns.size).toBeGreaterThanOrEqual(8)
    expect(corners.size).toBeGreaterThanOrEqual(4)
  })

  it('uses original craft names and avoids copied finish names', () => {
    const text = (framesSource + '\n' + artSource).toLowerCase()
    for (const word of BANNED) expect(text.includes(word)).toBe(false)
    expect(PALETTES.map((p) => p.name)).toContain('Molten Magma')
    expect(PATTERNS.map((p) => p.name)).toContain('Kintsugi Crackle')
  })
})
