import { describe, expect, it } from 'vitest'
import { SPRITE_FILE } from './Art'
import { IDLE_ACTIONS } from './choreography'
import artSource from './Art.tsx?raw'
import worldSource from './OverviewWorld.tsx?raw'

describe('living poses', () => {
  it('maps all 9 characters to a living sprite and a greeting sprite', () => {
    const bases = ['chonk', 'deepseek', 'llama', 'grok', 'qwen', 'mistral', 'gemini', 'gpt', 'sprite']
    const mapped = new Set([...Object.values(SPRITE_FILE), 'sprite'])
    for (const base of bases) expect(mapped.has(base)).toBe(true)
    expect(artSource).toContain("base + '-living'")
    expect(artSource).toContain('greet ? base : base + \'-living\'')
  })

  it('keeps untouched cubes in living poses with no unprompted wave or Hello', () => {
    expect(IDLE_ACTIONS).not.toContain('wave')
    expect(IDLE_ACTIONS.length).toBeGreaterThanOrEqual(9)
    expect(worldSource).not.toContain('Hello! 🤝')
    expect(worldSource).not.toContain('Hello, neighbor!')
    expect(worldSource).toContain('greet={isGreeting(cube.id)}')
    expect(worldSource).toContain('greet={false}')
  })

  it('greets only after hover, inspect, or Wave / Say hi, then returns', () => {
    expect(worldSource).toContain('onPointerEnter={() => setHovered(cube.id)}')
    expect(worldSource).toContain('greetBriefly(id)')
    expect(worldSource).toContain('data-wave-hi')
    expect(worldSource).toContain('data-greet-bubble')
    expect(worldSource).toContain('hovered === id || (greetUntil[id] ?? 0) > greetNow')
  })
})
