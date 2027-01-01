import { describe, expect, it } from 'vitest'
import { familyFor, FAMILIES } from './families'
import {
  CUBE_W, fitCubeSize, MONITOR_VIEW_MODES, buildCubes, cloudCube, cubesTouch, defaultPositions, isCloudSource, loadCustom, loadPositions,
  machineCube, problemFor, resetCubeCustom, resolveMonitorViewMode, saveCustom, savePositions, touchingPairs,
  type CustomMap,
} from './model'
import type { SwarmOverviewMachine } from '../lib/nodeSwarmOverviewApi'
import artSource from './Art.tsx?raw'
import worldSource from './OverviewWorld.tsx?raw'
import pageSource from '../pages/SwarmOfficePage.tsx?raw'

function machine(over: Partial<SwarmOverviewMachine>): SwarmOverviewMachine {
  return {
    node_id: 'n1', label: 'This computer', local: true, sources: ['local'], connection: 'online', workload: 'idle',
    last_seen_ms: 1, model: { kind: 'model', name: 'Strata Qwen4 Compact', models: [], source: 'engine_probe' },
    activity: 'Idle', queue: { known: true, count: 0, items: [] }, registered_peer: false, ...over,
  }
}

function memStore() {
  const m = new Map<string, string>()
  return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => { m.set(k, v) }, removeItem: (k: string) => { m.delete(k) } }
}

describe('Overview families and mascots', () => {
  it('maps the twelve model families and falls back to the cube sprite', () => {
    expect(familyFor('Strata Qwen4 Compact')).toBe('strata')
    expect(familyFor('NemoChonk-Nano')).toBe('nemochonk')
    expect(familyFor('nemotron-mini')).toBe('nemotron')
    expect(familyFor('Ink' + 'ling-2 Mini')).toBe('ink' + 'ling')
    expect(familyFor('Neutrino-2')).toBe('neutrino')
    expect(familyFor('Dory 2.0')).toBe('dory')
    expect(familyFor('gemini-pro')).toBe('gemini')
    expect(familyFor('grok-4')).toBe('grok')
    expect(familyFor('claude-sonnet')).toBe('claude')
    expect(familyFor('gpt-5')).toBe('gpt')
    expect(familyFor('llama-4')).toBe('llama')
    expect(familyFor('deepseek-r1')).toBe('deepseek')
    expect(familyFor('mistral-small')).toBe('mistral')
    expect(familyFor('model-alpha')).toBe('sprite')
    expect(familyFor('')).toBe('sprite')
    expect(Object.keys(FAMILIES).length).toBeGreaterThanOrEqual(13)
  })

  it('includes tough-but-cute personalities alongside cozy ones', () => {
    const vibes = new Set(Object.values(FAMILIES).map((f) => f.vibe))
    expect(vibes.has('tough')).toBe(true)
    expect(vibes.has('cozy')).toBe(true)
  })

  it('never draws an upright raised-arm gesture', () => {
    expect(artSource).not.toMatch(/fist/i)
  })
})

describe('Overview cubes', () => {
  it('makes a cube per machine, resting when no model is loaded', () => {
    const c = machineCube(machine({ model: { kind: 'none', models: [], source: 'engine_probe' } }))
    expect(c.mood).toBe('resting')
    expect(c.family).toBe('sprite')
  })

  it('signals problems graphically', () => {
    expect(problemFor(machine({ connection: 'offline' }))).toBe('offline')
    expect(problemFor(machine({ connection: 'degraded' }))).toBe('error')
    expect(problemFor(machine({ activity: 'Model crashed' }))).toBe('error')
    expect(problemFor(machine({ activity: 'Stalled, repeating' }))).toBe('stalled')
    expect(problemFor(machine({ queue: { known: true, count: 5, items: [] } }))).toBe('hot')
    expect(problemFor(machine({}))).toBeNull()
  })

  it('adds linked cloud models as their own cloud cubes', () => {
    expect(isCloudSource({ id: 'gemini', name: 'Gemini' })).toBe(true)
    expect(isCloudSource({ id: 'remote', name: 'Remote', endpoint: 'https://models.example.com' })).toBe(true)
    expect(isCloudSource({ id: 'test-engine', name: 'Test engine', endpoint: 'http://127.0.0.1:19993' })).toBe(false)
    expect(isCloudSource({ id: 'custom', name: 'Custom OpenAI-compatible', endpoint: 'http://127.0.0.1:8080' })).toBe(false)
    const cubes = buildCubes([machine({})], [{ id: 'claude', name: 'Claude', paid: true }, { id: 'test-engine', name: 'Test engine', endpoint: 'http://localhost:1234' }])
    expect(cubes.map((c) => c.kind)).toEqual(['machine', 'cloud'])
    expect(cloudCube({ id: 'grok', name: 'Grok', reachable: false }).problem).toBe('offline')
    expect(worldSource).toContain('data-cloud-badge')
  })
})

describe('Overview layout', () => {
  it('detects touching cubes for the handshake', () => {
    expect(cubesTouch({ x: 0, y: 0 }, { x: CUBE_W, y: 0 })).toBe(true)
    expect(cubesTouch({ x: 0, y: 0 }, { x: CUBE_W + 10, y: 0 })).toBe(false)
    expect(cubesTouch({ x: 0, y: 0 }, { x: CUBE_W + 80, y: 0 })).toBe(false)
    expect(touchingPairs(['a', 'b', 'c'], { a: { x: 0, y: 0 }, b: { x: 190, y: 0 }, c: { x: 800, y: 0 } })).toEqual([['a', 'b']])
  })

  it('starts cubes flush so neighboring portraits share a border', () => {
    const pos = defaultPositions(['a', 'b', 'c'], 1200)
    expect(touchingPairs(['a', 'b', 'c'], pos).length).toBeGreaterThan(0)
    expect(pos.b.x - pos.a.x).toBe(CUBE_W)
  })

  it('persists dragged positions', () => {
    const s = memStore()
    savePositions({ a: { x: 12, y: 34 } }, s)
    expect(loadPositions(s)).toEqual({ a: { x: 12, y: 34 } })
  })
})

describe('Overview without mail', () => {
  it('has no mailbox, mailman, or Send a letter control', () => {
    expect(worldSource).not.toContain('data-mailbox')
    expect(worldSource).not.toContain('data-mail-carrier')
    expect(worldSource).not.toContain('data-send-mail')
    expect(worldSource).not.toContain('Send a letter')
    expect(pageSource).not.toContain('mailTrips')
  })
})

describe('Overview customization', () => {
  it('persists avatar and background choices and resets them', () => {
    const s = memStore()
    const map: CustomMap = { a: { avatar: { body: 'bean', color: '#fff' }, background: { effect: 'stars' } } }
    saveCustom(map, s)
    expect(loadCustom(s)).toEqual(map)
    const noAvatar = resetCubeCustom(map, 'a', 'avatar')
    expect(noAvatar.a.avatar).toBeUndefined()
    expect(noAvatar.a.background).toEqual({ effect: 'stars' })
    expect(resetCubeCustom(map, 'a')).toEqual({})
  })
})

describe('Overview monitoring modes', () => {
  it('registers Overview as the default and only mode', () => {
    expect(MONITOR_VIEW_MODES.map((m) => m.id)).toEqual(['overview'])
    expect(resolveMonitorViewMode('cozy').id).toBe('overview')
    expect(pageSource).not.toMatch(/Cozy Office|Mission Control|Office Theme/)
  })

  it('keeps the Overview canvas free of the old header, stats, and start-here chrome', () => {
    expect(pageSource).toContain('data-overview-fullbleed')
    expect(pageSource).not.toContain("t('Start here')")
    expect(pageSource).not.toContain("t('Computers online')")
    expect(pageSource).not.toContain('data-send-mail')
    expect(pageSource).not.toMatch(/Swarm Office|Swarm Overview|Cube-World/)
    expect(worldSource).not.toContain('data-send-mail')
    expect(worldSource).toContain('ov-drawer')
  })

  it('sizes six cubes to fill a 1440x900 overview beside the left nav', () => {
    const fit = fitCubeSize(6, 1368, 900)
    expect(fit.cols).toBe(3)
    expect(fit.w >= 430).toBe(true)
    expect(fit.h >= 420).toBe(true)
    expect(1368 - fit.cols * fit.w <= 20).toBe(true)
    expect(900 - fit.rows * fit.h <= 20).toBe(true)
    const pos = defaultPositions(['a', 'b', 'c', 'd', 'e', 'f'], 1100, { w: fit.w, h: fit.h }, 900, fit.cols)
    expect(pos.b.x - pos.a.x).toBe(fit.w)
    expect(pos.d.y - pos.a.y).toBe(fit.h)
  })

  it('lays three cubes out as a full-height 3x1 triptych with no empty cell', () => {
    const fit = fitCubeSize(3, 1368, 900)
    expect(fit.cols).toBe(3)
    expect(fit.rows).toBe(1)
    expect(1368 - fit.cols * fit.w <= 20).toBe(true)
    expect(900 - fit.rows * fit.h <= 20).toBe(true)
  })
})
