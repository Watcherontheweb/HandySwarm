import { describe, expect, it } from 'vitest'
import { HABITATS, HABITAT_IDS, habitatForSeed, resolveHabitat } from './Habitat'
import { dayPhase, lightingFor } from './lighting'
import { IDLE_ACTIONS, TASK_ACTIONS, lifeAction, taskAction } from './choreography'
import { CUSTOM_KEY, loadCustom, saveCustom } from './model'

function mem() {
  const data = new Map<string, string>()
  return {
    getItem: (k: string) => data.get(k) ?? null,
    setItem: (k: string, v: string) => { data.set(k, v) },
    removeItem: (k: string) => { data.delete(k) },
  }
}

describe('living habitats', () => {
  it('registers all 20 painted habitats with FX profiles', () => {
    expect(HABITATS).toHaveLength(20)
    expect(new Set(HABITAT_IDS).size).toBe(20)
    for (const h of HABITATS) {
      expect(h.name.length).toBeGreaterThan(2)
      expect(h.fx).toBeTruthy()
      expect(h.lamps.length).toBeGreaterThan(0)
    }
  })

  it('spreads six neighboring machines across different worlds', () => {
    const seeds = [
      'machine:node-local-1|NemoChonk-Nano',
      'machine:node-peer-sample-2|deepseek-r1',
      'machine:node-peer-sample-3|llama-4',
      'machine:node-peer-sample-5|grok-4',
      'machine:node-peer-sample-6|Strata Qwen4 Compact',
      'machine:node-peer-sample-4|mistral',
    ]
    const picks = seeds.map(habitatForSeed)
    expect(new Set(picks).size).toBeGreaterThanOrEqual(5)
    expect(habitatForSeed(seeds[0])).toBe(habitatForSeed(seeds[0]))
  })

  it('persists a chosen habitat and treats Auto as the deterministic default', () => {
    const store = mem()
    saveCustom({ a: { background: { habitat: 'greenhouse' } } }, store)
    expect(loadCustom(store).a.background?.habitat).toBe('greenhouse')
    expect(store.getItem(CUSTOM_KEY)).toContain('greenhouse')
    expect(resolveHabitat('alpine-cabin', 'seed')).toBe('alpine-cabin')
    expect(resolveHabitat('auto', 'seed')).toBe(habitatForSeed('seed'))
    expect(resolveHabitat(undefined, 'seed')).toBe(habitatForSeed('seed'))
  })
})

describe('time of day lighting', () => {
  const at = (h: number, m = 0) => new Date(2026, 11, 27, h, m)
  it('maps the local clock onto all six lighting phases', () => {
    expect(dayPhase(at(5, 30))).toBe('dawn')
    expect(dayPhase(at(8))).toBe('morning')
    expect(dayPhase(at(13))).toBe('midday')
    expect(dayPhase(at(17))).toBe('golden-hour')
    expect(dayPhase(at(20))).toBe('dusk')
    expect(dayPhase(at(23))).toBe('night')
    expect(dayPhase(at(2))).toBe('night')
    expect(lightingFor(at(23)).lampGlow).toBeGreaterThan(lightingFor(at(13)).lampGlow)
  })
})

describe('character choreography', () => {
  it('has nine idle actions and six task actions', () => {
    expect(IDLE_ACTIONS.length).toBeGreaterThanOrEqual(9)
    expect(new Set(IDLE_ACTIONS).size).toBe(IDLE_ACTIONS.length)
    expect(TASK_ACTIONS).toHaveLength(6)
  })

  it('maps task states, heavy load, and offline resting', () => {
    expect(taskAction('working', 'Writing code')).toBe('coding')
    expect(taskAction('working', 'Thinking through a plan')).toBe('thinking')
    expect(taskAction('working', 'Researching sources')).toBe('researching')
    expect(taskAction('working', 'Creating an image')).toBe('creating')
    expect(taskAction('hot', 'busy')).toBe('heavy-load')
    expect(taskAction('working', 'busy', 91)).toBe('heavy-load')
    expect(taskAction('offline', '')).toBe('resting')
    expect(taskAction('resting', '')).toBe('resting')
    const seen = new Set<string>()
    for (let t = 0; t < 9; t++) seen.add(lifeAction('cube-a', t, 'idle', 'Idle'))
    expect(seen.size).toBe(9)
  })
})
