import { beforeEach, describe, expect, it } from 'vitest'
import { fetchEngines, saveEngineConfig } from './nodeEnginesApi'
import { openRouterSavePatch, routingPayload, strictUSZDRPreset } from './openrouter'
import { resetMockRestNodeState } from '../mock/nodeRestRoutes'

describe('OpenRouter config', () => {
  beforeEach(() => resetMockRestNodeState())

  it('builds the strict US zero-retention preset', () => {
    expect(strictUSZDRPreset()).toEqual({ zdr: true, data_collection: 'deny', allow_fallbacks: false })
    expect(strictUSZDRPreset([' Fireworks ', 'Together', 'fireworks'])).toEqual({
      only: ['fireworks', 'together'],
      zdr: true,
      data_collection: 'deny',
      allow_fallbacks: false,
    })
  })

  it('omits unset routing fields and never includes the API key', () => {
    expect(routingPayload({})).toEqual({})
    const patch = openRouterSavePatch({ apiKey: '  sk-or-secret  ', routing: strictUSZDRPreset(['deepinfra']) })
    expect(patch.api_keys).toEqual({ openrouter: 'sk-or-secret' })
    expect(JSON.stringify(patch.openrouter)).not.toContain('sk-or-secret')
    expect(openRouterSavePatch({ apiKey: '   ', routing: {} }).api_keys).toBeUndefined()
  })

  it('saves the preset and reports that a key is saved without echoing it', async () => {
    const saved = await saveEngineConfig(openRouterSavePatch({
      apiKey: 'sk-or-secret',
      routing: strictUSZDRPreset(['fireworks', 'together', 'deepinfra']),
    }))
    const text = JSON.stringify(saved)
    expect(text).not.toContain('sk-or-secret')
    expect(saved.config.openrouter).toEqual({
      only: ['fireworks', 'together', 'deepinfra'],
      zdr: true,
      data_collection: 'deny',
      allow_fallbacks: false,
    })
    const again = await fetchEngines()
    expect(again.engines.find((e) => e.id === 'openrouter')?.api_key_set).toBe(true)
    expect(JSON.stringify(again)).not.toContain('sk-or-secret')
  })
})
