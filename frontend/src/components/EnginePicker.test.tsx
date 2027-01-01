import { beforeEach, describe, expect, it } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { EnginePickerView, FALLBACK_ENGINES } from './EnginePicker'
import {
  discoverEngines,
  fetchEngines,
  removeCustomEngine,
  saveCustomEngine,
  saveEngineConfig,
} from '../lib/nodeEnginesApi'
import { resetMockRestNodeState } from '../mock/nodeRestRoutes'

describe('Local inference engine picker', () => {
  beforeEach(() => resetMockRestNodeState())

  it('lists all fifteen engine presets', async () => {
    const res = await fetchEngines()
    const ids = res.engines.map((e) => e.id)
    expect(ids).toEqual(['llama.cpp', 'magnitude', 'ollama', 'lmstudio', 'mlx', 'vllm', 'sglang', 'koboldcpp', 'jan', 'tabbyapi', 'openvino', 'gufo', 'tensorfold', 'openrouter', 'custom'])
    expect(res.engines.find((e) => e.id === 'magnitude')?.default_endpoint).toBe('http://127.0.0.1:10100')
    expect(res.engines.find((e) => e.id === 'gufo')?.default_endpoint).toBe('http://127.0.0.1:8080')
    expect(res.engines.find((e) => e.id === 'tensorfold')?.default_endpoint).toBe('http://127.0.0.1:8080')
    expect(res.selected).toBe('llama.cpp')
  })

  it('saves and reloads an engine selection and custom port', async () => {
    await saveEngineConfig({ selected: 'ollama', endpoints: { ollama: 'http://127.0.0.1:11435' } })
    const again = await fetchEngines()
    expect(again.selected).toBe('ollama')
    expect(again.engines.find((e) => e.id === 'ollama')?.endpoint).toBe('http://127.0.0.1:11435')
  })

  it('rejects unknown engines and non-loopback addresses', async () => {
    await expect(saveEngineConfig({ selected: 'not-an-engine' })).rejects.toThrow()
    await expect(saveEngineConfig({ endpoints: { magnitude: 'http://192.0.2.4:10100' } })).rejects.toThrow()
  })

  it('reports engines that are not running without failing', async () => {
    const d = await discoverEngines()
    expect(d.probes.some((p) => p.engine === 'magnitude' && !p.reachable)).toBe(true)
  })

  it('adds, edits, selects, and deletes a user-defined custom engine', async () => {
    const added = await saveCustomEngine({ name: 'My Bridge', endpoint: 'http://127.0.0.1:9099', api_path_prefix: '/v1' })
    expect(added.custom_engine.id).toBe('my-bridge')
    await saveCustomEngine({ id: 'my-bridge', name: 'My Bridge 2', endpoint: 'http://127.0.0.1:9098' })
    await saveEngineConfig({ selected: 'my-bridge' })
    let list = await fetchEngines()
    expect(list.selected).toBe('my-bridge')
    expect(list.engines.find((e) => e.id === 'my-bridge')?.name).toBe('My Bridge 2')
    await expect(saveCustomEngine({ name: 'Bad', endpoint: 'http://192.0.2.9:1' })).rejects.toThrow()
    await removeCustomEngine('my-bridge')
    list = await fetchEngines()
    expect(list.engines.some((e) => e.id === 'my-bridge')).toBe(false)
    expect(list.selected).toBe('llama.cpp')
  })

  it('shows everyday engines up front and keeps the rest under Advanced', () => {
    const closed = renderToStaticMarkup(<EnginePickerView engines={FALLBACK_ENGINES} selected="llama.cpp" />)
    expect(closed).toContain('data-engine-everyday')
    for (const id of ['llama.cpp', 'magnitude', 'ollama', 'lmstudio']) expect(closed).toContain(`data-engine-card="${id}"`)
    expect(closed).toContain('Advanced / More Engines')
    expect(closed).not.toContain('data-engine-advanced-panel')
    expect(closed).not.toContain('data-engine-card="vllm"')

    const open = renderToStaticMarkup(
      <EnginePickerView
        engines={[...FALLBACK_ENGINES, { ...FALLBACK_ENGINES[0], id: 'my-bridge', name: 'My Bridge', source: 'config', custom: true, endpoint: 'http://127.0.0.1:9099' }]}
        selected="magnitude"
        advancedOpen
        probes={[{ engine: 'mlx', endpoint: 'http://127.0.0.1:8080', reachable: true, models: ['m'], latency_ms: 1, shared_with: ['llama.cpp'] }]}
      />,
    )
    for (const id of ['mlx', 'vllm', 'sglang', 'koboldcpp', 'jan', 'tabbyapi', 'openvino', 'gufo', 'tensorfold', 'openrouter', 'custom', 'my-bridge']) expect(open).toContain(`data-engine-card="${id}"`)
    expect(open).toContain('data-custom-engine-form="add"')
    expect(open).toContain('data-custom-engine-edit="my-bridge"')
    expect(open).toContain('data-custom-engine-delete="my-bridge"')
    expect(open).toContain('data-engine-override="vllm"')
    expect(open).toContain('data-engine-shared="mlx"')
  })
})
