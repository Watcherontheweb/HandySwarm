import { beforeEach, describe, expect, it } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryPanelView } from './MemoryPanel'
import { fetchMemoryConfig, saveMemoryConfig, testHonchoConnection } from '../lib/nodeMemoryApi'
import { resetMockRestNodeState } from '../mock/nodeRestRoutes'

describe('Memory settings panel (optional external Honcho)', () => {
  beforeEach(() => resetMockRestNodeState())

  it('defaults to built-in memory', async () => {
    const c = await fetchMemoryConfig()
    expect(c.backend).toBe('builtin')
    expect(c.honcho.endpoint).toBe('http://127.0.0.1:8000')
    expect(c.honcho.workspace_id).toBe('skeinworks')
    expect(c.honcho.fallback_to_builtin).toBe(true)
    expect(c.status?.state).toBe('builtin')
  })

  it('switches to external Honcho and stores a key without ever returning it', async () => {
    const saved = await saveMemoryConfig({ backend: 'honcho_external', honcho: { api_key: 'top-secret-key' } })
    expect(saved.backend).toBe('honcho_external')
    expect(saved.honcho.api_key_set).toBe(true)
    expect(JSON.stringify(saved)).not.toContain('top-secret-key')
    const again = await fetchMemoryConfig()
    expect(again.backend).toBe('honcho_external')
    expect(JSON.stringify(again)).not.toContain('top-secret-key')
    const cleared = await saveMemoryConfig({ honcho: { clear_api_key: true } })
    expect(cleared.honcho.api_key_set).toBe(false)
  })

  it('accepts loopback and home-network addresses and rejects public or unsafe ones', async () => {
    await expect(saveMemoryConfig({ honcho: { endpoint: 'http://localhost:8000' } })).resolves.toBeTruthy()
    await expect(saveMemoryConfig({ honcho: { endpoint: 'http://example.com:8000' } })).rejects.toThrow()
    await expect(saveMemoryConfig({ honcho: { endpoint: 'https://127.0.0.1:8000' } })).rejects.toThrow()
    await expect(saveMemoryConfig({ honcho: { endpoint: 'http://u:p@127.0.0.1:8000' } })).rejects.toThrow()
    await expect(saveMemoryConfig({ backend: 'other' as never })).rejects.toThrow()
  })

  it('reports an offline Honcho as fallback without failing', async () => {
    const res = await testHonchoConnection()
    expect(res.probe.reachable).toBe(false)
    expect(res.state).toBe('fallback')
  })

  it('shows the one-click choices and Test Connection up front, with details under Advanced', () => {
    const html = renderToStaticMarkup(
      <MemoryPanelView config={{ backend: 'builtin', honcho: { endpoint: 'http://127.0.0.1:8000', workspace_id: 'skeinworks', api_key_set: false, fallback_to_builtin: true, timeout_ms: 1500 } }} state="builtin" />,
    )
    expect(html).toContain('data-memory-choice="builtin"')
    expect(html).toContain('data-memory-choice="honcho_external"')
    expect(html).toContain('Built-in Memory (Default — SQLite)')
    expect(html).toContain('data-memory-test')
    expect(html).toContain('Advanced / Connection Settings')
    expect(html).not.toContain('data-memory-endpoint')
  })

  it('shows Connected and Fallback badges', () => {
    const c = { backend: 'honcho_external' as const, honcho: { endpoint: 'http://127.0.0.1:8000', workspace_id: 'skeinworks', api_key_set: false, fallback_to_builtin: true, timeout_ms: 1500 } }
    expect(renderToStaticMarkup(<MemoryPanelView config={c} state="connected" />)).toContain('data-memory-status="connected"')
    expect(renderToStaticMarkup(<MemoryPanelView config={c} state="fallback" />)).toContain('data-memory-status="fallback"')
    expect(renderToStaticMarkup(<MemoryPanelView config={c} state="offline" />)).toContain('data-memory-status="offline"')
  })
})
