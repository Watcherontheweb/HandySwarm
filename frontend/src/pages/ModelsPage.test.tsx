import { beforeEach, describe, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { ModelsPageBody, type ModelsTab, type ModelsViewData } from './ModelsPage'
import {
  addModelSource,
  fetchMachines,
  fetchModelSources,
  fetchModelsPolicy,
  fetchModelsStatus,
  fetchRunnerConfig,
  fetchRunnerProbe,
  fetchSorterConfig,
  lookupVerifyRecord,
  previewRunnerSandbox,
  removeModelSource,
  saveMachines,
  sortJobCategories,
  updateModelFetchPolicy,
  updateRunnerConfig,
  verifyModelFile,
} from '../lib/nodeModelsApi'
import { resetMockNodeState } from '../mock/nodeRoutes'

vi.mock('../lib/i18n', async (orig) => ({ ...(await orig<typeof import('../lib/i18n')>()), useT: () => (s: string) => s }))

const t = (s: string) => s
const noop = () => {}

function renderTab(tab: ModelsTab, data: ModelsViewData) {
  return renderToStaticMarkup(
    <ModelsPageBody
      tab={tab}
      onTab={noop}
      data={data}
      loading={false}
      busy={false}
      error={null}
      notice={null}
      lastVerify={null}
      lastLookup={null}
      lastSort={null}
      sandboxPreview={null}
      onRefresh={noop}
      onAddSource={noop}
      onRemoveSource={noop}
      onSetFetchRoute={noop}
      onVerifyFile={noop}
      onLookupHash={noop}
      onAddMachine={noop}
      onSortTest={noop}
      onSaveRunnerConfig={noop}
      onPreviewSandbox={noop}
      t={t}
    />,
  )
}

describe('Models, Sorter & Runner UI & /node/v1/{models,sorter,runner}/* client', () => {
  beforeEach(() => {
    resetMockNodeState()
  })

  it('loads D135/D136 status, Tor-by-default policy, sources, machines, sorter, and runner probe', async () => {
    const [status, sources, policy, machinesRes, sorter, runnerProbe, runnerConfig] = await Promise.all([
      fetchModelsStatus(),
      fetchModelSources(),
      fetchModelsPolicy(),
      fetchMachines(),
      fetchSorterConfig(),
      fetchRunnerProbe(),
      fetchRunnerConfig(),
    ])
    expect(status.fetch_route).toBe('tor')
    expect(status.bundled_sources).toEqual([])
    expect(sources.user_sources.length).toBe(1)
    expect(policy.fetch_policy.Tor).toBe(true)
    expect(machinesRes.machines.length).toBe(1)
    expect(sorter.categories.Categories).toContain('coding')
    expect(runnerProbe.blocked).toBe(false)
    expect(runnerConfig.config.default_egress).toBe(false)

    const data: ModelsViewData = {
      status,
      sources,
      policy,
      machines: machinesRes.machines,
      sorter,
      runnerProbe,
      runnerConfig,
    }
    const sourcingHtml = renderTab('sourcing', data)
    expect(sourcingHtml).toContain('Model Library')
    expect(sourcingHtml).toContain('Tor')
    expect(sourcingHtml).toContain('D135/D136')
    expect(renderTab('machines', data)).toContain('Primary Workstation')
    expect(renderTab('sorter', data)).toContain('coding')
    expect(renderTab('runner', data)).toContain('/usr/bin/bwrap')

    const winData: ModelsViewData = {
      ...data,
      status: data.status ? { ...data.status, runner_blocked: true, runner_bwrap_path: '', runner_platform: 'windows' } : null,
      runnerProbe: {
        blocked: true,
        blockers: ['The tool sandbox relies on Linux isolation features that Windows does not provide, so sandboxed tool runs stay blocked on this computer.'],
        bwrap_path: '',
        platform: 'windows',
      },
    }
    const winHtml = renderTab('runner', winData)
    expect(winHtml).not.toContain('/var/lib/skein/workspace')
    expect(winHtml).not.toContain('aria-label="Workspace root"')
    expect(winHtml).not.toContain('placeholder="Workspace root"')
    expect(winHtml).not.toContain('Sandbox Command Preview')
    expect(renderTab('runner', data)).toContain('placeholder="Workspace root"')
    expect(renderTab('runner', { ...data, runnerProbe: { blocked: true, blockers: [], bwrap_path: '', platform: 'linux' } })).not.toContain('placeholder="Workspace root"')
    expect(renderTab('verify', winData)).not.toContain('/var/lib/skein/models/')
    expect(winHtml).toContain('Not available on Windows')
    expect(winHtml).toContain('Linux isolation features')
    expect(winHtml).not.toContain('No landlock')
    expect(winHtml).not.toContain('No bwrap')
  })

  it('enforces signed direct-fetch override and manages user sources, verification, machines, sorter, and runner', async () => {
    await expect(updateModelFetchPolicy({ route: 'direct', signed: false })).rejects.toThrow(/signed_direct_required/i)
    const direct = await updateModelFetchPolicy({ route: 'direct', signed: true })
    expect(direct.fetch_route).toBe('direct')

    await addModelSource({ id: 'src-2', name: 'Test Mirror', list_url: 'https://198.51.100.5/list.json', signed: true })
    const afterAdd = await fetchModelSources()
    expect(afterAdd.user_sources.some((s) => s.ID === 'src-2')).toBe(true)
    await removeModelSource({ id: 'src-2', signed: true })

    const sha = 'b'.repeat(64)
    const vOk = await verifyModelFile({ path: '/var/lib/skein/models/ok.gguf', expected_sha256: sha, licence: 'Apache-2.0' })
    expect(vOk.loadable).toBe(true)
    expect((await lookupVerifyRecord(sha)).recorded).toBe(true)

    const vPickle = await verifyModelFile({ path: '/var/lib/skein/models/bad.pkl', expected_sha256: 'c'.repeat(64) })
    expect(vPickle.loadable).toBe(false)
    expect(vPickle.result.Quarantine).toBe(true)

    const sorted = await sortJobCategories({ model_output: '["coding", "math"]' })
    expect(sorted.result.Categories).toContain('coding')
    expect(sorted.result.Source).toBe('model')

    await saveMachines([
      {
        v: 1,
        node: 'node-2',
        label: 'Secondary Box',
        gpu_class: 'single-12g',
        vram_bytes: 12 * 1024 * 1024 * 1024,
        ram_bytes: 16 * 1024 * 1024 * 1024,
        cpu_cores: 8,
        os_class: 'linux-amd64',
        runtime: 'llama.cpp',
        sig: '',
      },
    ])
    expect((await fetchMachines()).machines[0].node).toBe('node-2')

    const cfg = await updateRunnerConfig({ workspace_root: '/var/lib/skein/work2', allow_env: ['LANG'], default_egress: false, default_writable_root: false })
    expect(cfg.config.workspace_root).toBe('/var/lib/skein/work2')
    const preview = await previewRunnerSandbox({ argv: ['git', 'status'] })
    expect(preview.argv[0]).toBe('/usr/bin/bwrap')
  })
})
