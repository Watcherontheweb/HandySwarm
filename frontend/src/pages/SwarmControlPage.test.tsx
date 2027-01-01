import { beforeEach, describe, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { SwarmControlPageBody, type SwarmControlTab, type SwarmControlViewData } from './SwarmControlPage'
import {
  checkGuardHalted,
  fetchProtocolPresets,
  fetchStandingGrants,
  fetchStoreList,
  fetchSwarmLifecycleStatus,
  fetchVoiceCatalog,
  fetchVoiceConfig,
  fetchWatchdogAlerts,
  prepareStoreEntry,
  releaseGuardHalt,
  swapSwarmModel,
  updateVoiceConfig,
} from '../lib/nodeControlApi'
import {
  approveCustomAgent,
  checkByoaAgentHealth,
  fetchByoaAgents,
  fetchDockCatalog,
  registerByoaAgent,
  removeByoaAgent,
  updateByoaAgent,
  fetchDockStatus,
  installReferenceAdapter,
  submitCustomAgent,
  pinDockInstanceModel,
  removeDockInstance,
  setDockMode,
  spawnDockInstance,
  startDockInstance,
  stopDockInstance,
} from '../lib/nodeDockApi'
import { resetMockNodeState } from '../mock/nodeRoutes'

vi.mock('../lib/i18n', async (orig) => ({ ...(await orig<typeof import('../lib/i18n')>()), useT: () => (s: string) => s }))

const t = (s: string) => s
const noop = () => {}

function renderTab(tab: SwarmControlTab, data: SwarmControlViewData) {
  return renderToStaticMarkup(
    <SwarmControlPageBody
      tab={tab}
      onTab={noop}
      data={data}
      loading={false}
      busy={false}
      error={null}
      notice={null}
      guardResult={null}
      onRefresh={noop}
      onSwapModel={noop}
      onUpdateVoice={noop}
      onCheckGuard={noop}
      onReleaseGuard={noop}
      t={t}
    />,
  )
}

describe('Swarm Controls UI & /node/v1/{swarm,voice,tool/standing,store,protocols,guard}/* client', () => {
  beforeEach(() => {
    resetMockNodeState()
  })

  it('fetches swarm lifecycle, watchdog alerts, voice catalog/config, standing grants, app store, and protocol presets', async () => {
    const [lifecycle, alertsRes, voiceCatalog, voiceConfig, grantsRes, store, presetsRes] = await Promise.all([
      fetchSwarmLifecycleStatus(),
      fetchWatchdogAlerts(),
      fetchVoiceCatalog(),
      fetchVoiceConfig(),
      fetchStandingGrants(),
      fetchStoreList().then(() => 'unexpected', (e: unknown) => e),
      fetchProtocolPresets(),
    ])
    expect(lifecycle.profiles.length).toBe(2)
    expect(lifecycle.running_models.length).toBe(1)
    expect(alertsRes.active_alerts).toEqual([])
    expect(voiceCatalog.bundled_count).toBe(0)
    expect(voiceConfig.listen_mode).toBe('push_to_talk')
    expect(grantsRes.grants.length).toBe(1)
    expect(store).toBeInstanceOf(Error)
    expect((store as { status?: number }).status).toBe(404)
    expect(presetsRes.presets).toContain('solo-review')

    const data: SwarmControlViewData = {
      lifecycle,
      alerts: alertsRes.active_alerts,
      voiceCatalog,
      voiceConfig,
      grants: grantsRes.grants,
      presets: presetsRes.presets,
    }
    expect(renderTab('swarm', data)).toContain('worker-coder-1')
    expect(renderTab('voice', data)).toContain('Kokoro')
    expect(renderTab('grants', data)).toContain('grant-git-status-1')
    // The App Store is unhooked until v2, including direct links to its old tab.
    const oldStore = renderTab('store' as unknown as SwarmControlTab, data)
    expect(oldStore).not.toContain('Local Notes Bridge')
    expect(oldStore).not.toContain('App Store')
    expect(renderTab('swarm', data)).not.toContain('App Store')
    expect(renderTab('guardrails', data)).toContain('Solo review')
  })

  it('handles lifecycle start/stop, voice updates, unsigned store entry prepare, and signed guard release', async () => {
    const started = await swapSwarmModel({ action: 'start', start_worker_id: 'worker-chat-2' })
    expect(started.status.running_models.some((m) => m.worker_id === 'worker-chat-2')).toBe(true)

    const stopped = await swapSwarmModel({ action: 'stop', stop_worker_ids: ['worker-chat-2'] })
    expect(stopped.status.running_models.some((m) => m.worker_id === 'worker-chat-2')).toBe(false)

    const updatedVoice = await updateVoiceConfig({ listen_mode: 'wake_word', muted: true })
    expect(updatedVoice.listen_mode).toBe('wake_word')
    expect(updatedVoice.muted).toBe(true)

    const prep = await prepareStoreEntry({ kind: 'app.install', body: { app_id: 'app-calendar-sync', version: '0.9.4' } }).then(() => null, (e: unknown) => e)
    expect(prep).toBeInstanceOf(Error)
    expect((prep as { status?: number }).status).toBe(404)

    const haltedBefore = await checkGuardHalted('run-demo-halt-1')
    expect(haltedBefore.halted).toBe(true)

    const rel = await releaseGuardHalt({
      incident_id: 'inc-demo-1',
      run_id: 'run-demo-halt-1',
      action: 1,
      signer: 'owner-1',
      sig: 'c2lnbmVkLWVkMjU1MTk=',
    })
    expect(rel.released).toBe(true)

    const haltedAfter = await checkGuardHalted('run-demo-halt-1')
    expect(haltedAfter.halted).toBe(false)
  })

  it('supports switching dock routing mode, spawning multiple instances of one adapter, pinning models, and rendering Agent Dock tab', async () => {
    const initial = await fetchDockStatus()
    expect(initial.mode).toBe('single_dynamic')
    expect(initial.policy_enforced).toBe(true)

    const multi = await setDockMode('multi_pinned')
    expect(multi.mode).toBe('multi_pinned')

    const inst1 = await spawnDockInstance({ adapter_type: 'hermes', display_name: 'Hermes Alpha', pinned_model: 'worker-coder-1' })
    expect(inst1.instance.instance_id).toBe('hermes-1')
    expect(inst1.instance.pinned_model).toBe('worker-coder-1')

    const inst2 = await spawnDockInstance({ adapter_type: 'hermes', display_name: 'Hermes Beta', pinned_model: 'worker-chat-2' })
    expect(inst2.instance.instance_id).toBe('hermes-2')
    expect(inst2.instance.pinned_model).toBe('worker-chat-2')

    const repinned = await pinDockInstanceModel('hermes-2', 'worker-coder-1')
    expect(repinned.instance.pinned_model).toBe('worker-coder-1')

    const stopped = await stopDockInstance('hermes-2')
    expect(stopped.instance.state).toBe('stopped')

    const started = await startDockInstance('hermes-2')
    expect(started.instance.state).toBe('running')

    const data: SwarmControlViewData = {
      lifecycle: null,
      dock: started.status,
      alerts: [],
      voiceCatalog: null,
      voiceConfig: null,
      grants: [],
      presets: [],
    }
    const html = renderTab('dock', data)
    expect(html).toContain('Agent Concurrency')
    expect(html).toContain('Hermes Alpha')
    expect(html).toContain('hermes-2')
    expect(html).toContain('Node Policy &amp; Approvals Apply')

    const afterRemove = await removeDockInstance('hermes-2')
    expect(afterRemove.instances.some((i) => i.instance_id === 'hermes-2')).toBe(false)
  })

  it('supports one-tap Hermes/OpenClaw install and default-deny custom agent signed approval', async () => {
    const cat = await fetchDockCatalog()
    expect(cat.adapters.map((a) => a.adapter_type)).toEqual(['hermes', 'openclaw', 'opencode'])

    const hInstalled = await installReferenceAdapter('hermes')
    expect(hInstalled.adapter.state).toBe('ready')
    expect(hInstalled.adapter.native_ui_enabled).toBe(false)

    const ocInstalled = await installReferenceAdapter('openclaw')
    expect(ocInstalled.adapter.state).toBe('ready')

    const submitted = await submitCustomAgent({
      adapter_type: 'custom-reviewer',
      label: 'Custom Reviewer',
      entrypoint: '/usr/local/bin/custom-reviewer',
      expected_sha256: 'a'.repeat(64),
      requested_capabilities: ['dock.adapter', 'tools.read_file'],
    })
    expect(submitted.adapter.state).toBe('pending_approval')
    expect(submitted.adapter.approved_capabilities).toEqual([])

    const approved = await approveCustomAgent('custom-reviewer', {
      signer: 'owner-1',
      signature: 'signed-ed25519-ok',
      granted_capabilities: ['dock.adapter', 'tools.read_file', 'tools.unrequested'],
    })
    expect(approved.adapter.state).toBe('ready')
    expect(approved.adapter.approved_capabilities).toEqual(['dock.adapter', 'tools.read_file'])

    const data: SwarmControlViewData = {
      lifecycle: null,
      dock: approved.status,
      alerts: [],
      voiceCatalog: null,
      voiceConfig: null,
      grants: [],
      presets: [],
    }
    const html = renderTab('dock', data)
    expect(html).toContain('Choose an Agent')
    expect(html).toContain('Bring Your Own Agent')
    expect(html).toContain('Add a Custom Agent')
    expect(html).toContain('Custom Reviewer')
  })

  it('supports Bring Your Own Agent registration, update, health check, removal, and prominent UI rendering', async () => {
    const created = await registerByoaAgent({
      name: 'My Python Helper',
      mode: 'http',
      endpoint: 'http://127.0.0.1:9100',
      health_path: '/health',
      notes: 'Local research loop',
      instructions: 'Stay concise.',
    })
    expect(created.agent?.id).toBe('my-python-helper')
    expect(created.agent?.policy_enforced).toBe(true)
    expect((created.agent?.enforced_hooks ?? []).length).toBeGreaterThan(0)

    const listed = await fetchByoaAgents()
    expect(listed.custom_agents.some((a) => a.id === 'my-python-helper')).toBe(true)

    const healthRes = await checkByoaAgentHealth('my-python-helper')
    expect(healthRes.health.healthy).toBe(true)
    expect(healthRes.health.status).toBe('ok')

    const updated = await updateByoaAgent('my-python-helper', {
      name: 'My Python Helper v2',
      mode: 'http',
      endpoint: 'http://127.0.0.1:9101',
      health_path: '/health',
    })
    expect(updated.agent?.name).toBe('My Python Helper v2')

    const data: SwarmControlViewData = {
      lifecycle: null,
      dock: updated.status,
      alerts: [],
      voiceCatalog: null,
      voiceConfig: null,
      grants: [],
      presets: [],
    }
    const html = renderTab('dock', data)
    expect(html).toContain('Bring Your Own Agent')
    expect(html).toContain('No Hermes or OpenClaw required')
    expect(html).toContain('My Python Helper v2')
    expect(html).toContain('Local Model API for Your Agent')
    expect(html).toContain('Immutable Safety Hooks Active')

    const afterRemove = await removeByoaAgent('my-python-helper')
    expect(afterRemove.custom_agents.some((a) => a.id === 'my-python-helper')).toBe(false)
  })
})
