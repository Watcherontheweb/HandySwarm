import { beforeEach, describe, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { SwarmOverviewBody, matchesFilter, type SwarmOverviewBodyProps } from './SwarmOverviewPage'
import { fetchSwarmOverview, swarmStatusLabel, type SwarmOverviewMachine, type SwarmOverviewResponse } from '../lib/nodeSwarmOverviewApi'
import { resetMockNodeState } from '../mock/nodeRoutes'
import railSource from '../components/Rail.tsx?raw'
import appSource from '../App.tsx?raw'

vi.mock('../lib/i18n', async (orig) => ({ ...(await orig<typeof import('../lib/i18n')>()), useT: () => (s: string) => s }))

const noop = () => {}
const NOW = 1_800_000_000_000

function machine(over: Partial<SwarmOverviewMachine>): SwarmOverviewMachine {
  return {
    node_id: 'node-x',
    label: 'This computer',
    local: true,
    sources: ['local'],
    connection: 'online',
    workload: 'idle',
    last_seen_ms: NOW,
    model: { kind: 'none', models: [], source: 'engine_probe' },
    activity: 'Idle',
    queue: { known: true, count: 0, items: [] },
    registered_peer: false,
    ...over,
  }
}

function overview(machines: SwarmOverviewMachine[]): SwarmOverviewResponse {
  return {
    generated_at_ms: NOW,
    summary: {
      machines: machines.length,
      online: machines.filter((m) => m.connection === 'online').length,
      unknown: machines.filter((m) => m.connection !== 'online').length,
      busy: machines.filter((m) => m.workload === 'busy').length,
      benchmarking: machines.filter((m) => m.workload === 'benchmarking').length,
      training: machines.filter((m) => m.workload === 'training').length,
      idle: machines.filter((m) => m.workload === 'idle').length,
      queued_items: machines.reduce((n, m) => n + (m.queue.known ? m.queue.count : 0), 0),
    },
    machines,
    notes: [],
  }
}

function render(data: SwarmOverviewResponse | null, over: Partial<SwarmOverviewBodyProps> = {}) {
  return renderToStaticMarkup(
    <SwarmOverviewBody
      data={data}
      loading={false}
      error={null}
      advancedOpen={false}
      filter="all"
      pollSec={0}
      mockMode={false}
      onRefresh={noop}
      onToggleAdvanced={noop}
      onFilter={noop}
      onPoll={noop}
      now={NOW}
      {...over}
    />,
  )
}

const peer = (over: Partial<SwarmOverviewMachine>) => machine({ local: false, label: 'model-host-2', sources: ['enrolled'], ...over })

describe('Overview page', () => {
  beforeEach(() => resetMockNodeState())

  it('is a top-level navigation item and route', async () => {
    expect(railSource).toContain('/swarm')
    expect(appSource).toContain('path="/swarm-overview"')
  })

  it('loads the mock overview with sample machines of varied states', async () => {
    const d = await fetchSwarmOverview()
    expect(d.machines.length).toBe(4)
    expect(d.machines[0].local).toBe(true)
    const loads = d.machines.map((m) => m.workload)
    expect(loads).toEqual(expect.arrayContaining(['benchmarking', 'training', 'busy']))
    expect(d.machines.some((m) => m.connection === 'offline')).toBe(true)
    const html = render(d, { mockMode: true })
    expect(html).toContain('data-swarm-overview-mock')
    expect(html).toContain('sample machines')
    expect(html).toContain('Training: sample-base-model')
    expect(html).toContain('Offline')
  })

  it('shows a single local node with refresh and no advanced details by default', () => {
    const html = render(overview([machine({ model: { kind: 'model', name: 'model-one', models: ['model-one'], source: 'engine_probe' } })]))
    expect(html).toContain('Overview')
    expect(html).toContain('data-swarm-overview-refresh')
    expect(html).toContain('Online · idle')
    expect(html).toContain('model-one')
    expect(html).toContain('Nothing queued')
    expect(html).not.toContain('data-swarm-overview-details')
    expect(html).not.toContain('data-swarm-overview-advanced=')
    expect(html).not.toContain('data-swarm-overview-mock')
  })

  it('lists every node as its own entry with status, models and a this-computer marker', () => {
    const html = render(
      overview([
        machine({ node_id: 'node-a', label: 'study-node-a', model: { kind: 'model', name: 'model-one', models: ['model-one'], source: 'engine_probe' } }),
        peer({ node_id: 'node-b', label: 'study-node-b', connection: 'online', workload: 'busy', model: { kind: 'model', name: 'model-two', models: ['model-two'], source: 'peer_report' } }),
        peer({ node_id: 'node-c', label: 'study-node-c', connection: 'offline', workload: 'unknown', model: { kind: 'unknown', models: [], source: 'not_reported' } }),
      ]),
    )
    expect(html).toContain('study-node-a')
    expect(html).toContain('study-node-b')
    expect(html).toContain('study-node-c')
    expect(html).toContain('data-swarm-overview-local-marker')
    expect(html).toContain('(this computer)')
    expect(html).toContain('model-one')
    expect(html).toContain('model-two')
    expect(html).toContain('data-connection="offline"')
    expect(html).toContain('data-swarm-overview-machine="peer"')
  })

  it('shows busy, benchmarking, training and queued work per machine', () => {
    const html = render(
      overview([
        machine({ workload: 'benchmarking', model: { kind: 'benchmark', models: [], source: 'benchmarker' }, activity: 'Running a benchmark', queue: { known: true, count: 2, items: [{ kind: 'turn', label: 'Chat turn waiting' }, { kind: 'benchmark', label: 'Benchmark model-two' }] } }),
        peer({ node_id: 'p2', workload: 'training', model: { kind: 'training', name: 'base-a', models: ['base-a'], source: 'training_suite' }, activity: 'Training base-a' }),
        peer({ node_id: 'p3', label: 'model-host-3', workload: 'busy', activity: 'Turn requests waiting in the queue' }),
      ]),
    )
    expect(html).toContain('Benchmarking')
    expect(html).toContain('Benchmark running')
    expect(html).toContain('Benchmark model-two')
    expect(html).toContain('Training: base-a')
    expect(html).toContain('>Busy<')
    expect(html).toContain('data-swarm-overview-card="queued"')
  })

  it('shows unknown remote status and unreported queues honestly', () => {
    const html = render(overview([machine({}), peer({ connection: 'unknown', workload: 'unknown', last_seen_ms: null, model: { kind: 'unknown', models: [], source: 'not_reported' }, activity: 'Unknown (peer has not reported)', queue: { known: false, count: 0, items: [], note: 'Peer nodes do not report their queues to this node yet.' } })]))
    expect(html).toContain('>Unknown<')
    expect(html).toContain('Never reported')
    expect(html).toContain('Not reported')
    expect(html).toContain('data-connection="unknown"')
  })

  it('reveals node IDs, engine diagnostics, filters and polling under Advanced / Details', () => {
    const data = overview([machine({ node_id: 'local-node-1', engines: [{ id: 'llama.cpp', name: 'llama.cpp', endpoint: 'http://127.0.0.1:8080', selected: true, reachable: true, models: ['m1'], latency_ms: 3 }] })])
    const closed = render(data)
    expect(closed).toContain('Advanced / Details')
    expect(closed).not.toContain('local-node-1')
    const open = render(data, { advancedOpen: true })
    expect(open).toContain('data-swarm-overview-details')
    expect(open).toContain('local-node-1')
    expect(open).toContain('data-swarm-overview-engines')
    expect(open).toContain('127.0.0.1:8080')
    expect(open).toContain('data-swarm-overview-filter')
    expect(open).toContain('data-swarm-overview-poll')
  })

  it('filters machines and handles empty states and errors', () => {
    const ms = [machine({}), peer({ connection: 'unknown', workload: 'unknown', queue: { known: false, count: 0, items: [] } })]
    expect(ms.filter((m) => matchesFilter(m, 'online')).length).toBe(1)
    expect(ms.filter((m) => matchesFilter(m, 'unknown')).length).toBe(1)
    const filtered = render(overview(ms), { filter: 'queued' })
    expect(filtered).toContain('No machines match this filter.')
    expect(render(overview([]))).toContain('No machines reported yet.')
    expect(render(null, { error: 'node unreachable' })).toContain('node unreachable')
  })

  it('labels statuses', () => {
    expect(swarmStatusLabel({ connection: 'online', workload: 'training' })).toBe('Training')
    expect(swarmStatusLabel({ connection: 'online', workload: 'idle' })).toBe('Online · idle')
    expect(swarmStatusLabel({ connection: 'unknown', workload: 'unknown' })).toBe('Unknown')
    expect(swarmStatusLabel({ connection: 'offline', workload: 'unknown' })).toBe('Offline')
  })
})
