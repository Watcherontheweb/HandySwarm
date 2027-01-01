import { describe, it, expect } from 'vitest'
import {
  evaluateMachineEligibility,
  isTerminalSwarmJob,
  parseVerifyCommand,
  SWARM_JOB_KINDS,
  supportedSwarmJobKinds,
} from '../lib/nodeSwarmJobsApi'
import type { SwarmOverviewMachine } from '../lib/nodeSwarmOverviewApi'

function mkMachine(overrides: Partial<SwarmOverviewMachine>): SwarmOverviewMachine {
  return {
    node_id: 'node-1',
    label: 'Workstation A',
    local: false,
    sources: ['peer'],
    connection: 'online',
    workload: 'idle',
    last_seen_ms: Date.now(),
    model: { kind: 'model', name: 'coder-model-a', models: ['coder-model-a'], source: 'peer' },
    activity: 'Idle',
    queue: { known: true, count: 0, items: [] },
    registered_peer: true,
    accepts_remote_jobs: true,
    ...overrides,
  }
}

describe('nodeSwarmJobsApi helpers', () => {
  it('includes only local and paired machines and explains why unavailable ones cannot take part', () => {
    const list = evaluateMachineEligibility([
      mkMachine({ node_id: 'local', label: 'This Computer', local: true, registered_peer: false }),
      mkMachine({ node_id: 'unpaired', label: 'LAN Stranger', local: false, registered_peer: false }),
      mkMachine({ node_id: 'offline', label: 'Offline Box', connection: 'offline' }),
      mkMachine({ node_id: 'noremo', label: 'Private Box', accepts_remote_jobs: false }),
      mkMachine({ node_id: 'bench', label: 'Bench Box', workload: 'benchmarking' }),
      mkMachine({ node_id: 'nomodel', label: 'Empty Box', model: { kind: 'none', models: [], source: 'peer' } }),
    ])
    expect(list.map((m) => m.node_id)).toEqual(['local', 'offline', 'noremo', 'bench', 'nomodel'])
    expect(list[0].eligible).toBe(true)
    expect(list[1]).toMatchObject({ eligible: false, reason: 'Offline or unreachable' })
    expect(list[2]).toMatchObject({ eligible: false, reason: 'Remote jobs are turned off on this machine' })
    expect(list[3]).toMatchObject({ eligible: false, reason: 'Busy running benchmarks' })
    expect(list[4]).toMatchObject({ eligible: false, reason: 'No model is ready on this machine' })
  })

  it('parses verify commands preserving quoted arguments', () => {
    expect(parseVerifyCommand('go test -run "Test Foo" ./pkg/...')).toEqual(['go', 'test', '-run', 'Test Foo', './pkg/...'])
    expect(parseVerifyCommand('   ')).toEqual([])
  })

  it('identifies terminal job statuses accurately', () => {
    expect(isTerminalSwarmJob('completed')).toBe(true)
    expect(isTerminalSwarmJob('failed')).toBe(true)
    expect(isTerminalSwarmJob('canceled')).toBe(true)
    expect(isTerminalSwarmJob('interrupted')).toBe(true)
    expect(isTerminalSwarmJob('running')).toBe(false)
    expect(isTerminalSwarmJob('checking')).toBe(false)
    expect(isTerminalSwarmJob('planning')).toBe(false)
  })

  it('reserves room for future job kinds while only exposing supported ones', () => {
    expect(SWARM_JOB_KINDS.map((k) => k.id)).toEqual(['code', 'research', 'writing', 'review', 'planning'])
    expect(supportedSwarmJobKinds().map((k) => k.id)).toEqual(['code'])
  })
})
