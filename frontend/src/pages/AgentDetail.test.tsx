import { describe, expect, it } from 'vitest'
import { resolveAgentRuntimeState } from './AgentDetail'
import type { SwarmOverviewMachine } from '../lib/nodeSwarmOverviewApi'

function makeMachine(
  kind: SwarmOverviewMachine['model']['kind'],
  name = 'local',
  connection: SwarmOverviewMachine['connection'] = 'online',
): SwarmOverviewMachine {
  return {
    node_id: name,
    label: name,
    local: true,
    sources: ['local'],
    connection,
    workload: 'idle',
    last_seen_ms: Date.now(),
    model: { kind, name: kind === 'model' ? 'qwen-7b' : undefined, models: kind === 'model' ? ['qwen-7b'] : [], source: 'runtime' },
    activity: '',
    queue: { known: true, count: 0, items: [] },
    registered_peer: false,
  }
}

describe('resolveAgentRuntimeState', () => {
  it('reports no_model instead of online when no machine has a loaded model', () => {
    const state = resolveAgentRuntimeState('online', [makeMachine('none')], 'local')
    expect(state.hasRunningModel).toBe(false)
    expect(state.badgeKey).toBe('no_model')
  })

  it('reports no_model when swarm has zero machines', () => {
    const state = resolveAgentRuntimeState('online', [], 'auto')
    expect(state.hasRunningModel).toBe(false)
    expect(state.badgeKey).toBe('no_model')
  })

  it('reports online when an online machine has a loaded model', () => {
    const state = resolveAgentRuntimeState('online', [makeMachine('model')], 'local')
    expect(state.hasRunningModel).toBe(true)
    expect(state.badgeKey).toBe('online')
  })

  it('reports no_model when the only machine with a model is offline', () => {
    const state = resolveAgentRuntimeState('online', [makeMachine('model', 'local', 'offline')], 'local')
    expect(state.hasRunningModel).toBe(false)
    expect(state.badgeKey).toBe('no_model')
  })

  it('reports unknown before the model state has been read', () => {
    expect(resolveAgentRuntimeState('online', null, 'local').badgeKey).toBe('unknown')
  })
})

