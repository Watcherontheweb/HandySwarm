import { describe, expect, it } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { FrontmanPanelView, FrontmanRouteBadge } from './FrontmanPanel'
import type { FrontmanConfigResponse } from '../lib/nodeFrontmanApi'

const sampleCfg: FrontmanConfigResponse = {
  role: 'frontman',
  frontman: { engine_id: 'ollama', model: 'fast-4b', system_prompt: 'Be fast and helpful.' },
  specialists: [
    { id: 'research', label: 'Research Specialist', category: 'research', engine_id: 'ollama', model: 'research-32b', enabled: true },
    { id: 'coding', label: 'Coding Specialist', category: 'coding', engine_id: 'magnitude', model: 'coder-32b', enabled: true },
    { id: 'reasoning', label: 'Deep Reasoning Specialist', category: 'reasoning', engine_id: '', model: '', enabled: true },
  ],
  routing: {
    auto_delegate: true,
    min_heavy_chars: 220,
    allow_explicit_override: true,
    fallback_to_frontman: true,
    categories: ['research', 'coding', 'reasoning'],
  },
  selected_engine: 'ollama',
  engines: [
    { id: 'llama.cpp', name: 'llama.cpp' },
    { id: 'ollama', name: 'Ollama' },
    { id: 'magnitude', name: 'Magnitude' },
  ],
}

describe('FrontmanPanelView', () => {
  it('renders everyday controls up front and hides advanced routing rules by default', () => {
    const html = renderToStaticMarkup(
      <FrontmanPanelView
        config={sampleCfg}
        frontmanModel="fast-4b"
        frontmanEngine="ollama"
        systemPrompt="Be fast and helpful."
        specialists={sampleCfg.specialists}
        autoDelegate={true}
        minHeavyChars={220}
        allowOverride={true}
        fallbackToFrontman={true}
        categories={['research', 'coding', 'reasoning']}
        advancedOpen={false}
        testPrompt=""
        preview={null}
      />,
    )
    expect(html).toContain('Lead model (Default v1 Role)')
    expect(html).toContain('2 specialist(s) ready')
    expect(html).toContain('Save Lead Model Settings')
    expect(html).toContain('Advanced / Routing Rules')
    expect(html).not.toContain('data-frontman-advanced="true"')
    expect(html).not.toContain('data-frontman-engine-select')
  })

  it('reveals engine bindings and routing thresholds when Advanced is opened', () => {
    const html = renderToStaticMarkup(
      <FrontmanPanelView
        config={sampleCfg}
        frontmanModel="fast-4b"
        frontmanEngine="ollama"
        systemPrompt="Be fast and helpful."
        specialists={sampleCfg.specialists}
        autoDelegate={true}
        minHeavyChars={220}
        allowOverride={true}
        fallbackToFrontman={true}
        categories={['research', 'coding', 'reasoning']}
        advancedOpen={true}
        testPrompt="Refactor this function"
        preview={{
          handler: 'specialist',
          role_label: 'Coding Specialist',
          category: 'coding',
          delegated: true,
          engine_id: 'magnitude',
          model: 'coder-32b',
          reason: 'Delegated coding task to Coding Specialist',
        }}
      />,
    )
    expect(html).toContain('data-frontman-advanced')
    expect(html).toContain('Lead model engine binding')
    expect(html).toContain('Coding Specialist')
    expect(html).toContain('coder-32b')
    expect(html).toContain('data-frontman-decision="specialist"')
  })

  it('renders fallback and direct Frontman badges cleanly', () => {
    const direct = renderToStaticMarkup(
      <FrontmanRouteBadge decision={{ handler: 'frontman', role_label: 'Lead model', category: 'quick', delegated: false, model: 'fast-4b', reason: 'Quick' }} />,
    )
    expect(direct).toContain('data-frontman-decision="frontman"')
    expect(direct).toContain('fast-4b')

    const fb = renderToStaticMarkup(
      <FrontmanRouteBadge decision={{ handler: 'frontman', role_label: 'Lead model', category: 'coding', delegated: false, fallback: true, reason: 'Fallback' }} />,
    )
    expect(fb).toContain('data-frontman-decision="fallback"')
    expect(fb).toContain('Lead model (fallback)')
  })
})

import { parseTurnLine, turnReduce, initialTurn } from '../lib/turnApi'
import { TurnStreamView } from './TurnStream'

describe('Chat UI Frontman turn route badge', () => {
  it('parses optional route metadata on started events and renders delegation badge', () => {
    const ev = parseTurnLine(JSON.stringify({
      type: 'started',
      route: {
        handler: 'specialist',
        role_label: 'Coding Specialist',
        category: 'coding',
        delegated: true,
        engine_id: 'magnitude',
        model: 'coder-32b',
        reason: 'Delegated coding task to Coding Specialist',
      },
    }))
    expect(ev?.route?.delegated).toBe(true)
    const state = [ { type: 'requested' as const }, ev!, { type: 'chunk' as const, text: 'Here is your fix.' } ].reduce(turnReduce, initialTurn)
    const html = renderToStaticMarkup(<TurnStreamView state={state} onCancel={() => {}} t={(s) => s} />)
    expect(html).toContain('data-turn-route="specialist"')
    expect(html).toContain('data-turn-delegated="true"')
    expect(html).toContain('Lead model → Coding Specialist')
    expect(html).toContain('coder-32b')
  })
})
