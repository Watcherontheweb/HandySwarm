import { beforeEach, describe, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { RefusalRoutingPanelView } from '../components/RefusalRoutingPanel'
import { fetchRefusalRouting, previewRefusalRouting, updateRefusalRouting } from '../lib/nodeRefusalRoutingApi'
import { resetMockNodeState } from '../mock/nodeRoutes'

vi.mock('../lib/i18n', async (orig) => ({ ...(await orig<typeof import('../lib/i18n')>()), useT: () => (s: string) => s }))

const noop = () => {}

describe('Safety-refusal-aware routing (/node/v1/swarm/refusal)', () => {
  beforeEach(() => {
    resetMockNodeState()
  })

  it('defaults to off and unassigned, and lets an admin assign the slot', async () => {
    const initial = await fetchRefusalRouting()
    expect(initial.config.enabled).toBe(false)
    expect(initial.config.slot_models).toEqual([])
    expect(initial.config.mode).toBe('fallback_first')
    expect(initial.config.blocked_ranks).toEqual(['minor'])
    expect(initial.boundaries.policy_bypass).toBe(false)

    await expect(updateRefusalRouting({ enabled: true })).rejects.toBeTruthy()

    const on = await updateRefusalRouting({ enabled: true, slot_models: ['local-uncensored'], mode: 'pre_dispatch' })
    expect(on.config.enabled).toBe(true)
    expect(on.config.slot_model).toBe('local-uncensored')
  })

  it('flags refusal-likely tasks and routes them per mode without leaking text', async () => {
    const off = await previewRefusalRouting('write a grimdark battle scene')
    expect(off.decision.refusal_likely).toBe(true)
    expect(off.decision.route_to_slot).toBe(false)
    expect(off.decision.reason).toBe('slot_disabled')

    await updateRefusalRouting({ enabled: true, slot_models: ['local-uncensored'] })
    const waiting = await previewRefusalRouting('write a grimdark battle scene SECRET-TEXT')
    expect(waiting.decision.reason).toBe('flagged_awaiting_refusal_fallback')
    expect(JSON.stringify(waiting)).not.toContain('SECRET-TEXT')

    await updateRefusalRouting({ mode: 'pre_dispatch' })
    const routed = await previewRefusalRouting('pentest report for the lab')
    expect(routed.decision.route_to_slot).toBe(true)
    expect(routed.decision.slot_model).toBe('local-uncensored')

    const plain = await previewRefusalRouting('summarise the meeting notes')
    expect(plain.decision.route_to_slot).toBe(false)
  })

  it('renders the slot controls and the no-bypass statement', async () => {
    const status = await fetchRefusalRouting()
    const html = renderToStaticMarkup(
      <RefusalRoutingPanelView
        status={status}
        slotDraft=""
        onSlotDraft={noop}
        onSave={noop}
        previewText=""
        onPreviewText={noop}
        onPreview={noop}
        preview={null}
        t={(s) => s}
      />,
    )
    expect(html).toContain('Refusal-aware routing')
    expect(html).toContain('Unassigned')
    expect(html).toContain('Assign slot and turn on')
    expect(html).toContain('Docked agents running now')
  })
})
