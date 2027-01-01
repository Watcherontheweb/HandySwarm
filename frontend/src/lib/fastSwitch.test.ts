import { describe, expect, it } from 'vitest'
import { FAST_SWITCH_PATH, fastSwitchOfferText, modelsLine, shouldFetchFastSwitch, shouldShowFastSwitchOffer, techniqueLine } from './fastSwitch'

const sug = { machine_id: 'local', machine_name: 'This computer', models: ['coder', 'writer'], runtime: 'vllm', technique: 'vLLM memory-mapped model swapping', technique_description: 'x', supported: true }

describe('fast model switching offer', () => {
  it('uses the requested wording with the machine name', () => {
    expect(fastSwitchOfferText('Studio PC')).toBe("We've noticed that on Studio PC in your swarm you're switching between these models constantly for your current task. Would you like us to enable fast model switching so you can swap between them quicker?")
  })
  it('shows for an administrator when a suggestion is pending', () => {
    expect(shouldShowFastSwitchOffer(false, true, [sug], [])).toBe(true)
  })
  it('is hidden for chat-only Standard Users and Kids', () => {
    expect(shouldShowFastSwitchOffer(true, true, [sug], [])).toBe(false)
    expect(shouldFetchFastSwitch(true)).toBe(false)
    expect(shouldFetchFastSwitch(false)).toBe(true)
  })
  it('is hidden when the backend says the viewer is not an administrator', () => {
    expect(shouldShowFastSwitchOffer(false, false, [sug], [])).toBe(false)
  })
  it('is hidden with no suggestion or after it was handled', () => {
    expect(shouldShowFastSwitchOffer(false, true, [], [])).toBe(false)
    expect(shouldShowFastSwitchOffer(false, true, [sug], ['local'])).toBe(false)
  })
  it('names the models and the runtime technique', () => {
    expect(modelsLine(sug.models)).toBe('Models being swapped: coder, writer')
    expect(techniqueLine(sug)).toBe('This turns on vLLM memory-mapped model swapping.')
    expect(techniqueLine({ ...sug, supported: false, technique: 'No built-in fast model switching', technique_description: 'This model server does not offer a known fast model switching option.' })).toContain('does not offer')
  })
  it('talks to the node fast-switch endpoint', () => {
    expect(FAST_SWITCH_PATH).toBe('/node/v1/models/fast-switch')
  })
})
