import { describe, expect, it } from 'vitest'
import source from './ChatView.tsx?raw'

describe('Bot chat model status', () => {
  it('reads whether a model is loaded from the shared bot runtime, not the engines list', () => {
    expect(source).toContain('useBotRuntime(')
    expect(source).toContain('partnerRuntime.hasRunningModel')
    expect(source).not.toContain('/node/v1/models/engines')
  })
})
