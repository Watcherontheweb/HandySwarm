import { describe, expect, it } from 'vitest'
import { fetchProposalList, type ProposalsEnv } from './toolProposals'
import { waitingToolCallsKey } from '../components/ChatView'
import { onSigningHost } from '../components/ToolApprovalCard'

// A chat-tools proposal must reach the card with its plain-words fields, and its card must appear while the turn waits.

const chat = {
  proposal_id: 'job-1/abc', agent: '', tool: 'write_file', argv: ['chat', 'write_file'], class: 'medium', reasons: [], diff: [], marks: [],
  options: ['once'], chat: true, bot_id: 'a-1', requester_id: 'u-1', action_preview: 'Save todo.txt (10 bytes):\nbuy stamps', write_bytes: 10, for_minor: false,
}

function env(answer: unknown): ProposalsEnv {
  return { getNonce: async () => 'n', signPoP: async () => 's', post: async () => answer }
}

describe('chat tool proposals on the card', () => {
  it('keeps the plain-words fields the card shows', async () => {
    const got = await fetchProposalList(env({ proposals: [chat], signing_host: 'localhost' }))
    expect(got.proposals).toHaveLength(1)
    const p = got.proposals[0]
    expect(p.action_preview).toBe('Save todo.txt (10 bytes):\nbuy stamps')
    expect(p.bot_id).toBe('a-1')
    expect(p.requester_id).toBe('u-1')
    expect(p.write_bytes).toBe(10)
    expect(p.for_minor).toBe(false)
  })

  it('leaves out metadata of the wrong type instead of guessing', async () => {
    const got = await fetchProposalList(env({ proposals: [{ ...chat, action_preview: 7, write_bytes: '10', for_minor: 'yes' }], signing_host: 'localhost' }))
    const p = got.proposals[0]
    expect(p.action_preview).toBeUndefined()
    expect(p.write_bytes).toBeUndefined()
    expect(p.for_minor).toBeUndefined()
  })

  it('still drops a proposal without a class the card accepts', async () => {
    const got = await fetchProposalList(env({ proposals: [{ ...chat, class: '' }], signing_host: 'localhost' }))
    expect(got.proposals).toHaveLength(0)
  })

  it('changes the waiting key when a tool call starts or stops waiting', () => {
    expect(waitingToolCallsKey([])).toBe('')
    expect(waitingToolCallsKey([{ tool_calls: [{ id: 'c1', status: 'running' }] }])).toBe('')
    expect(waitingToolCallsKey([{ tool_calls: [{ id: 'c1', status: 'waiting' }] }, { tool_calls: [{ id: 'c2', status: 'waiting' }] }])).toBe('c1,c2')
  })

  it('treats a page with a port as on the signing host only when the names match', () => {
    expect(onSigningHost('localhost', 'localhost')).toBe(true)
    expect(onSigningHost('localhost:28761', 'localhost')).toBe(true)
    expect(onSigningHost('evil.example', 'localhost')).toBe(false)
  })
})

