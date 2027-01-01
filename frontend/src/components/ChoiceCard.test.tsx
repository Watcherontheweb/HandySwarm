import { describe, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import ChoiceCard from './ChoiceCard'
import AskUserCard from './AskUserCard'
import { ToolApprovalCardView, type ToolProposal } from './ToolApprovalCard'
import { SetupGuidedPreferences } from './SetupTwoPath'
import type { ToolCall } from '../lib/types'

vi.mock('../lib/i18n', async (orig) => ({ ...(await orig<typeof import('../lib/i18n')>()), useT: () => (s: string) => s }))

const t = (s: string) => s

const proposal = (): ToolProposal => ({
  proposal_id: 'p-1', agent: 'agent-1', tool: 'rm', argv: ['-rf', 'garden'], class: 'high',
  reasons: ['destructive'], diff: [], marks: [], options: ['once', 'time', 'always', 'modified', 'deny'],
} as ToolProposal)

const question = (over: Partial<ToolCall> = {}): ToolCall => ({
  id: 'q-1', name: 'ask_user', status: 'waiting', job_id: 'job-1',
  args: JSON.stringify({ question: 'Which color?', options: ['Red', 'Blue', 'Green'], allow_custom: true }),
  ...over,
})

describe('one shared choice card', () => {
  it('draws the choices it is given', () => {
    const html = renderToStaticMarkup(<ChoiceCard choices={[
      { id: 'a', label: 'Alpha', onPick: () => {} },
      { id: 'b', label: 'Beta', onPick: () => {} },
    ]} />)
    expect(html).toContain('data-choice-card')
    expect(html).toContain('Alpha')
    expect(html).toContain('Beta')
  })

  it('agent question uses the shared card and offers its options plus a typed answer', () => {
    const html = renderToStaticMarkup(<AskUserCard call={question()} jobId="job-1" canAnswer />)
    expect(html).toContain('data-choice-card')
    expect(html).toContain('data-choice-kind="ask"')
    expect(html).toContain('Which color?')
    expect(html).toContain('data-ask-option="0"')
    expect(html).toContain('data-ask-option="2"')
    expect(html).toContain('data-ask-custom')
    expect(html).toContain('Dismiss')
  })

  it('agent question hides the typed answer when it was not offered, and shows the outcome after answering', () => {
    const noCustom = renderToStaticMarkup(<AskUserCard call={question({ args: JSON.stringify({ question: 'Which color?', options: ['Red', 'Blue'] }) })} jobId="job-1" canAnswer />)
    expect(noCustom).not.toContain('data-ask-custom')
    const done = renderToStaticMarkup(<AskUserCard call={question({ status: 'finished', result: JSON.stringify({ answered: true, answer: 'Blue' }) })} jobId="job-1" canAnswer />)
    expect(done).toContain('data-ask-outcome')
    expect(done).toContain('Blue')
    expect(done).not.toContain('data-ask-option')
    const other = renderToStaticMarkup(<AskUserCard call={question()} jobId="job-1" canAnswer={false} />)
    expect(other).toContain('Waiting for the person who asked.')
    expect(other).toContain('disabled')
  })

  it('tool approval choices use the shared card and keep the approval hooks', () => {
    const html = renderToStaticMarkup(<ToolApprovalCardView proposal={proposal()} members={{ 'agent-1': { display_name: 'Butler' } }} state={{ status: 'ready' }} reveal={false} minutes={5} onReveal={() => {}} onMinutes={() => {}} onApprove={() => {}} onDeny={() => {}} t={t} />)
    expect(html).toContain('data-choice-card')
    expect(html).toContain('data-choice-kind="approval"')
    expect(html).toContain('data-tool-approve="once"')
    expect(html).toContain('data-tool-minutes')
    expect(html).toContain('data-tool-deny')
    expect(html).toContain('data-tool-passkey-step')
  })

  it('setup step questions use the shared card and keep the setup hooks', () => {
    const html = renderToStaticMarkup(<SetupGuidedPreferences
      data={{
        questions: [{ id: 'engine_comfort', prompt: 'How comfortable are you?', options: [
          { value: 'auto', label: 'Let it choose', description: 'Pick for me' },
          { value: 'pick', label: 'I will pick', description: 'Choose an engine' },
        ] }],
        engines: [{ id: 'e1', name: 'Engine One' }],
      } as never}
      answers={{ engine_comfort: 'pick' } as never}
      onChange={() => {}}
      onReview={() => {}}
      busy={false}
      t={t}
    />)
    expect(html).toContain('data-choice-card')
    expect(html).toContain('data-choice-kind="setup"')
    expect(html).toContain('data-setup-question="engine_comfort"')
    expect(html).toContain('data-setup-option="engine_comfort:pick"')
    expect(html).toContain('data-setup-engine-select')
  })
})
