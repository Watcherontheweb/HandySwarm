import { beforeEach, describe, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import {
  SetupAIInterview,
  SetupGuidedPreferences,
  SetupPathPicker,
  SetupReview,
  SetupSwitchBar,
} from '../components/SetupTwoPath'
import {
  applySetup,
  askSetupAssistant,
  chooseSetupPath,
  DEFAULT_SETUP_ANSWERS,
  fetchSetupWizard,
  previewSetup,
} from '../lib/nodeSetupWizardApi'
import { fetchEngines } from '../lib/nodeEnginesApi'
import { fetchFrontmanConfig } from '../lib/nodeFrontmanApi'
import { fetchMemoryConfig } from '../lib/nodeMemoryApi'
import { fetchWizardBenchStatus } from '../lib/nodeWizardBenchApi'
import { resetMockNodeState } from '../mock/nodeRoutes'

vi.mock('../lib/i18n', async (orig) => ({ ...(await orig<typeof import('../lib/i18n')>()), useT: () => (s: string) => s }))

const t = (s: string) => s
const noop = () => {}

describe('Two-path Setup Wizard (/node/v1/setup/wizard*)', () => {
  beforeEach(() => {
    resetMockNodeState()
  })

  it('offers AI-Assisted and Guided Step-by-Step path cards up front', async () => {
    const s = await fetchSetupWizard()
    expect(s.paths.map((p) => p.id)).toEqual(['ai', 'guided'])
    expect(s.questions.length).toBe(6)
    expect(s.assistant.mode).toBe('builtin')
    const html = renderToStaticMarkup(<SetupPathPicker data={s} onPick={noop} t={t} />)
    expect(html).toContain('data-setup-path-card="ai"')
    expect(html).toContain('data-setup-path-card="guided"')
    expect(html).toContain('AI-Assisted Setup')
    expect(html).toContain('Guided Step-by-Step Setup')
  })

  it('lets the user switch paths before finishing and carries answers over', async () => {
    await chooseSetupPath('ai', { ...DEFAULT_SETUP_ANSWERS, use_cases: ['coding'] })
    const switched = await chooseSetupPath('guided')
    expect(switched.path).toBe('guided')
    expect(switched.answers.use_cases).toEqual(['coding'])
    const bar = renderToStaticMarkup(<SetupSwitchBar path="guided" onSwitch={noop} onRestart={noop} t={t} />)
    expect(bar).toContain('Switch to AI-Assisted')
  })

  it('AI interview uses the built-in assistant when no model is loaded, with Advanced tucked away', async () => {
    const s = await fetchSetupWizard()
    const reply = await askSetupAssistant('start')
    expect(reply.mode).toBe('builtin')
    expect(reply.message).toContain('few short questions')
    const html = renderToStaticMarkup(
      <SetupAIInterview data={s} answers={DEFAULT_SETUP_ANSWERS} onChange={noop} stepIndex={0} onStepIndex={noop} message={reply.message} assistantMode={reply.mode} busy={false} onReview={noop} t={t} />,
    )
    expect(html).toContain('What would you like help with most?')
    expect(html).toContain('built-in guide')
    expect(html).toContain('data-setup-advanced-toggle')
    expect(html).not.toContain('data-setup-advanced-panel')
    const guided = renderToStaticMarkup(<SetupGuidedPreferences data={s} answers={DEFAULT_SETUP_ANSWERS} onChange={noop} onReview={noop} busy={false} t={t} />)
    expect(guided).toContain('Where should your assistant keep its memory?')
    expect(guided).toContain('Review &amp; Confirm')
  })

  it('previews without writing, requires confirm, then applies all settings to the real stores', async () => {
    const answers = {
      ...DEFAULT_SETUP_ANSWERS,
      use_cases: ['coding'],
      engine_comfort: 'pick',
      engine_id: 'ollama',
      frontman_style: 'frontman_only',
      memory_backend: 'honcho_external',
      honcho_endpoint: 'http://127.0.0.1:8000',
      privacy: 'community_share',
      benchmarking: 'later',
    }
    const p = await previewSetup(answers)
    expect(p.review.map((r) => r.id)).toEqual(['use_cases', 'engine', 'frontman', 'memory', 'privacy', 'benchmarking', 'training'])
    expect((await fetchEngines()).selected).not.toBe('ollama')
    const html = renderToStaticMarkup(<SetupReview review={p.review} path="ai" busy={false} onAdjust={noop} onConfirm={noop} onBack={noop} t={t} />)
    expect(html).toContain('Confirm &amp; Apply Settings')
    expect(html).toContain('data-setup-adjust="memory"')

    await expect(applySetup('robot' as never, answers)).rejects.toBeTruthy()

    const res = await applySetup('ai', answers)
    expect(res.saved).toBe(true)
    expect(res.completed).toBe(true)
    expect(res.completed_path).toBe('ai')
    expect(res.next).toBe('home')
    expect((await fetchEngines()).selected).toBe('ollama')
    const fm = await fetchFrontmanConfig()
    expect(fm.routing.auto_delegate).toBe(false)
    expect(fm.specialists.every((s) => !s.enabled)).toBe(true)
    expect((await fetchMemoryConfig()).backend).toBe('honcho_external')
    const wiz = await fetchWizardBenchStatus()
    expect(wiz.community_share_opt_in).toBe(true)
    expect(wiz.wizard.status).toBe('skipped')
  })
})
