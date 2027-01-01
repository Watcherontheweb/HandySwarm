import { beforeEach, describe, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { SetupWizardPageBody, type SetupWizardStep } from './SetupWizardPage'
import {
  completeWizardBenchmark,
  fetchWizardBenchStatus,
  runWizardBenchmark,
  skipWizardBenchmark,
  type WizardBenchStatusResponse,
} from '../lib/nodeWizardBenchApi'
import { resetMockNodeState } from '../mock/nodeRoutes'

vi.mock('../lib/i18n', async (orig) => ({ ...(await orig<typeof import('../lib/i18n')>()), useT: () => (s: string) => s }))

const t = (s: string) => s
const noop = () => {}

function renderStep(step: SetupWizardStep, data: WizardBenchStatusResponse) {
  return renderToStaticMarkup(
    <SetupWizardPageBody
      step={step}
      onStep={noop}
      data={data}
      loading={false}
      busy={false}
      error={null}
      notice={null}
      communityOptIn={data.community_share_opt_in}
      onCommunityOptIn={noop}
      onRefresh={noop}
      onRunBenchmark={noop}
      onSkip={noop}
      onComplete={noop}
      t={t}
    />,
  )
}

describe('Setup Wizard Final Benchmarking Step (/node/v1/bench/wizard/*)', () => {
  beforeEach(() => {
    resetMockNodeState()
  })

  it('fetches hardware inspection, discovered models, recommendations, and renders final step framing', async () => {
    const status = await fetchWizardBenchStatus()
    expect(status.framing).toContain('which models to use on your computers')
    expect(status.hardware.hardware_tier).toBeTruthy()
    expect(status.community_share_opt_in).toBe(false)
    expect(status.recommendations.length).toBeGreaterThan(0)

    const html = renderStep(3, status)
    expect(html).toContain('which models to use on your computers')
    expect(html).toContain('Run Model Benchmark')
    expect(html).toContain('Do this later')
    expect(html).toContain('Unproven until local scout verifies')
  })

  it('runs a wizard benchmark pass, ranks models, supports skip ("Do this later"), and completes cleanly', async () => {
    const ran = await runWizardBenchmark({ max_prompts: 2, community_share_opt_in: true })
    expect(ran.wizard.status).toBe('completed')
    expect(ran.wizard.models_tested.length).toBeGreaterThan(0)
    expect(ran.community_share_opt_in).toBe(true)

    const html = renderStep(3, ran)
    expect(html).toContain('Head-to-Head Benchmark Results')
    expect(html).toContain(ran.wizard.models_tested[0].model_id)

    const skipped = await skipWizardBenchmark()
    expect(skipped.wizard.status).toBe('skipped')

    const completed = await completeWizardBenchmark()
    expect(completed.wizard.status).toBe('completed')
  })

  it('shows Unknown instead of 0 GB when system RAM is unavailable', async () => {
    const status = await fetchWizardBenchStatus()
    const unknownRam = {
      ...status,
      hardware: { ...status.hardware, cpu_cores: 32, ram_gb: 0, vram_gb: 8, gpu_count: 1, hardware_tier: 'entry_8gb' },
    }
    const html2 = renderStep(2, unknownRam)
    expect(html2).toContain('Unknown')
    expect(html2).not.toContain('0 GB')
    const html3 = renderStep(3, unknownRam)
    expect(html3).toContain('32 cores / Unknown')
    expect(html3).not.toContain('0 GB')
  })
})
