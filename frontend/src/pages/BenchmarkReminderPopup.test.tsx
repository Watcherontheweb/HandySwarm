import { beforeEach, describe, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { BenchmarkReminderPopupView } from '../components/BenchmarkReminderPopup'
import { actBenchReminder, fetchBenchReminder, type BenchReminderStatus } from '../lib/nodeBenchReminderApi'
import { resetMockNodeState } from '../mock/nodeRoutes'

vi.mock('../lib/i18n', async (orig) => ({ ...(await orig<typeof import('../lib/i18n')>()), useT: () => (s: string) => s }))

const t = (s: string) => s
const noop = () => {}

function base(over: Partial<BenchReminderStatus>): BenchReminderStatus {
  return {
    due: false,
    reason: 'nothing_pending',
    muted: false,
    recurring_schedule: false,
    run_in_progress: false,
    unbenchmarked_models: [],
    wizard_status: 'not_started',
    proposed_defaults: {
      first_reminder_days: 7,
      reremind_after_run_days: 7,
      snooze_options_days: [7, 30],
      start_now_cooldown_hours: 24,
      label: 'proposed default',
    },
    ...over,
  }
}

function render(status: BenchReminderStatus | null) {
  return renderToStaticMarkup(
    <BenchmarkReminderPopupView status={status} onRunNow={noop} onSnooze={noop} onMute={noop} onClose={noop} t={t} />,
  )
}

describe('Unscheduled benchmark reminder popup (/node/v1/bench/reminder)', () => {
  beforeEach(() => {
    resetMockNodeState()
  })

  it('renders nothing when not due and shows actions when due', () => {
    expect(render(null)).toBe('')
    expect(render(base({ due: false }))).toBe('')
    const html = render(base({ due: true, reason: 'wizard_benchmark_skipped', unbenchmarked_models: ['new-model'] }))
    expect(html).toContain('Run Benchmark Now')
    expect(html).toContain('Remind Me in 7 Days')
    expect(html).toContain('Remind Me in 30 Days')
    expect(html).toContain("Don&#x27;t Ask Again")
    expect(html).toContain('new-model')
  })

  it('fetches reminder status and applies snooze, mute and start-now actions', async () => {
    const initial = await fetchBenchReminder()
    expect(initial.due).toBe(false)
    expect(initial.proposed_defaults.label).toBe('proposed default')

    const snoozed = await actBenchReminder('snooze', 30)
    expect(snoozed.snoozed_until).toBeTruthy()

    const muted = await actBenchReminder('mute')
    expect(muted.muted).toBe(true)
    expect(muted.due).toBe(false)

    const unmuted = await actBenchReminder('unmute')
    expect(unmuted.muted).toBe(false)

    const started = await actBenchReminder('start_now')
    expect(started.due).toBe(false)
  })
})
