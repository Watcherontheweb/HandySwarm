import { BellRing, Play, X } from '../lib/icons'
import { useCallback, useEffect, useState } from 'react'
import { useNavigate } from '../lib/router'
import { useT } from '../lib/i18n'
import { useStore } from '../store'
import { actBenchReminder, fetchBenchReminder, type BenchReminderAction, type BenchReminderStatus } from '../lib/nodeBenchReminderApi'

export interface BenchmarkReminderPopupProps {
  status: BenchReminderStatus | null
  busy?: boolean
  onRunNow: () => void
  onSnooze: (days: 7 | 30) => void
  onMute: () => void
  onClose: () => void
  t: (s: string) => string
}

function reasonText(reason: string, t: (s: string) => string): string {
  switch (reason) {
    case 'wizard_benchmark_skipped':
      return t('You chose "Do this later" for benchmarking during setup.')
    case 'unbenchmarked_model_added':
      return t('A local model has not been benchmarked yet.')
    case 'no_recurring_schedule':
      return t('Benchmarks are not running on a recurring schedule.')
    default:
      return t('A quick benchmark helps pick the best models for your computers.')
  }
}

export function BenchmarkReminderPopupView({ status, busy, onRunNow, onSnooze, onMute, onClose, t }: BenchmarkReminderPopupProps) {
  if (!status || !status.due) return null
  return (
    <div
      role="dialog"
      aria-modal="false"
      aria-label={t('Benchmark reminder')}
      data-bench-reminder-popup
      className="fixed bottom-4 right-4 z-40 w-[360px] max-w-[calc(100vw-2rem)] rounded-xl border border-line bg-bg-1 p-4 shadow-xl"
    >
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-center gap-2 text-sm font-semibold text-text-0">
          <BellRing size={16} className="text-accent" />
          {t("Let's figure out which models run best on your computers")}
        </div>
        <button type="button" onClick={onClose} aria-label={t('Close reminder')} data-bench-reminder-close className="text-text-2 hover:text-text-0">
          <X size={16} />
        </button>
      </div>
      <p className="mt-2 text-xs text-text-2">{reasonText(status.reason, t)}</p>
      {status.unbenchmarked_models.length > 0 && (
        <p className="mt-1 text-xs text-text-1" data-bench-reminder-unbenchmarked>
          {t('Not benchmarked yet')}: {status.unbenchmarked_models.join(', ')}
        </p>
      )}
      <p className="mt-1 text-xs text-text-2">
        {t('You can also turn on scheduled idle benchmark runs from the Benchmark Lab page.')}
      </p>
      <div className="mt-3 flex flex-wrap gap-2">
        <button
          type="button"
          disabled={busy}
          onClick={onRunNow}
          data-bench-reminder-run
          className="inline-flex items-center gap-1.5 rounded-lg bg-accent px-3 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50"
        >
          <Play size={13} />
          {t('Run Benchmark Now')}
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={() => onSnooze(7)}
          data-bench-reminder-snooze-7
          className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50"
        >
          {t('Remind Me in 7 Days')}
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={() => onSnooze(30)}
          data-bench-reminder-snooze-30
          className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50"
        >
          {t('Remind Me in 30 Days')}
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={onMute}
          data-bench-reminder-mute
          className="rounded-lg px-3 py-1.5 text-xs font-medium text-text-2 hover:text-text-0 disabled:opacity-50"
        >
          {t("Don't Ask Again")}
        </button>
      </div>
    </div>
  )
}

export default function BenchmarkReminderPopup() {
  const t = useT()
  const navigate = useNavigate()
  const [status, setStatus] = useState<BenchReminderStatus | null>(null)
  const [busy, setBusy] = useState(false)
  const [closed, setClosed] = useState(false)

  const chatOnly = useStore((st) => st.chatAccess.chatOnly)

  const refresh = useCallback(async () => {
    if (chatOnly) {
      setStatus(null)
      return
    }
    try {
      setStatus(await fetchBenchReminder())
    } catch {
      setStatus(null) // signed out or unavailable: stay quiet
    }
  }, [chatOnly])

  // Check on mount and whenever the window regains focus (no polling timer).
  useEffect(() => {
    void refresh()
    const onFocus = () => void refresh()
    window.addEventListener('focus', onFocus)
    return () => window.removeEventListener('focus', onFocus)
  }, [refresh])

  const act = async (action: BenchReminderAction, days?: 7 | 30) => {
    setBusy(true)
    try {
      setStatus(await actBenchReminder(action, days))
    } catch {
      setStatus(null)
    } finally {
      setBusy(false)
    }
  }

  if (closed) return null
  return (
    <BenchmarkReminderPopupView
      status={status}
      busy={busy}
      onRunNow={() => {
        void act('start_now').then(() => navigate('/setup'))
      }}
      onSnooze={(days) => void act('snooze', days)}
      onMute={() => void act('mute')}
      onClose={() => setClosed(true)}
      t={t}
    />
  )
}
