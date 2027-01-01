import { useEffect, useState } from 'react'
import { api } from '../lib/api'

interface Sched {
  state: string
  reason?: string
  when?: string
  enabled?: boolean
  machine_idle?: boolean
  idle_after_min?: number
  last_result?: string
  next_window_start_ms?: number
  activity_known?: boolean
  gpu_load_known?: boolean
  gpu_percent?: number
  in_window_now?: boolean
}

/** Shows what the automatic training scheduler is doing and when it will train next. */
export default function TrainingScheduleStatus({ t }: { t: (s: string) => string }) {
  const [s, setS] = useState<Sched | null>(null)
  useEffect(() => {
    let alive = true
    const load = () => api.get<Sched>('/node/v1/training/scheduler').then((v) => { if (alive) setS(v) }, () => {})
    void load()
    const id = window.setInterval(() => { void load() }, 15000)
    return () => { alive = false; window.clearInterval(id) }
  }, [])
  if (!s || s.state === 'unavailable') return null
  const label = s.state === 'training' ? t('Training now') : s.state === 'ready' ? t('Ready to train') : t('Waiting')
  return (
    <div className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-xs text-text-1 space-y-0.5" data-training-scheduler data-training-scheduler-state={s.state}>
      <div><span className="font-semibold text-text-0">{t('Automatic training')}:</span> {label}</div>
      {s.reason && <div>{s.reason}</div>}
      <div>
        {t('Computer idle')}: {s.machine_idle ? t('yes') : t('no')}
        {s.activity_known === false ? ' (' + t('keyboard and mouse activity could not be read') + ')' : ''}
        {typeof s.gpu_percent === 'number' ? ' · ' + t('Graphics load') + ': ' + Math.round(s.gpu_percent) + '%' : ''}
      </div>
      {s.next_window_start_ms ? <div data-training-next-window>{t('Next scheduled time')}: {new Date(s.next_window_start_ms).toLocaleString()}</div> : null}
      {s.when !== 'idle' && !s.next_window_start_ms && <div>{t('No upcoming scheduled time was found. Check the scheduled times and days.')}</div>}
      {s.last_result && <div data-training-last-result>{t('Last automatic attempt')}: {s.last_result}</div>}
      <div className="text-text-2">{t('Idle means no keyboard or mouse use for')} {s.idle_after_min ?? 5} {t('minutes and low graphics load. Training that started automatically stops when you come back or the scheduled time ends.')}</div>
    </div>
  )
}
