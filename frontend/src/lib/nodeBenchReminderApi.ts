import { api } from './api'

/**
 * Unscheduled benchmark reminder popup client for /api/node/v1/bench/reminder.
 * Matches backend/cmd/skein-node/benchreminder.go.
 */

export type BenchReminderAction = 'snooze' | 'mute' | 'unmute' | 'start_now'

export interface BenchReminderStatus {
  due: boolean
  reason: string
  muted: boolean
  snoozed_until?: string
  next_due_at?: string
  recurring_schedule: boolean
  run_in_progress: boolean
  unbenchmarked_models: string[]
  wizard_status: string
  proposed_defaults: {
    first_reminder_days: number
    reremind_after_run_days: number
    snooze_options_days: number[]
    start_now_cooldown_hours: number
    label: string
  }
}

export function fetchBenchReminder(): Promise<BenchReminderStatus> {
  return api.get<BenchReminderStatus>('/node/v1/bench/reminder')
}

export function actBenchReminder(action: BenchReminderAction, snoozeDays?: 7 | 30): Promise<BenchReminderStatus> {
  return api.post<BenchReminderStatus>('/node/v1/bench/reminder', { action, ...(snoozeDays ? { snooze_days: snoozeDays } : {}) })
}
