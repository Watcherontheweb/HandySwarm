import { useCallback, useEffect, useMemo, useState } from 'react'
import { Clock, Plus } from '../lib/icons'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import type { BotSchedule, User } from '../lib/types'

const COMMON_TIMEZONES = [
  'America/Denver',
  'America/New_York',
  'America/Chicago',
  'America/Los_Angeles',
  'UTC',
  'Europe/London',
  'Europe/Berlin',
  'Asia/Tokyo',
  'Asia/Shanghai',
  'Asia/Seoul',
]

function detectTimezone(userPrefTz?: string): string {
  const pref = (userPrefTz ?? '').trim()
  if (pref) {
    try {
      new Intl.DateTimeFormat(undefined, { timeZone: pref })
      return pref
    } catch { /* fall through */ }
  }
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'
  } catch {
    return 'UTC'
  }
}

function pad2(n: number): string {
  return String(n).padStart(2, '0')
}

function defaultOnceValue(): string {
  const d = new Date(Date.now() + 5 * 60_000)
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}T${pad2(d.getHours())}:${pad2(d.getMinutes())}`
}

const WEEKDAY_LABELS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday']

export function describeSchedule(s: BotSchedule, t: ReturnType<typeof useT>): string {
  if (s.kind === 'once') return t('One time ({tz})', { tz: s.timezone || 'UTC' })
  if (s.kind === 'daily') return t('Every day at {time} ({tz})', { time: s.time_of_day || '09:00', tz: s.timezone || 'UTC' })
  if (s.kind === 'weekly') {
    const day = t(WEEKDAY_LABELS[s.weekday] ?? 'Monday')
    return t('Every {day} at {time} ({tz})', { day, time: s.time_of_day || '09:00', tz: s.timezone || 'UTC' })
  }
  const mins = s.interval_minutes || 60
  return mins === 1
    ? t('Every minute ({tz})', { tz: s.timezone || 'UTC' })
    : t('Every {n} minutes ({tz})', { n: mins, tz: s.timezone || 'UTC' })
}

export function formatRunTimestamp(iso: string | undefined, tz: string | undefined): string {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  try {
    return new Intl.DateTimeFormat(undefined, {
      dateStyle: 'medium',
      timeStyle: 'short',
      timeZone: tz || undefined,
    }).format(d)
  } catch {
    return d.toLocaleString()
  }
}

export function previewNextRun(
  kind: BotSchedule['kind'],
  runAt: string,
  timeOfDay: string,
  weekday: number,
  intervalMinutes: number,
  timezone: string,
  t: ReturnType<typeof useT>,
): { nextIso: string | null; error: string | null } {
  const now = new Date()
  if (kind === 'once') {
    if (!runAt.trim()) return { nextIso: null, error: t('Pick a date and time for a one-time task.') }
    const d = new Date(runAt)
    if (Number.isNaN(d.getTime())) return { nextIso: null, error: t('Enter a valid date and time.') }
    if (d.getTime() <= now.getTime()) return { nextIso: null, error: t('Scheduled time must be in the future.') }
    return { nextIso: d.toISOString(), error: null }
  }
  if (kind === 'daily' || kind === 'weekly') {
    const m = /^(\d{1,2}):(\d{2})$/.exec(timeOfDay.trim())
    if (!m) return { nextIso: null, error: t('Enter a valid time in HH:MM format.') }
    const hh = Number(m[1])
    const mm = Number(m[2])
    if (hh < 0 || hh > 23 || mm < 0 || mm > 59) return { nextIso: null, error: t('Enter a valid time in HH:MM format.') }
    const cand = new Date(now.getTime())
    cand.setSeconds(0, 0)
    cand.setHours(hh, mm, 0, 0)
    if (kind === 'daily') {
      if (cand.getTime() <= now.getTime()) cand.setDate(cand.getDate() + 1)
    } else {
      const ahead = (weekday - cand.getDay() + 7) % 7
      cand.setDate(cand.getDate() + ahead)
      if (cand.getTime() <= now.getTime()) cand.setDate(cand.getDate() + 7)
    }
    try {
      new Intl.DateTimeFormat(undefined, { timeZone: timezone }).format(cand)
    } catch {
      return { nextIso: null, error: t('Choose a valid time zone.') }
    }
    return { nextIso: cand.toISOString(), error: null }
  }
  if (kind === 'interval') {
    if (!Number.isFinite(intervalMinutes) || intervalMinutes < 1 || intervalMinutes > 43200) {
      return { nextIso: null, error: t('Interval must be between 1 and 43200 minutes.') }
    }
    return { nextIso: new Date(now.getTime() + intervalMinutes * 60_000).toISOString(), error: null }
  }
  return { nextIso: null, error: t('Choose a schedule type.') }
}

function statusBadgeLabel(status: string | undefined, t: ReturnType<typeof useT>): string {
  switch (status) {
    case 'finished': return t('Finished')
    case 'ok': return t('Finished')
    case 'awaiting_approval': return t('Waiting for approval')
    case 'blocked': return t('Blocked')
    case 'paused': return t('Held while paused')
    case 'missed': return t('Missed while app was off')
    case 'running': return t('Running')
    case 'failed': return t('Failed')
    case 'error': return t('Failed')
    default: return ''
  }
}

export default function BotScheduledTasksSection({
  bot,
  canEdit,
}: {
  bot: User
  canEdit: boolean
}) {
  const t = useT()
  const [schedules, setSchedules] = useState<BotSchedule[]>([])
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState('')
  const [showForm, setShowForm] = useState(false)
  const [editingId, setEditingId] = useState<string | null>(null)

  const [prefTz, setPrefTz] = useState<string | undefined>(undefined)
  useEffect(() => {
    let alive = true
    void api.get<{ timezone?: string }>('/users/@me/prefs').then((p) => {
      if (alive && p && typeof p.timezone === 'string' && p.timezone.trim()) setPrefTz(p.timezone.trim())
    }).catch(() => { /* optional pref */ })
    return () => { alive = false }
  }, [])
  const localTz = useMemo(() => detectTimezone(prefTz), [prefTz])
  const timezoneOptions = useMemo(() => {
    const s = new Set<string>([localTz, ...COMMON_TIMEZONES])
    return Array.from(s)
  }, [localTz])

  const [title, setTitle] = useState('')
  const [kind, setKind] = useState<BotSchedule['kind']>('once')
  const [runAt, setRunAt] = useState(() => defaultOnceValue())
  const [timeOfDay, setTimeOfDay] = useState('09:00')
  const [weekday, setWeekday] = useState(1)
  const [intervalMinutes, setIntervalMinutes] = useState(60)
  const [timezone, setTimezone] = useState(localTz)
  useEffect(() => { if (prefTz && !showForm) setTimezone(detectTimezone(prefTz)) }, [prefTz, showForm])
  const [saving, setSaving] = useState(false)
  const [formError, setFormError] = useState('')
  const [confirmCancelId, setConfirmCancelId] = useState<string | null>(null)
  const [cancellingId, setCancellingId] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      const res = await api.get<{ schedules: BotSchedule[] }>('/agents/' + bot.id + '/schedules')
      setSchedules(Array.isArray(res?.schedules) ? res.schedules : [])
      setLoadError('')
    } catch (e) {
      setLoadError(e instanceof Error ? e.message : t('Could not load scheduled tasks.'))
    } finally {
      setLoading(false)
    }
  }, [bot.id, t])

  useEffect(() => {
    setLoading(true)
    void load()
    const id = window.setInterval(() => { void load() }, 10_000)
    return () => window.clearInterval(id)
  }, [load])

  const preview = useMemo(
    () => previewNextRun(kind, runAt, timeOfDay, weekday, intervalMinutes, timezone, t),
    [kind, runAt, timeOfDay, weekday, intervalMinutes, timezone, t],
  )

  function openNewForm() {
    setEditingId(null)
    setTitle('')
    setKind('once')
    setRunAt(defaultOnceValue())
    setTimeOfDay('09:00')
    setWeekday(1)
    setIntervalMinutes(60)
    setTimezone(localTz)
    setFormError('')
    setShowForm(true)
  }

  function openEditForm(s: BotSchedule) {
    setEditingId(s.id)
    setTitle(s.title)
    setKind(s.kind)
    setRunAt(s.run_at ? s.run_at.slice(0, 16) : defaultOnceValue())
    setTimeOfDay(s.time_of_day || '09:00')
    setWeekday(typeof s.weekday === 'number' ? s.weekday : 1)
    setIntervalMinutes(s.interval_minutes || 60)
    setTimezone(s.timezone || localTz)
    setFormError('')
    setShowForm(true)
  }

  async function submitForm(e: React.FormEvent) {
    e.preventDefault()
    if (!title.trim()) {
      setFormError(t('Describe what the bot should do.'))
      return
    }
    if (preview.error) {
      setFormError(preview.error)
      return
    }
    setSaving(true)
    setFormError('')
    try {
      const payload = {
        title: title.trim(),
        kind,
        run_at: kind === 'once' ? new Date(runAt).toISOString() : '',
        time_of_day: kind === 'daily' || kind === 'weekly' ? timeOfDay : '',
        weekday: kind === 'weekly' ? weekday : 0,
        interval_minutes: kind === 'interval' ? intervalMinutes : 0,
        timezone,
      }
      if (editingId) {
        await api.patch<BotSchedule>('/agents/' + bot.id + '/schedules/' + editingId, payload)
      } else {
        await api.post<BotSchedule>('/agents/' + bot.id + '/schedules', payload)
      }
      setShowForm(false)
      setEditingId(null)
      await load()
    } catch (err) {
      setFormError(err instanceof Error ? err.message : t('Could not save scheduled task.'))
    } finally {
      setSaving(false)
    }
  }

  async function confirmCancel(sid: string) {
    setCancellingId(sid)
    try {
      await api.post<BotSchedule>('/agents/' + bot.id + '/schedules/' + sid + '/cancel')
      setConfirmCancelId(null)
      await load()
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : t('Could not cancel scheduled task.'))
    } finally {
      setCancellingId(null)
    }
  }

  return (
    <section
      id="bot-panel-schedules"
      role="tabpanel"
      aria-labelledby="bot-tab-schedules"
      className="rounded-xl border border-line bg-bg-1 p-4 sm:p-6 space-y-4"
      data-bot-panel="schedules"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <h2 className="text-sm font-semibold text-text-0">{t('Scheduled Tasks')}</h2>
          <p className="text-xs text-text-2">
            {t('Scheduled runs use this bot’s current permissions at run time and still wait for approval when required. Tasks missed while the app was off are skipped.')}
          </p>
        </div>
        {canEdit && !showForm && (
          <button
            type="button"
            onClick={openNewForm}
            data-bc-new-schedule
            className="inline-flex items-center gap-1.5 rounded-lg bg-accent px-3 py-2 text-xs font-semibold text-white hover:opacity-90 focus:outline-none focus:ring-2 focus:ring-accent/60"
          >
            <Plus size={14} aria-hidden="true" />
            <span>{t('New scheduled task')}</span>
          </button>
        )}
      </div>

      {bot.agent?.paused && (
        <div className="rounded-lg border border-warn/40 bg-warn/10 px-3 py-2 text-xs text-warn" data-bc-sched-paused-note>
          {t('This bot is paused. Due scheduled tasks will be held until you resume it.')}
        </div>
      )}

      {showForm && canEdit && (
        <form
          onSubmit={(e) => void submitForm(e)}
          className="rounded-lg border border-line bg-bg-0 p-4 space-y-3"
          data-bc-sched-form
        >
          <div className="text-xs font-semibold text-text-0">
            {editingId ? t('Edit scheduled task') : t('Create scheduled task')}
          </div>

          <div>
            <label htmlFor="bc-sched-title" className="block text-xs font-medium text-text-1 mb-1">
              {t('What should this bot do?')}
            </label>
            <textarea
              id="bc-sched-title"
              rows={2}
              value={title}
              disabled={saving}
              onChange={(e) => { setTitle(e.target.value); setFormError('') }}
              placeholder={t('e.g. Check today’s notes and post a short summary')}
              data-bc-sched-title
              className="w-full rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-text-2"
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="bc-sched-kind" className="block text-xs font-medium text-text-1 mb-1">
                {t('When')}
              </label>
              <select
                id="bc-sched-kind"
                value={kind}
                disabled={saving}
                onChange={(e) => { setKind(e.target.value as BotSchedule['kind']); setFormError('') }}
                data-bc-sched-kind
                className="w-full rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-text-2"
              >
                <option value="once">{t('One time')}</option>
                <option value="daily">{t('Daily')}</option>
                <option value="weekly">{t('Weekly')}</option>
                <option value="interval">{t('Simple interval')}</option>
              </select>
            </div>

            <div>
              <label htmlFor="bc-sched-tz" className="block text-xs font-medium text-text-1 mb-1">
                {t('Time zone')}
              </label>
              <select
                id="bc-sched-tz"
                value={timezone}
                disabled={saving}
                onChange={(e) => { setTimezone(e.target.value); setFormError('') }}
                data-bc-sched-tz
                className="w-full rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-text-2"
              >
                {timezoneOptions.map((tz) => (
                  <option key={tz} value={tz}>{tz}</option>
                ))}
              </select>
            </div>
          </div>

          {kind === 'once' && (
            <div>
              <label htmlFor="bc-sched-run-at" className="block text-xs font-medium text-text-1 mb-1">
                {t('Date & time')}
              </label>
              <input
                id="bc-sched-run-at"
                type="datetime-local"
                value={runAt}
                disabled={saving}
                onChange={(e) => { setRunAt(e.target.value); setFormError('') }}
                data-bc-sched-run-at
                className="w-full rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-text-2"
              />
              {intervalMinutes >= 1 && intervalMinutes < 5 && (
                <p className="mt-1.5 text-xs text-warn" data-bc-sched-fast-warn>
                  {t('Running more often than every 5 minutes can keep a local model busy. A new run will never start while the previous one is still going.')}
                </p>
              )}
            </div>
          )}

          {kind === 'daily' && (
            <div>
              <label htmlFor="bc-sched-time" className="block text-xs font-medium text-text-1 mb-1">
                {t('Time of day')}
              </label>
              <input
                id="bc-sched-time"
                type="time"
                value={timeOfDay}
                disabled={saving}
                onChange={(e) => { setTimeOfDay(e.target.value); setFormError('') }}
                data-bc-sched-time
                className="w-full rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-text-2"
              />
            </div>
          )}

          {kind === 'weekly' && (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="bc-sched-weekday" className="block text-xs font-medium text-text-1 mb-1">
                  {t('Day of week')}
                </label>
                <select
                  id="bc-sched-weekday"
                  value={weekday}
                  disabled={saving}
                  onChange={(e) => setWeekday(Number(e.target.value))}
                  data-bc-sched-weekday
                  className="w-full rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-text-2"
                >
                  {WEEKDAY_LABELS.map((label, idx) => (
                    <option key={label} value={idx}>{t(label)}</option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor="bc-sched-time" className="block text-xs font-medium text-text-1 mb-1">
                  {t('Time of day')}
                </label>
                <input
                  id="bc-sched-time"
                  type="time"
                  value={timeOfDay}
                  disabled={saving}
                  onChange={(e) => { setTimeOfDay(e.target.value); setFormError('') }}
                  data-bc-sched-time
                  className="w-full rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-text-2"
                />
              </div>
            </div>
          )}

          {kind === 'interval' && (
            <div>
              <label htmlFor="bc-sched-interval" className="block text-xs font-medium text-text-1 mb-1">
                {t('Run every (minutes)')}
              </label>
              <input
                id="bc-sched-interval"
                type="number"
                min={1}
                max={43200}
                value={intervalMinutes}
                disabled={saving}
                onChange={(e) => { setIntervalMinutes(Number(e.target.value)); setFormError('') }}
                data-bc-sched-interval
                className="w-full rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-text-2"
              />
            </div>
          )}

          <div
            className={
              'rounded-lg border px-3 py-2 text-xs ' +
              (preview.error
                ? 'border-danger/40 bg-danger/10 text-danger'
                : 'border-line bg-bg-1 text-text-1')
            }
            data-bc-sched-preview
          >
            {preview.error ? (
              <span>{preview.error}</span>
            ) : (
              <span>
                <strong className="text-text-0">{t('Next run:')}</strong>{' '}
                {formatRunTimestamp(preview.nextIso ?? undefined, timezone)} ({timezone})
              </span>
            )}
          </div>

          {formError && (
            <p className="text-xs text-danger" role="alert" data-bc-sched-error>
              {formError}
            </p>
          )}

          <div className="flex flex-wrap justify-end gap-2 pt-1">
            <button
              type="button"
              disabled={saving}
              onClick={() => { setShowForm(false); setEditingId(null); setFormError('') }}
              data-bc-sched-form-cancel
              className="rounded-lg border border-line bg-bg-1 px-3 py-1.5 text-xs font-medium text-text-1 hover:text-text-0"
            >
              {t('Close')}
            </button>
            <button
              type="submit"
              disabled={saving || Boolean(preview.error)}
              data-bc-sched-save
              className="rounded-lg bg-accent px-4 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50"
            >
              {saving ? t('Saving…') : editingId ? t('Save changes') : t('Save task')}
            </button>
          </div>
        </form>
      )}

      {loadError && (
        <p className="text-xs text-danger" role="alert">{loadError}</p>
      )}

      {loading ? (
        <p className="text-xs text-text-2">{t('Loading scheduled tasks…')}</p>
      ) : schedules.length === 0 ? (
        <div className="rounded-lg border border-line bg-bg-0 p-4 text-center space-y-1" data-bc-sched-empty>
          <Clock size={18} className="mx-auto text-text-2" aria-hidden="true" />
          <p className="text-xs font-medium text-text-1">{t('No scheduled tasks yet')}</p>
          <p className="text-xs text-text-2">
            {t('Create a task to have this bot check in or run a prompt on a schedule.')}
          </p>
        </div>
      ) : (
        <ul className="space-y-2.5" data-bc-sched-list>
          {schedules.map((s) => {
            const isCancelled = Boolean(s.cancelled_at)
            const isHeldByPause = Boolean(bot.agent?.paused) && s.enabled && !isCancelled
            const stateLabel = isCancelled ? t('Cancelled') : isHeldByPause ? t('Held while paused') : s.enabled ? t('On') : t('Off')
            const stateClass = isCancelled
              ? 'border-line bg-bg-2 text-text-2'
              : isHeldByPause
                ? 'border-warn/50 bg-warn/15 text-warn font-semibold'
                : s.enabled
                  ? 'border-line bg-bg-3 text-text-0 font-semibold'
                  : 'border-line bg-bg-2 text-text-2'
            return (
              <li
                key={s.id}
                data-bc-sched-item={s.id}
                className="rounded-lg border border-line bg-bg-0 p-3.5 space-y-2"
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-text-0 break-words">{s.title}</span>
                      <span className={'inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium ' + stateClass}>
                        {stateLabel}
                      </span>
                    </div>
                    <div className="text-xs text-text-2 flex flex-wrap items-center gap-x-3 gap-y-1">
                      <span className="inline-flex items-center gap-1">
                        <Clock size={12} aria-hidden="true" />
                        <span>{describeSchedule(s, t)}</span>
                      </span>
                    </div>
                  </div>

                  {canEdit && !isCancelled && (
                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        onClick={() => openEditForm(s)}
                        data-bc-sched-edit={s.id}
                        className="rounded-md border border-line bg-bg-1 px-2.5 py-1 text-xs font-medium text-text-1 hover:text-text-0"
                      >
                        {t('Edit')}
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirmCancelId(s.id)}
                        data-bc-sched-cancel={s.id}
                        className="rounded-md border border-danger/40 bg-danger/10 px-2.5 py-1 text-xs font-medium text-danger hover:opacity-90"
                      >
                        {t('Cancel task')}
                      </button>
                    </div>
                  )}
                </div>

                <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2 text-xs text-text-1 border-t border-line pt-2">
                  <div>
                    <span className="text-text-2">{t('Next run:')} </span>
                    <span>
                      {isHeldByPause
                        ? t('Held while paused')
                        : s.enabled && !isCancelled && s.next_run_at
                          ? formatRunTimestamp(s.next_run_at, s.timezone)
                          : t('None')}
                    </span>
                  </div>
                  <div>
                    <span className="text-text-2">{t('Last run:')} </span>
                    {s.last_run_at ? (
                      <span>
                        {formatRunTimestamp(s.last_run_at, s.timezone)}
                        {s.last_run_status ? ` · ${statusBadgeLabel(s.last_run_status, t)}` : ''}
                        {s.last_run_summary ? ` — ${s.last_run_summary}` : ''}
                      </span>
                    ) : (
                      <span>{t('Not run yet')}</span>
                    )}
                  </div>
                </div>

                {confirmCancelId === s.id && (
                  <div
                    className="rounded-lg border border-warn/40 bg-warn/10 p-3 text-xs space-y-2"
                    role="alert"
                    data-bc-sched-cancel-confirm={s.id}
                  >
                    <p className="text-text-0 font-medium">
                      {t('Cancel future runs of this task?')}
                    </p>
                    <p className="text-text-1">
                      {t('Future runs will stop. Any run already in progress finishes its current step (or can be stopped in chat), and past results stay visible.')}
                    </p>
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        disabled={cancellingId === s.id}
                        onClick={() => void confirmCancel(s.id)}
                        data-bc-sched-cancel-yes={s.id}
                        className="rounded-md bg-danger px-3 py-1 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50"
                      >
                        {cancellingId === s.id ? t('Cancelling…') : t('Confirm cancel')}
                      </button>
                      <button
                        type="button"
                        disabled={cancellingId === s.id}
                        onClick={() => setConfirmCancelId(null)}
                        data-bc-sched-cancel-no={s.id}
                        className="rounded-md border border-line bg-bg-1 px-3 py-1 text-xs font-medium text-text-1 hover:text-text-0"
                      >
                        {t('Keep task')}
                      </button>
                    </div>
                  </div>
                )}
              </li>
            )
          })}
        </ul>
      )}
    </section>
  )
}
