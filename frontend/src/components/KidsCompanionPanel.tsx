import { readableMessage, readableValue } from '../lib/displayLabels'
import { useCallback, useEffect, useState } from 'react'
import { useNavigate } from '../lib/router'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'

type Tier = 'strict_elementary' | 'guided_middle' | 'balanced_teen' | 'custom'

interface Device {
  id: string
  os: string
  hostname: string
  paired_at: string
  last_seen?: string
  child_mode?: string
  swarm?: string
  heartbeat_at?: string
  game_running?: boolean
  revoked?: boolean
  offline_code?: { set: boolean; version?: number; updated_at?: string }
}

interface KidView {
  kid_id: string
  display_name?: string
  devices: Device[]
  tier?: string
  policy_version: number
  plan?: Record<string, unknown>
  time_requests?: Array<{ request_id: string; minutes: number; status: string; reason: string }>
  ledger_entries?: number
  balance?: { known: boolean; balance_min?: number; daily_left_min?: number; bank_min?: number }
  bonus_grants?: Array<{ grant_id: string; minutes: number; reason: string; applied: boolean }>
  chore_confirmations?: ChoreInfo
  digest_delivery?: DigestDelivery
}

interface WeeklyDigestDelivery {
  scheduled_time?: string
  last_delivered_at?: string
  last_trigger?: string
  last_week_end?: string
  channel_id?: string
}

interface DigestDelivery {
  weekly?: WeeklyDigestDelivery
  scheduled_time?: string
  last_delivered_at?: string
  last_trigger?: string
  last_date?: string
  channel_id?: string
}

interface ChoreInfo {
  chores: Array<{ id: string; label: string; reward_min: number }>
  cutoff?: string
  factor?: number
  confirmations: Array<{ decision_id: string; chore_id: string; label: string; reward_min: number; confirmed_at: string; before_cutoff: boolean; applied: boolean; applied_min?: number }>
}

interface ChoreLine { id: string; label: string; minutes: string }

interface Digest {
  date: string
  records: number
  apps: Array<{ name: string; minutes: number }>
  games: Array<{ name: string; minutes: number }>
  sites: Array<{ name: string; minutes: number }>
  play_used_min: number
  earned_min: number
  requests: Array<{ request_id: string; minutes: number; reason: string; status: string }>
  bonuses: Array<{ grant_id: string; minutes: number; reason: string }>
  chores?: Array<{ decision_id: string; label: string; minutes: number }>
  chore_min?: number
  overrides?: Array<{ seq: number; start_utc: string; mode: string; minutes: number; status: string; outcome: string }>
}

export interface WeeklyDigest {
  start_date: string
  end_date: string
  records: number
  days: Array<{ date: string; play_used_min: number; earned_min: number }>
  apps: Array<{ name: string; minutes: number }>
  games: Array<{ name: string; minutes: number }>
  sites: Array<{ name: string; minutes: number }>
  mode_minutes?: Record<string, number>
  play_used_min: number
  earned_min: number
  requests: Array<{ request_id: string; minutes: number; reason: string; status: string; date?: string }>
  bonuses: Array<{ grant_id: string; minutes: number; reason: string; date?: string }>
  chores?: Array<{ decision_id: string; label: string; minutes: number; date?: string }>
  chore_min?: number
  overrides: Array<{ seq: number; start_utc: string; mode: string; minutes: number; status: string; outcome: string; date?: string }>
  balance?: { known: boolean; balance_min?: number }
}

interface ActivitySummary {
  apps: Array<{ name: string; minutes: number }>
  sites: Array<{ name: string; minutes: number }>
  blocked: Array<{ name: string; attempts: number }>
  mode_minutes: Record<string, number>
  records: unknown[]
}

const TIERS: Array<{ id: Tier; label: string }> = [
  { id: 'strict_elementary', label: 'Strict / Elementary' },
  { id: 'guided_middle', label: 'Guided / Middle' },
  { id: 'balanced_teen', label: 'Balanced / Teen' },
  { id: 'custom', label: 'Custom' },
]


/** Plain-English custom plan fields a parent edits (mapped onto the signed governess-plan-v1 document). */
interface PlanForm {
  weekday: string
  weekend: string
  playStart: string
  playEnd: string
  bedStart: string
  bedEnd: string
  fallback: 'school' | 'locked'
  earnPerHour: string
  multiplier: string
  sites: string
  games: string
}

/** Extra plan settings shown inside the collapsible "More plan options" section. */
interface MoreForm {
  bankCap: string
  schoolCap: string
  holiday: string
  holidayDates: string
  cutoff: string
  chores: ChoreLine[]
  warnings: string
  grace: string
  schoolApps: string
  playBlocked: string
  canRequest: boolean
  maxRequest: string
  maxPerDay: string
  expiry: string
  digestTime: string
  keepAwake: boolean
  swarmPriority: string
}

function moreFromPlan(plan: PlanObj | undefined): MoreForm {
  const p = obj(plan)
  const tm = obj(p.time)
  const ea = obj(p.earning)
  const tr = obj(ea.school_trickle)
  const mult = obj(ea.chore_before_play_multiplier)
  const rq = obj(p.requests)
  const rep = obj(p.reporting)
  const sw = obj(p.swarm)
  const chores = Array.isArray(ea.chores) ? (ea.chores as unknown[]).map(obj) : []
  const warns = Array.isArray(tm.warnings_min) ? (tm.warnings_min as unknown[]).map((x) => String(x)) : ['10', '5', '1']
  return {
    bankCap: numStr(tm.bank_cap_min, 240),
    schoolCap: numStr(tr.daily_cap_min, 30),
    holiday: numStr(obj(tm.daily_allowance_min).holiday, 90),
    holidayDates: list(tm.holiday_dates).join('\\n'),
    cutoff: str(mult.before_local_time, '17:00'),
    chores: chores.map((c) => ({ id: str(c.id, ''), label: str(c.label, ''), minutes: numStr(c.reward_min, 0) })),
    warnings: warns.join(', '),
    grace: numStr(tm.save_grace_min, 2),
    schoolApps: list(obj(p.school_mode).apps_allow).join('\\n'),
    playBlocked: list(obj(p.play_mode).apps_block).join('\\n'),
    canRequest: rq.child_can_request_more_time !== false,
    maxRequest: numStr(rq.max_request_min, 60),
    maxPerDay: numStr(rq.max_requests_per_day, 3),
    expiry: numStr(rq.request_expiry_min, 120),
    digestTime: str(rep.daily_digest_time, '20:00'),
    keepAwake: sw.keep_awake_for_swarm !== false,
    swarmPriority: typeof sw.school_mode_swarm_work === 'string' && sw.school_mode_swarm_work ? sw.school_mode_swarm_work : 'low_priority',
  }
}

const whole = (s: string): number | null => {
  if (!/^-?\d+$/.test(s.trim())) return null
  return Number(s.trim())
}
const DATE = /^\d{4}-\d{2}-\d{2}$/

function choreId(label: string, taken: Set<string>): string {
  const base = 'chore_' + (label.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '') || 'item')
  let id = base
  let n = 2
  while (taken.has(id)) id = base + '_' + n++
  taken.add(id)
  return id
}

/** Applies the "More plan options" values onto a plan. Returns a plain-English error key on bad input. */
function applyMore(plan: PlanObj, m: MoreForm): string | null {
  const bank = whole(m.bankCap)
  if (bank === null || bank < 0 || bank > 10080) return 'Bank cap must be a whole number of minutes from 0 to 10080.'
  const scap = whole(m.schoolCap)
  if (scap === null || scap < 0 || scap > 1440) return 'Daily School Mode earning cap must be a whole number of minutes from 0 to 1440.'
  const hol = whole(m.holiday)
  if (hol === null || hol < 0 || hol > 1440) return 'Holiday play allowance must be between 0 and 1440 minutes.'
  const dates = lines(m.holidayDates)
  if (!dates.every((d) => DATE.test(d) && !Number.isNaN(new Date(d + 'T00:00:00Z').getTime()))) return 'Holiday dates must look like 2026-12-25, one per line.'
  if (m.cutoff && !HHMM.test(m.cutoff)) return 'Chore bonus cutoff time must look like 17:00.'
  const warns = m.warnings.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean)
  const warnNums = warns.map((w) => whole(w))
  if (warnNums.length > 10 || warnNums.some((w) => w === null || w < 1 || w > 240)) return 'Countdown warnings must be whole minutes from 1 to 240, for example 10, 5, 1.'
  const grace = whole(m.grace)
  if (grace === null || grace < 0 || grace > 30) return 'Save grace period must be a whole number of minutes from 0 to 30.'
  const maxReq = whole(m.maxRequest)
  if (maxReq === null || maxReq < 1 || maxReq > 240) return 'Max minutes per request must be a whole number from 1 to 240.'
  const perDay = whole(m.maxPerDay)
  if (perDay === null || perDay < 0 || perDay > 50) return 'Max requests per day must be a whole number from 0 to 50.'
  const expiry = whole(m.expiry)
  if (expiry === null || expiry < 1 || expiry > 1440) return 'Request expiry must be a whole number of minutes from 1 to 1440.'
  if (m.digestTime && !HHMM.test(m.digestTime)) return 'Daily digest time must look like 20:00.'
  const taken = new Set<string>()
  const chores: PlanObj[] = []
  for (const c of m.chores) {
    const label = c.label.trim()
    if (!label && !c.minutes.trim()) continue
    const mins = whole(c.minutes)
    if (!label || label.length > 80) return 'Each chore needs a name of 1 to 80 characters.'
    if (mins === null || mins < 0 || mins > 600) return 'Chore reward minutes must be a whole number from 0 to 600.'
    const id = c.id && !taken.has(c.id) ? c.id : choreId(label, new Set())
    if (c.id) taken.add(c.id)
    else taken.add(id)
    chores.push({ id: c.id || id, label, reward_min: mins, confirm: 'parent' })
  }
  if (chores.length > 50) return 'The chore list can have at most 50 chores.'
  const tm = { ...obj(plan.time) }
  tm.bank_cap_min = bank
  tm.holiday_dates = dates
  tm.daily_allowance_min = { ...obj(tm.daily_allowance_min), holiday: hol }
  tm.warnings_min = warnNums as number[]
  tm.save_grace_min = grace
  plan.time = tm
  const ea = { ...obj(plan.earning) }
  ea.school_trickle = { ...obj(ea.school_trickle), daily_cap_min: scap }
  ea.chore_before_play_multiplier = { ...obj(ea.chore_before_play_multiplier), before_local_time: m.cutoff }
  ea.chores = chores
  plan.earning = ea
  plan.school_mode = { ...obj(plan.school_mode), apps_allow: lines(m.schoolApps) }
  plan.play_mode = { ...obj(plan.play_mode), apps_block: lines(m.playBlocked) }
  plan.requests = { ...obj(plan.requests), child_can_request_more_time: m.canRequest, max_request_min: maxReq, max_requests_per_day: perDay, request_expiry_min: expiry }
  plan.reporting = { ...obj(plan.reporting), daily_digest_time: m.digestTime }
  plan.swarm = { ...obj(plan.swarm), keep_awake_for_swarm: m.keepAwake, school_mode_swarm_work: m.swarmPriority }
  return null
}

type PlanObj = Record<string, unknown>
const obj = (v: unknown): PlanObj => (v && typeof v === 'object' && !Array.isArray(v) ? (v as PlanObj) : {})
const list = (v: unknown): string[] => (Array.isArray(v) ? v.map((x) => String(x)) : [])
const numStr = (v: unknown, d: number): string => (typeof v === 'number' && Number.isFinite(v) ? String(v) : String(d))
const str = (v: unknown, d: string): string => (typeof v === 'string' && v ? v : d)

function formFromPlan(plan: PlanObj | undefined): PlanForm {
  const p = obj(plan)
  const tm = obj(p.time)
  const allow = obj(tm.daily_allowance_min)
  const wins = Array.isArray(tm.play_windows) ? (tm.play_windows as unknown[]).map(obj) : []
  const wk = wins.find((w) => list(w.days).includes('mon')) ?? wins[0] ?? {}
  const bed = obj(tm.bedtime_lock)
  const ea = obj(p.earning)
  const tr = obj(ea.school_trickle)
  const mult = obj(ea.chore_before_play_multiplier)
  const per = typeof tr.per_school_min === 'number' && tr.per_school_min > 0 ? tr.per_school_min : 60
  const earn = typeof tr.earn_min === 'number' ? tr.earn_min : 6
  return {
    weekday: numStr(allow.school_day, 60),
    weekend: numStr(allow.weekend, 90),
    playStart: str(wk.start, '15:30'),
    playEnd: str(wk.end, '20:30'),
    bedStart: str(bed.start, '21:00'),
    bedEnd: str(bed.end, '07:00'),
    fallback: tm.time_up_fallback === 'locked' ? 'locked' : 'school',
    earnPerHour: String(Math.round((earn * 60 * 100) / per) / 100),
    multiplier: numStr(mult.factor, 1.5),
    sites: list(obj(p.school_mode).sites_allow).join('\n'),
    games: list(obj(p.school_mode).game_signatures).join('\n'),
  }
}

const lines = (s: string): string[] => s.split(/[\n,]/).map((x) => x.trim()).filter(Boolean)
const HHMM = /^([01]\d|2[0-3]):[0-5]\d$/

/** Builds the custom plan from the form, keeping every other setting from the base plan. Returns an error key on bad input. */
function planFromForm(base: PlanObj, f: PlanForm): { plan?: PlanObj; error?: string } {
  const weekday = Number(f.weekday)
  const weekend = Number(f.weekend)
  const earn = Number(f.earnPerHour)
  const mult = Number(f.multiplier)
  if (![weekday, weekend].every((n) => Number.isFinite(n) && n >= 0 && n <= 1440)) return { error: 'Play allowances must be between 0 and 1440 minutes.' }
  if (![f.playStart, f.playEnd, f.bedStart, f.bedEnd].every((x) => HHMM.test(x))) return { error: 'Times must look like 15:30.' }
  if (!Number.isFinite(earn) || earn < 0 || earn > 60) return { error: 'School Mode earn rate must be between 0 and 60 minutes per hour.' }
  if (!Number.isFinite(mult) || mult < 1 || mult > 3) return { error: 'The chore bonus must be between 1 and 3.' }
  const plan: PlanObj = JSON.parse(JSON.stringify(base)) as PlanObj
  plan.tier = 'custom'
  const tm = { ...obj(plan.time) }
  const allow = { ...obj(tm.daily_allowance_min) }
  allow.school_day = Math.round(weekday)
  allow.weekend = Math.round(weekend)
  if (typeof allow.holiday !== 'number') allow.holiday = Math.round(weekend)
  tm.daily_allowance_min = allow
  const wins = Array.isArray(tm.play_windows) ? (tm.play_windows as unknown[]).map(obj) : []
  tm.play_windows = wins.length > 0
    ? wins.map((w) => ({ ...w, start: f.playStart, end: f.playEnd }))
    : [
        { days: ['mon', 'tue', 'wed', 'thu', 'fri'], start: f.playStart, end: f.playEnd },
        { days: ['sat', 'sun'], start: f.playStart, end: f.playEnd },
      ]
  tm.bedtime_lock = { start: f.bedStart, end: f.bedEnd }
  tm.time_up_fallback = f.fallback
  plan.time = tm
  const ea = { ...obj(plan.earning) }
  ea.school_trickle = { ...obj(ea.school_trickle), earn_min: Math.round(earn * 100) / 100, per_school_min: 60 }
  ea.chore_before_play_multiplier = { applies_to: 'school_trickle_and_chore_rewards', before_local_time: '17:00', ...obj(ea.chore_before_play_multiplier), factor: mult }
  plan.earning = ea
  plan.school_mode = { ...obj(plan.school_mode), sites_allow: lines(f.sites), game_signatures: lines(f.games) }
  return { plan }
}

/** Accepts an agent-drafted plan: raw JSON, JSON inside a ``` code block, or a plan wrapped as {plan: {...}}. */
function deepMerge(base: PlanObj, over: PlanObj): PlanObj {
  const out: PlanObj = { ...base }
  for (const [k, v] of Object.entries(over)) {
    const cur = out[k]
    out[k] = v && typeof v === 'object' && !Array.isArray(v) && cur && typeof cur === 'object' && !Array.isArray(cur) ? deepMerge(obj(cur), obj(v)) : v
  }
  return out
}

function parseDraftedPlan(text: string): PlanObj | null {
  let s = text.trim()
  const fence = s.match(/```(?:json)?\s*([\s\S]*?)```/i)
  if (fence) s = fence[1].trim()
  else {
    const a = s.indexOf('{')
    const b = s.lastIndexOf('}')
    if (a >= 0 && b > a) s = s.slice(a, b + 1)
  }
  try {
    const v = JSON.parse(s) as unknown
    const o = obj(v)
    if (o.plan && typeof o.plan === 'object') return obj(o.plan)
    return Object.keys(o).length > 0 ? o : null
  } catch {
    return null
  }
}

export const COMPANION_PLAN_DRAFT_KEY = 'handyswarm.companionPlanDraft'

/** Parent-only Kids' Companion / Parental Controls. Renders nothing unless the server says this person may manage it. */
export default function KidsCompanionPanel({ guildId }: { guildId: string }) {
  const t = useT()
  const navigate = useNavigate()
  const [allowed, setAllowed] = useState<boolean | null>(null)
  const [kids, setKids] = useState<KidView[]>([])
  const [kidId, setKidId] = useState('')
  const [tier, setTier] = useState<Tier>('guided_middle')
  const [customText, setCustomText] = useState('')
  const [form, setForm] = useState<PlanForm>(() => formFromPlan(undefined))
  const [basePlan, setBasePlan] = useState<PlanObj>({})
  const [presets, setPresets] = useState<Record<string, PlanObj>>({})
  const [code, setCode] = useState<{ code: string; expires_at: string } | null>(null)
  const [activity, setActivity] = useState<ActivitySummary | null>(null)
  const [notice, setNotice] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [bonusMin, setBonusMin] = useState('15')
  const [bonusReason, setBonusReason] = useState('')
  const [digest, setDigest] = useState<Digest | null>(null)
  const [confirmRemove, setConfirmRemove] = useState('')
  const [offlineCodes, setOfflineCodes] = useState<Record<string, string>>({})
  const [weekly, setWeekly] = useState<WeeklyDigest | null>(null)
  const [retention, setRetention] = useState<RetentionInfo | null>(null)
  const [retainDays, setRetainDays] = useState('30')
  const [confirmClear, setConfirmClear] = useState(false)
  const [childNotice, setChildNotice] = useState(true)
  const [weeklyEnd, setWeeklyEnd] = useState(() => { const d = new Date(); return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0') })
  const [more, setMore] = useState<MoreForm>(() => moreFromPlan(undefined))
  const [customChore, setCustomChore] = useState('')
  const [customChoreMin, setCustomChoreMin] = useState('10')
  const [digestDate, setDigestDate] = useState(() => { const d = new Date(); return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0') })

  const load = useCallback(async () => {
    try {
      const res = await api.get<{ kids: KidView[] }>('/guilds/' + guildId + '/companions')
      setAllowed(true)
      const list = res.kids ?? []
      setKids(list)
      setKidId((cur) => cur || list[0]?.kid_id || '')
    } catch {
      setAllowed(false)
    }
  }, [guildId])

  useEffect(() => {
    void load()
  }, [load])

  const kid = kids.find((k) => k.kid_id === kidId)

  const loadDigest = useCallback(async () => {
    if (!kidId) return
    try {
      setDigest(await api.get<Digest>('/guilds/' + guildId + '/kids/' + kidId + '/companion/digest?date=' + encodeURIComponent(digestDate)))
    } catch {
      setDigest(null)
    }
  }, [guildId, kidId, digestDate])

  useEffect(() => {
    void loadDigest()
  }, [loadDigest])
  const loadWeekly = useCallback(async () => {
    if (!kidId) return
    try {
      setWeekly(await api.get<WeeklyDigest>('/guilds/' + guildId + '/kids/' + kidId + '/companion/digest/weekly?date=' + encodeURIComponent(weeklyEnd)))
    } catch {
      setWeekly(null)
    }
  }, [guildId, kidId, weeklyEnd])
  useEffect(() => {
    void loadWeekly()
  }, [loadWeekly])

  const loadActivity = useCallback(async () => {
    if (!kidId) return
    try {
      setActivity(await api.get<ActivitySummary>('/guilds/' + guildId + '/kids/' + kidId + '/companion/activity'))
    } catch {
      setActivity(null)
    }
  }, [guildId, kidId])

  useEffect(() => {
    void loadActivity()
  }, [loadActivity])

  const loadRetention = useCallback(async () => {
    if (!kidId) return
    try {
      const r = await api.get<RetentionInfo>('/guilds/' + guildId + '/kids/' + kidId + '/companion/retention')
      setRetention(r)
      setRetainDays(String(r.retain_days))
    } catch {
      setRetention(null)
    }
  }, [guildId, kidId])

  useEffect(() => {
    void loadRetention()
  }, [loadRetention])

  const loadChildNotice = useCallback(async () => {
    if (!kidId) return
    try {
      const r = await api.get<{ child_notice: boolean }>('/guilds/' + guildId + '/kids/' + kidId + '/companion/child-notice')
      setChildNotice(r.child_notice !== false)
    } catch {
      setChildNotice(true)
    }
  }, [guildId, kidId])

  useEffect(() => {
    void loadChildNotice()
  }, [loadChildNotice])

  const saveChildNotice = async (on: boolean) => {
    setError('')
    setNotice('')
    try {
      await api.put('/guilds/' + guildId + '/kids/' + kidId + '/companion/child-notice', { child_notice: on })
      setChildNotice(on)
      setNotice(on ? t("The monitoring notice will be shown on the child's computer.") : t("The monitoring notice will be hidden on the child's computer."))
    } catch {
      setError(t('Could not save the monitoring notice setting.'))
      await loadChildNotice()
    }
  }

  const saveRetention = async () => {
    const n = Number(retainDays)
    setError('')
    setNotice('')
    if (!Number.isInteger(n) || n < 1 || n > 365) {
      setError(t('Choose between 1 and 365 days.'))
      return
    }
    try {
      await api.put('/guilds/' + guildId + '/kids/' + kidId + '/companion/retention', { retain_days: n })
      setNotice(t('Retention saved.'))
      await loadRetention()
      await loadActivity()
    } catch {
      setError(t('Could not save retention.'))
    }
  }

  const clearReports = async () => {
    setError('')
    setNotice('')
    try {
      await api.post('/guilds/' + guildId + '/kids/' + kidId + '/companion/activity/clear', {})
      setConfirmClear(false)
      setNotice(t('Activity reports were cleared from view and kept in an archive.'))
      await loadRetention()
      await loadActivity()
    } catch {
      setError(t('Could not clear activity reports.'))
    }
  }

  useEffect(() => {
    if (!kidId) return
    let live = true
    api.get<{ presets: Record<string, PlanObj> }>('/guilds/' + guildId + '/kids/' + kidId + '/companion/presets')
      .then((res) => { if (live) setPresets(res.presets ?? {}) })
      .catch(() => { if (live) setPresets({}) })
    return () => { live = false }
  }, [guildId, kidId])

  // Fill the plain-English form from the child's current plan (or the Guided defaults before any plan exists).
  const planKey = kid ? kid.kid_id + ':' + kid.policy_version : ''
  useEffect(() => {
    if (!kidId) return
    const base = (kid?.plan as PlanObj | undefined) ?? presets.custom ?? presets.guided_middle
    if (!base) return
    setBasePlan(base)
    setForm(formFromPlan(base))
    setMore(moreFromPlan(base))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [planKey, kidId, presets])

  const grantBonus = () =>
    run(async () => {
      const m = Number(bonusMin)
      if (!Number.isInteger(m) || m < 1 || m > 600) throw new Error(t('Bonus minutes must be a whole number from 1 to 600.'))
      await api.post<{ grant_id: string }>('/guilds/' + guildId + '/kids/' + kidId + '/companion/bonus', { minutes: m, reason: bonusReason.trim() })
      setNotice(t('Bonus of {m} min granted. It is added once the linked computer syncs.', { m }))
      setBonusReason('')
      await load()
      await loadDigest()
    })

  if (allowed !== true) return null

  const run = async (fn: () => Promise<void>) => {
    setBusy(true)
    setError('')
    setNotice('')
    try {
      await fn()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const publish = (chosen: Tier) =>
    run(async () => {
      const body: { tier: Tier; plan?: unknown } = { tier: chosen }
      if (chosen === 'custom') {
        const base = Object.keys(basePlan).length > 0 ? basePlan : (presets.custom ?? {})
        const built = planFromForm(base, form)
        if (!built.plan) throw new Error(t(built.error ?? 'Please check the custom plan values.'))
        const err = applyMore(built.plan, more)
        if (err) throw new Error(t(err))
        body.plan = built.plan
      }
      const res = await api.put<{ policy_version: number }>('/guilds/' + guildId + '/kids/' + kidId + '/companion/plan', body)
      setNotice(t('Signed plan published (version {v}).', { v: res.policy_version }))
      await load()
    })

  const applyDraft = () => {
    setError('')
    setNotice('')
    const drafted = parseDraftedPlan(customText)
    if (!drafted) {
      setError(t('That drafted plan could not be read. Paste the plan your agent wrote, including its curly braces.'))
      return
    }
    const merged: PlanObj = deepMerge(Object.keys(basePlan).length > 0 ? basePlan : (presets.custom ?? {}), drafted)
    setBasePlan(merged)
    setForm(formFromPlan(merged))
    setMore(moreFromPlan(merged))
    setTier('custom')
    setNotice(t('Drafted plan loaded into the form. Review the values, then publish.'))
  }

  const setF = (k: keyof PlanForm, v: string) => setForm((f) => ({ ...f, [k]: v }))
  const setM = <K extends keyof MoreForm>(k: K, v: MoreForm[K]) => setMore((f) => ({ ...f, [k]: v }))
  const setChore = (i: number, k: 'label' | 'minutes', v: string) => setMore((f) => ({ ...f, chores: f.chores.map((c, j) => (j === i ? { ...c, [k]: v } : c)) }))

  const digestDeliveryLabel = (): string => {
    const dd = kid?.digest_delivery
    if (dd?.last_delivered_at) {
      const d = new Date(dd.last_delivered_at)
      const when = Number.isNaN(d.getTime()) ? dd.last_delivered_at : d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })
      return dd.last_trigger === 'manual' ? t('Last digest posted: {when} (posted by a parent)', { when }) : t('Last automatic digest: {when}', { when })
    }
    if (dd?.scheduled_time) return t('Scheduled for {time} daily', { time: dd.scheduled_time })
    return t('Automatic daily digest is turned off')
  }

  const weeklyDeliveryLabel = (): string => {
    const wd = kid?.digest_delivery?.weekly
    if (wd?.last_delivered_at) {
      const d = new Date(wd.last_delivered_at)
      const when = Number.isNaN(d.getTime()) ? wd.last_delivered_at : d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })
      return wd.last_trigger === 'manual' ? t('Last weekly digest posted: {when} (posted by a parent)', { when }) : t('Last automatic weekly digest: {when}', { when })
    }
    const at = wd?.scheduled_time ?? kid?.digest_delivery?.scheduled_time
    if (at) return t('Scheduled for {time} every Sunday', { time: at })
    return t('Automatic weekly digest is turned off')
  }

  const postWeeklyDigestNow = () =>
    run(async () => {
      await api.post('/guilds/' + guildId + '/kids/' + kidId + '/companion/digest/deliver', { kind: 'weekly' })
      setNotice(t('Weekly digest posted to your private HandySwarm chat.'))
      await load()
    })

  const postDigestNow = () =>
    run(async () => {
      await api.post('/guilds/' + guildId + '/kids/' + kidId + '/companion/digest/deliver', {})
      setNotice(t('Daily digest posted to your private HandySwarm chat.'))
      await load()
    })

  const confirmChore = (body: { chore_id?: string; label?: string; reward_min?: number }) =>
    run(async () => {
      const res = await api.post<{ label: string; before_cutoff: boolean }>('/guilds/' + guildId + '/kids/' + kidId + '/companion/chores/confirm', body)
      setNotice(res.before_cutoff
        ? t('Chore "{name}" confirmed before the cutoff. The linked computer adds the reward with the chore bonus.', { name: res.label })
        : t('Chore "{name}" confirmed. The linked computer adds the reward when it syncs.', { name: res.label }))
      await load()
      await loadDigest()
      await loadWeekly()
    })

  const confirmCustomChore = () => {
    const m = Number(customChoreMin)
    if (!customChore.trim()) { setError(t('Enter a chore name of 1 to 80 characters.')); return }
    if (!Number.isInteger(m) || m < 1 || m > 600) { setError(t('Chore reward minutes must be a whole number from 1 to 600.')); return }
    void confirmChore({ label: customChore.trim(), reward_min: m }).then(() => setCustomChore(''))
  }

  const removeComputer = (cid: string) =>
    run(async () => {
      await api.post('/guilds/' + guildId + '/kids/' + kidId + '/companion/devices/' + cid + '/unpair', {})
      setConfirmRemove('')
      setOfflineCodes((o) => { const n = { ...o }; delete n[cid]; return n })
      setNotice(t('Computer removed. It can no longer sync with HandySwarm.'))
      await load()
    })

  const makeOfflineCode = (cid: string) =>
    run(async () => {
      const res = await api.post<{ code: string }>('/guilds/' + guildId + '/kids/' + kidId + '/companion/devices/' + cid + '/offline-code', {})
      setOfflineCodes((o) => ({ ...o, [cid]: res.code }))
      await load()
    })

  const heartbeatLabel = (iso?: string) => {
    if (!iso) return t('No heartbeat yet')
    const ms = Date.now() - new Date(iso).getTime()
    if (!Number.isFinite(ms)) return iso
    const min = Math.floor(ms / 60000)
    if (min < 1) return t('Just now')
    if (min < 60) return t('{n} min ago', { n: min })
    const h = Math.floor(min / 60)
    if (h < 48) return t('{n} h ago', { n: h })
    return new Date(iso).toLocaleString()
  }

  const pair = () =>
    run(async () => {
      setCode(await api.post<{ code: string; expires_at: string }>('/guilds/' + guildId + '/companions/pair-offers', { kid_id: kidId }))
    })

  const designWithAgent = () =>
    run(async () => {
      if (!kidId) return
      const started = await api.post<{ channel_id: string }>('/guilds/' + guildId + '/kids/' + kidId + '/companion/plan-design', {})
      navigate('/channels/@me/' + started.channel_id)
    })

  const modeLabel = (m?: string) => (m === 'school' ? t('School') : m === 'play' ? t('Play') : m === 'locked' ? t('Locked') : t('Unknown'))
  const swarmLabel = (s?: string) => (s === 'paused_for_gaming' ? t('Paused for Gaming') : s === 'paused' ? t('Swarm paused') : s === 'swarm_ready' ? t('Swarm Ready') : t('No report yet'))

  return (
    <section className="mt-6 rounded-xl border border-line bg-bg-1 p-4" data-kids-companion>
      <h2 className="text-lg font-semibold">{t("Kids' Companion / Parental Controls")}</h2>
      <p className="text-xs text-text-2">{t('Only the workspace owner and a child\'s guardian can see this section.')}</p>
      {kids.length === 0 && <p className="mt-3 text-sm" data-companion-no-kids>{t('No Kid accounts in this workspace yet.')}</p>}
      {kids.length > 0 && (
        <div className="mt-3 space-y-4">
          <label className="block text-sm">
            {t('Child')}
            <select className="ml-2 rounded bg-bg-3 px-2 py-1" value={kidId} onChange={(e) => { setKidId(e.target.value); setCode(null) }} data-companion-kid>
              {kids.map((k) => <option key={k.kid_id} value={k.kid_id}>{k.display_name ?? k.kid_id}</option>)}
            </select>
          </label>

          <div data-companion-plan>
            <div className="text-sm font-medium">{t('Permission plan')}</div>
            <div className="mt-1 text-xs text-text-2" data-companion-current>
              {kid && kid.policy_version > 0
                ? t('Current: {tier}, signed policy version {v}', { tier: t(TIERS.find((x) => x.id === kid.tier)?.label ?? 'Custom'), v: kid.policy_version })
                : t('No plan published yet.')}
            </div>
            <div className="mt-2 flex flex-wrap gap-2" role="radiogroup" aria-label={t('Permission plan')}>
              {TIERS.map((x) => (
                <button key={x.id} type="button" role="radio" aria-checked={tier === x.id} data-companion-tier={x.id} onClick={() => setTier(x.id)}
                  className={'rounded-lg px-3 py-1.5 text-sm ' + (tier === x.id ? 'bg-accent text-white' : 'bg-bg-3 text-text-1')}>
                  {t(x.label)}
                </button>
              ))}
            </div>
            {tier === 'custom' && (
              <div className="mt-3 rounded-lg border border-line p-3" data-companion-custom-form>
                <div className="text-sm font-medium">{t('Custom plan')}</div>
                <p className="text-xs text-text-2">{t('Change only what you want; everything else stays as it is in the current plan.')}</p>
                <div className="mt-2 grid gap-3 sm:grid-cols-2">
                  <label className="block text-sm">{t('Weekday play allowance (minutes)')}
                    <input type="number" min={0} max={1440} className="mt-1 w-full rounded bg-bg-3 px-2 py-1" value={form.weekday} onChange={(e) => setF('weekday', e.target.value)} data-plan-weekday />
                  </label>
                  <label className="block text-sm">{t('Weekend play allowance (minutes)')}
                    <input type="number" min={0} max={1440} className="mt-1 w-full rounded bg-bg-3 px-2 py-1" value={form.weekend} onChange={(e) => setF('weekend', e.target.value)} data-plan-weekend />
                  </label>
                  <label className="block text-sm">{t('Play time starts')}
                    <input type="time" className="mt-1 w-full rounded bg-bg-3 px-2 py-1" value={form.playStart} onChange={(e) => setF('playStart', e.target.value)} data-plan-play-start />
                  </label>
                  <label className="block text-sm">{t('Play time ends')}
                    <input type="time" className="mt-1 w-full rounded bg-bg-3 px-2 py-1" value={form.playEnd} onChange={(e) => setF('playEnd', e.target.value)} data-plan-play-end />
                  </label>
                  <label className="block text-sm">{t('Bedtime starts')}
                    <input type="time" className="mt-1 w-full rounded bg-bg-3 px-2 py-1" value={form.bedStart} onChange={(e) => setF('bedStart', e.target.value)} data-plan-bed-start />
                  </label>
                  <label className="block text-sm">{t('Bedtime ends')}
                    <input type="time" className="mt-1 w-full rounded bg-bg-3 px-2 py-1" value={form.bedEnd} onChange={(e) => setF('bedEnd', e.target.value)} data-plan-bed-end />
                  </label>
                  <label className="block text-sm">{t('When play time runs out')}
                    <select className="mt-1 w-full rounded bg-bg-3 px-2 py-1" value={form.fallback} onChange={(e) => setF('fallback', e.target.value)} data-plan-fallback>
                      <option value="school">{t('Return to School Mode')}</option>
                      <option value="locked">{t('Lock screen')}</option>
                    </select>
                  </label>
                  <label className="block text-sm">{t('School Mode earn rate (minutes earned per hour)')}
                    <input type="number" min={0} max={60} step={0.5} className="mt-1 w-full rounded bg-bg-3 px-2 py-1" value={form.earnPerHour} onChange={(e) => setF('earnPerHour', e.target.value)} data-plan-earn />
                  </label>
                  <label className="block text-sm">{t('Pre-play chore bonus (multiplier, e.g. 1.5)')}
                    <input type="number" min={1} max={3} step={0.05} className="mt-1 w-full rounded bg-bg-3 px-2 py-1" value={form.multiplier} onChange={(e) => setF('multiplier', e.target.value)} data-plan-multiplier />
                  </label>
                  <label className="block text-sm">{t('Allowed school websites (one per line)')}
                    <textarea className="mt-1 w-full rounded bg-bg-3 p-2 text-xs" rows={4} value={form.sites} onChange={(e) => setF('sites', e.target.value)} data-plan-sites />
                  </label>
                  <label className="block text-sm">{t('Blocked game apps (one per line)')}
                    <textarea className="mt-1 w-full rounded bg-bg-3 p-2 text-xs" rows={4} value={form.games} onChange={(e) => setF('games', e.target.value)} data-plan-games />
                  </label>
                </div>
                <details className="mt-3 rounded border border-line p-2" data-plan-more>
                  <summary className="cursor-pointer text-sm font-medium">{t('More plan options')}</summary>
                  <div className="mt-2 grid gap-3 sm:grid-cols-2">
                    <label className="block text-sm">{t('Bank cap (minutes)')}
                      <input type="number" min={0} max={10080} className="mt-1 w-full rounded bg-bg-3 px-2 py-1" value={more.bankCap} onChange={(e) => setM('bankCap', e.target.value)} data-plan-bank-cap />
                    </label>
                    <label className="block text-sm">{t('Daily School Mode earning cap (minutes)')}
                      <input type="number" min={0} max={1440} className="mt-1 w-full rounded bg-bg-3 px-2 py-1" value={more.schoolCap} onChange={(e) => setM('schoolCap', e.target.value)} data-plan-school-cap />
                    </label>
                    <label className="block text-sm">{t('Holiday play allowance (minutes)')}
                      <input type="number" min={0} max={1440} className="mt-1 w-full rounded bg-bg-3 px-2 py-1" value={more.holiday} onChange={(e) => setM('holiday', e.target.value)} data-plan-holiday />
                    </label>
                    <label className="block text-sm">{t('Holiday dates (one per line, like 2026-12-25)')}
                      <textarea className="mt-1 w-full rounded bg-bg-3 p-2 text-xs" rows={3} value={more.holidayDates} onChange={(e) => setM('holidayDates', e.target.value)} data-plan-holiday-dates />
                    </label>
                    <label className="block text-sm">{t('Chore bonus cutoff time')}
                      <input type="time" className="mt-1 w-full rounded bg-bg-3 px-2 py-1" value={more.cutoff} onChange={(e) => setM('cutoff', e.target.value)} data-plan-chore-cutoff />
                    </label>
                    <label className="block text-sm">{t('Countdown warnings (minutes, e.g. 10, 5, 1)')}
                      <input type="text" className="mt-1 w-full rounded bg-bg-3 px-2 py-1" value={more.warnings} onChange={(e) => setM('warnings', e.target.value)} data-plan-warnings />
                    </label>
                    <label className="block text-sm">{t('Save grace period (minutes)')}
                      <input type="number" min={0} max={30} className="mt-1 w-full rounded bg-bg-3 px-2 py-1" value={more.grace} onChange={(e) => setM('grace', e.target.value)} data-plan-grace />
                    </label>
                    <label className="block text-sm">{t('Daily digest time')}
                      <input type="time" className="mt-1 w-full rounded bg-bg-3 px-2 py-1" value={more.digestTime} onChange={(e) => setM('digestTime', e.target.value)} data-plan-digest-time />
                    </label>
                    <label className="block text-sm">{t('Allowed apps in School Mode (one per line)')}
                      <textarea className="mt-1 w-full rounded bg-bg-3 p-2 text-xs" rows={3} value={more.schoolApps} onChange={(e) => setM('schoolApps', e.target.value)} data-plan-school-apps />
                    </label>
                    <label className="block text-sm">{t('Blocked apps in Play Mode (one per line)')}
                      <textarea className="mt-1 w-full rounded bg-bg-3 p-2 text-xs" rows={3} value={more.playBlocked} onChange={(e) => setM('playBlocked', e.target.value)} data-plan-play-blocked />
                    </label>
                  </div>
                  <div className="mt-3" data-plan-chores>
                    <div className="text-sm font-medium">{t('Chore list')}</div>
                    {more.chores.map((c, i) => (
                      <div key={i} className="mt-1 flex flex-wrap items-end gap-2" data-plan-chore-row={i}>
                        <label className="text-xs flex-1">{t('Chore name')}
                          <input type="text" maxLength={80} className="mt-1 block w-full rounded bg-bg-3 px-2 py-1" value={c.label} onChange={(e) => setChore(i, 'label', e.target.value)} data-plan-chore-name={i} />
                        </label>
                        <label className="text-xs">{t('Reward (minutes)')}
                          <input type="number" min={0} max={600} className="mt-1 block w-24 rounded bg-bg-3 px-2 py-1" value={c.minutes} onChange={(e) => setChore(i, 'minutes', e.target.value)} data-plan-chore-minutes={i} />
                        </label>
                        <button type="button" className="btn-ghost bg-bg-3 px-2 py-1 text-xs" onClick={() => setMore((f) => ({ ...f, chores: f.chores.filter((_, j) => j !== i) }))} data-plan-chore-remove={i}>
                          {t('Remove chore')}
                        </button>
                      </div>
                    ))}
                    <button type="button" className="btn-ghost mt-2 bg-bg-3 px-3 py-1 text-xs" onClick={() => setMore((f) => ({ ...f, chores: [...f.chores, { id: '', label: '', minutes: '10' }] }))} data-plan-chore-add>
                      {t('Add chore')}
                    </button>
                  </div>
                  <div className="mt-3 grid gap-3 sm:grid-cols-2" data-plan-requests>
                    <label className="flex items-center gap-2 text-sm sm:col-span-2">
                      <input type="checkbox" checked={more.canRequest} onChange={(e) => setM('canRequest', e.target.checked)} data-plan-can-request />
                      {t('Allow child to ask for more time')}
                    </label>
                    <label className="block text-sm">{t('Max minutes per request')}
                      <input type="number" min={1} max={240} className="mt-1 w-full rounded bg-bg-3 px-2 py-1" value={more.maxRequest} onChange={(e) => setM('maxRequest', e.target.value)} data-plan-max-request />
                    </label>
                    <label className="block text-sm">{t('Max requests per day')}
                      <input type="number" min={0} max={50} className="mt-1 w-full rounded bg-bg-3 px-2 py-1" value={more.maxPerDay} onChange={(e) => setM('maxPerDay', e.target.value)} data-plan-max-per-day />
                    </label>
                    <label className="block text-sm">{t('Request expiry (minutes)')}
                      <input type="number" min={1} max={1440} className="mt-1 w-full rounded bg-bg-3 px-2 py-1" value={more.expiry} onChange={(e) => setM('expiry', e.target.value)} data-plan-expiry />
                    </label>
                    <label className="flex items-center gap-2 text-sm">
                      <input type="checkbox" checked={more.keepAwake} onChange={(e) => setM('keepAwake', e.target.checked)} data-plan-keep-awake />
                      {t('Keep computer awake for swarm work')}
                    </label>
                    <label className="block text-sm">{t('School Mode swarm priority')}
                      <select className="mt-1 w-full rounded bg-bg-3 px-2 py-1" value={more.swarmPriority} onChange={(e) => setM('swarmPriority', e.target.value)} data-plan-swarm-priority>
                        <option value="low_priority">{t('Low priority')}</option>
                        <option value="full">{t('Full speed')}</option>
                        <option value="paused">{t('Paused')}</option>
                      </select>
                    </label>
                  </div>
                </details>
                <details className="mt-3" data-companion-import>
                  <summary className="cursor-pointer text-sm">{t('Import agent-drafted plan')}</summary>
                  <p className="mt-1 text-xs text-text-2">{t('If your HandySwarm agent drafted a plan, paste its reply here and apply it. The values fill the form above for you to review.')}</p>
                  <textarea className="mt-1 w-full rounded bg-bg-3 p-2 font-mono text-xs" rows={6} value={customText} onChange={(e) => setCustomText(e.target.value)}
                    aria-label={t('Import agent-drafted plan')} data-companion-custom />
                  <button type="button" className="btn-ghost mt-1 bg-bg-3 px-3 py-1.5" onClick={() => applyDraft()} data-companion-apply-draft>
                    {t('Apply drafted plan to the form')}
                  </button>
                </details>
              </div>
            )}
            <div className="mt-2 flex flex-wrap gap-2">
              <button type="button" className="btn-primary px-3 py-1.5" disabled={busy || !kidId} onClick={() => void publish(tier)} data-companion-publish>
                {t('Review & publish signed plan')}
              </button>
              <button type="button" className="btn-primary px-3 py-1.5" disabled={busy || !kidId} onClick={() => void designWithAgent()} data-companion-design-agent data-companion-design-plan>
                {t('Design a plan with the agent')}
              </button>
            </div>
          </div>

          <div data-companion-balance-section className="rounded border border-border p-2">
            <div className="text-sm font-medium">{t('Time balance')}</div>
            {kid?.balance?.known ? (
              <div className="mt-1 text-sm" data-companion-balance={kid.balance.balance_min}>
                <span data-companion-balance-total>{t('{n} min left in total', { n: kid.balance.balance_min ?? 0 })}</span>
                {' · '}
                <span data-companion-daily-left>{t('Today\'s allowance left: {n} min', { n: kid.balance.daily_left_min ?? 0 })}</span>
                {' · '}
                <span data-companion-bank>{t('Banked time: {n} min', { n: kid.balance.bank_min ?? 0 })}</span>
              </div>
            ) : (
              <p className="text-xs text-text-2" data-companion-balance-unknown>{t('No balance reported yet. It appears after the linked computer syncs.')}</p>
            )}
            <div className="mt-2 flex flex-wrap items-end gap-2" data-companion-bonus>
              <label className="text-xs">
                {t('Bonus minutes')}
                <input type="number" min={1} max={600} className="input mt-1 block w-24" value={bonusMin} onChange={(e) => setBonusMin(e.target.value)} data-companion-bonus-minutes />
              </label>
              <label className="text-xs flex-1">
                {t('Reason (optional)')}
                <input type="text" maxLength={200} className="input mt-1 block w-full" value={bonusReason} onChange={(e) => setBonusReason(e.target.value)} data-companion-bonus-reason />
              </label>
              <button type="button" className="btn-ghost bg-bg-3 px-3 py-1.5" disabled={busy || !kidId} onClick={() => void grantBonus()} data-companion-bonus-grant>
                {t('Grant bonus')}
              </button>
            </div>
            {kid?.bonus_grants && kid.bonus_grants.length > 0 && (
              <ul className="mt-2 text-xs" data-companion-bonus-list>
                {kid.bonus_grants.map((b) => (
                  <li key={b.grant_id} data-companion-bonus-item={b.grant_id} data-companion-bonus-applied={b.applied ? 'yes' : 'no'}>
                    {t('+{m} min bonus', { m: b.minutes })}{b.reason ? ': ' + readableMessage(b.reason) : ''}{' — '}{b.applied ? t('Added to the balance') : t('Waiting for the linked computer')}
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div data-companion-chores className="rounded border border-border p-2">
            <div className="text-sm font-medium">{t('Chores')}</div>
            {kid?.chore_confirmations?.cutoff && (
              <p className="text-xs text-text-2" data-companion-chore-cutoff>{t('Chore bonus cutoff: {time}', { time: kid.chore_confirmations.cutoff })}</p>
            )}
            {(kid?.chore_confirmations?.chores ?? []).length === 0 && <p className="text-xs text-text-2" data-companion-chores-empty>{t('No chores in the current plan.')}</p>}
            <ul className="mt-1 text-sm">
              {(kid?.chore_confirmations?.chores ?? []).map((c) => (
                <li key={c.id} className="mt-1 flex flex-wrap items-center gap-2" data-companion-chore={c.id}>
                  <span>{c.label} ({t('{m} min', { m: c.reward_min })})</span>
                  <button type="button" className="btn-ghost bg-bg-3 px-2 py-1 text-xs" disabled={busy || !kidId} onClick={() => void confirmChore({ chore_id: c.id })} data-companion-chore-confirm={c.id}>
                    {t('Confirm chore completed')}
                  </button>
                </li>
              ))}
            </ul>
            <div className="mt-2 flex flex-wrap items-end gap-2" data-companion-custom-chore>
              <label className="text-xs flex-1">{t('Other chore name')}
                <input type="text" maxLength={80} className="input mt-1 block w-full" value={customChore} onChange={(e) => setCustomChore(e.target.value)} data-companion-custom-chore-name />
              </label>
              <label className="text-xs">{t('Reward (minutes)')}
                <input type="number" min={1} max={600} className="input mt-1 block w-24" value={customChoreMin} onChange={(e) => setCustomChoreMin(e.target.value)} data-companion-custom-chore-minutes />
              </label>
              <button type="button" className="btn-ghost bg-bg-3 px-2 py-1 text-xs" disabled={busy || !kidId} onClick={() => confirmCustomChore()} data-companion-custom-chore-confirm>
                {t('Confirm chore completed')}
              </button>
            </div>
            {(kid?.chore_confirmations?.confirmations ?? []).length > 0 && (
              <ul className="mt-2 text-xs" data-companion-chore-confirmations>
                {(kid?.chore_confirmations?.confirmations ?? []).map((c) => (
                  <li key={c.decision_id} data-companion-chore-confirmation={c.decision_id} data-companion-chore-applied={c.applied ? 'yes' : 'no'}>
                    {c.label} ({t('{m} min', { m: c.reward_min })}){' — '}{c.before_cutoff ? t('Confirmed before the cutoff') : t('Confirmed after the cutoff')}{' — '}{c.applied ? (typeof c.applied_min === 'number' ? t("Added to the balance: {m} min (as credited by the child's computer)", { m: c.applied_min }) : t('Added to the balance')) : t('Waiting for the linked computer')}
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div data-companion-devices>
            <div className="text-sm font-medium">{t("Child's computers")}</div>
            <button type="button" className="btn-ghost mt-1 bg-bg-3 px-3 py-1.5" disabled={busy || !kidId} onClick={() => void pair()} data-companion-pair>
              {t('Generate one-time pairing code')}
            </button>
            {code && (
              <div className="mt-2 rounded bg-bg-3 p-2 text-sm" data-companion-code>
                <div>{t('Pairing code (single use, expires in 15 minutes):')}</div>
                <code className="text-base font-semibold" data-companion-code-value>{code.code}</code>
                <div className="text-xs text-text-2">{t('On the child\'s computer run: handyswarm-guardian --hub-url <this hub> --pair <code>')}</div>
              </div>
            )}
            {kid && kid.devices.length === 0 && <p className="mt-2 text-xs text-text-2">{t('No computers paired yet.')}</p>}
            {kid && kid.devices.length > 0 && (
              <table className="mt-2 w-full text-left text-xs" data-companion-device-table>
                <thead><tr><th>{t('Computer')}</th><th>{t('Child mode')}</th><th>{t('Game running')}</th><th>{t('Swarm availability')}</th><th>{t('Last heartbeat')}</th><th>{t('Actions')}</th></tr></thead>
                <tbody>
                  {kid.devices.map((d) => (
                    <tr key={d.id} data-companion-device={d.id}>
                      <td>{d.hostname || d.id} ({d.os})</td>
                      <td data-companion-mode={d.child_mode ?? ''}>{modeLabel(d.child_mode)}</td>
                      <td data-companion-game={d.game_running ? 'yes' : 'no'}>{d.game_running ? t('Yes') : t('No')}</td>
                      <td data-companion-swarm={d.swarm ?? ''}>{swarmLabel(d.swarm)}</td>
                      <td data-companion-heartbeat={d.heartbeat_at ?? ''} title={d.heartbeat_at ?? ''}>{heartbeatLabel(d.heartbeat_at)}</td>
                      <td>
                        {confirmRemove === d.id ? (
                          <span data-companion-remove-confirm={d.id}>
                            <span className="mr-1">{t('Remove this computer? It will no longer be able to sync.')}</span>
                            <button type="button" className="btn-ghost bg-bg-3 px-2 py-1" disabled={busy} onClick={() => void removeComputer(d.id)} data-companion-remove-yes={d.id}>{t('Yes, remove')}</button>
                            <button type="button" className="btn-ghost ml-1 px-2 py-1" onClick={() => setConfirmRemove('')} data-companion-remove-no={d.id}>{t('Cancel')}</button>
                          </span>
                        ) : (
                          <button type="button" className="btn-ghost bg-bg-3 px-2 py-1" disabled={busy} onClick={() => setConfirmRemove(d.id)} data-companion-remove={d.id}>{t('Remove computer')}</button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {kid && kid.devices.length > 0 && (
              <div className="mt-3 rounded border border-border p-2" data-companion-offline-section>
                <div className="text-sm font-medium">{t('Offline parent code')}</div>
                <p className="text-xs text-text-2">{t("Use this code at the child's computer when HandySwarm cannot be reached. Enter it in Parent offline unlock on that computer's local panel.")}</p>
                {kid.devices.map((d) => (
                  <div key={d.id} className="mt-2 text-xs" data-companion-offline-device={d.id}>
                    <div className="font-medium">{d.hostname || d.id}</div>
                    <div data-companion-offline-state={d.offline_code?.set ? 'set' : 'none'}>
                      {d.offline_code?.set ? t('An offline parent code is set for this computer.') : t('No offline parent code yet.')}
                    </div>
                    <button type="button" className="btn-ghost mt-1 bg-bg-3 px-2 py-1" disabled={busy} onClick={() => void makeOfflineCode(d.id)} data-companion-offline-generate={d.id}>
                      {d.offline_code?.set ? t('Replace offline parent code') : t('Create offline parent code')}
                    </button>
                    {offlineCodes[d.id] && (
                      <div className="mt-2 rounded bg-bg-3 p-2 text-sm" data-companion-offline-code={d.id}>
                        <div>{t('Offline parent code:')}</div>
                        <code className="text-base font-semibold" data-companion-offline-code-value={d.id}>{offlineCodes[d.id].slice(0, 4) + ' ' + offlineCodes[d.id].slice(4)}</code>
                        <div className="text-xs text-text-2" data-companion-offline-write-down>{t('Write this code down and keep it somewhere safe. It is shown only once.')}</div>
                        <div className="text-xs text-text-2">{t('The new code reaches the computer the next time it syncs. Any older code stops working.')}</div>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
            {kid?.time_requests && kid.time_requests.length > 0 && (
              <ul className="mt-2 text-xs" data-companion-requests>
                {kid.time_requests.map((q) => <li key={q.request_id}>{t('+{m} min request: {s}', { m: q.minutes, s: readableValue(q.status) })}</li>)}
              </ul>
            )}
          </div>

          <div data-companion-digest className="rounded border border-border p-2">
            <div className="flex flex-wrap items-center gap-2">
              <div className="text-sm font-medium">{t('Parent-Only Daily Digest')}</div>
              <input type="date" className="input text-xs" value={digestDate} onChange={(e) => setDigestDate(e.target.value)} data-companion-digest-date />
              <button type="button" className="text-xs underline" onClick={() => void loadDigest()}>{t('Refresh')}</button>
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-2 text-xs" data-companion-digest-delivery>
              <span data-companion-digest-delivery-status>{digestDeliveryLabel()}</span>
              <button type="button" className="btn-ghost bg-bg-3 px-2 py-1 text-xs" disabled={busy || !kidId} onClick={() => void postDigestNow()} data-companion-digest-post-now>
                {t('Post digest now')}
              </button>
            </div>
            {digest && (
              <div className="mt-1 text-xs" data-companion-digest-body={digest.date}>
                <div data-companion-digest-used>{t('Play time used: {n} min', { n: digest.play_used_min })}{' · '}{t('Time earned: {n} min', { n: digest.earned_min })}</div>
                {digest.records === 0 && digest.requests.length === 0 && digest.bonuses.length === 0 && (digest.overrides?.length ?? 0) === 0 && digest.play_used_min === 0 && (
                  <p className="text-text-2" data-companion-digest-empty>{t('Nothing reported for this day yet.')}</p>
                )}
                <div className="mt-1 grid gap-3 sm:grid-cols-3">
                  <div><div className="font-medium">{t('Apps')}</div>{digest.apps.map((a) => <div key={a.name} data-digest-app={a.name}>{a.name}: {a.minutes} {t('min')}</div>)}</div>
                  <div><div className="font-medium">{t('Games')}</div>{digest.games.map((a) => <div key={a.name} data-digest-game={a.name}>{a.name}: {a.minutes} {t('min')}</div>)}</div>
                  <div><div className="font-medium">{t('Sites')}</div>{digest.sites.map((a) => <div key={a.name} data-digest-site={a.name}>{a.name}: {a.minutes} {t('min')}</div>)}</div>
                </div>
                <div className="mt-1" data-companion-digest-requests>
                  <div className="font-medium">{t('Time requests')}</div>
                  {digest.requests.length === 0 && <div className="text-text-2">{t('No time requests this day.')}</div>}
                  {digest.requests.map((q) => <div key={q.request_id}>{t('+{m} min request: {s}', { m: q.minutes, s: readableValue(q.status) })}{q.reason ? ' — ' + readableMessage(q.reason) : ''}</div>)}
                </div>
                {(digest.chores?.length ?? 0) > 0 && (
                  <div className="mt-1" data-companion-digest-chores>
                    <div className="font-medium">{t('Chores confirmed')}{' · '}{t('{n} min from chores', { n: digest.chore_min ?? 0 })}</div>
                    {(digest.chores ?? []).map((c, i) => <div key={c.decision_id + '-' + i}>{c.label}: {t('+{m} min', { m: c.minutes })}</div>)}
                  </div>
                )}
                {digest.bonuses.length > 0 && (
                  <div className="mt-1" data-companion-digest-bonuses>
                    <div className="font-medium">{t('Parent bonuses')}</div>
                    {digest.bonuses.map((b) => <div key={b.grant_id}>{t('+{m} min bonus', { m: b.minutes })}{b.reason ? ': ' + readableMessage(b.reason) : ''}</div>)}
                  </div>
                )}
                <DigestOverridesSection overrides={digest.overrides} modeLabel={modeLabel} />
              </div>
            )}
          </div>

          <div data-companion-weekly className="rounded border border-border p-2">
            <div className="flex flex-wrap items-center gap-2">
              <div className="text-sm font-medium">{t('Parent-Only Weekly Digest')}</div>
              <label className="text-xs text-text-2">{t('Week ending')}</label>
              <input type="date" className="input text-xs" value={weeklyEnd} onChange={(e) => setWeeklyEnd(e.target.value)} data-companion-weekly-end />
              <button type="button" className="text-xs underline" onClick={() => void loadWeekly()}>{t('Refresh')}</button>
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-2 text-xs" data-companion-weekly-delivery>
              <span data-companion-weekly-delivery-status>{weeklyDeliveryLabel()}</span>
              <button type="button" className="btn-ghost bg-bg-3 px-2 py-1 text-xs" disabled={busy || !kidId} onClick={() => void postWeeklyDigestNow()} data-companion-weekly-post-now>
                {t('Post weekly digest now')}
              </button>
            </div>
            {weekly && <WeeklyDigestSection weekly={weekly} modeLabel={modeLabel} />}
          </div>

          <div data-companion-child-notice className="rounded border border-border p-2">
            <div className="text-sm font-medium">{t("Monitoring notice on the child's computer")}</div>
            <label className="mt-1 flex items-center gap-2 text-xs">
              <input type="checkbox" role="switch" checked={childNotice} onChange={(e) => void saveChildNotice(e.target.checked)} data-companion-child-notice-toggle />
              <span>{t("Show monitoring notice on child's computer")}</span>
              <span className="font-medium" data-companion-child-notice-state>{childNotice ? t('On') : t('Off')}</span>
            </label>
            <p className="mt-1 text-xs text-text-2">{t('When on, the child\'s computer shows: "Your parents can see which apps and sites are used on this computer." On by default.')}</p>
          </div>

          <div data-companion-activity>
            <div className="text-sm font-medium">{t('Parent-Only Activity Summary')}</div>
            <button type="button" className="text-xs underline" onClick={() => { void load(); void loadActivity() }}>{t('Refresh')}</button>
            {activity && activity.records.length === 0 && <p className="text-xs text-text-2">{t('No activity reported yet.')}</p>}
            {activity && activity.records.length > 0 && (
              <div className="mt-1 grid gap-3 text-xs sm:grid-cols-3">
                <div><div className="font-medium">{t('Apps & games')}</div>{activity.apps.map((a) => <div key={a.name} data-activity-app={a.name}>{a.name}: {a.minutes} {t('min')}</div>)}</div>
                <div><div className="font-medium">{t('Sites')}</div>{activity.sites.map((a) => <div key={a.name} data-activity-site={a.name}>{a.name}: {a.minutes} {t('min')}</div>)}</div>
                <div><div className="font-medium">{t('Blocked attempts')}</div>{activity.blocked.map((a) => <div key={a.name}>{a.name}: {a.attempts}</div>)}</div>
              </div>
            )}
          </div>

          <div data-companion-retention className="rounded border border-border p-2">
            <div className="text-sm font-medium">{t('Activity report retention')}</div>
            <div className="mt-1 flex flex-wrap items-center gap-2 text-xs">
              <label>{t('Keep detailed activity reports for')}
                <input type="number" min={1} max={365} className="input ml-1 w-20 text-xs" value={retainDays} onChange={(e) => setRetainDays(e.target.value)} data-companion-retain-days />
              </label>
              <span>{t('days')}</span>
              <button type="button" className="btn text-xs" onClick={() => void saveRetention()} data-companion-retain-save>{t('Save retention')}</button>
            </div>
            <p className="mt-1 text-xs text-text-2">{t('Default is 30 days. Older detail is moved to an archive and kept, not deleted.')}</p>
            <p className="text-xs text-text-2">{t('Daily and weekly digests can still use archived detail for up to 1 year.')}</p>
            {retention && <p className="text-xs" data-companion-retention-counts>{t('Shown in reports: {v}. Kept in the archive: {a}.', { v: retention.visible_records, a: retention.archived_records })}</p>}
            {!confirmClear ? (
              <button type="button" className="mt-1 text-xs underline" onClick={() => setConfirmClear(true)} data-companion-clear>{t('Clear activity reports from view')}</button>
            ) : (
              <div className="mt-1 text-xs" data-companion-clear-confirm>
                <span className="mr-1">{t('Clear these reports from view? They will be kept in an archive, not destroyed.')}</span>
                <button type="button" className="btn text-xs" onClick={() => void clearReports()} data-companion-clear-yes>{t('Yes, clear from view')}</button>
                <button type="button" className="ml-1 text-xs underline" onClick={() => setConfirmClear(false)}>{t('Cancel')}</button>
              </div>
            )}
          </div>
        </div>
      )}
      {notice && <p className="mt-2 text-sm text-success" data-companion-notice>{notice}</p>}
      {error && <p className="mt-2 text-sm text-danger" data-companion-error>{error}</p>}
    </section>
  )
}

export interface RetentionInfo {
  retain_days: number
  visible_records: number
  archived_records: number
  cleared_at?: string
}

export interface DigestOverrideEntry {
  seq: number
  start_utc: string
  mode: string
  minutes: number
  status: string
  outcome: string
}

export function DigestOverridesSection({ overrides, modeLabel }: { overrides?: DigestOverrideEntry[]; modeLabel: (m?: string) => string }) {
  const t = useT()
  if (!overrides || overrides.length === 0) return null
  return (
    <div className="mt-1" data-companion-digest-overrides>
      <div className="font-medium">{t('Offline parent unlocks')}</div>
      {overrides.map((o) => {
        const when = o.start_utc ? new Date(o.start_utc).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' }) : ''
        const accepted = o.status === 'accepted'
        return (
          <div key={o.seq + '-' + o.start_utc} data-digest-override={o.status}>
            {when ? when + ' — ' : ''}
            {accepted
              ? t('Unlocked ({m} min, {mode})', { m: o.minutes, mode: modeLabel(o.mode) })
              : t('Refused (wrong offline parent code)')}
          </div>
        )
      })}
    </div>
  )
}

export function WeeklyDigestSection({ weekly, modeLabel }: { weekly: WeeklyDigest; modeLabel: (m?: string) => string }) {
  const t = useT()
  return (
    <>
              <div className="mt-1 text-xs" data-companion-weekly-body={weekly.start_date + '_' + weekly.end_date}>
                <div data-companion-weekly-range>{t('{a} to {b}', { a: weekly.start_date, b: weekly.end_date })}</div>
                <div data-companion-weekly-used>{t('Play time used: {n} min', { n: weekly.play_used_min })}{' · '}{t('Time earned: {n} min', { n: weekly.earned_min })}</div>
                <div data-companion-weekly-modes>{t('School')}: {weekly.mode_minutes?.school ?? 0} {t('min')}{' · '}{t('Play')}: {weekly.mode_minutes?.play ?? 0} {t('min')}</div>
                {weekly.balance?.known && <div data-companion-weekly-balance>{t('{n} min left in total', { n: weekly.balance.balance_min ?? 0 })}</div>}
                {weekly.records === 0 && weekly.requests.length === 0 && weekly.bonuses.length === 0 && weekly.overrides.length === 0 && weekly.play_used_min === 0 && (
                  <p className="text-text-2" data-companion-weekly-empty>{t('Nothing reported for this week yet.')}</p>
                )}
                <div className="mt-1 grid gap-3 sm:grid-cols-3">
                  <div><div className="font-medium">{t('Apps')}</div>{weekly.apps.map((a) => <div key={a.name} data-weekly-app={a.name}>{a.name}: {a.minutes} {t('min')}</div>)}</div>
                  <div><div className="font-medium">{t('Games')}</div>{weekly.games.map((a) => <div key={a.name} data-weekly-game={a.name}>{a.name}: {a.minutes} {t('min')}</div>)}</div>
                  <div><div className="font-medium">{t('Sites')}</div>{weekly.sites.map((a) => <div key={a.name} data-weekly-site={a.name}>{a.name}: {a.minutes} {t('min')}</div>)}</div>
                </div>
                <div className="mt-1" data-companion-weekly-requests>
                  <div className="font-medium">{t('Time requests')}</div>
                  {weekly.requests.length === 0 && <div className="text-text-2">{t('No time requests this week.')}</div>}
                  {weekly.requests.map((q) => <div key={q.request_id}>{q.date ? q.date + ' — ' : ''}{t('+{m} min request: {s}', { m: q.minutes, s: readableValue(q.status) })}{q.reason ? ' — ' + readableMessage(q.reason) : ''}</div>)}
                </div>
                {(weekly.chores?.length ?? 0) > 0 && (
                  <div className="mt-1" data-companion-weekly-chores>
                    <div className="font-medium">{t('Chores confirmed')}{' · '}{t('{n} min from chores', { n: weekly.chore_min ?? 0 })}</div>
                    {(weekly.chores ?? []).map((c, i) => <div key={c.decision_id + '-' + i}>{c.date ? c.date + ' — ' : ''}{c.label}: {t('+{m} min', { m: c.minutes })}</div>)}
                  </div>
                )}
                {weekly.bonuses.length > 0 && (
                  <div className="mt-1" data-companion-weekly-bonuses>
                    <div className="font-medium">{t('Parent bonuses')}</div>
                    {weekly.bonuses.map((b) => <div key={b.grant_id}>{b.date ? b.date + ' — ' : ''}{t('+{m} min bonus', { m: b.minutes })}{b.reason ? ': ' + readableMessage(b.reason) : ''}</div>)}
                  </div>
                )}
                {weekly.overrides.length > 0 && (
                  <div className="mt-1" data-companion-weekly-overrides>
                    <div className="font-medium">{t('Offline parent unlocks')}</div>
                    {weekly.overrides.map((o) => (
                      <div key={o.seq + '-' + o.start_utc} data-weekly-override={o.status}>
                        {o.date ? o.date + ' — ' : ''}{o.status === 'accepted' ? t('Unlocked ({m} min, {mode})', { m: o.minutes, mode: modeLabel(o.mode) }) : t('Refused (wrong offline parent code)')}
                      </div>
                    ))}
                  </div>
                )}
                <div className="mt-1" data-companion-weekly-days>
                  <div className="font-medium">{t('Day by day')}</div>
                  {weekly.days.map((d) => (
                    <div key={d.date} data-weekly-day={d.date}>{d.date}: {t('Play time used: {n} min', { n: d.play_used_min })}{' · '}{t('Time earned: {n} min', { n: d.earned_min })}</div>
                  ))}
                </div>
              </div>
    </>
  )
}
