import { useEffect, useRef, useState } from 'react'
import { api, BACKEND } from '../lib/api'
import { getLocale, useT } from '../lib/i18n'
import type { ReportType } from '../lib/support'

export interface FollowupAnswer { kind?: string; question: string; answer: string }
interface Question {
  id: string
  kind: string
  question: string
  choices?: string[]
  next?: string
  branches?: Record<string, string>
}
interface Reply {
  source: 'model' | 'fallback'
  reason?: string
  category?: string
  questions: Question[]
  model_diagnostics?: string
}

const offline: Question[] = [
  { id: 'steps', kind: 'steps', question: 'Can you walk us through what you did, step by step, just before this happened?', next: 'expected' },
  { id: 'expected', kind: 'expected', question: 'What did you expect to happen, and what happened instead?', next: 'error' },
  { id: 'error', kind: 'error', question: 'Did you see an error message? If so, what exactly did it say?' },
]

export function nextSupportQuestion(q: Question, answer: string): string {
  if (q.branches && Object.prototype.hasOwnProperty.call(q.branches, answer)) return q.branches[answer]
  return q.next ?? ''
}

export default function SupportFollowups({ request, type, what, trying, onChange, onDiagnostics, primary, secondary, field }: {
  request: number
  type: ReportType
  what: string
  trying: string
  onChange: (answers: FollowupAnswer[]) => void
  onDiagnostics: (text: string) => void
  primary: string
  secondary: string
  field: string
}) {
  const t = useT()
  const [phase, setPhase] = useState<'idle' | 'loading' | 'asking' | 'done' | 'skipped'>('idle')
  const [questions, setQuestions] = useState<Question[]>([])
  const [current, setCurrent] = useState('')
  const [answer, setAnswer] = useState('')
  const [source, setSource] = useState<'model' | 'fallback'>('fallback')
  const [reason, setReason] = useState('')
  const answers = useRef<FollowupAnswer[]>([])
  const count = useRef(0)
  const seq = useRef(0)
  const latest = useRef({ type, what, trying, onChange, onDiagnostics })
  latest.current = { type, what, trying, onChange, onDiagnostics }

  useEffect(() => {
    if (request === 0) return
    const my = ++seq.current
    const v = latest.current
    setPhase('loading')
    answers.current = []
    count.current = 0
    v.onChange([])
    v.onDiagnostics('')
    let timer: number | undefined
    const timeout = new Promise<never>((_, reject) => { timer = window.setTimeout(() => reject(new Error('timeout')), 11000) })
    const load = BACKEND === 'go'
      ? api.post<Reply>('/support/followups', { type: v.type, what_happened: v.what, trying_to_do: v.trying, language: getLocale() })
      : Promise.reject(new Error('offline'))
    void Promise.race([load, timeout]).catch((): Reply => ({ source: 'fallback', reason: 'error', questions: offline }))
      .then((r) => {
        if (my !== seq.current) return
        const qs = r.questions?.length ? r.questions : offline
        setQuestions(qs)
        setCurrent(qs[0].id)
        setAnswer('')
        setSource(r.source)
        setReason(r.reason ?? '')
        latest.current.onDiagnostics(r.model_diagnostics ?? '')
        setPhase('asking')
      }).finally(() => window.clearTimeout(timer))
  }, [request])

  useEffect(() => () => { seq.current++ }, [])

  if (phase === 'idle') return null
  if (phase === 'loading') {
    return <div className="rounded-xl border border-line bg-bg-0/60 p-3 text-sm text-text-1" data-followups="loading" role="status">
      <span>{t('Let me ask a couple of quick questions to help us understand…')}</span>
      <button type="button" className="ml-2 underline" onClick={() => { seq.current++; setPhase('skipped') }}>{t('Skip questions')}</button>
    </div>
  }
  if (phase === 'skipped' || phase === 'done') {
    return <p className="text-xs text-text-2" data-followups={phase}>
      {phase === 'done' ? t('Thanks, that helps. You can check everything in the preview.') : t('Questions skipped. You can still send your report.')}
    </p>
  }

  const q = questions.find((item) => item.id === current)
  if (!q) return null

  const advance = (raw: string) => {
    const value = raw.trim()
    if (value) {
      answers.current = [...answers.current, { kind: q.kind, question: q.question, answer: value }]
      onChange(answers.current)
    }
    count.current++
    // An unanswered question follows the default path.
    const next = value ? nextSupportQuestion(q, value) : (q.next ?? '')
    setAnswer('')
    if (!next || count.current >= 5 || !questions.some((item) => item.id === next)) setPhase('done')
    else setCurrent(next)
  }

  return <section className="space-y-2 rounded-xl border border-line bg-bg-0/60 p-3" data-followups="asking" aria-live="polite">
    <p className="text-xs text-text-2">
      {source === 'model'
        ? t('Your AI model suggested a few optional questions. Answer only what you like.')
        : type === 'suggestion'
          ? t('Here are a couple of optional questions about your idea.')
          : t('Here are a few optional questions to help us track this down.')}
    </p>
    {source === 'fallback' && reason && type === 'bug' && (
      <p className="text-xs text-text-2">{t('HandySwarm could not use your AI model for these questions.')} {reason !== 'invalid' && t('We added details about the model connection, which you can check or remove below.')}</p>
    )}
    <label className="block text-sm font-semibold text-text-0">
      {t(q.question)}
      <textarea className={field} rows={2} maxLength={1500} value={answer} onChange={(e) => {
        setAnswer(e.target.value)
        const value = e.target.value.trim()
        onChange(value ? [...answers.current, { kind: q.kind, question: q.question, answer: value }] : answers.current)
      }} data-followup-answer />
    </label>
    {!!q.choices?.length && <div className="flex flex-wrap gap-2">
      {q.choices.map((c) => <button type="button" key={c} className={secondary} onClick={() => advance(c)}>{t(c)}</button>)}
    </div>}
    <div className="flex flex-wrap justify-end gap-2">
      <button type="button" className={secondary} onClick={() => { seq.current++; setPhase('skipped') }} data-followup-skip-all>{t('Skip questions')}</button>
      <button type="button" className={primary} onClick={() => advance(answer)} data-followup-next>{answer.trim() ? t('Next') : t('Skip this question')}</button>
    </div>
  </section>
}
