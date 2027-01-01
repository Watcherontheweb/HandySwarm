import { ArrowLeftRight, Bot, CheckCircle2, ChevronDown, ChevronRight, ListChecks, Sparkles } from '../lib/icons'
import { useState } from 'react'
import ChoiceCard, { type ChoiceItem } from './ChoiceCard'
import { setupReviewValue } from '../lib/setupLabels'
import type { SetupAnswers, SetupPath, SetupQuestion, SetupReviewLine, SetupWizardResponse } from '../lib/nodeSetupWizardApi'

type T = (s: string) => string

const TRAINING_OPTIONS = [
  { value: 'later', label: 'Not right now' },
  { value: 'interested', label: 'I am interested in training later' },
  { value: 'skip', label: 'Skip training' },
]

const SPECIALISTS = [
  { value: 'research', label: 'Research Specialist' },
  { value: 'coding', label: 'Coding Specialist' },
  { value: 'reasoning', label: 'Deep Reasoning Specialist' },
]

const AI_STEPS = ['use_cases', 'frontman_style', 'engine_comfort', 'memory_backend', 'privacy', 'benchmarking']

function btn(active: boolean) {
  return 'rounded-lg border px-3.5 py-2 text-sm font-medium transition-colors ' + (active ? 'border-accent bg-accent text-white' : 'border-line bg-bg-2 text-text-0 hover:bg-bg-3')
}

export function SetupPathPicker({ data, onPick, t }: { data: SetupWizardResponse | null; onPick: (p: SetupPath) => void; t: T }) {
  const paths = data?.paths ?? [
    { id: 'ai', title: 'AI-Assisted Setup', description: 'Answer a few plain-English questions and the assistant prepares your settings for you to review.' },
    { id: 'guided', title: 'Guided Step-by-Step Setup', description: 'Click through each step yourself with clear buttons.' },
  ]
  return (
    <section className="space-y-4" data-setup-path-picker>
      <div>
        <h2 className="text-lg font-semibold text-text-0">{t('How would you like to set up?')}</h2>
        <p className="text-sm text-text-2">{t('Pick a path. You can switch between them any time before you finish.')}</p>
      </div>
      {data?.completed && (
        <div className="rounded-lg border border-success/40 bg-success/10 px-4 py-3 text-sm text-success" data-setup-completed-badge>
          {t('Setup was completed earlier. You can run it again to change your choices.')}
        </div>
      )}
      <div className="grid gap-4 sm:grid-cols-2">
        {paths.map((p) => (
          <button
            key={p.id}
            type="button"
            onClick={() => onPick(p.id as SetupPath)}
            data-setup-path-card={p.id}
            className="flex flex-col items-start gap-3 rounded-xl border border-line bg-bg-1 p-6 text-left hover:border-accent hover:bg-bg-3"
          >
            <span className="flex h-11 w-11 items-center justify-center rounded-full bg-accent/15 text-accent">
              {p.id === 'ai' ? <Bot size={24} /> : <ListChecks size={24} />}
            </span>
            <span className="text-lg font-semibold text-text-0">{t(p.title)}</span>
            <span className="text-sm text-text-2">{t(p.description)}</span>
          </button>
        ))}
      </div>
    </section>
  )
}

export function SetupSwitchBar({ path, onSwitch, onRestart, t }: { path: SetupPath; onSwitch: () => void; onRestart: () => void; t: T }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-bg-1 px-4 py-2.5" data-setup-switch-bar>
      <span className="text-sm text-text-1">
        {t('Current path')}: <strong className="text-text-0" data-setup-current-path={path}>{path === 'ai' ? t('AI-Assisted Setup') : t('Guided Step-by-Step Setup')}</strong>
      </span>
      <div className="flex gap-2">
        <button type="button" onClick={onSwitch} className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-sm text-text-0 hover:bg-bg-3" data-setup-switch-path>
          <ArrowLeftRight size={14} />
          {path === 'ai' ? t('Switch to Guided Step-by-Step') : t('Switch to AI-Assisted')}
        </button>
        <button type="button" onClick={onRestart} className="rounded-lg px-3 py-1.5 text-sm text-text-2 hover:text-text-0" data-setup-back-to-picker>
          {t('Choose a different path')}
        </button>
      </div>
    </div>
  )
}

function QuestionChoices({ q, answers, onChange, t, data }: { q: SetupQuestion; answers: SetupAnswers; onChange: (a: SetupAnswers) => void; t: T; data: SetupWizardResponse | null }) {
  const current = (answers as unknown as Record<string, unknown>)[q.id]
  const pick = (v: string) => {
    if (q.multi) {
      const list = Array.isArray(current) ? (current as string[]) : []
      const next = list.includes(v) ? list.filter((x) => x !== v) : [...list, v]
      onChange({ ...answers, [q.id]: next.length ? next : list })
    } else {
      onChange({ ...answers, [q.id]: v })
    }
  }
  const isActive = (v: string) => (q.multi ? Array.isArray(current) && (current as string[]).includes(v) : current === v)
  const choices: ChoiceItem[] = q.options.map((o) => ({
    id: o.value,
    pressed: isActive(o.value),
    onPick: () => pick(o.value),
    attrs: { 'data-setup-option': q.id + ':' + o.value },
    className: 'rounded-lg border p-3 text-left ' + (isActive(o.value) ? 'border-accent bg-accent/10' : 'border-line bg-bg-2 hover:bg-bg-3'),
    label: (
      <span className="block">
        <span className="block text-sm font-semibold text-text-0">{t(o.label)}</span>
        <span className="mt-0.5 block text-xs text-text-2">{t(o.description)}</span>
      </span>
    ),
  }))
  return (
    <ChoiceCard
      className="contents"
      layout="grid"
      choicesAttrs={{ 'data-setup-question': q.id }}
      attrs={{ 'data-choice-kind': 'setup' }}
      choices={choices}
      footer={q.id === 'engine_comfort' && answers.engine_comfort === 'pick' && (
        <label className="sm:col-span-2 text-sm text-text-1">
          {t('Engine')}
          <select
            className="ml-2 rounded-lg border border-line bg-bg-2 px-2 py-1 text-sm text-text-0"
            value={answers.engine_id || data?.selected_engine || ''}
            onChange={(e) => onChange({ ...answers, engine_id: e.target.value })}
            data-setup-engine-select
          >
            {(data?.engines ?? []).map((e) => (
              <option key={e.id} value={e.id}>{e.name}</option>
            ))}
          </select>
        </label>
      )}
    >
    </ChoiceCard>
  )
}

export function SetupAdvanced({ answers, onChange, t }: { answers: SetupAnswers; onChange: (a: SetupAnswers) => void; t: T }) {
  const [open, setOpen] = useState(false)
  return (
    <div className="rounded-lg border border-line bg-bg-1" data-setup-advanced>
      <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} className="flex w-full items-center gap-2 px-4 py-3 text-sm font-medium text-text-1 hover:text-text-0" data-setup-advanced-toggle>
        {open ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
        {t('Advanced')}
      </button>
      {open && (
        <div className="space-y-4 border-t border-line px-4 py-3" data-setup-advanced-panel>
          <div className="space-y-1.5">
            <div className="text-sm font-medium text-text-0">{t('Specialists to enable')}</div>
            <div className="flex flex-wrap gap-2">
              {SPECIALISTS.map((s) => {
                const on = answers.specialists.includes(s.value)
                return (
                  <button
                    key={s.value}
                    type="button"
                    disabled={answers.frontman_style === 'frontman_only'}
                    aria-pressed={on}
                    onClick={() => onChange({ ...answers, specialists: on ? answers.specialists.filter((x) => x !== s.value) : [...answers.specialists, s.value] })}
                    className={btn(on) + ' disabled:opacity-50'}
                    data-setup-specialist={s.value}
                  >
                    {t(s.label)}
                  </button>
                )
              })}
            </div>
          </div>
          {answers.memory_backend === 'honcho_external' && (
            <div className="grid gap-2 sm:grid-cols-2">
              <label className="text-sm text-text-1">
                {t('Honcho server address (this computer or home network)')}
                <input
                  className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-2 py-1.5 text-sm text-text-0"
                  value={answers.honcho_endpoint ?? ''}
                  placeholder="http://127.0.0.1:8000"
                  onChange={(e) => onChange({ ...answers, honcho_endpoint: e.target.value })}
                  data-setup-honcho-endpoint
                />
              </label>
              <label className="text-sm text-text-1">
                {t('Honcho workspace')}
                <input
                  className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-2 py-1.5 text-sm text-text-0"
                  value={answers.honcho_workspace_id ?? ''}
                  onChange={(e) => onChange({ ...answers, honcho_workspace_id: e.target.value })}
                  data-setup-honcho-workspace
                />
              </label>
            </div>
          )}
          <div className="space-y-1.5">
            <div className="text-sm font-medium text-text-0">{t('Model training')}</div>
            <div className="flex flex-wrap gap-2">
              {TRAINING_OPTIONS.map((o) => (
                <button key={o.value} type="button" aria-pressed={answers.training === o.value} onClick={() => onChange({ ...answers, training: o.value })} className={btn(answers.training === o.value)} data-setup-training={o.value}>
                  {t(o.label)}
                </button>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

export function SetupAIInterview({
  data, answers, onChange, stepIndex, onStepIndex, message, assistantMode, busy, onReview, t,
}: {
  data: SetupWizardResponse | null
  answers: SetupAnswers
  onChange: (a: SetupAnswers) => void
  stepIndex: number
  onStepIndex: (i: number) => void
  message: string
  assistantMode: string
  busy: boolean
  onReview: () => void
  t: T
}) {
  const questions = data?.questions ?? []
  const q = questions[stepIndex]
  return (
    <section className="space-y-4" data-setup-ai-interview data-setup-ai-step={stepIndex}>
      <div className="flex items-start gap-3 rounded-xl border border-accent/30 bg-accent/5 p-4" data-setup-assistant-message>
        <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-accent/15 text-accent"><Sparkles size={18} /></span>
        <div>
          <div className="text-xs font-medium uppercase text-text-2" data-setup-assistant-mode={assistantMode}>
            {assistantMode === 'local_model' ? t('Setup assistant (helped by your local model)') : t('Setup assistant (built-in guide)')}
          </div>
          <p className="mt-1 text-sm text-text-0">{message ? t(message) : t("Hi! I'll ask a few short questions and then show you everything I'm about to set up before changing anything.")}</p>
        </div>
      </div>
      {q && (
        <div className="rounded-xl border border-line bg-bg-1 p-6 space-y-4">
          <div className="text-xs text-text-2">{t('Question')} {stepIndex + 1} / {questions.length}</div>
          <h2 className="text-lg font-semibold text-text-0">{t(q.prompt)}</h2>
          <p className="text-sm text-text-2">{t(q.help)}</p>
          <QuestionChoices q={q} answers={answers} onChange={onChange} t={t} data={data} />
          <div className="flex items-center justify-between pt-2">
            <button type="button" disabled={stepIndex === 0 || busy} onClick={() => onStepIndex(stepIndex - 1)} className="rounded-lg border border-line bg-bg-2 px-4 py-2 text-sm text-text-0 hover:bg-bg-3 disabled:opacity-50" data-setup-ai-back>
              {t('Back')}
            </button>
            {stepIndex < questions.length - 1 ? (
              <button type="button" disabled={busy} onClick={() => onStepIndex(stepIndex + 1)} className="rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white hover:opacity-90 disabled:opacity-50" data-setup-ai-next>
                {t('Next')}
              </button>
            ) : (
              <button type="button" disabled={busy} onClick={onReview} className="rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white hover:opacity-90 disabled:opacity-50" data-setup-ai-review>
                {t('Review my settings')}
              </button>
            )}
          </div>
        </div>
      )}
      <SetupAdvanced answers={answers} onChange={onChange} t={t} />
    </section>
  )
}

export function SetupGuidedPreferences({ data, answers, onChange, onReview, busy, t }: { data: SetupWizardResponse | null; answers: SetupAnswers; onChange: (a: SetupAnswers) => void; onReview: () => void; busy: boolean; t: T }) {
  return (
    <section className="rounded-xl border border-line bg-bg-1 p-6 space-y-5" data-setup-guided-preferences>
      <div>
        <h2 className="text-lg font-semibold text-text-0">{t('Your Preferences')}</h2>
        <p className="text-sm text-text-2">{t('Choose each setting yourself. Nothing changes until you confirm on the review screen.')}</p>
      </div>
      {(data?.questions ?? []).map((q, i) => (
        <div key={q.id} className="space-y-2">
          <div className="text-sm font-semibold text-text-0">{i + 1}. {t(q.prompt)}</div>
          <QuestionChoices q={q} answers={answers} onChange={onChange} t={t} data={data} />
        </div>
      ))}
      <SetupAdvanced answers={answers} onChange={onChange} t={t} />
      <div className="flex justify-end">
        <button type="button" disabled={busy} onClick={onReview} className="rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white hover:opacity-90 disabled:opacity-50" data-setup-guided-review>
          {t('Review & Confirm')}
        </button>
      </div>
    </section>
  )
}

const ADJUST_STEP: Record<string, number> = { use_cases: 0, engine: 1, frontman: 2, memory: 3, privacy: 4, benchmarking: 5, training: 5 }

export function SetupReview({ review, path, busy, onAdjust, onConfirm, onBack, t }: { review: SetupReviewLine[]; path: SetupPath; busy: boolean; onAdjust: (step: number) => void; onConfirm: () => void; onBack: () => void; t: T }) {
  return (
    <section className="rounded-xl border border-line bg-bg-1 p-6 space-y-4" data-setup-review>
      <div>
        <h2 className="flex items-center gap-2 text-lg font-semibold text-text-0"><CheckCircle2 size={20} className="text-success" />{t('Review & Confirm')}</h2>
        <p className="text-sm text-text-2">{t('Here is everything that will be set up. Change anything you like, then confirm to apply it all at once.')}</p>
      </div>
      <ul className="divide-y divide-line rounded-lg border border-line">
        {review.map((r) => (
          <li key={r.id} className="flex items-start justify-between gap-2 px-4 py-3" data-setup-review-line={r.id}>
            <div className="min-w-0 break-words">
              <div className="text-xs uppercase text-text-2">{t(r.label)}</div>
              <div className="text-sm text-text-0">{setupReviewValue(r.id, r.value)}</div>
            </div>
            <button type="button" onClick={() => onAdjust(ADJUST_STEP[r.id] ?? 0)} className="shrink-0 whitespace-nowrap text-sm font-medium text-accent hover:underline" data-setup-adjust={r.id}>
              {t('Change')}
            </button>
          </li>
        ))}
      </ul>
      <div className="flex items-center justify-between pt-2">
        <button type="button" disabled={busy} onClick={onBack} className="rounded-lg border border-line bg-bg-2 px-4 py-2 text-sm text-text-0 hover:bg-bg-3 disabled:opacity-50" data-setup-review-back>
          {t('Back')}
        </button>
        <button type="button" disabled={busy} onClick={onConfirm} className="rounded-lg bg-success px-4 py-2 text-sm font-semibold text-white hover:opacity-90 disabled:opacity-50" data-setup-confirm data-setup-confirm-path={path}>
          {busy ? t('Applying...') : t('Confirm & Apply Settings')}
        </button>
      </div>
    </section>
  )
}

export { AI_STEPS }
