import { useState } from 'react'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { useStore } from '../store'

export interface IntakeBrief { goal: string; context?: string; constraints?: string; deliverable?: string; done_when?: string; output_format?: string }
export interface IntakeAnswer { question: string; answer: string; default?: boolean; typed?: boolean }
export interface IntakeView {
  id: string
  job_id?: string
  requester_id: string
  channel_id: string
  status: 'understanding' | 'asking' | 'done' | 'fallback'
  original: string
  brief?: IntakeBrief
  brief_text?: string
  answers?: IntakeAnswer[]
  asked: boolean
  timed_out?: boolean
  used_defaults?: boolean
  note?: string
  model?: string
  latency_ms: number
  edited?: boolean
  edited_brief?: string
}

const LABELS: [keyof IntakeBrief, string][] = [
  ['goal', 'Goal'], ['context', 'Context'], ['constraints', 'Constraints'], ['deliverable', 'Deliverable'], ['done_when', 'Done when'], ['output_format', 'Output format'],
]

/** Collapsible "Understood as…" panel showing how intake rewrote a request, with "Edit and resend". */
export default function IntakePanel({ view, channelId, meId }: { view: IntakeView; channelId: string; meId?: string }) {
  const t = useT()
  const send = useStore((s) => s.send)
  const [editing, setEditing] = useState(false)
  const mine = Boolean(meId) && meId === view.requester_id
  const shownBrief = view.edited_brief || view.brief_text || ''
  const [draft, setDraft] = useState(shownBrief)
  if (view.status === 'understanding') {
    return <div className="mt-1.5 text-xs italic text-text-2" data-intake-panel data-intake-status="understanding">{t('Understanding your request…')}</div>
  }
  if (view.status === 'asking') {
    return <div className="mt-1.5 text-xs italic text-text-2" data-intake-panel data-intake-status="asking">{t('A few quick questions before starting…')}</div>
  }
  if (view.status === 'fallback' || !view.brief) {
    return view.note ? <div className="mt-1.5 text-xs text-text-2" data-intake-panel data-intake-status="fallback">{t(view.note)}</div> : null
  }
  const resend = async () => {
    const text = draft.trim()
    if (!text) return
    try { await api.post('/intake/' + encodeURIComponent(view.id) + '/edited', { brief: text }) } catch { /* the resend still goes out */ }
    await send(channelId, text, undefined, true)
    setEditing(false)
  }
  return (
    <details className="mt-1.5 max-w-[580px] rounded-md border border-line bg-bg-1 px-3 py-1.5 text-xs" data-intake-panel data-intake-status="done">
      <summary className="cursor-pointer text-text-1" data-intake-summary>{t('Understood as…')} <span className="text-text-2">{view.brief.goal}</span></summary>
      <dl className="mt-1.5 flex flex-col gap-1" data-intake-brief>
        {LABELS.map(([k, label]) => view.brief?.[k] ? (
          <div key={k}><span className="text-text-2">{t(label)}: </span><span className="text-text-0">{view.brief[k]}</span></div>
        ) : null)}
      </dl>
      {view.answers && view.answers.length > 0 && (
        <ul className="mt-1.5 text-text-2" data-intake-answers>
          {view.answers.map((a, i) => <li key={i}>{a.question} → {a.answer}{a.default ? ' (' + t('recommended choice') + ')' : ''}</li>)}
        </ul>
      )}
      {view.note && <p className="mt-1.5 text-warn" data-intake-note>{t(view.note)}</p>}
      <p className="mt-1.5 text-text-2" data-intake-original>{t('Your original request')}: {view.original}</p>
      {view.edited && <p className="mt-1 text-text-2" data-intake-edited>{t('You edited this brief.')}</p>}
      {mine && !editing && (
        <button type="button" className="mt-1.5 text-accent underline" data-intake-edit onClick={() => { setDraft(shownBrief); setEditing(true) }}>{t('Edit and resend')}</button>
      )}
      {mine && editing && (
        <div className="mt-1.5 flex flex-col gap-1" data-intake-editor>
          <textarea value={draft} onChange={(e) => setDraft(e.target.value)} rows={6} className="w-full rounded-md border border-line bg-bg-2 p-2 text-xs" data-intake-edit-text />
          <div className="flex gap-2">
            <button type="button" className="rounded-md bg-accent px-2 py-1 text-white" data-intake-resend onClick={() => { void resend() }}>{t('Resend as written')}</button>
            <button type="button" className="rounded-md border border-line px-2 py-1" onClick={() => setEditing(false)}>{t('Cancel')}</button>
          </div>
        </div>
      )}
    </details>
  )
}
