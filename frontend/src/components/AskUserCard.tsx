import { useState } from 'react'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import type { ToolCall } from '../lib/types'
import ChoiceCard from './ChoiceCard'

interface AskArgs { question?: string; options?: string[]; allow_custom?: boolean; recommended?: number }

function parseArgs(call: ToolCall): { question: string; options: string[]; allowCustom: boolean; recommended: number } {
  try {
    const a = JSON.parse(call.args || '{}') as AskArgs
    return {
      question: typeof a.question === 'string' ? a.question : '',
      options: Array.isArray(a.options) ? a.options.filter((o) => typeof o === 'string') : [],
      allowCustom: a.allow_custom === true, recommended: typeof a.recommended === 'number' ? a.recommended : -1,
    }
  } catch {
    return { question: '', options: [], allowCustom: false, recommended: -1 }
  }
}

function answeredText(call: ToolCall): string {
  try {
    const r = JSON.parse(call.result || '{}') as { answer?: string }
    if (typeof r.answer === 'string') return r.answer
  } catch { /* plain text result */ }
  return call.result || ''
}

/** The choice card for one ask_user question. Answering needs no passkey: it runs nothing. */
export default function AskUserCard({ call, jobId, canAnswer }: { call: ToolCall; jobId: string; canAnswer: boolean }) {
  const t = useT()
  const { question, options, allowCustom, recommended } = parseArgs(call)
  const [custom, setCustom] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const waiting = call.status === 'waiting'
  const base = '/jobs/' + encodeURIComponent(jobId) + '/questions/' + encodeURIComponent(call.id)
  const send = async (body: { option?: number; text?: string }, dismiss = false) => {
    if (busy) return
    setBusy(true)
    setError('')
    try {
      await api.post(base + (dismiss ? '/dismiss' : '/answer'), body)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  let outcome: string | null = null
  if (!waiting) {
    if (call.status === 'finished' || call.status === 'ok') outcome = t('Answered') + ': ' + answeredText(call)
    else if (call.status === 'expired') outcome = t('No answer: the question timed out.')
    else if (call.status === 'cancelled') outcome = t('The question was closed without an answer.')
    else outcome = t('The question could not be asked.')
  }
  return (
    <ChoiceCard
      className="mt-1.5 flex max-w-[580px] flex-col gap-2 rounded-md border border-accent/40 bg-bg-1 p-3 text-sm"
      attrs={{ 'data-ask-card': call.id, 'data-ask-status': call.status, 'data-choice-kind': 'ask' }}
      title={<span data-ask-question>{question}</span>}
      layout="row"
      choices={waiting ? options.map((o, i) => ({
        id: String(i),
        label: i === recommended ? <>{o} <span className="ml-1 text-[10px] text-accent" data-ask-recommended>({t('recommended')})</span></> : o,
        disabled: busy || !canAnswer,
        attrs: { 'data-ask-option': String(i) },
        className: 'rounded-md border border-line bg-bg-2 px-2.5 py-1 text-left text-text-0 hover:border-accent disabled:opacity-40',
        onPick: () => { void send({ option: i }) },
      })) : []}
      footer={
        <>
          {waiting && allowCustom && (
            <form className="flex gap-1" data-ask-custom onSubmit={(e) => { e.preventDefault(); void send({ text: custom }) }}>
              <input value={custom} onChange={(e) => setCustom(e.target.value)} disabled={busy || !canAnswer} placeholder={t('Type your own answer')}
                className="min-w-0 flex-1 rounded-md border border-line bg-bg-2 px-2 py-1 text-sm" data-ask-custom-input />
              <button type="submit" disabled={busy || !canAnswer || custom.trim() === ''} className="rounded-md bg-accent px-2 py-1 text-white disabled:opacity-40" data-ask-custom-send>{t('Send')}</button>
            </form>
          )}
          {waiting && canAnswer && (
            <button type="button" disabled={busy} onClick={() => { void send({}, true) }} className="self-start text-xs text-text-2 underline" data-ask-dismiss>{t('Dismiss')}</button>
          )}
          {waiting && !canAnswer && <p className="text-xs text-text-2" data-ask-other>{t('Waiting for the person who asked.')}</p>}
          {outcome && <p className="text-xs text-text-2" role="status" data-ask-outcome>{outcome}</p>}
          {error && <p className="text-xs text-danger" role="alert" data-ask-error>{error}</p>}
        </>
      }
    />
  )
}

