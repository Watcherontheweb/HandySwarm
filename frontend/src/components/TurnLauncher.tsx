import { useState } from 'react'
import { BACKEND } from '../lib/api'
import { useT } from '../lib/i18n'
import { requestTurn, signedTurnPost, turnRefusalMessage } from '../lib/turnApi'
import TurnStream from './TurnStream'

/**
 * How a person starts a turn from a chat (G4-14): type a prompt and press Ask. The page asks the GUI backend to start
 * the turn and then shows its stream with the Cancel button (TurnStream). A turn starts only on that press; nothing
 * here starts one by itself, retries, or waits.
 */
export async function askTurn(post: (path: string, body: unknown) => Promise<unknown>, conversation: string, prompt: string): Promise<string> {
  const text = prompt.trim()
  if (!text) throw new Error('Nothing to ask')
  // The node makes the lease token, position and idempotency key itself and fills who is asking from its own session.
  return requestTurn(post, { conversation, prompt: text })
}

export function TurnLauncherView({ draft, turnId, error, busy, onDraft, onAsk, t }: {
  draft: string; turnId: string | null; error: string | null; busy: boolean
  onDraft: (v: string) => void; onAsk: () => void; t: (s: string) => string
}) {
  return (
    <div className="flex flex-col gap-2 px-4 pb-2 text-sm" data-turn-launcher>
      {turnId && <TurnStream key={turnId} turnId={turnId} />}
      {error && <p className="font-semibold" role="status" data-turn-error>{t(error)}</p>}
      <div className="flex items-end gap-2">
        <textarea value={draft} onChange={(e) => onDraft(e.target.value)} rows={1} placeholder={t('Ask the agent')}
          className="flex-1 resize-none rounded-md border border-line bg-bg-3 px-2 py-1 outline-none" data-turn-prompt />
        <button type="button" onClick={onAsk} disabled={!draft.trim() || busy} className="rounded-md bg-accent px-2 py-1 font-semibold text-white disabled:opacity-40" data-turn-ask>{t('Ask')}</button>
      </div>
    </div>
  )
}

/** The sentence for a request that was refused: what the call threw when it is one of the sentences, else the fallback. */
export function launcherRefusal(x: unknown): string {
  const m = x instanceof Error ? x.message : ''
  return KNOWN.has(m) ? m : turnRefusalMessage(null)
}
const KNOWN: ReadonlySet<string> = new Set([
  'A newer request replaced this one.', 'Your session has ended. Please sign in again.', 'Your session could not be confirmed. Please sign in again.',
  'The assistant is not available right now.', 'The assistant is busy; please ask again in a moment.', 'This request was already answered.',
  'You do not have permission to ask the assistant here.', 'This conversation is not ready for a request yet.', 'The assistant could not do that.',
  'The request could not be understood.', 'That turn is no longer available.', 'The turn could not be run.',
])

/** The launcher for one conversation; it renders nothing unless the Go backend serves the turn routes. */
export default function TurnLauncher({ conversation }: { conversation: string }) {
  const t = useT()
  const [draft, setDraft] = useState('')
  const [turnId, setTurnId] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  if (BACKEND !== 'go') return null
  const onAsk = () => {
    setBusy(true)
    setError(null)
    askTurn(signedTurnPost, conversation, draft).then(
      (id) => { setTurnId(id); setDraft(''); setBusy(false) },
      (x: unknown) => { setError(launcherRefusal(x)); setBusy(false) },
    )
  }
  return <TurnLauncherView draft={draft} turnId={turnId} error={error} busy={busy} onDraft={setDraft} onAsk={onAsk} t={t} />
}
