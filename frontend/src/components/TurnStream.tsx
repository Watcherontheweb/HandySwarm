import { readableMessage } from '../lib/displayLabels'
import CapabilitySetupButton from './CapabilitySetupButton'
import { useEffect, useReducer, useRef } from 'react'
import { BACKEND } from '../lib/api'
import { useT } from '../lib/i18n'
import { LEAD_MODEL_LABEL } from '../lib/swarmChat'
import { cancelTurn, cancelVisible, initialTurn, openTurnStream, readTurnEvents, signedTurnPost, turnReduce, turnRefusalMessage, type TurnEvent, type TurnState } from '../lib/turnApi'
import { reportTurnEvent } from '../lib/toolProposals'

/**
 * The text of one turn as it arrives, with a Cancel button while the turn runs (G4-11). Cancel calls the node at once:
 * no confirm dialog, no delay, no debounce. The view is plain markup over a state (TurnStreamView) so it is tested
 * without a browser; TurnStream below feeds it from the stream.
 */
export function TurnStreamView({ state, onCancel, t }: { state: TurnState; onCancel: () => void; t: (s: string) => string }) {
  const r = state.route
  return (
    <div className="flex flex-col gap-2 text-sm" data-turn-stream data-turn-status={state.status}>
      {r && (
        <div
          className="inline-flex w-fit items-center gap-1.5 rounded-full border border-line bg-bg-3 px-2.5 py-0.5 text-xs text-text-1"
          title={readableMessage(r.reason) || r.role_label}
          data-turn-route={r.handler}
          data-turn-delegated={r.delegated ? 'true' : 'false'}
          data-turn-fallback={r.fallback ? 'true' : 'false'}
        >
          <span className={r.delegated ? 'font-semibold text-accent' : r.fallback ? 'font-semibold text-warning' : 'font-semibold text-text-0'}>
            {r.delegated ? t(LEAD_MODEL_LABEL) + ' → ' + r.role_label : r.fallback ? t('Lead model (fallback)') : t(LEAD_MODEL_LABEL)}
          </span>
          {r.model && <span className="text-text-2">· {r.model}</span>}
        </div>
      )}
      {r?.capability?.plain_summary && (
        <div className={'rounded-lg border p-2.5 text-xs ' + (r.capability.setup_needs_you ? 'border-amber-500/40 bg-amber-500/10 text-amber-100' : 'border-line bg-bg-2 text-text-1')} data-capability-notice role="status">
          <div>{r.capability.plain_summary}</div>
          {(r.capability.gaps ?? []).map((g) => (
            <div key={g.capability} className="mt-1 space-y-0.5" data-capability-gap={g.capability}>
              {g.message !== r.capability?.plain_summary?.split(' ')[0] && <div>{g.message}</div>}
              <div>{g.recommendation}</div>
              {g.alternatives && g.alternatives.length > 0 && <div>{t('Engines that can do this:')} {g.alternatives.join(', ')}</div>}
              {g.setup_offer && <div data-capability-setup-offer>{g.setup_offer}</div>}
              {g.setup_offer && <CapabilitySetupButton engineId={r.capability?.chosen_engine ?? ''} capability={g.capability} t={t} />}
            </div>
          ))}
        </div>
      )}
      <p className="whitespace-pre-wrap" data-turn-text>{state.chunks.join('')}</p>
      {state.status === 'failed' && <p className="font-semibold" role="status" data-turn-failed>{t(streamFailureSentence(state.error))}</p>}
      {state.status === 'canceled' && <p className="text-muted" role="status" data-turn-was-canceled>{t('Canceled')}</p>}
      {state.status === 'done' && <span hidden data-turn-done />}
      {cancelVisible(state) && (
        <button type="button" onClick={onCancel} className="self-start rounded-md border border-line px-2 py-1" data-turn-cancel>{t('Cancel')}</button>
      )}
    </div>
  )
}

/** The sentence a failed turn shows: the plain sentence of its refusal code; the page's own fixed texts stay as they are. */
export function streamFailureSentence(error: string | null): string {
  if (error === 'The stream was lost' || error === 'Cancel did not reach the node') return error
  return turnRefusalMessage(error)
}

/**
 * Passes on every event of a turn stream unchanged, and tells the chat about each one (G5-27b), so the chat can read
 * the open tool proposals again when a turn ends. A stream that breaks before its end is reported as failed. Nothing
 * here waits or repeats.
 */
export async function* forwardTurnEvents(events: AsyncIterable<TurnEvent>): AsyncGenerator<TurnEvent> {
  let ended = false
  try {
    for await (const ev of events) {
      reportTurnEvent(ev)
      if (ev.type === 'done' || ev.type === 'failed' || ev.type === 'canceled') ended = true
      yield ev
    }
  } catch (e) {
    if (!ended) reportTurnEvent({ type: 'failed' })
    throw e
  }
}

/** Streams turn turnId. A turn the page has just requested is running until the stream says otherwise. */
export default function TurnStream({ turnId }: { turnId: string }) {
  const t = useT()
  const [state, dispatch] = useReducer(turnReduce, initialTurn)
  const id = useRef(turnId)
  useEffect(() => {
    if (BACKEND !== 'go') return
    id.current = turnId
    const abort = new AbortController()
    dispatch({ type: 'requested' })
    ;(async () => {
      try {
        for await (const ev of forwardTurnEvents(readTurnEvents(await openTurnStream(turnId, abort.signal)))) dispatch(ev)
      } catch {
        if (!abort.signal.aborted) dispatch({ type: 'failed', error: 'The stream was lost' })
      }
    })()
    return () => abort.abort()
  }, [turnId])
  const onCancel = () => { void cancelTurn(signedTurnPost, id.current).catch(() => dispatch({ type: 'failed', error: 'Cancel did not reach the node' })) }
  return <TurnStreamView state={state} onCancel={onCancel} t={t} />
}
