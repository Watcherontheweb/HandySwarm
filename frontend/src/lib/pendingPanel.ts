import { viewPending, type PendingAnswer, type PendingView } from './pending'

/**
 * The sidebar's pending panel (G3-58m): when it shows and what its buttons do. The GUI backend asks the node for the list;
 * nothing here polls, so there is no timer and no clock.
 */
export const PENDING_LIST_PATH = '/pending/list'

export type PanelInput = { status: 'loading' } | { status: 'error' } | { status: 'ready'; answer: PendingAnswer }
export type PanelState = { kind: 'hidden' } | { kind: 'view'; view: PendingView }

/** Hidden while loading, on any error and when nothing is waiting; otherwise the node's list, shaped for the view. */
export function panelState(i: PanelInput): PanelState {
  if (i.status !== 'ready') return { kind: 'hidden' }
  if (i.answer.changes.length === 0 && i.answer.notices.length === 0) return { kind: 'hidden' }
  return { kind: 'view', view: viewPending(i.answer) }
}
