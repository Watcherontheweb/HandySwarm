import { signPoP } from './pop'

/**
 * Pending changes and notices (plan 3.4, G3-58). The node decides which pending changes the signed-in person may
 * approve (Eligible, G3-31) and which notices they have; this file only asks, and shapes the answer for the panel.
 * Nothing here decides anything. Ages are a count of offers issued since the change was authored, never a time, so
 * there is no clock and no timer in this file.
 */
export const PENDING_PATH = '/v1/pending/list'
/** The method label of the pending family in a proof of possession (api/pending.go). */
export const PENDING_METHOD = 'pending'
/** Shown on a shared-tier session instead of the approve and decline buttons. */
export const APPROVE_FROM_PHONE = 'approve from your phone'

export interface PendingChange { entry: string; kind: string; author: string; subject: string; offers_since: number }
export interface PendingNotice { id: string; kind: string; text: string; banner: boolean }
export interface PendingAnswer { changes: PendingChange[]; notices: PendingNotice[]; shared_device: boolean }
export interface PendingRequest { session_id: string; nonce: string; sig: string }

/** The request body: the session id, a fresh node nonce and the session key's proof for the pending path. */
export async function pendingBody(key: CryptoKey, sessionId: string, getNonce: () => Promise<string>, subtle?: SubtleCrypto): Promise<PendingRequest> {
  const nonce = await getNonce()
  return { session_id: sessionId, nonce, sig: await signPoP(key, nonce, PENDING_METHOD, PENDING_PATH, subtle) }
}

export async function fetchPending(post: (path: string, body: unknown) => Promise<PendingAnswer>, body: PendingRequest): Promise<PendingAnswer> {
  return post(PENDING_PATH, body)
}

/** "N offers since": a count, with no unit of time. */
export function ageText(offersSince: number): string {
  const n = Number.isFinite(offersSince) && offersSince > 0 ? Math.floor(offersSince) : 0
  return n === 1 ? '1 offer since' : n + ' offers since'
}

export interface PendingRow { entry: string; kind: string; author: string; subject: string; age: string }
export interface PendingView { rows: PendingRow[]; notices: PendingNotice[]; banners: PendingNotice[]; shared: boolean }

/** Shapes the node's answer for the panel: rows in the node's order, notices in the node's order, banners picked out. */
export function viewPending(a: PendingAnswer): PendingView {
  const rows = a.changes.map((c) => ({ entry: c.entry, kind: c.kind, author: c.author, subject: c.subject, age: ageText(c.offers_since) }))
  return { rows, notices: a.notices, banners: a.notices.filter((n) => n.banner), shared: a.shared_device }
}

export type RowActions = { kind: 'buttons' } | { kind: 'phone'; text: string }

/** On a shared-tier session a row offers no buttons, only the phone text. */
export function rowActions(v: PendingView, _row: PendingRow): RowActions {
  return v.shared ? { kind: 'phone', text: APPROVE_FROM_PHONE } : { kind: 'buttons' }
}
