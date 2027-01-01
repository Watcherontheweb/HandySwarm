import type { AssertionBody, Prepared, ProofEnv } from './approvalRelay'

/**
 * The page's two calls for approving a risky tool call (G5-09). The node prepares the grant entry and answers its
 * entry-hash challenge; the card signs that challenge with the approver's own passkey; the node checks the assertion and
 * commits. The page never computes or signs an entry itself.
 *
 * DEFAULT: the node routes for tool grants (G5-05, G5-07) are not built yet, so the paths below are this slice's own
 * default, shaped like the D119 approval routes: the proof is for POST and the node's own path, carried in the
 * X-Skein-Pop-Nonce and X-Skein-Pop-Sig headers. Each call fetches a fresh nonce. Nothing here waits or retries: a
 * failure is thrown to the caller.
 */
export const PREPARE_GRANT_PATH = '/tool-grant/prepare'
export const DECIDE_GRANT_PATH = '/tool-grant/decide'
export const NODE_PREPARE_GRANT_TARGET = '/v1/tool-grant/prepare'
export const NODE_DECIDE_GRANT_TARGET = '/v1/tool-grant/decide'

export const GRANT_OPTIONS = ['once', 'time', 'always', 'modified', 'deny'] as const
export type GrantOption = (typeof GRANT_OPTIONS)[number]
/** An option a person can approve with (deny is not signed). */
export type ApproveOption = Exclude<GrantOption, 'deny'>

/** The longest a "for a while" grant may last, in minutes. */
export const MAX_MINUTES = 15

export type GrantEnv = ProofEnv

/** What the card asks the node to prepare. minutes is present only for the "time" option. */
export interface GrantAsk { proposal_id: string; option: ApproveOption; minutes?: number }

/** What the decide call carries. */
export interface DecideGrantBody { prepare_id: string; proposal_id: string; option: ApproveOption; minutes?: number; assertion: AssertionBody }

/** Whole minutes from 1 to MAX_MINUTES. */
export function validMinutes(n: unknown): boolean {
  return typeof n === 'number' && Number.isInteger(n) && n >= 1 && n <= MAX_MINUTES
}

async function proofHeaders(env: GrantEnv, target: string): Promise<Record<string, string>> {
  const nonce = await env.getNonce()
  return { 'X-Skein-Pop-Nonce': nonce, 'X-Skein-Pop-Sig': await env.signPoP(nonce, 'POST', target) }
}

const str = (v: unknown): v is string => typeof v === 'string' && v !== ''
const APPROVE_OPTIONS: readonly string[] = ['once', 'time', 'always', 'modified']

/** Checks an ask before anything is sent. */
export function askIsValid(a: GrantAsk): boolean {
  if (!str(a.proposal_id) || !APPROVE_OPTIONS.includes(a.option)) return false
  if (a.option === 'time') return validMinutes(a.minutes)
  return a.minutes === undefined
}

/** Step 1: asks the node to prepare the grant. Throws unless the node answers a prepared entry. */
export async function prepareToolGrant(env: GrantEnv, ask: GrantAsk): Promise<Prepared> {
  if (!askIsValid(ask)) throw new Error('This approval cannot be asked for')
  const body: GrantAsk = { proposal_id: ask.proposal_id, option: ask.option }
  if (ask.option === 'time') body.minutes = ask.minutes
  const a = (await env.post(PREPARE_GRANT_PATH, await proofHeaders(env, NODE_PREPARE_GRANT_TARGET), body)) as Record<string, unknown> | null
  if (!a || !str(a.prepare_id) || !str(a.entry_hash) || !str(a.challenge) || !str(a.credential_id) || (a.rp_id !== undefined && typeof a.rp_id !== 'string')) {
    throw new Error('The node did not prepare the approval')
  }
  const out: Prepared = { prepare_id: a.prepare_id, entry_hash: a.entry_hash, challenge: a.challenge, credential_id: a.credential_id }
  if (typeof a.rp_id === 'string') out.rp_id = a.rp_id
  return out
}

/** Step 2: sends the assertion with a fresh proof. Resolves the committed entry's hash; throws on a refusal. */
export async function decideToolGrant(env: GrantEnv, body: DecideGrantBody): Promise<string> {
  const a = (await env.post(DECIDE_GRANT_PATH, await proofHeaders(env, NODE_DECIDE_GRANT_TARGET), body)) as Record<string, unknown> | null
  if (!a || !str(a.entry_hash)) throw new Error('The node did not commit the approval')
  return a.entry_hash
}
