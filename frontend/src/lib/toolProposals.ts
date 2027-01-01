import { api } from './api'
import { signPoP } from './pop'
import { currentSessionKey } from './sessionKey'
import type { ToolProposal } from '../components/ToolApprovalCard'

/**
 * The open tool proposals of the signed-in person (G5-27). The GUI server relays POST /api/tool-proposals and
 * POST /api/tool-proposals/deny to the node's proposal routes. The node binds the proof of those routes to the method
 * "proposals" and the node's own path, so the page signs exactly that, and carries the nonce and signature in the
 * X-Skein-Pop-Nonce and X-Skein-Pop-Sig headers. Each call fetches a fresh nonce.
 *
 * The list is read when the chat opens, when a turn ends and after a card is answered. Nothing here polls, waits or
 * retries: a failure is reported once, in a fixed sentence.
 */
export const PROPOSALS_PATH = '/tool-proposals'
export const DENY_PATH = '/tool-proposals/deny'
/** The method the node binds the proposal routes' proof to. */
export const PROPOSALS_METHOD = 'proposals'
export const NODE_PROPOSALS_TARGET = '/v1/tool/proposals'
export const NODE_DENY_TARGET = '/v1/tool/proposals/deny'

/** Shown when the list could not be read. It names no code and no reason. */
export const PROPOSALS_ERROR = 'The requests waiting for your approval could not be loaded.'

export interface ProposalsEnv {
  getNonce(): Promise<string>
  signPoP(nonce: string, method: string, target: string): Promise<string>
  post(path: string, headers: Record<string, string>, body: unknown): Promise<unknown>
  /** Browser password session: list and deny through the GUI bridge, with no proof of possession. */
  passwordSession?: boolean
}

async function proofHeaders(env: ProposalsEnv, target: string): Promise<Record<string, string>> {
  const nonce = await env.getNonce()
  return { 'X-Skein-Pop-Nonce': nonce, 'X-Skein-Pop-Sig': await env.signPoP(nonce, PROPOSALS_METHOD, target) }
}

const str = (v: unknown): v is string => typeof v === 'string' && v !== ''
const strs = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === 'string')

/** One proposal as the card reads it, or null when it is not one. */
function readProposal(v: unknown): ToolProposal | null {
  if (typeof v !== 'object' || v === null) return null
  const o = v as Record<string, unknown>
  if (!str(o.proposal_id) || typeof o.agent !== 'string' || !str(o.tool) || !strs(o.argv)) return null
  if (o.class !== 'medium' && o.class !== 'high') return null
  if (!strs(o.reasons) || !Array.isArray(o.diff) || !Array.isArray(o.marks) || !strs(o.options)) return null
  if (!o.marks.every((m) => typeof m === 'number')) return null
  const diff: ToolProposal['diff'] = []
  for (const d of o.diff) {
    if (typeof d !== 'object' || d === null) return null
    const x = d as Record<string, unknown>
    if (typeof x.index !== 'number' || typeof x.was !== 'string' || typeof x.now !== 'string') return null
    diff.push({ index: x.index, was: x.was, now: x.now })
  }
  const out: ToolProposal = {
    proposal_id: o.proposal_id, agent: o.agent, tool: o.tool, argv: o.argv, class: o.class, reasons: o.reasons,
    diff, marks: o.marks as number[], options: o.options as ToolProposal['options'],
  }
  // Chat-tools metadata the card shows in plain words; anything of the wrong type is left out, never guessed.
  for (const k of ['requester_id', 'requester_name', 'guardian_id', 'action_preview', 'bot_id'] as const) {
    if (str(o[k])) out[k] = o[k] as string
  }
  if (typeof o.for_minor === 'boolean') out.for_minor = o.for_minor
  if (typeof o.outside_influence === 'boolean') out.outside_influence = o.outside_influence
  if (typeof o.write_bytes === 'number' && Number.isFinite(o.write_bytes)) out.write_bytes = o.write_bytes
  return out
}

/** The list and the signing hostname the node sent with it (D130). */
export interface ProposalList {
  proposals: ToolProposal[]
  /** The node's configured signing hostname; empty when the node sent none, and then no card shows. */
  signingHost: string
}

/** Reads the open proposals and the signing hostname the node sent. Throws when the relay refuses or the answer is not a list; entries that are not proposals are left out. */
async function passwordPost(path: string, body: unknown): Promise<unknown> {
  const res = await fetch('/api/node/v1' + path, {
    method: 'POST', credentials: 'same-origin', body: JSON.stringify(body),
    headers: { 'X-Skein-Request': '1', 'Content-Type': 'application/json' },
  })
  if (!res.ok) throw new Error(PROPOSALS_ERROR)
  return res.json()
}

export async function fetchProposalList(env: ProposalsEnv): Promise<ProposalList> {
  const raw = env.passwordSession && !currentSessionKey()
    ? await passwordPost('/tool/proposals', {})
    : await env.post(PROPOSALS_PATH, await proofHeaders(env, NODE_PROPOSALS_TARGET), {})
  const a = raw as { proposals?: unknown; signing_host?: unknown } | null
  if (!a || typeof a !== 'object' || !Array.isArray(a.proposals)) throw new Error(PROPOSALS_ERROR)
  const out: ToolProposal[] = []
  for (const p of a.proposals) {
    const r = readProposal(p)
    if (r) out.push(r)
  }
  return { proposals: out, signingHost: str(a.signing_host) ? a.signing_host : '' }
}

/** Reads the open proposals. Throws when the relay refuses or the answer is not a list. */
export async function fetchProposals(env: ProposalsEnv): Promise<ToolProposal[]> {
  return (await fetchProposalList(env)).proposals
}

/** Tells the node that the person denied one proposal. */
export async function denyProposalOnNode(env: ProposalsEnv, proposalId: string): Promise<void> {
  if (!str(proposalId)) throw new Error('No proposal')
  if (env.passwordSession && !currentSessionKey()) {
    await passwordPost('/tool/proposals/deny', { proposal_id: proposalId })
    return
  }
  await env.post(DENY_PATH, await proofHeaders(env, NODE_DENY_TARGET), { proposal_id: proposalId })
}

/** True when a turn stream event can have changed the open proposals: a card verdict, or the end of a turn. */
export function proposalsChangedBy(ev: { type: string }): boolean {
  return ev.type === 'card' || ev.type === 'done' || ev.type === 'failed' || ev.type === 'canceled'
}

/** The list without the proposal of that id. */
export function dropProposal(list: ToolProposal[], proposalId: string): ToolProposal[] {
  return list.filter((p) => p.proposal_id !== proposalId)
}

/** The sentence for any failure to read the list: always the fixed one. */
export function proposalsErrorText(_x: unknown): string {
  return PROPOSALS_ERROR
}

/** The environment of a real browser: this page's session key and the GUI backend's routes. */
export function browserProposalsEnv(): ProposalsEnv {
  return {
    passwordSession: true,
    getNonce: async () => {
      if (!currentSessionKey()) throw new Error('No session key')
      return (await api.get<{ nonce: string }>('/auth/pop-nonce')).nonce
    },
    signPoP: async (nonce, method, target) => {
      const key = currentSessionKey()
      if (!key) throw new Error('No session key')
      return signPoP(key.privateKey, nonce, method, target)
    },
    post: async (path, headers, body) => {
      const res = await fetch('/api' + path, {
        method: 'POST', credentials: 'same-origin', body: JSON.stringify(body),
        headers: { 'X-Skein-Request': '1', 'Content-Type': 'application/json', ...headers },
      })
      if (!res.ok) throw new Error('The call was refused')
      return res.json()
    },
  }
}

// ---------------------------------------------------------------- turn events

type Listener = (ev: { type: string }) => void
const listeners = new Set<Listener>()

/**
 * Told by the turn stream when it reads an event, so the chat can read the proposals again. The stream itself is not
 * changed by this slice: until it calls this, the list is read when the chat opens and after a card is answered.
 */
export function reportTurnEvent(ev: { type: string }): void {
  for (const l of listeners) l(ev)
}

/** Listens for turn events; returns the function that stops listening. */
export function onTurnEvent(l: Listener): () => void {
  listeners.add(l)
  return () => { listeners.delete(l) }
}
