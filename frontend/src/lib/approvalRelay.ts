/**
 * The page's two calls for approving a pending change (G4-21, D119). The node prepares the approval entry and answers
 * its entry-hash challenge; the popup signs that challenge with the approver's own passkey; the node checks the
 * assertion against the entry hash and commits. The page never computes or signs an entry itself.
 *
 * Each call carries a fresh node nonce and the session key's proof for POST and the node's own path in the
 * X-Skein-Pop-Nonce and X-Skein-Pop-Sig headers, as the turn calls do. The GUI server relays; the node verifies. Nothing
 * here waits or retries: a failure is thrown to the caller.
 */
export const PREPARE_PATH = '/pending/prepare'
export const APPROVE_RELAY_PATH = '/pending/approve'
/** The node paths the proofs are made for. */
export const NODE_PREPARE_TARGET = '/v1/pending/prepare'
export const NODE_DECIDE_TARGET = '/v1/pending/decide'
/** The challenge type and prefix the node hashes into an entry-sign challenge (wauthn.Challenge, wauthn.EntrySign). */
const CHALLENGE_PREFIX = 'skein-chal-v1:'
const ENTRY_SIGN = 'entry-sign'

/** What the node answers to the prepare call. */
export interface Prepared { prepare_id: string; entry_hash: string; challenge: string; credential_id: string; rp_id?: string }

/** The passkey assertion, base64url without padding. */
export interface AssertionBody { credential_id: string; authenticator_data: string; client_data_json: string; signature: string }

/** The approve call's body: the prepared entry and the assertion over its challenge. Nothing else. */
export interface ApproveBody { prepare_id: string; entry: string; decision: 'approve'; assertion: AssertionBody }

/** What the proof calls need from the page, injected so tests run without a browser. */
export interface ProofEnv {
  getNonce(): Promise<string>
  signPoP(nonce: string, method: string, target: string): Promise<string>
  /** One POST to the GUI server (path is under /api) with the proof headers; resolves the JSON answer and rejects on a refusal. */
  post(path: string, headers: Record<string, string>, body: unknown): Promise<unknown>
  digest(data: Uint8Array): Promise<Uint8Array>
}

const b64 = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')

/** Decodes base64url without padding; throws on anything else. */
export function fromBase64url(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(s) || s.length % 4 === 1) throw new Error('Not base64url')
  return Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))
}

/** The entry-sign challenge of an entry hash, as the node makes it: base64url(SHA-256("skein-chal-v1:entry-sign" 0x00 entry_hash)). */
export async function entrySignChallenge(digest: ProofEnv['digest'], entryHash: string): Promise<string> {
  const enc = new TextEncoder()
  const head = enc.encode(CHALLENGE_PREFIX + ENTRY_SIGN)
  const tail = enc.encode(entryHash)
  const pre = new Uint8Array(head.length + 1 + tail.length)
  pre.set(head, 0)
  pre.set(tail, head.length + 1)
  return b64(await digest(pre))
}

async function proofHeaders(env: ProofEnv, target: string): Promise<Record<string, string>> {
  const nonce = await env.getNonce()
  return { 'X-Skein-Pop-Nonce': nonce, 'X-Skein-Pop-Sig': await env.signPoP(nonce, 'POST', target) }
}

const str = (v: unknown): v is string => typeof v === 'string' && v !== ''

/** Step 1: asks the node to prepare the approval of a pending change. Throws unless the node answers a prepared entry. */
export async function prepareApproval(env: ProofEnv, entry: string): Promise<Prepared> {
  const a = (await env.post(PREPARE_PATH, await proofHeaders(env, NODE_PREPARE_TARGET), { entry, decision: 'approve' })) as Record<string, unknown> | null
  if (!a || !str(a.prepare_id) || !str(a.entry_hash) || !str(a.challenge) || !str(a.credential_id) || (a.rp_id !== undefined && typeof a.rp_id !== 'string')) {
    throw new Error('The node did not prepare the approval')
  }
  const out: Prepared = { prepare_id: a.prepare_id, entry_hash: a.entry_hash, challenge: a.challenge, credential_id: a.credential_id }
  if (typeof a.rp_id === 'string') out.rp_id = a.rp_id
  return out
}

/** Step 2: sends the assertion with a fresh proof. Resolves the committed entry's hash; throws on a refusal. */
export async function sendApproval(env: ProofEnv, body: ApproveBody): Promise<string> {
  const a = (await env.post(APPROVE_RELAY_PATH, await proofHeaders(env, NODE_DECIDE_TARGET), body)) as Record<string, unknown> | null
  if (!a || !str(a.entry_hash)) throw new Error('The node did not commit the approval')
  return a.entry_hash
}
