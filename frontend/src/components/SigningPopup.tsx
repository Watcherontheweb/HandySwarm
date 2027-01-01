import { readableMessage } from '../lib/displayLabels'
import { useReducer } from 'react'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { signPoP } from '../lib/pop'
import { base64url, currentSessionKey } from '../lib/sessionKey'
import { pendingBody } from '../lib/pending'
import {
  entrySignChallenge, fromBase64url, prepareApproval, sendApproval, type ApproveBody, type ProofEnv,
} from '../lib/approvalRelay'

/**
 * The signing popup for approvals (G4-12, G4-21; D87, D98, D113, D119). Approving a pending change is a signed human
 * action made here in the browser. The page asks the node to prepare the approval entry, checks that the challenge it
 * gets back is the entry-sign challenge of the entry's hash, signs exactly that challenge with the approver's own passkey
 * (user verification required, only the node's credential allowed), and sends the assertion back. The page never
 * computes or signs an entry itself. The GUI server only relays; the node verifies. Any refusal or failure shows "Not
 * approved", nothing is retried, and nothing is approved by default.
 *
 * Declining is not sent to the node (D120): the popup only closes and the change stays pending.
 *
 * There is no way to complete this without a person: the only way forward is a press the browser itself made
 * (event.isTrusted), the passkey prompt is never silent, and there is no timer, no scripted click and no auto-dismiss.
 * "Popup" here is an in-page dialog, not a second browser window: the session key lives in this page.
 */
/** The user-verified bit of the WebAuthn authenticator data flags (byte 32). */
export const UV_FLAG = 0x04

export type Decision = 'approve' | 'decline'
export interface ApprovalRequest { entry: string; decision: Decision }

/** What the passkey prompt gives back. */
export interface Assertion { credentialId: Uint8Array; authenticatorData: Uint8Array; clientDataJSON: Uint8Array; signature: Uint8Array }

/** What the approve call carries: the prepared entry's id, the pending entry and the assertion, all made in this page. */
export type SignedApproval = ApproveBody

export class SigningRefused extends Error {}

/** True when the authenticator says the user was verified (not only present). */
export function userVerified(authenticatorData: Uint8Array): boolean {
  return authenticatorData.length >= 33 && (authenticatorData[32] & UV_FLAG) !== 0
}

/** What the passkey prompt is asked for: the node's challenge, and only the node's credential. */
export interface AssertionRequest { challenge: Uint8Array; credentialId: Uint8Array; rpId?: string }

/**
 * Asks the browser for a passkey assertion over the node's challenge, from the node's credential, with user verification
 * required. No mediation option is set, so the prompt is never silent or conditional. Null when the person dismisses it.
 */
export async function browserAssertion(creds: CredentialsContainer, a: AssertionRequest): Promise<Assertion | null> {
  const cred = (await creds.get({
    publicKey: {
      challenge: a.challenge as BufferSource,
      allowCredentials: [{ type: 'public-key', id: a.credentialId as BufferSource }],
      userVerification: 'required',
      ...(a.rpId ? { rpId: a.rpId } : {}),
    },
  })) as PublicKeyCredential | null
  if (!cred) return null
  const r = cred.response as AuthenticatorAssertionResponse
  return {
    credentialId: new Uint8Array(cred.rawId),
    authenticatorData: new Uint8Array(r.authenticatorData),
    clientDataJSON: new Uint8Array(r.clientDataJSON),
    signature: new Uint8Array(r.signature),
  }
}

/** The browser-side pieces signing needs, injected so tests run without a browser. */
export interface SigningEnv extends ProofEnv {
  getAssertion(a: AssertionRequest): Promise<Assertion | null>
}

/** Prepares and signs one approval in the browser. Every way it cannot be completed is SigningRefused. */
export async function signApproval(req: ApprovalRequest, env: SigningEnv): Promise<SignedApproval> {
  let p
  try { p = await prepareApproval(env, req.entry) } catch { throw new SigningRefused('The node did not prepare this approval') }
  let challenge: Uint8Array
  let credentialId: Uint8Array
  try {
    if (p.challenge !== (await entrySignChallenge(env.digest, p.entry_hash))) throw new Error('mismatch')
    challenge = fromBase64url(p.challenge)
    credentialId = fromBase64url(p.credential_id)
  } catch { throw new SigningRefused('The node\'s challenge did not match the entry it prepared') }
  let a: Assertion | null
  try { a = await env.getAssertion({ challenge, credentialId, ...(p.rp_id ? { rpId: p.rp_id } : {}) }) } catch { throw new SigningRefused('Your passkey could not be used') }
  if (!a) throw new SigningRefused('The passkey prompt was dismissed')
  if (!userVerified(a.authenticatorData)) throw new SigningRefused('Your passkey was not verified (touch plus fingerprint, face or PIN)')
  return {
    prepare_id: p.prepare_id,
    entry: req.entry,
    decision: 'approve',
    assertion: {
      credential_id: base64url(a.credentialId),
      authenticator_data: base64url(a.authenticatorData),
      client_data_json: base64url(a.clientDataJSON),
      signature: base64url(a.signature),
    },
  }
}

export type PopupState =
  | { status: 'ready' }
  | { status: 'signing' }
  | { status: 'sent' }
  | { status: 'declined' }
  | { status: 'refused'; reason: string }
export type PopupAction = { type: 'press' } | { type: 'sent' } | { type: 'refused'; reason: string }

/** Only a press leaves "ready"; only a signing popup can end as sent or refused. */
export function popupReduce(s: PopupState, a: PopupAction): PopupState {
  switch (a.type) {
    case 'press':
      return s.status === 'ready' || s.status === 'refused' ? { status: 'signing' } : s
    case 'sent':
      return s.status === 'signing' ? { status: 'sent' } : s
    case 'refused':
      return s.status === 'signing' ? { status: 'refused', reason: a.reason } : s
  }
}

/** A press counts only when the browser made the event: a scripted click is not a human action. */
export function pressAllowed(ev: { isTrusted: boolean }): boolean {
  return ev.isTrusted === true
}

/**
 * The browser event behind a click. This UI passes the native event straight to the handler, so there is no
 * React synthetic wrapper and no nativeEvent. A wrapper that does carry nativeEvent is still honoured.
 */
export function pressEvent(e: { isTrusted?: boolean; nativeEvent?: { isTrusted?: boolean } | null } | null | undefined): { isTrusted: boolean } {
  if (e && e.nativeEvent && typeof e.nativeEvent.isTrusted === 'boolean') return { isTrusted: e.nativeEvent.isTrusted === true }
  return { isTrusted: !!e && e.isTrusted === true }
}

/**
 * Approves one change: prepare, sign the node's challenge, send the assertion. Anything short of the node committing the
 * approval ends as refused; nothing is retried. A decline makes no call at all.
 */
export async function runApproval(req: ApprovalRequest, env: SigningEnv): Promise<PopupState> {
  if (req.decision !== 'approve') return { status: 'declined' }
  let signed: SignedApproval
  try {
    signed = await signApproval(req, env)
  } catch (x) {
    return { status: 'refused', reason: x instanceof SigningRefused ? x.message : 'The approval could not be signed' }
  }
  try {
    await sendApproval(env, signed)
  } catch {
    return { status: 'refused', reason: 'The node did not accept the approval' }
  }
  return { status: 'sent' }
}

/** The proof the node's pending list wants, made in this page: a fresh nonce and the session key's signature. */
export async function pendingProofWith(key: CryptoKey, getNonce: () => Promise<string>): Promise<{ nonce: string; sig: string }> {
  const { nonce, sig } = await pendingBody(key, '', getNonce)
  return { nonce, sig }
}

const popNonce = async () => (await api.get<{ nonce: string }>('/auth/pop-nonce')).nonce

/** The same with this page's session key and the GUI backend's nonce route. Throws when the page has no key. */
export async function pendingProof(): Promise<{ nonce: string; sig: string }> {
  const key = currentSessionKey()
  if (!key) throw new Error('No session key')
  return pendingProofWith(key.privateKey, popNonce)
}

/** The environment of a real browser: this page's session key and passkey, and the GUI backend's routes. */
export function browserEnv(): SigningEnv {
  return {
    getNonce: popNonce,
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
    digest: async (data) => new Uint8Array(await crypto.subtle.digest('SHA-256', data as BufferSource)),
    getAssertion: (a) => browserAssertion(navigator.credentials, a),
  }
}

export function SigningPopupView({ request, state, onPress, onClose, t }: {
  request: ApprovalRequest; state: PopupState; onPress: (ev: { isTrusted: boolean }) => void; onClose: () => void; t: (s: string) => string
}) {
  const decline = request.decision === 'decline'
  return (
    <div className="flex flex-col gap-2 rounded-md border border-line bg-bg-2 p-3 text-sm" data-signing-popup data-signing-status={decline ? 'declined' : state.status}>
      <p className="font-semibold">{decline ? t('Decline this change') : t('Approve this change')}</p>
      <p className="break-all text-muted" data-signing-entry>{request.entry}</p>
      {decline && <p role="status" data-signing-declined>{t('Nothing is sent. The change stays pending.')}</p>}
      {!decline && (state.status === 'ready' || state.status === 'refused') && (
        <button type="button" onClick={(e) => onPress(pressEvent(e))} className="self-start rounded-md bg-accent px-2 py-1 font-semibold text-white" data-signing-press>
          {t('Confirm with your passkey')}
        </button>
      )}
      {!decline && state.status === 'signing' && <p role="status">{t('Waiting for your passkey')}</p>}
      {!decline && state.status === 'sent' && <p role="status" data-signing-sent>{t('Approved. The node committed it.')}</p>}
      {!decline && state.status === 'refused' && (
        <p role="status" data-signing-refused><b>{t('Not approved')}</b> {readableMessage(state.reason)}</p>
      )}
      <button type="button" onClick={onClose} className="self-start rounded-md border border-line px-2 py-1" data-signing-close>{t('Close')}</button>
    </div>
  )
}

/**
 * Asks the person to approve or decline a pending change. The approval is signed and sent by this popup itself, with its
 * own proof headers.
 */
export default function SigningPopup({ request, onClose }: { request: ApprovalRequest; onClose: () => void }) {
  const t = useT()
  const [state, dispatch] = useReducer(popupReduce, { status: 'ready' } as PopupState)
  const onPress = (ev: { isTrusted: boolean }) => {
    if (request.decision !== 'approve' || !pressAllowed(ev) || state.status === 'signing') return
    dispatch({ type: 'press' })
    void runApproval(request, browserEnv()).then((end) => {
      if (end.status === 'sent') dispatch({ type: 'sent' })
      else if (end.status === 'refused') dispatch({ type: 'refused', reason: end.reason })
    })
  }
  return <SigningPopupView request={request} state={state} onPress={onPress} onClose={onClose} t={t} />
}
