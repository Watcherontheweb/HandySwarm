import { TrustWindowBadge } from './TrustWindowBadge'
import { fillText } from '../lib/translatedMessage'
import ChoiceCard, { type ChoiceItem } from './ChoiceCard'
import { SandboxBadge, matchDockInstance, useDockInstances, isUnsandboxedRunning } from './SandboxBadge'
import { useState } from 'react'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { signPoP } from '../lib/pop'
import { base64url, currentSessionKey } from '../lib/sessionKey'
import { entrySignChallenge, fromBase64url } from '../lib/approvalRelay'
import {
  MAX_MINUTES, decideToolGrant, prepareToolGrant, validMinutes, type ApproveOption, type DecideGrantBody, type GrantEnv, type GrantOption,
} from '../lib/toolGrantRelay'
import { browserAssertion, pressAllowed, pressEvent, userVerified, type Assertion, type AssertionRequest } from './SigningPopup'

export { validMinutes }

/**
 * The tool approval card (G5-09). A risky tool call an agent wants to make is shown to a person: which agent is asking
 * (its display name, never its id; many agents can exist), the tool and its arguments, with the arguments not found in
 * the person's own message marked in red. The diff against this agent's last approved call and the reasons are behind a
 * reveal, and reasons are plain sentences, never codes.
 *
 * Four approve buttons are offered; one the node did not offer is shown disabled with a one-line why. Approving needs the
 * passkey with user verification, through the same sequence the signing popup uses: prepare, check that the challenge is
 * the entry-sign challenge of the entry hash, sign it, send the assertion with a second nonce. Any refusal or failure
 * shows "Not approved" and nothing is retried. Deny is one tap: no passkey and no network call; the caller is told.
 *
 * There is no way to approve without a person: the only way forward is a press the browser itself made (event.isTrusted),
 * and there is no timer, no polling and no scripted click.
 */
export interface ToolProposal {
  proposal_id: string
  /** The agent's member id. Never shown. */
  agent: string
  tool: string
  argv: string[]
  class: 'medium' | 'high'
  reasons: string[]
  diff: { index: number; was: string; now: string }[]
  /** Indexes of argv values not found in the person's message. */
  marks: number[]
  options: GrantOption[]
  /** Chat-tools metadata (optional; never show raw requester_id). */
  requester_id?: string
  requester_name?: string
  for_minor?: boolean
  guardian_id?: string
  action_preview?: string
  write_bytes?: number
  outside_influence?: boolean
  /** The bot a chat proposal belongs to; names the card when there is no agent. Never shown raw. */
  bot_id?: string
}

export type CardState =
  | { status: 'ready' }
  | { status: 'signing' }
  | { status: 'activating' }
  | { status: 'approved' }
  | { status: 'denied' }
  | { status: 'refused'; reason: string; canActivate?: boolean }

/** The members list as the card reads it: member id to display name. */
export type Members = Record<string, { display_name?: string } | undefined>

/** The agent's display name, or a neutral word when the members list does not know it. Never the id. */
export function agentName(agent: string, members: Members, fallback = 'An agent'): string {
  const n = members[agent]?.display_name
  return typeof n === 'string' && n.trim() !== '' ? n : fallback
}

/** The person who asked for this tool call, using display name only (never raw requester_id). */
export function requesterName(p: Pick<ToolProposal, 'requester_id' | 'requester_name'>, members: Members): string | null {
  if (typeof p.requester_name === 'string' && p.requester_name.trim() !== '') return p.requester_name.trim()
  if (typeof p.requester_id === 'string' && p.requester_id !== '') {
    const n = members[p.requester_id]?.display_name
    if (typeof n === 'string' && n.trim() !== '') return n.trim()
  }
  return null
}

/** Plain size label for write_bytes when present. */
export function formatWriteSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return ''
  if (bytes < 1024) return Math.round(bytes) + ' B'
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB'
  return (bytes / (1024 * 1024)).toFixed(1) + ' MB'
}

/** The minutes a "for a while" grant can last: 1 to 15. */
export function minutesChoices(): number[] {
  return Array.from({ length: MAX_MINUTES }, (_, i) => i + 1)
}

const WHY_NOT_OFFERED = 'This option is not offered for this request.'

/** Whether an approve option is offered, and the one-line why when it is not. */
export function optionState(p: ToolProposal, option: ApproveOption): { enabled: boolean; why: string } {
  return p.options.includes(option) ? { enabled: true, why: '' } : { enabled: false, why: WHY_NOT_OFFERED }
}

/**
 * The plain sentence of a reason code. The codes are the node's own fixed codes (toolpolicy/risk.go): every code a card
 * can carry has one sentence, and anything else reads as the general sentence. No code is ever shown.
 */
const REASONS: Readonly<Record<string, string>> = Object.freeze({
  network_use: 'This call uses the network.',
  sends_out: 'This call sends something out.',
  write_outside_root: 'This call writes outside the workspace.',
  write_inside_root: 'This call writes inside the workspace.',
  write_vcs_config: 'This call writes to the version control configuration.',
  write_gitdir_pointer: 'This call writes to a version control pointer file.',
  write_worktree_metadata: 'This call writes to version control worktree information.',
  write_nested_repository: 'This call writes inside a nested repository.',
  interpreter_or_build_tool: 'This call runs an interpreter or a build tool, which can run other commands.',
  vcs_tool_not_pinned: 'This call uses a version control tool in a form that is not pinned to a safe shape.',
  vcs_pinned_form: 'This call uses a version control tool in a pinned, safe form.',
  process_unsafe_context: 'This call runs a program in a workspace or context that is not trusted or not clean.',
  read_outside_root: 'This call reads outside the workspace.',
  allowlisted_execution: 'This call runs a program from the allowed list.',
})

export function reasonSentence(code: string): string {
  return Object.prototype.hasOwnProperty.call(REASONS, code) ? REASONS[code] : 'This request needs your approval.'
}

/** The card opens only on the signing hostname. Both names must be known and equal, ignoring case. */
function hostNameOnly(host: string): string {
  const h = host.trim().toLowerCase()
  // location.host includes the port (for example localhost:28761). The signing
  // host is a name, so compare names and ignore a trailing port.
  if (h.startsWith('[')) {
    const end = h.indexOf(']')
    return end > 0 ? h.slice(0, end + 1) : h
  }
  const colon = h.lastIndexOf(':')
  if (colon > 0 && h.indexOf(':') === colon && /^\d+$/.test(h.slice(colon + 1))) return h.slice(0, colon)
  return h
}

export function onSigningHost(currentHost: string, signingHost: string): boolean {
  if (!currentHost || !signingHost) return false
  return hostNameOnly(currentHost) === hostNameOnly(signingHost)
}

/** Deny is one tap: the caller is told which proposal was denied, and nothing else happens. */
export function denyProposal(p: ToolProposal, onDenied: (proposalId: string) => void): void {
  onDenied(p.proposal_id)
}

export class GrantRefused extends Error {
  canActivate?: boolean
  constructor(message: string, canActivate?: boolean) {
    super(message)
    this.canActivate = canActivate
  }
}

export class RelayCodeError extends Error {
  code: string
  constructor(code: string, message?: string) {
    super(message || code)
    this.code = code
  }
}

const PREPARE_CODE_REASONS: Readonly<Record<string, { reason: string; canActivate?: boolean }>> = Object.freeze({
  passkey_setup_needed: { reason: 'Set up a passkey first in the Passkey menu in the sidebar, then sign in with your passkey to approve.' },
  passkey_signin_needed: { reason: 'Sign in with your passkey to approve tool requests. Password sign-ins cannot approve.' },
  needs_passkey_activation: { reason: 'Activate your passkey for approvals first, then try approving again.', canActivate: true },
  no_approving_passkey: { reason: 'Your account does not have an approving passkey yet. Set one up in the Passkey menu in the sidebar.' },
  no_personal_device: { reason: 'This computer is not registered as your personal device for approvals.' },
  proposal_used: { reason: 'This request was already answered.' },
  proposal_not_found: { reason: 'This request is no longer open.' },
  agent_not_in_room: { reason: 'That agent is not a member of this room.' },
})

const ENROLL_PREPARE_PATH = '/auth/passkey/enroll/prepare'
const ENROLL_FINISH_PATH = '/auth/passkey/enroll/finish'
const NODE_ENROLL_PREPARE_TARGET = '/v1/local-owner/enroll/prepare'
const NODE_ENROLL_FINISH_TARGET = '/v1/local-owner/enroll/finish'

export async function activateLocalPasskeyForApprovals(env: CardEnv): Promise<{ ok: true } | { ok: false; reason: string }> {
  try {
    const n1 = await env.getNonce()
    const h1 = { 'X-Skein-Pop-Nonce': n1, 'X-Skein-Pop-Sig': await env.signPoP(n1, 'POST', NODE_ENROLL_PREPARE_TARGET) }
    const prepared = (await env.post(ENROLL_PREPARE_PATH, h1, {})) as {
      prepare_id?: string; entry_hash?: string; challenge?: string; credential_id?: string; rp_id?: string
    } | null
    if (!prepared || !prepared.prepare_id || !prepared.entry_hash || !prepared.challenge || !prepared.credential_id) {
      return { ok: false, reason: 'The node did not prepare this approval' }
    }
    if (prepared.challenge !== (await entrySignChallenge(env.digest, prepared.entry_hash))) {
      return { ok: false, reason: "The node's challenge did not match the entry it prepared" }
    }
    const challenge = fromBase64url(prepared.challenge)
    const credentialId = fromBase64url(prepared.credential_id)
    let a: Assertion | null
    try {
      a = await env.getAssertion({ challenge, credentialId, ...(prepared.rp_id ? { rpId: prepared.rp_id } : {}) })
    } catch {
      return { ok: false, reason: 'Your passkey could not be used' }
    }
    if (!a) return { ok: false, reason: 'The passkey prompt was dismissed' }
    if (!userVerified(a.authenticatorData)) {
      return { ok: false, reason: 'Your passkey was not verified (touch plus fingerprint, face or PIN)' }
    }
    const n2 = await env.getNonce()
    const h2 = { 'X-Skein-Pop-Nonce': n2, 'X-Skein-Pop-Sig': await env.signPoP(n2, 'POST', NODE_ENROLL_FINISH_TARGET) }
    await env.post(ENROLL_FINISH_PATH, h2, {
      prepare_id: prepared.prepare_id,
      assertion: {
        credential_id: base64url(a.credentialId),
        authenticator_data: base64url(a.authenticatorData),
        client_data_json: base64url(a.clientDataJSON),
        signature: base64url(a.signature),
      },
    })
    return { ok: true }
  } catch (x) {
    if (x instanceof RelayCodeError && PREPARE_CODE_REASONS[x.code]) {
      return { ok: false, reason: PREPARE_CODE_REASONS[x.code].reason }
    }
    return { ok: false, reason: 'The node did not accept the approval' }
  }
}

/** What signing needs from the page: the relay calls' environment and the passkey. */
export interface CardEnv extends GrantEnv {
  getAssertion(a: AssertionRequest): Promise<Assertion | null>
}

/**
 * Approves one proposal: prepare, sign the node's challenge, decide. Anything short of the node committing the grant ends
 * as refused; nothing is retried.
 */
export async function runToolGrant(p: ToolProposal, option: ApproveOption, minutes: number | undefined, env: CardEnv): Promise<CardState> {
  if (!optionState(p, option).enabled) return { status: 'refused', reason: WHY_NOT_OFFERED }
  if (option === 'time' ? !validMinutes(minutes) : minutes !== undefined) return { status: 'refused', reason: 'Choose between 1 and 15 minutes.' }
  try {
    let prepared
    try {
      prepared = await prepareToolGrant(env, { proposal_id: p.proposal_id, option, ...(option === 'time' ? { minutes } : {}) })
    } catch (e) {
      if (e instanceof RelayCodeError && PREPARE_CODE_REASONS[e.code]) {
        const mapped = PREPARE_CODE_REASONS[e.code]
        throw new GrantRefused(mapped.reason, mapped.canActivate)
      }
      throw new GrantRefused('The node did not prepare this approval')
    }
    let challenge: Uint8Array
    let credentialId: Uint8Array
    try {
      if (prepared.challenge !== (await entrySignChallenge(env.digest, prepared.entry_hash))) throw new Error('mismatch')
      challenge = fromBase64url(prepared.challenge)
      credentialId = fromBase64url(prepared.credential_id)
    } catch { throw new GrantRefused("The node's challenge did not match the entry it prepared") }
    let a: Assertion | null
    try { a = await env.getAssertion({ challenge, credentialId, ...(prepared.rp_id ? { rpId: prepared.rp_id } : {}) }) } catch { throw new GrantRefused('Your passkey could not be used') }
    if (!a) throw new GrantRefused('The passkey prompt was dismissed')
    if (!userVerified(a.authenticatorData)) throw new GrantRefused('Your passkey was not verified (touch plus fingerprint, face or PIN)')
    const body: DecideGrantBody = {
      prepare_id: prepared.prepare_id,
      proposal_id: p.proposal_id,
      option,
      ...(option === 'time' ? { minutes } : {}),
      assertion: {
        credential_id: base64url(a.credentialId),
        authenticator_data: base64url(a.authenticatorData),
        client_data_json: base64url(a.clientDataJSON),
        signature: base64url(a.signature),
      },
    }
    try {
      await decideToolGrant(env, body)
    } catch (e) {
      if (e instanceof RelayCodeError && PREPARE_CODE_REASONS[e.code]) {
        const mapped = PREPARE_CODE_REASONS[e.code]
        throw new GrantRefused(mapped.reason, mapped.canActivate)
      }
      throw new GrantRefused('The node did not accept the approval')
    }
    return { status: 'approved' }
  } catch (x) {
    if (x instanceof GrantRefused) return { status: 'refused', reason: x.message, ...(x.canActivate ? { canActivate: true } : {}) }
    return { status: 'refused', reason: 'The approval could not be signed' }
  }
}

const popNonce = async () => (await api.get<{ nonce: string }>('/auth/pop-nonce')).nonce

/** The environment of a real browser: this page's session key and passkey, and the GUI backend's routes. */
export function browserCardEnv(): CardEnv {
  return {
    getNonce: popNonce,
    signPoP: async (nonce, method, target) => {
      const key = currentSessionKey()
      if (!key) {
        try {
          const st = await api.get<{ has_passkey?: boolean }>('/auth/passkey/approval-status')
          throw new RelayCodeError(st.has_passkey ? 'passkey_signin_needed' : 'passkey_setup_needed')
        } catch (e) {
          if (e instanceof RelayCodeError) throw e
          throw new RelayCodeError('passkey_signin_needed')
        }
      }
      return signPoP(key.privateKey, nonce, method, target)
    },
    post: async (path, headers, body) => {
      const res = await fetch('/api' + path, {
        method: 'POST', credentials: 'same-origin', body: JSON.stringify(body),
        headers: { 'X-Skein-Request': '1', 'Content-Type': 'application/json', ...headers },
      })
      if (!res.ok) {
        try {
          const data = (await res.json()) as { code?: string; error?: string }
          if (typeof data?.code === 'string' && data.code) throw new RelayCodeError(data.code, data.error)
        } catch (e) {
          if (e instanceof RelayCodeError) throw e
        }
        throw new Error('The call was refused')
      }
      return res.json()
    },
    digest: async (data) => new Uint8Array(await crypto.subtle.digest('SHA-256', data as BufferSource)),
    getAssertion: (a) => browserAssertion(navigator.credentials, a),
  }
}

const APPROVE_BUTTONS: { option: ApproveOption; label: string }[] = [
  { option: 'once', label: 'Approve once' },
  { option: 'time', label: 'For a while' },
  { option: 'always', label: 'Always' },
  { option: 'modified', label: 'Approve with changes' },
]

export function ToolApprovalCardView({ proposal, members, state, reveal, minutes, onReveal, onMinutes, onApprove, onDeny, onActivate, viewerIsMinor, t }: {
  proposal: ToolProposal; members: Members; state: CardState; reveal: boolean; minutes: number
  onReveal: () => void; onMinutes: (n: number) => void
  onApprove: (option: ApproveOption, ev: { isTrusted: boolean }) => void; onDeny: () => void
  onActivate?: (ev: { isTrusted: boolean }) => void
  viewerIsMinor?: boolean
  t: (s: string, vars?: Record<string, string | number>) => string
}) {
  const name = agentName(proposal.agent || proposal.bot_id || '', members, t('An agent'))
  const requester = requesterName(proposal, members)
  const preview = typeof proposal.action_preview === 'string' ? proposal.action_preview.trim() : ''
  const writeSize = typeof proposal.write_bytes === 'number' && proposal.write_bytes > 0 ? formatWriteSize(proposal.write_bytes) : ''
  const marked = new Set(proposal.marks)
  const open = state.status === 'ready' || state.status === 'refused'
  const childBlocked = viewerIsMinor === true
  return (
    <div className="flex flex-col gap-2 rounded-md border border-line bg-bg-2 p-3 text-sm" data-tool-approval data-tool-status={state.status} data-tool-class={proposal.class}>
      <p className="font-semibold" data-tool-summary>{fillText(t('{name} wants to run {tool}'), { name, tool: proposal.tool })} <ApprovalSandboxTag agentId={proposal.agent} name={name} /></p>
      {requester && <p className="text-xs text-muted" data-tool-requester>{fillText(t('Asked by {name}'), { name: requester })}</p>}
      {proposal.for_minor && !childBlocked && <p className="text-xs text-muted" data-tool-for-minor>{t('Requested for a child account.')}</p>}
      {proposal.outside_influence && <p className="rounded border border-warn/60 bg-warn/10 px-2 py-1 text-xs text-warn" data-tool-outside-influence>{t('Outside text influenced this request. Check it carefully before approving.')}</p>}
      {(preview || writeSize) && (
        <div className="rounded border border-line bg-bg-3 px-2 py-1.5 text-xs" data-tool-preview>
          {preview && <p className="whitespace-pre-wrap break-words">{preview}</p>}
          {writeSize && <p className="text-muted" data-tool-write-bytes>{fillText(t('Writes {size}'), { size: writeSize })}</p>}
        </div>
      )}
      <ApprovalUnsandboxedNote agentId={proposal.agent} name={name} />
      <p className="flex flex-wrap gap-1 font-mono" data-tool-argv>
        {proposal.argv.map((a, i) => marked.has(i)
          ? <span key={i} className="rounded bg-danger/15 px-1 font-semibold text-danger" data-tool-arg={i} data-tool-arg-marked={i}>{a}</span>
          : <span key={i} className="px-1" data-tool-arg={i}>{a}</span>)}
      </p>
      {proposal.marks.length > 0 && <p className="text-xs text-danger" data-tool-marks-note>{t('What is marked in red was not in your message.')}</p>}
      <button type="button" onClick={onReveal} className="self-start text-xs underline" aria-expanded={reveal} data-tool-reveal>
        {reveal ? t('Hide the details') : t('Show the details')}
      </button>
      {reveal && (
        <div className="flex flex-col gap-1 text-xs" data-tool-details>
          {proposal.diff.length === 0
            ? <p className="text-muted">{t('Nothing changed since the last approved call.')}</p>
            : (
              <ul data-tool-diff>
                {proposal.diff.map((d) => <li key={d.index}>{t('Argument')} {d.index + 1}: <span className="font-mono">{d.was}</span> → <span className="font-mono">{d.now}</span></li>)}
              </ul>
            )}
          <ul data-tool-reasons>{proposal.reasons.map((r, i) => <li key={i}>{t(reasonSentence(r))}</li>)}</ul>
        </div>
      )}
      {state.status === 'approved' && <p role="status" data-tool-approved>{t('Approved. The node committed it.')}</p>}
      {state.status === 'denied' && <p role="status" data-tool-denied>{t('Denied. Nothing was approved.')}</p>}
      {state.status === 'signing' && <p role="status">{t('Waiting for your passkey')}</p>}
      {state.status === 'activating' && <p role="status">{t('Activating your passkey for approvals')}</p>}
      {state.status === 'refused' && (
        <div className="flex flex-col gap-1.5" role="status" data-tool-refused>
          <p><b>{t('Not approved')}</b> {t(state.reason)}</p>
          {state.canActivate && onActivate && (
            <button type="button" onClick={(e) => onActivate(pressEvent(e))} className="self-start rounded-md border border-accent px-2.5 py-1 text-xs font-semibold text-accent hover:bg-accent/10" data-tool-activate-passkey>
              {t('Activate passkey for approvals')}
            </button>
          )}
        </div>
      )}
      {open && childBlocked && (
        <p className="text-xs text-muted" role="status" data-tool-minor-note>{t('A child account cannot approve tool requests. Ask an adult owner or administrator.')}</p>
      )}
      {open && !childBlocked && !currentSessionKey() && (
        <p className="text-xs text-text-2" role="status" data-tool-passkey-step>{t('Approve with your passkey. You can see this request after a password sign-in, but approving it needs a passkey sign-in.')}</p>
      )}
      {open && <TrustWindowBadge />}
      {open && (
          <ChoiceCard
            className="contents"
            choicesClassName="flex flex-wrap items-start gap-2"
            attrs={{ 'data-choice-kind': 'approval' }}
            choices={[
              ...(childBlocked ? [] : APPROVE_BUTTONS.map(({ option, label }): ChoiceItem => {
                const st = optionState(proposal, option)
                return {
                  id: option,
                  label: t(label),
                  disabled: !st.enabled,
                  className: 'rounded-md bg-accent px-2 py-1 font-semibold text-white disabled:opacity-40',
                  attrs: { 'data-tool-approve': option },
                  onPick: (e) => onApprove(option, pressEvent(e)),
                  aside: option === 'time' ? (
                    <select value={minutes} disabled={!st.enabled} onChange={(e) => onMinutes(Number(e.target.value))} aria-label={t('Minutes')} data-tool-minutes>
                      {minutesChoices().map((m) => <option key={m} value={m}>{t('{n} min', { n: m })}</option>)}
                    </select>
                  ) : undefined,
                  note: !st.enabled ? <span className="text-xs text-muted" data-tool-why={option}>{t(st.why)}</span> : undefined,
                }
              })),
              { id: 'deny', label: t('Deny'), className: 'rounded-md border border-line px-2 py-1', attrs: { 'data-tool-deny': '' }, onPick: () => onDeny() },
            ]}
          />
      )}
    </div>
  )
}

/**
 * The card for one proposal. It renders nothing unless the page is on the signing hostname. onDenied tells the caller the
 * card was denied; onClosed tells it the card is finished either way.
 */

async function clickOrSign(proposal: ToolProposal, option: ApproveOption, minutes: number | undefined): Promise<CardState> {
  try {
    const st = await api.get<{ open?: boolean }>('/trust-window')
    if (st.open && option !== 'always' && option !== 'modified') {
      if (!optionState(proposal, option).enabled) return { status: 'refused', reason: WHY_NOT_OFFERED }
      if (option === 'time' ? !validMinutes(minutes) : minutes !== undefined) return { status: 'refused', reason: 'Choose between 1 and 15 minutes.' }
      await api.post('/tool-grant/click', { proposal_id: proposal.proposal_id, option, ...(option === 'time' ? { minutes } : {}) })
      return { status: 'approved' }
    }
  } catch {
    // fall through to the passkey approval
  }
  return runToolGrant(proposal, option, minutes, browserCardEnv())
}

export default function ToolApprovalCard({ proposal, members, signingHost, onDenied, onClosed, currentHost, viewerIsMinor }: {
  proposal: ToolProposal; members: Members; signingHost: string; onDenied: (proposalId: string) => void; onClosed?: () => void
  /** The page's hostname when the caller knows it (server rendering); otherwise the browser's location. */
  currentHost?: string
  viewerIsMinor?: boolean
}) {
  const t = useT()
  const [state, setState] = useState<CardState>({ status: 'ready' })
  const [reveal, setReveal] = useState(false)
  const [minutes, setMinutes] = useState(5)
  const host = currentHost ?? (typeof location === 'undefined' ? '' : location.hostname)
  if (!onSigningHost(host, signingHost)) return null
  const onApprove = (option: ApproveOption, ev: { isTrusted: boolean }) => {
    if (state.status === 'signing' || state.status === 'activating') return
    if (viewerIsMinor) {
      setState({ status: 'refused', reason: 'A child account cannot approve tool requests. Ask an adult owner or administrator.' })
      return
    }
    if (!pressAllowed(ev)) {
      setState({ status: 'refused', reason: 'Press the button directly to approve.' })
      return
    }
    setState({ status: 'signing' })
    void clickOrSign(proposal, option, option === 'time' ? minutes : undefined)
      .then((end) => {
        setState(end)
        if (end.status === 'approved') onClosed?.()
      })
      .catch(() => setState({ status: 'refused', reason: 'The approval could not be signed' }))
  }
  const onActivate = (ev: { isTrusted: boolean }) => {
    if (state.status === 'signing' || state.status === 'activating') return
    if (!pressAllowed(ev)) {
      setState({ status: 'refused', reason: 'Press the button directly to approve.', canActivate: true })
      return
    }
    setState({ status: 'activating' })
    void activateLocalPasskeyForApprovals(browserCardEnv())
      .then((res) => {
        if (res.ok) setState({ status: 'ready' })
        else setState({ status: 'refused', reason: res.reason, canActivate: true })
      })
      .catch(() => setState({ status: 'refused', reason: 'The node did not accept the approval', canActivate: true }))
  }
  const onDeny = () => {
    if (state.status === 'signing' || state.status === 'activating') return
    denyProposal(proposal, onDenied)
    setState({ status: 'denied' })
    onClosed?.()
  }
  return (
    <ToolApprovalCardView proposal={proposal} members={members} state={state} reveal={reveal} minutes={minutes}
      onReveal={() => setReveal((r) => !r)} onMinutes={(n) => { if (validMinutes(n)) setMinutes(n) }} onApprove={onApprove} onDeny={onDeny} onActivate={onActivate} viewerIsMinor={viewerIsMinor} t={t} />
  )
}

function ApprovalSandboxTag({ agentId, name }: { agentId: string; name: string }) {
  const list = useDockInstances()
  const inst = matchDockInstance(list, agentId, name)
  if (!inst) return null
  return <SandboxBadge inst={inst} small />
}

function ApprovalUnsandboxedNote({ agentId, name }: { agentId: string; name: string }) {
  const t = useT()
  const list = useDockInstances()
  const inst = matchDockInstance(list, agentId, name)
  if (!inst || !isUnsandboxedRunning(inst)) return null
  return <p className="rounded border border-warn/60 bg-warn/10 px-2 py-1 text-xs text-warn" data-approval-unsandboxed-note>{'⚠ '}{t("This agent is not contained. Approving lets it act with full access to this computer.")}</p>
}
