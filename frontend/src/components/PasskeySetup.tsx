import { Fingerprint, Trash2 } from '../lib/icons'
import { useEffect, useState } from 'react'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { activateLocalPasskeyForApprovals, browserCardEnv } from './ToolApprovalCard'
import { pressAllowed, pressEvent } from './SigningPopup'

function encodeBase64Url(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer)
  let binary = ''
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function decodeBase64Url(value: string): Uint8Array<ArrayBuffer> {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/')
  const pad = (4 - (padded.length % 4)) % 4
  const binary = atob(padded + '='.repeat(pad))
  const bytes = new Uint8Array(new ArrayBuffer(binary.length))
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes
}

interface Start {
  id: string
  challenge: string
  rp_id: string
  rp_name: string
  user_id: string
  user_name: string
  exclude: string[]
}
interface Saved { id: string; label: string; created_at: string }
interface ApprovalStatus {
  has_passkey: boolean
  passkey_session: boolean
  is_owner: boolean
  can_approve: boolean
  can_enroll: boolean
}

/** Register a passkey for the signed-in person and list passkeys already added. */
export default function PasskeySetup() {
  const t = useT()
  const [list, setList] = useState<Saved[]>([])
  const [approvalStatus, setApprovalStatus] = useState<ApprovalStatus | null>(null)
  const [note, setNote] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const supported = typeof window !== 'undefined' && typeof window.PublicKeyCredential !== 'undefined'

  const load = () => {
    void api.get<Saved[]>('/auth/passkeys')
      .then((items) => {
        setList(items)
        return api.get<ApprovalStatus>('/auth/passkey/approval-status')
      })
      .then(setApprovalStatus)
      .catch(() => {
        setTimeout(() => {
          void api.get<ApprovalStatus>('/auth/passkey/approval-status').then(setApprovalStatus).catch(() => setApprovalStatus(null))
        }, 250)
      })
  }
  useEffect(load, [])

  const activate = async (ev: { isTrusted: boolean }) => {
    if (!pressAllowed(ev) || busy) return
    setBusy(true)
    setNote(t('Activating your passkey for approvals'))
    try {
      const res = await activateLocalPasskeyForApprovals(browserCardEnv())
      if (res.ok) {
        setNote(t('Passkey activated for approvals. You can approve requests now.'))
        load()
      } else {
        setNote(t(res.reason))
      }
    } finally {
      setBusy(false)
    }
  }

  const add = async () => {
    setBusy(true)
    setNote(null)
    try {
      const start = await api.post<Start>('/auth/passkey/register/start')
      const created = await navigator.credentials.create({
        publicKey: {
          challenge: decodeBase64Url(start.challenge),
          rp: { id: start.rp_id, name: start.rp_name },
          user: { id: decodeBase64Url(start.user_id), name: start.user_name, displayName: start.user_name },
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
          authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
          excludeCredentials: (start.exclude ?? []).map((id) => ({ type: 'public-key' as const, id: decodeBase64Url(id) })),
          timeout: 120000,
          attestation: 'none',
        },
      }) as PublicKeyCredential | null
      if (!created) {
        setNote(t('Passkey setup was cancelled.'))
        return
      }
      const response = created.response as AuthenticatorAttestationResponse
      await api.post('/auth/passkey/register/finish', {
        id: start.id,
        client_data_json: encodeBase64Url(response.clientDataJSON),
        attestation_object: encodeBase64Url(response.attestationObject),
        label: t('Passkey'),
        transports: response.getTransports?.() ?? [],
      })
      setNote(t('Passkey added.'))
      load()
    } catch (error) {
      const err = error as Error
      setNote(err.name === 'NotAllowedError' ? t('Passkey setup was cancelled.') : err.message)
    } finally {
      setBusy(false)
    }
  }

  const remove = async (id: string) => {
    try {
      await api.delete('/auth/passkeys/' + encodeURIComponent(id))
      load()
    } catch (error) {
      setNote((error as Error).message)
    }
  }

  return (
    <div className="space-y-2" data-passkey-setup>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="min-w-0 flex-1 text-xs text-text-2">{t('Passkeys: sign in with your fingerprint, face, PIN or a security key.')}</p>
        <button type="button" disabled={!supported || busy} onClick={() => void add()} className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-line px-2.5 py-1 text-xs text-text-0 hover:bg-bg-3 disabled:opacity-50" data-passkey-add>
          <Fingerprint size={14} /> {t('Add a passkey')}
        </button>
      </div>
      {!supported && <p className="text-xs text-text-2">{t('This device does not offer passkeys. You can keep using your password.')}</p>}
      {list.length > 0 && (
        <ul className="space-y-1" data-passkey-list>
          {list.map((item) => (
            <li key={item.id} className="flex items-center justify-between rounded-md bg-bg-1 px-2 py-1 text-xs">
              <span>{item.label} · {new Date(item.created_at).toLocaleDateString()}</span>
              <button type="button" onClick={() => void remove(item.id)} className="text-text-2 hover:text-danger" aria-label={t('Remove passkey')} data-passkey-remove={item.id}><Trash2 size={13} /></button>
            </li>
          ))}
        </ul>
      )}
      {approvalStatus?.can_approve && (
        <p className="text-xs text-success" data-passkey-approval-active>{t('Your passkey is active for approvals.')}</p>
      )}
      {approvalStatus?.can_enroll && (
        <div className="flex items-center justify-between gap-2 rounded-md border border-accent/40 bg-accent/5 px-2.5 py-2">
          <p className="text-xs text-text-1">{t('Activate your passkey for approvals first, then try approving again.')}</p>
          <button type="button" disabled={busy} onClick={(e) => void activate(pressEvent(e))} className="shrink-0 rounded-md bg-accent px-2.5 py-1 text-xs font-semibold text-white disabled:opacity-50" data-passkey-activate-approvals>
            {t('Activate passkey for approvals')}
          </button>
        </div>
      )}
      {approvalStatus && approvalStatus.has_passkey && !approvalStatus.passkey_session && !approvalStatus.can_approve && (
        <p className="text-xs text-text-2" data-passkey-signin-note>{t('Sign in with your passkey to use it for approvals.')}</p>
      )}
      {note && <p className="text-xs text-text-1" role="status" data-passkey-setup-note>{note}</p>}
    </div>
  )
}
