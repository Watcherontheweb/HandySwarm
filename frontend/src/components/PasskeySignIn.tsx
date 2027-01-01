import { useEffect, useRef, useState } from 'react'
import { Fingerprint } from '../lib/icons'
import { api, BACKEND } from '../lib/api'
import { beginPasskeySignIn, checkPasskeyResult, finishWithCertificate, listenForCertificate, onCancelled, onResult, reopenSignInPopup, type Expected, type PopupLike } from '../lib/passkeySignIn'
import { indexedDBPersistence, type DeviceTier } from '../lib/sessionKey'
import { session } from '../lib/session'
import { getLocale, useT } from '../lib/i18n'

/**
 * "Sign in with a passkey" (G2-43, popup flow of G2-FX9), beside the password form until G2-39 (flag 3), when the
 * browser has WebAuthn. The user picks the device tier first (shared by default). The click opens the signing page
 * in a popup; this page never navigates away. A blocked popup shows a retry button. The certificate comes back from
 * the popup by postMessage and goes to the backend; success reloads; a cancel in the popup resets the pending
 * sign-in so the user can try again (not a sign-out). No timers.
 */
/** Whether this browser and this computer can offer passkey sign-in. */
export function passkeyAvailable(): boolean {
  if (BACKEND !== 'go') return false
  return typeof window !== 'undefined' && typeof window.PublicKeyCredential !== 'undefined' && typeof navigator !== 'undefined' &&
    !!navigator.credentials && typeof navigator.credentials.get === 'function' && session.probe.has_passkeys !== false
}

type DisplayPopup = PopupLike & { postMessage?: (message: unknown, targetOrigin: string) => void }

export default function PasskeySignIn({ onError }: { onError: (msg: string | null) => void }) {
  const t = useT()
  const [tier, setTier] = useState<DeviceTier>('shared')
  const [busy, setBusy] = useState(false)
  const [blocked, setBlocked] = useState(false)
  const [note, setNote] = useState<string | null>(null)
  const stop = useRef<(() => void) | null>(null)
  const popup = useRef<PopupLike | null>(null)
  const display = useRef<{ popup: PopupLike; expected: Expected } | null>(null)
  const earlyDisplay = useRef<MessageEvent | null>(null)
  useEffect(() => {
    // Display preferences only. The signing page verifies the sender before applying them.
    const send = (ev: MessageEvent) => {
      const d = display.current
      if (!d || ev.source !== d.popup || ev.origin !== d.expected.origin) return
      const target = d.popup as DisplayPopup
      target.postMessage?.({ t: 'skein-display-preferences', lang: getLocale(), theme: document.documentElement.dataset.theme === 'light' ? 'light' : 'dark' }, d.expected.origin)
    }
    const receive = (ev: MessageEvent) => {
      if (!ev.data || ev.data.t !== 'skein-display-request') return
      if (!display.current) { earlyDisplay.current = ev; return }
      send(ev)
    }
    window.addEventListener('message', receive)
    return () => window.removeEventListener('message', receive)
  }, [])
  const expected = useRef<import('../lib/passkeySignIn').Expected | null>(null)
  if (BACKEND !== 'go') return null
  const webAuthnAvailable = typeof window !== 'undefined' && typeof window.PublicKeyCredential !== 'undefined' && typeof navigator !== 'undefined' && !!navigator.credentials && typeof navigator.credentials.get === 'function'
  if (!webAuthnAvailable) {
    return (
      <p className="auth-passkey-unavailable" data-passkey-unavailable>
        {t("Passkey sign-in isn't available in this browser window. Enter your username and password to sign in.")}
      </p>
    )
  }
  if (session.probe.has_passkeys === false) {
    return (
      <p className="auth-passkey-unavailable" data-passkey-unavailable>
        {t('No passkey is set up on this computer yet. Sign in with your username and password, then add a passkey in Settings.')}
      </p>
    )
  }

  const settle = (r: Awaited<ReturnType<typeof checkPasskeyResult>>) => {
    const a = onResult(r)
    if (a.kind === 'enter') { window.dispatchEvent(new Event('handyswarm-signed-in')); return }
    setNote(t(a.text))
    setBusy(false)
  }

  // Runs synchronously in the click: the popup is opened before any await.
  const start = () => {
    onError(null)
    setNote(null)
    setBlocked(false)
    stop.current?.()
    const persist = tier === 'personal' ? indexedDBPersistence() : undefined
    const run = beginPasskeySignIn({ open: (u, n, f) => window.open(u, n, f), post: (p, b) => api.post(p, b), tier, persist })
    setBusy(true)
    void run.then((r) => {
      if (r.kind === 'blocked') { setBlocked(true); setBusy(false); return }
      if (r.kind === 'error') {
        onError(r.tierMismatch ? t('This device is not registered for the selected option. Choose the other device option and try again.') : t('Passkey sign-in couldn\'t start. Try again or sign in with your password.'))
        setBusy(false)
        return
      }
      popup.current = r.popup
      expected.current = r.expected
      display.current = { popup: r.popup, expected: r.expected }
      const early = earlyDisplay.current
      earlyDisplay.current = null
      if (early && early.source === r.popup && early.origin === r.expected.origin) {
        (r.popup as DisplayPopup).postMessage?.({ t: 'skein-display-preferences', lang: getLocale(), theme: document.documentElement.dataset.theme === 'light' ? 'light' : 'dark' }, r.expected.origin)
      }
      setNote(t('Finish signing in in the sign-in window.'))
      stop.current = listenForCertificate(window, r.popup, r.expected, (cert) => {
        stop.current = null
        try { (popup.current ?? r.popup).close() } catch { /* ignore */ }
        void finishWithCertificate((p, b) => api.post(p, b), cert).then(settle)
      }, () => {
        // Cancelled in the popup: reset the pending sign-in only; the session and key stay as they are.
        stop.current = null
        try { (popup.current ?? r.popup).close() } catch { /* ignore */ }
        popup.current = null
        expected.current = null
        setNote(t(onCancelled().text))
        setBusy(false)
      })
    })
  }
  const check = () => { void checkPasskeyResult(api.get).then(settle) }
  const reopen = () => {
    const exp = expected.current
    const again = reopenSignInPopup((u, n, f) => window.open(u, n, f))
    if (!again || !exp) return
    popup.current = again
    display.current = { popup: again, expected: exp }
    stop.current?.()
    stop.current = listenForCertificate(window, again, exp, (cert) => {
      stop.current = null
      try { (popup.current ?? again).close() } catch { /* ignore */ }
      void finishWithCertificate((p, b) => api.post(p, b), cert).then(settle)
    }, () => {
      stop.current = null
      try { (popup.current ?? again).close() } catch { /* ignore */ }
      popup.current = null
      expected.current = null
      setNote(t(onCancelled().text))
      setBusy(false)
    })
  }
  const cancelPending = () => {
    stop.current?.()
    stop.current = null
    try { popup.current?.close() } catch { /* ignore */ }
    popup.current = null
    setNote(null)
    setBusy(false)
  }

  return (
    <div className="auth-passkey" data-passkey>
      <p className="auth-intro">{t('Use your fingerprint, face, PIN or security key. No password needed.')}</p>
      <fieldset className="auth-tiers" disabled={busy} data-passkey-tiers>
        <legend>{t('Where are you signing in?')}</legend>
        <div className="auth-tier-options">
          <label className="auth-tier">
            <input type="radio" name="passkey-tier" checked={tier === 'shared'} onChange={() => setTier('shared')} data-passkey-tier="shared" /> <span>{t('Shared computer')}</span>
          </label>
          <label className="auth-tier">
            <input type="radio" name="passkey-tier" checked={tier === 'personal'} onChange={() => setTier('personal')} data-passkey-tier="personal" /> <span>{t('My own device')}</span>
          </label>
        </div>
        <p className="auth-tier-hint">{t(tier === 'shared' ? 'Shared computer: this session ends when you close or reload this page.' : 'My own device: stay signed in on this device.')}</p>
      </fieldset>
      <button type="button" disabled={busy} onClick={start} className="auth-primary" data-passkey-start aria-busy={busy}>
        {busy ? <span className="auth-spinner" aria-hidden="true" /> : <Fingerprint size={19} aria-hidden="true" />} {t('Sign in with a passkey')}
      </button>
      {blocked && (
        <div className="auth-note" role="alert" data-passkey-blocked>
          <p>{t('The browser blocked the sign-in window. Allow pop-ups for this page, then try again.')}</p>
          <div className="auth-note-actions">
            <button type="button" onClick={start} className="auth-quiet" data-passkey-retry>{t('Try again')}</button>
          </div>
        </div>
      )}
      <div className={note || busy ? 'auth-note' : 'auth-live'} role="status" aria-live="polite" aria-atomic="true">
        {(note || busy) && (
          <div data-passkey-note>
            <p>{note || t('Opening the sign-in window…')}</p>
            {note && (
              <div className="auth-note-actions">
                <button type="button" onClick={check} className="auth-quiet" data-passkey-check>{t('I finished signing in')}</button>
                <button type="button" onClick={reopen} className="auth-quiet" data-passkey-reopen>{t('Open the sign-in window again')}</button>
                <button type="button" onClick={cancelPending} className="auth-quiet" data-passkey-cancel>{busy ? t('Cancel') : t('Back to sign-in')}</button>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  )
}
