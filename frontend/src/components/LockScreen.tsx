import { useRef, useState } from 'react'
import { Lock } from '../lib/icons'
import { api } from '../lib/api'
import { beginUnlock, checkUnlock, listenForUnlock, unlockAction, type UnlockAnswer } from '../lib/idleLock'
import type { PopupLike } from '../lib/passkeySignIn'
import { signOut } from '../lib/session'
import { useT } from '../lib/i18n'

/**
 * The lock screen of an idle-locked window (G2-50). It shows no content and no name: only "Unlock with passkey" and
 * "Sign out". The unlock runs in a popup (the FX9 flow); this window never navigates. A blocked popup shows
 * "Try again", which opens it again from that fresh click. A cancel in the popup only resets the pending unlock.
 * No timers.
 */
export default function LockScreen({ onUnlocked }: { onUnlocked: () => void }) {
  const t = useT()
  const [busy, setBusy] = useState(false)
  const [blocked, setBlocked] = useState(false)
  const [note, setNote] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const stop = useRef<(() => void) | null>(null)
  const popup = useRef<PopupLike | null>(null)

  const settle = (r: UnlockAnswer | null) => {
    const a = unlockAction(r)
    if (a.kind === 'unlocked') { onUnlocked(); return }
    setNote(t(a.text))
    setBusy(false)
  }

  // Runs synchronously in the click: the popup is opened before any await.
  const start = () => {
    setError(null)
    setNote(null)
    setBlocked(false)
    stop.current?.()
    const run = beginUnlock({ open: (u, n, f) => window.open(u, n, f), post: (p, b) => api.post(p, b) })
    setBusy(true)
    void run.then((r) => {
      if (r.kind === 'blocked') { setBlocked(true); setBusy(false); return }
      if (r.kind === 'error') { setError(t(r.message)); setBusy(false); return }
      popup.current = r.popup
      setNote(t('Finish unlocking in the unlock window.'))
      stop.current = listenForUnlock(window, r.popup, r.expected, () => {
        stop.current = null
        r.popup.close()
        void checkUnlock(api.get).then(settle)
      }, () => {
        stop.current = null
        try { r.popup.close() } catch { /* ignore */ }
        popup.current = null
        setNote(t('The unlock was cancelled. You can try again.'))
        setBusy(false)
      })
    })
  }
  const check = () => { void checkUnlock(api.get).then(settle) }
  const leave = () => { void signOut().catch(() => setError(t('Sign-out is unavailable right now. Try again.'))) }

  return (
    <div className="h-full overflow-y-auto flex items-center justify-center bg-bg-0 text-text-0 p-4" data-lock-screen>
      <div className="w-[400px] rounded-2xl border border-line bg-bg-1 p-6 shadow-2xl">
        <Lock size={28} />
        <h1 className="mt-2 text-xl font-bold">{t('This window is locked')}</h1>
        <p className="mt-1 text-sm text-text-2">{t('It was idle. Unlock it with your passkey to carry on.')}</p>
        <button type="button" disabled={busy} onClick={start} className="mt-4 w-full rounded-md bg-accent py-2 font-semibold text-white disabled:opacity-60" data-unlock-start>
          {t('Unlock with passkey')}
        </button>
        {blocked && (
          <div className="mt-2 text-sm text-text-2" role="alert" data-unlock-blocked>
            {t('The browser blocked the unlock window. Allow pop-ups for this page, then try again.')}{' '}
            <button type="button" onClick={start} className="text-accent hover:underline" data-unlock-retry>{t('Try again')}</button>
          </div>
        )}
        {note && (
          <div className="mt-2 text-sm text-text-2" role="status" data-unlock-note>
            {note}{' '}
            <button type="button" onClick={check} className="text-accent hover:underline" data-unlock-check>{t('I finished unlocking')}</button>
          </div>
        )}
        {error && <div className="mt-2 text-sm text-red-400" role="alert" data-unlock-error>{error}</div>}
        <button type="button" onClick={leave} className="mt-4 w-full rounded-md border border-line py-2 hover:bg-bg-3" data-unlock-signout>{t('Sign out')}</button>
      </div>
    </div>
  )
}
