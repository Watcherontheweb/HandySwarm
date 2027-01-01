import { fillText } from '../lib/translatedMessage'
import { useRef, useState, useEffect } from 'react'
import { api, BACKEND } from '../lib/api'
import { currentSessionKey } from '../lib/sessionKey'
import {
  beginLimitChange, checkLimitChange, idleChoices, limitChangeAction, limitChangeKind, listenForLimitChange, saveIdleSetting, settingValue,
  type IdleSetting, type LimitAnswer,
} from '../lib/idleLock'
import type { PopupLike } from '../lib/passkeySignIn'
import { useT } from '../lib/i18n'

/**
 * "Lock this window after" (G2-50): the signed-in person's idle limit, 1 minute to 4 hours (15 minutes unless they
 * chose otherwise). "Never" is offered only in a household of one. Passkey sessions only; elsewhere this renders
 * nothing.
 *
 * G2-50b: a shorter limit goes straight through and applies at once. A longer one, or "never", needs the person's
 * passkey: the choice waits behind a "Confirm with passkey" button, whose click opens the FX9 popup (this window never
 * navigates); a blocked popup shows "Try again". A longer limit applies from the next idle period. No timers.
 */
export interface PendingRaise { value: string; label: string }

export function IdleLockSettingView({ setting, error, busy, pending, blocked, note, onChange, onConfirm, onCheck, onDrop, t }: {
  setting: IdleSetting; error: string | null; busy: boolean; pending?: PendingRaise | null; blocked?: boolean; note?: string | null
  onChange: (value: string) => void; onConfirm?: () => void; onCheck?: () => void; onDrop?: () => void; t: (s: string) => string
}) {
  return (
    <div className="flex flex-col gap-1 text-sm" data-idle-lock-setting>
      <label className="flex flex-col gap-1">
        <span className="font-semibold">{t('Lock this window after')}</span>
        <select value={settingValue(setting)} disabled={busy || !!pending} onChange={(e) => onChange(e.target.value)} className="rounded-md border border-line bg-bg-2 px-2 py-1" data-idle-lock-select>
          {idleChoices(setting.never_allowed).map((c) => <option key={c.value} value={c.value}>{t(c.label)}</option>)}
        </select>
      </label>
      {pending && (
        <div className="flex flex-col gap-1 rounded-md border border-line p-2" data-idle-lock-pending>
          <span>{fillText(t('Raising the limit to {limit} needs your passkey.'), { limit: t(pending.label) })}</span>
          <div className="flex gap-2">
            <button type="button" disabled={busy} onClick={onConfirm} className="rounded-md bg-accent px-2 py-1 font-semibold text-white disabled:opacity-60" data-idle-lock-confirm>{t('Confirm with passkey')}</button>
            <button type="button" onClick={onDrop} className="rounded-md border border-line px-2 py-1" data-idle-lock-drop>{t('Keep the current limit')}</button>
          </div>
          {blocked && (
            <span role="alert" data-idle-lock-blocked>
              {t('The browser blocked the passkey window. Allow pop-ups for this page, then try again.')}{' '}
              <button type="button" onClick={onConfirm} className="text-accent hover:underline" data-idle-lock-retry>{t('Try again')}</button>
            </span>
          )}
          {note && (
            <span role="status" data-idle-lock-note>
              {note}{' '}
              <button type="button" onClick={onCheck} className="text-accent hover:underline" data-idle-lock-check>{t('I finished')}</button>
            </span>
          )}
        </div>
      )}
      {error && <span className="text-red-400" role="alert" data-idle-lock-error>{error}</span>}
    </div>
  )
}

export default function IdleLockSetting() {
  const t = useT()
  const [setting, setSetting] = useState<IdleSetting | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [pending, setPending] = useState<PendingRaise | null>(null)
  const [blocked, setBlocked] = useState(false)
  const [note, setNote] = useState<string | null>(null)
  const stop = useRef<(() => void) | null>(null)
  const popup = useRef<PopupLike | null>(null)
  useEffect(() => {
    if (BACKEND !== 'go' || !currentSessionKey()) return
    let live = true
    api.get<IdleSetting>('/settings/idle-lock').then((s) => { if (live) setSetting(s) }, () => { /* no idle lock for this session */ })
    return () => { live = false; stop.current?.() }
  }, [])
  if (!setting) return null
  const reload = () => api.get<IdleSetting>('/settings/idle-lock').then((s) => setSetting(s))
  const labelOf = (value: string) => idleChoices(true).find((c) => c.value === value)?.label ?? value
  const drop = () => {
    stop.current?.(); stop.current = null
    popup.current?.close(); popup.current = null
    setPending(null); setBlocked(false); setNote(null); setBusy(false)
  }
  const settle = (r: LimitAnswer | null) => {
    const a = limitChangeAction(r)
    if (a.kind === 'changed') { drop(); void reload().catch(() => setError(t('Changing the idle lock is unavailable right now. Try again.'))); return }
    setNote(t(a.text))
    setBusy(false)
  }
  const change = (value: string) => {
    setError(null)
    let kind: 'lower' | 'raise' | 'same'
    try { kind = limitChangeKind(setting, value) } catch (x) { setError(t((x as Error).message)); return }
    if (kind === 'same') return
    if (kind === 'raise') { setPending({ value, label: labelOf(value) }); return }
    setBusy(true)
    saveIdleSetting((p, b) => api.put(p, b), value)
      .then((r) => { if (r === 'needs_passkey') setPending({ value, label: labelOf(value) }); else return reload() })
      .catch((x: unknown) => setError(t((x as Error).message)))
      .finally(() => setBusy(false))
  }
  // Runs synchronously in the click: the popup is opened before any await.
  const confirm = () => {
    if (!pending) return
    setError(null); setNote(null); setBlocked(false)
    stop.current?.()
    const run = beginLimitChange({ open: (u, n, f) => window.open(u, n, f), post: (p, b) => api.post(p, b) }, pending.value)
    setBusy(true)
    void run.then((r) => {
      if (r.kind === 'blocked') { setBlocked(true); setBusy(false); return }
      if (r.kind === 'error') { setError(t(r.message)); setBusy(false); return }
      popup.current = r.popup
      setNote(t('Finish confirming in the passkey window.'))
      stop.current = listenForLimitChange(window, r.popup, r.expected, () => {
        stop.current = null
        r.popup.close()
        void checkLimitChange(api.get).then(settle)
      }, () => {
        stop.current = null
        try { r.popup.close() } catch { /* ignore */ }
        popup.current = null
        setNote(null)
        setError(t('The change was cancelled. The limit is unchanged.'))
        setBusy(false)
      })
    })
  }
  const check = () => { void checkLimitChange(api.get).then(settle) }
  return <IdleLockSettingView setting={setting} error={error} busy={busy} pending={pending} blocked={blocked} note={note} onChange={change} onConfirm={confirm} onCheck={check} onDrop={drop} t={t} />
}
