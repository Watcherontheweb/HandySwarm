import { useEffect, useState } from 'react'
import { ShieldCheck, LockOpen } from '../lib/icons'
import Toggle from './Toggle'
import type { DockSandboxCapability, DockSandboxMode } from '../lib/nodeDockApi'
import { useT } from '../lib/i18n'

export const SANDBOXED_TEXT = 'Sandboxed: this agent can only use its own folder and HandySwarm. It cannot see your files or reach the internet directly.'
export const UNSANDBOXED_TEXT = "Unsandboxed: this agent runs with your account's full access to this computer and the network."

/** Large Sandboxed / Unsandboxed switch with the plain-English mode card. */
export function SandboxModeRow({ mode, onChange, canUnsandboxed, capability, compact }: {
  mode: DockSandboxMode
  onChange: (m: DockSandboxMode) => void
  canUnsandboxed: boolean
  capability?: DockSandboxCapability | null
  compact?: boolean
}) {
  const t = useT()
  const sandboxed = mode === 'sandboxed'
  const unavailable = !!capability && !capability.sandbox_available
  return (
    <div className={`w-full rounded-xl border p-3 space-y-2 ${compact ? '' : ''}`} data-sandbox-mode-row data-sandbox-mode={mode}>
      <div className="flex items-center gap-3">
        <span className={`text-sm font-semibold ${sandboxed ? 'text-success' : 'text-text-2'}`}>{t('Sandboxed')}</span>
        <span className="scale-125 inline-flex" data-sandbox-toggle>
          <Toggle checked={!sandboxed} disabled={!canUnsandboxed} label={t('Sandbox')} onChange={(v) => onChange(v ? 'unsandboxed' : 'sandboxed')} />
        </span>
        <span className={`text-sm font-semibold ${!sandboxed ? 'text-warn' : 'text-text-2'}`}>{t('Unsandboxed')}</span>
        {!canUnsandboxed && <span className="text-xs text-text-2" data-sandbox-locked>{t('Only an adult administrator can launch an agent unsandboxed.')}</span>}
      </div>
      {sandboxed ? (
        <div className="flex items-start gap-2 rounded-lg border border-success/50 bg-success/10 p-3 text-sm text-text-0" data-sandbox-card="sandboxed">
          <ShieldCheck size={20} className="shrink-0 text-success" aria-hidden />
          <span>{t(SANDBOXED_TEXT)}</span>
        </div>
      ) : (
        <div className="flex items-start gap-2 rounded-lg border border-warn bg-warn/10 p-3 text-sm text-text-0" data-sandbox-card="unsandboxed">
          <LockOpen size={20} className="shrink-0 text-warn" aria-hidden />
          <span>{t(UNSANDBOXED_TEXT)}</span>
        </div>
      )}
      {sandboxed && unavailable && (
        <p className="text-sm text-warn" data-sandbox-unavailable>
          {capability?.platform === 'windows'
            ? t('Sandboxed mode is not available on Windows yet')
            : t('Sandboxed mode is not available on this computer: {reason}. The agent was not started.', { reason: capability?.reason || t('the sandbox check failed') })}
        </p>
      )}
    </div>
  )
}

/** Confirmation dialog for launching unsandboxed. Confirm needs the word UNSANDBOXED and is not the default focus. */
export function UnsandboxedConfirmDialog({ onCancel, onConfirm, busy }: { onCancel: () => void; onConfirm: () => void; busy?: boolean }) {
  const t = useT()
  const [typed, setTyped] = useState('')
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== 'Escape') return
      event.stopPropagation()
      onCancel()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onCancel])
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4" role="dialog" aria-modal="true" aria-labelledby="unsandboxed-title" data-unsandboxed-dialog>
      <div className="w-full max-w-lg rounded-xl border-2 border-warn bg-bg-1 p-5 space-y-4 shadow-xl">
        <h2 id="unsandboxed-title" className="flex items-center gap-2 text-lg font-bold text-warn"><LockOpen size={22} aria-hidden />{t('Launch this agent unsandboxed?')}</h2>
        <p className="text-sm text-text-0">{t('This agent will run with your account\'s full access to this computer and the network. It will be able to read and change your home folder, SSH keys, browser data and any other files your account can reach, and it can connect to the internet directly.')}</p>
        <label className="block text-sm text-text-1">
          {t('Type UNSANDBOXED to confirm')}
          <input autoFocus value={typed} onChange={(e) => setTyped(e.target.value)} data-unsandboxed-confirm-input className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
        </label>
        <div className="flex justify-end gap-2">
          <button type="button" onClick={onCancel} data-unsandboxed-cancel className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0 hover:bg-bg-3">{t('Cancel')}</button>
          <button type="button" disabled={busy || typed.trim() !== 'UNSANDBOXED'} onClick={onConfirm} data-unsandboxed-confirm className="rounded-lg bg-warn px-3 py-2 text-sm font-semibold text-black hover:opacity-90 disabled:opacity-40">{t('Launch unsandboxed')}</button>
        </div>
      </div>
    </div>
  )
}
