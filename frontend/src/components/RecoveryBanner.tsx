import { ShieldAlert } from '../lib/icons'
import { type PendingRecovery } from '../lib/session'
import { useT } from '../lib/i18n'

/**
 * Break-glass owner recovery in progress: every adult sees this (minors never get it from the server). The host
 * started it with `skein-shim recover-owner`; it signed everyone out, and the owner password can be reset at once
 * with the code shown on the server, until the window ends. There is no waiting period and nothing to cancel.
 */
export default function RecoveryBanner({ recovery, compact = false }: { recovery: PendingRecovery; compact?: boolean }) {
  const t = useT()
  const until = new Date(recovery.expires_at).toLocaleString()
  return (
    <div role="alert" data-recovery-banner className={`flex items-start gap-2 border border-warn/50 bg-warn/10 text-sm ${compact ? 'mb-4 rounded-lg p-3' : 'px-4 py-2'}`}>
      <ShieldAlert size={18} className="mt-0.5 shrink-0 text-warn" />
      <div className="flex-1">
        <p className="font-semibold">{t('Owner recovery in progress')}</p>
        <p className="text-text-2">{t('Started on the server. Everyone was signed out, and the owner password can be reset now with the code from the server, until {time}.', { time: until })}</p>
      </div>
    </div>
  )
}
