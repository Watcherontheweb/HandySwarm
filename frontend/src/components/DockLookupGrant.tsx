import { readableMessage, readableValue } from '../lib/displayLabels'

import { useCallback, useEffect, useState } from 'react'
import { useT } from '../lib/i18n'
import { fetchDockLookups, grantDockLookups, revokeDockLookups, type DockLookupStatus } from '../lib/nodeDockApi'

// Adult-admin-only control for Phase 2 sandbox lookups. The parent renders it
// only when the signed-in account may launch unsandboxed agents (adult admin),
// and the server refuses everyone else.
export function DockLookupGrant({ instanceId, running }: { instanceId: string; running: boolean }) {
  const t = useT()
  const [st, setSt] = useState<DockLookupStatus | null>(null)
  const [domains, setDomains] = useState('')
  const [msg, setMsg] = useState('')
  const [revokedPending, setRevokedPending] = useState(false)
  const load = useCallback(async () => {
    try {
      setSt(await fetchDockLookups(instanceId))
    } catch {
      setSt(null)
    }
  }, [instanceId])
  useEffect(() => {
    void load()
  }, [load, running])
  if (!st) return null
  const allow = async () => {
    setMsg('')
    try {
      const next = await grantDockLookups(instanceId, domains.split(',').map((d) => d.trim()).filter(Boolean))
      setRevokedPending(false)
      setSt({ ...st, ...next })
      setDomains('')
    } catch (e) {
      setMsg(e instanceof Error && e.message ? e.message : t('Could not allow web lookups.'))
    }
  }
  const revoke = async () => {
    setMsg('')
    try {
      const next = await revokeDockLookups(instanceId)
      setRevokedPending(Boolean(next.restart_needed))
      setSt({ ...st, ...next })
    } catch (e) {
      setMsg(e instanceof Error && e.message ? e.message : t('Could not revoke web lookups.'))
    }
  }
  return (
    <DockLookupGrantView
      instanceId={instanceId}
      st={st}
      domains={domains}
      msg={msg}
      revokedPending={revokedPending}
      onDomains={setDomains}
      onAllow={() => void allow()}
      onRevoke={() => void revoke()}
    />
  )
}

// Presentational part of the Web lookups control (exported for tests).
export function DockLookupGrantView({ instanceId, st, domains, msg, revokedPending, onDomains, onAllow, onRevoke }: {
  instanceId: string
  st: DockLookupStatus
  domains: string
  msg: string
  revokedPending?: boolean
  onDomains: (v: string) => void
  onAllow: () => void
  onRevoke: () => void
}) {
  const t = useT()
  return (
    <div className="rounded-lg border border-line bg-bg-1 p-3 text-xs space-y-2" data-dock-lookups={instanceId}>
      <div className="font-medium text-text-0">{t('Web lookups')}</div>
      {st.granted ? (
        <div data-dock-lookups-state="granted">{t('Web lookups allowed for: {d}', { d: (st.domains || []).join(', ') })}</div>
      ) : (
        <div data-dock-lookups-state="off">{t('Web lookups are off. This sandboxed agent has no internet.')}</div>
      )}
      {st.granted && (
        <div className="text-text-2" data-dock-lookups-effect={st.socket_bound ? 'on' : 'pending'}>
          {st.socket_bound ? t('Lookups are on for this running agent.') : t('Lookups start the next time this agent starts in Sandboxed mode.')}
        </div>
      )}
      {!st.granted && revokedPending && (
        <div className="text-text-2" data-dock-lookups-revoked-pending>{t('Web lookups are turned off. The lookup connection is removed the next time this agent starts.')}</div>
      )}
      {!st.granted && (
        <div className="flex flex-wrap items-center gap-2">
          <input
            className="rounded border border-line bg-bg-2 px-2 py-1 text-xs"
            placeholder={t('Allowed websites (comma separated)')}
            aria-label={t('Allowed websites (comma separated)')}
            value={domains}
            onChange={(e) => onDomains(e.target.value)}
            data-dock-lookups-domains={instanceId}
          />
          <button type="button" onClick={() => onAllow()} disabled={!domains.trim()} data-dock-lookups-allow={instanceId}
            className="rounded-lg border border-line bg-bg-2 px-2.5 py-1 text-xs font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50">
            {t('Allow web lookups')}
          </button>
        </div>
      )}
      {st.recent_lookups && st.recent_lookups.length > 0 && (
        <div data-dock-lookups-recent>
          <div className="font-medium">{t('Recent lookups')}</div>
          {st.recent_lookups.slice(-5).map((l) => (
            <div key={l.seq}>{l.method} {l.domain || '-'} — {readableValue(l.decision)}{l.reason ? ' (' + readableMessage(l.reason) + ')' : ''}</div>
          ))}
        </div>
      )}
      {st.granted && (
        <div>
          <button type="button" onClick={onRevoke} data-dock-lookups-revoke={instanceId}
            className="rounded-lg border border-line bg-bg-2 px-2.5 py-1 text-xs font-medium text-danger hover:bg-bg-3">
            {t('Revoke web lookups')}
          </button>
        </div>
      )}
      {msg && <div className="text-danger" data-dock-lookups-error>{msg}</div>}
    </div>
  )
}
