import { useCallback, useEffect, useState } from 'react'
import { useT } from '../lib/i18n'
import { fetchLanDiscovery, unpairLanComputer, type LanPairedPeer } from '../lib/nodeSwarmOverviewApi'

export function shortComputerId(nodeId: string): string {
  return (nodeId || '').slice(0, 6).toUpperCase()
}

/** Paired computers, each with a short ID so two computers with the same name can be told apart, and a Remove computer control. */
export default function PairedComputersPanel() {
  const t = useT()
  const [peers, setPeers] = useState<LanPairedPeer[]>([])
  const [confirm, setConfirm] = useState<LanPairedPeer | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [canManage, setCanManage] = useState(true)
  const load = useCallback(() => {
    fetchLanDiscovery().then((d) => { setPeers(d.paired ?? []); setCanManage(d.can_manage_pairing !== false) }).catch(() => setPeers([]))
  }, [])
  useEffect(() => {
    load()
    const onFocus = () => load()
    window.addEventListener('focus', onFocus)
    return () => window.removeEventListener('focus', onFocus)
  }, [load])
  const name = (p: LanPairedPeer) => `${p.display_name || p.node_id} (${shortComputerId(p.node_id)})`
  return (
    <section className="mb-4 rounded-xl border border-line bg-bg-1 p-4" data-paired-computers>
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-text-0">{t('Paired computers')}</h2>
        <button type="button" onClick={load} className="rounded-md border border-line px-2 py-1 text-xs text-text-1 hover:bg-bg-3" data-paired-refresh>{t('Refresh')}</button>
      </div>
      {peers.length === 0 ? (
        <p className="mt-2 text-xs text-text-2">{t('No computers paired yet.')}</p>
      ) : (
        <ul className="mt-2 divide-y divide-line">
          {peers.map((p) => (
            <li key={p.node_id} className="flex items-center justify-between gap-3 py-2" data-paired-computer={p.node_id}>
              <span className="text-sm text-text-0">{p.display_name || p.node_id} <span className="font-mono text-xs text-text-2" data-paired-short-id>{shortComputerId(p.node_id)}</span></span>
              {canManage && <button type="button" onClick={() => { setError(null); setConfirm(p) }} className="rounded-md border border-line px-2.5 py-1 text-xs font-semibold text-danger hover:bg-bg-3" data-paired-remove={p.node_id}>
                {t('Remove computer')}
              </button>}
            </li>
          ))}
        </ul>
      )}
      {!canManage && (
        <p className="mt-2 text-xs text-text-2" data-paired-manage-note>{t('Only an owner or administrator can change pairing.')}</p>
      )}
      {confirm && (
        <div role="dialog" aria-modal="true" className="mt-3 rounded-lg border border-line bg-bg-0 p-3" data-paired-remove-confirm>
          <p className="text-sm text-text-0">{t('Remove {name}? This computer and {name} will stop sharing models, status and jobs. Pairing again will need a new pairing code.', { name: name(confirm) })}</p>
          {error && <p role="alert" className="mt-1 text-xs text-danger">{error}</p>}
          <div className="mt-2 flex gap-2">
            <button type="button" disabled={busy} onClick={() => {
              setBusy(true)
              unpairLanComputer(confirm.node_id).then(() => { setConfirm(null); load() }).catch(() => setError(t('Could not remove this computer. Only an owner or administrator can change pairing.'))).finally(() => setBusy(false))
            }} className="rounded-md bg-danger px-3 py-1 text-xs font-semibold text-white disabled:opacity-60" data-paired-remove-yes>{t('Remove computer')}</button>
            <button type="button" onClick={() => setConfirm(null)} className="rounded-md border border-line px-3 py-1 text-xs text-text-0 hover:bg-bg-3" data-paired-remove-cancel>{t('Cancel')}</button>
          </div>
        </div>
      )}
    </section>
  )
}
