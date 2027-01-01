import { useStore } from '../store'
import { Laptop, X } from '../lib/icons'
import { useCallback, useEffect, useState } from 'react'
import { BACKEND } from '../lib/api'
import { useT } from '../lib/i18n'
import {
  dismissLanComputer,
  fetchLanDiscovery,
  type LanDiscoveredPeer,
} from '../lib/nodeSwarmOverviewApi'
import AddComputerModal from './AddComputerModal'

export default function LanDiscoveryBanner() {
  const t = useT()
  const [candidate, setCandidate] = useState<LanDiscoveredPeer | null>(null)
  const [modalPeer, setModalPeer] = useState<LanDiscoveredPeer | null>(null)
  const chatOnly = useStore((st) => st.chatAccess.chatOnly)
  const [canManage, setCanManage] = useState(true)

  const poll = useCallback(async () => {
    if (BACKEND === 'mock' || chatOnly) return
    try {
      const res = await fetchLanDiscovery()
      setCanManage(res.can_manage_pairing !== false)
      const next = (res.discovered ?? []).find((d) => !d.paired && !d.dismissed) ?? null
      setCandidate(next)
    } catch {
      // Ignore quietly when not signed in or node offline
    }
  }, [chatOnly])

  useEffect(() => {
    void poll()
    const id = window.setInterval(() => { void poll() }, 10000)
    return () => window.clearInterval(id)
  }, [poll])

  const handleDismiss = async (peer: LanDiscoveredPeer) => {
    setCandidate(null)
    try {
      await dismissLanComputer(peer.node_id)
    } catch {
      // ignore
    }
  }

  return (
    <>
      {candidate && !modalPeer && canManage && (
        <div
          role="status"
          className="fixed top-6 right-4 z-[180] flex max-w-md items-center gap-3 rounded-xl border border-line bg-bg-1 px-4 py-3 shadow-2xl"
          style={{ top: '4.5rem' }}
          data-lan-discovery-banner
        >
          <Laptop size={18} className="shrink-0 text-text-0" />
          <div className="min-w-0 flex-1 text-xs text-text-1">
            <span className="font-semibold text-text-0">{t('New HandySwarm computer found on your network:')}</span>{' '}
            <span className="font-semibold text-text-0">{candidate.display_name}</span> — {t('Add to your swarm?')}
          </div>
          <button
            type="button"
            onClick={() => setModalPeer(candidate)}
            className="shrink-0 rounded-lg bg-text-0 px-2.5 py-1.5 text-xs font-semibold text-bg-0 hover:opacity-90"
            data-lan-banner-add
          >
            {t('Add')}
          </button>
          <button
            type="button"
            onClick={() => void handleDismiss(candidate)}
            aria-label={t('Dismiss')}
            className="shrink-0 rounded-lg p-1 text-text-2 hover:bg-bg-3 hover:text-text-0"
            data-lan-banner-dismiss
          >
            <X size={15} />
          </button>
        </div>
      )}
      {modalPeer && (
        <AddComputerModal
          initialAddr={modalPeer.addr}
          initialName={modalPeer.display_name}
          onClose={() => setModalPeer(null)}
          onPaired={() => { setModalPeer(null); setCandidate(null) }}
        />
      )}
    </>
  )
}
