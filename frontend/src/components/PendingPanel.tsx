import { useEffect, useState } from 'react'
import { api, BACKEND } from '../lib/api'
import type { PendingAnswer, PendingView } from '../lib/pending'
import { PENDING_LIST_PATH, panelState, type PanelInput } from '../lib/pendingPanel'
import { useT } from '../lib/i18n'
import { PendingChangesView } from './PendingChanges'
import SigningPopup, { pendingProof, type ApprovalRequest } from './SigningPopup'

/**
 * Pending changes and notices in the sidebar (G3-58m). Loads when the panel mounts and again when a signing popup is
 * closed; there is no polling. Where the GUI backend does not serve the list for this session the panel renders
 * nothing. Approve and decline open the signing popup (G4-14), which needs a person's press and signs in this browser;
 * this component opens no window, never navigates and has no timer.
 */
export function PendingPanelBody({ view, active, onApprove, onDecline, onClose, t }: {
  view: PendingView; active: ApprovalRequest | null
  onApprove: (entry: string) => void; onDecline: (entry: string) => void; onClose: () => void
  t: (s: string) => string
}) {
  return (
    <div className="flex flex-col gap-1" data-pending-mount>
      <PendingChangesView view={view} onApprove={onApprove} onDecline={onDecline} t={t} />
      {active && <SigningPopup key={active.decision + '/' + active.entry} request={active} onClose={onClose} />}
    </div>
  )
}

export default function PendingPanel() {
  const t = useT()
  const [input, setInput] = useState<PanelInput>({ status: 'loading' })
  const [active, setActive] = useState<ApprovalRequest | null>(null)
  const [loads, setLoads] = useState(0)
  useEffect(() => {
    if (BACKEND !== 'go') return
    let live = true
    pendingProof().then((proof) => api.post<PendingAnswer>(PENDING_LIST_PATH, proof)).then(
      (answer) => { if (live) setInput({ status: 'ready', answer }) },
      () => { if (live) setInput({ status: 'error' }) },
    )
    return () => { live = false }
  }, [loads])
  const state = panelState(input)
  if (state.kind === 'hidden') return null
  return (
    <PendingPanelBody
      view={state.view} active={active} t={t}
      onApprove={(entry) => setActive({ entry, decision: 'approve' })}
      onDecline={(entry) => setActive({ entry, decision: 'decline' })}
      onClose={() => { setActive(null); setLoads((n) => n + 1) }}
    />
  )
}
