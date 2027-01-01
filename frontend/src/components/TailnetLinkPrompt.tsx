import { useEffect, useState } from 'react'
import { useNavigate } from '../lib/router'
import { X } from '../lib/icons'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { useStore } from '../store'
import { STORAGE_PREFIX } from '../lib/brand'

const DISMISSED_KEY = STORAGE_PREFIX + 'localOnlyBannerDismissed'

function readDismissed(): boolean {
  try { return localStorage.getItem(DISMISSED_KEY) === '1' } catch { return false }
}

export function shouldShowTailnetPrompt(chatOnly: boolean, localOnly: boolean, dismissed: boolean, lanPaired = false): boolean {
  return !chatOnly && localOnly && !dismissed && !lanPaired
}

export default function TailnetLinkPrompt() {
  const t = useT()
  const navigate = useNavigate()
  const chatOnly = useStore((s) => s.chatAccess.chatOnly)
  const [localOnly, setLocalOnly] = useState(false)
  const [dismissed, setDismissed] = useState(readDismissed)
  const [explain, setExplain] = useState(false)
  const [lanPaired, setLanPaired] = useState(false)

  useEffect(() => {
    if (chatOnly) return
    let alive = true
    api.get<{ local_only?: boolean }>('/auth/session')
      .then((s) => { if (alive) setLocalOnly(!!s.local_only) })
      .catch(() => { if (alive) setLocalOnly(false) })
    api.get<{ paired?: Array<{ node_id?: string }> }>('/node/v1/swarm/lan/discovery')
      .then((d) => { if (alive) setLanPaired(Array.isArray(d.paired) && d.paired.length > 0) })
      .catch(() => { if (alive) setLanPaired(false) })
    return () => { alive = false }
  }, [chatOnly])

  if (!shouldShowTailnetPrompt(chatOnly, localOnly, dismissed, lanPaired)) return null
  return (
    <div role="status" data-tailnet-link-prompt className="shrink-0 w-full border-b border-line bg-bg-1 px-4 py-2 text-sm text-text-0" data-tailnet-link-bar>
      <div className="flex items-start gap-3">
        <div className="flex-1">
          <p>{t('Running in local-only mode. Link a Tailnet when you are ready to connect other devices.')}</p>
          {explain && (
            <p className="mt-2 text-text-1" data-tailnet-link-help>
              {t('To link later, open Household and add this computer to your Tailnet with a Tailnet auth key. Nothing changes until you do that.')}
            </p>
          )}
          <button type="button" className="mt-2 rounded border border-line px-2 py-1" data-tailnet-link-action onClick={() => { setExplain(true); navigate('/household') }}>
            {t('How to link a Tailnet')}
          </button>
        </div>
        <button type="button" aria-label={t('Dismiss')} data-tailnet-link-dismiss onClick={() => {
          try { localStorage.setItem(DISMISSED_KEY, '1') } catch { /* storage unavailable */ }
          setDismissed(true)
        }}>
          <X size={16} aria-hidden />
        </button>
      </div>
    </div>
  )
}
