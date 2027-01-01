import { useEffect, useState } from 'react'
import { useLocation } from '../lib/router'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { useStore } from '../store'
import {
  FAST_SWITCH_PATH, dismissBody, enableBody, fastSwitchOfferText, modelsLine, pendingOffer,
  shouldFetchFastSwitch, shouldShowFastSwitchOffer, techniqueLine, type FastSwitchSuggestion, type FastSwitchView,
} from '../lib/fastSwitch'

export default function FastSwitchOffer() {
  const t = useT()
  const chatOnly = useStore((s) => s.chatAccess.chatOnly)
  const location = useLocation()
  const [admin, setAdmin] = useState(false)
  const [suggestions, setSuggestions] = useState<FastSwitchSuggestion[]>([])
  const [handled, setHandled] = useState<string[]>([])
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!shouldFetchFastSwitch(chatOnly)) return
    let alive = true
    const load = () => {
      api.get<FastSwitchView>(FAST_SWITCH_PATH)
        .then((v) => {
          if (!alive) return
          setAdmin(!!v.admin)
          setSuggestions(Array.isArray(v.suggestions) ? v.suggestions : [])
        })
        .catch(() => { if (alive) setSuggestions([]) })
    }
    load()
    const onChange = () => load()
    window.addEventListener('hs-fast-switch-changed', onChange)
    return () => { alive = false; window.removeEventListener('hs-fast-switch-changed', onChange) }
  }, [chatOnly, location.pathname])

  if (!shouldShowFastSwitchOffer(chatOnly, admin, suggestions, handled)) return null
  const offer = pendingOffer(suggestions, handled)!

  const act = async (body: unknown) => {
    setBusy(true)
    try {
      await api.post(FAST_SWITCH_PATH, body)
    } catch {
      // Leave the offer closed either way; the toggle on the Models page can retry.
    }
    setHandled((h) => [...h, offer.machine_id])
    setBusy(false)
    window.dispatchEvent(new Event('hs-fast-switch-changed'))
  }

  return (
    <div role="dialog" aria-modal="false" aria-label={t('Fast model switching')} data-fast-switch-offer className="fixed bottom-4 right-4 z-40 w-[min(28rem,calc(100%-2rem))] rounded-lg border border-line bg-bg-2 p-4 text-sm text-text-0 shadow-lg">
      <p>{t(fastSwitchOfferText(offer.machine_name))}</p>
      <p className="mt-2 text-text-1" data-fast-switch-models>{t(modelsLine(offer.models))}</p>
      <p className="mt-1 text-text-1" data-fast-switch-technique>{t(techniqueLine(offer))}</p>
      <div className="mt-3 flex gap-2">
        {offer.supported && (
          <button type="button" disabled={busy} data-fast-switch-enable className="rounded bg-accent px-3 py-1 text-white" onClick={() => { void act(enableBody(offer)) }}>
            {t('Enable fast model switching')}
          </button>
        )}
        <button type="button" disabled={busy} data-fast-switch-dismiss className="rounded border border-line px-3 py-1" onClick={() => { void act(dismissBody(offer)) }}>
          {t('Not now')}
        </button>
      </div>
    </div>
  )
}
