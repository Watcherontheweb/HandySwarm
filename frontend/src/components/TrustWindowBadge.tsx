import { useEffect, useState } from 'react'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'

export interface TrustState {
  open?: boolean
  label?: string
  hours?: number
  remaining_seconds?: number
}

export function useTrustWindow() {
  const [state, setState] = useState<TrustState>({})
  const refresh = () => {
    api.get<TrustState>('/trust-window').then(setState).catch(() => setState({}))
  }
  useEffect(() => {
    refresh()
    const id = window.setInterval(refresh, 30000)
    return () => window.clearInterval(id)
  }, [])
  const lockNow = async () => {
    await api.post('/trust-window/lock', {})
    refresh()
  }
  return { state, refresh, lockNow }
}

export function TrustWindowBadge({ compact }: { compact?: boolean }) {
  const t = useT()
  const { state, lockNow } = useTrustWindow()
  if (!state.open || !state.label) return null
  return (
    <span className="inline-flex items-center gap-2 text-xs text-text-1" data-trust-window="open">
      <span data-trust-label>{state.label}</span>
      <button type="button" onClick={() => { void lockNow() }} className="rounded border border-line px-1.5 py-0.5" data-trust-lock>
        {t('Lock now')}
      </button>
      {!compact && state.hours ? <span className="text-text-2">{state.hours} h</span> : null}
    </span>
  )
}
