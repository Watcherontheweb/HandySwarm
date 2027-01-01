import { useEffect, useState } from 'react'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'

interface Settings {
  enabled: boolean
  is_kid: boolean
  children: { id: string; name: string; enabled: boolean }[]
  recent?: { id: string; detail: string; created_at: string; outcome: string }[]
}

/** "Let AI change settings for me" switch on the Permissions page. */
export default function AgentActionsSetting() {
  const t = useT()
  const [s, setS] = useState<Settings | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    api.get<Settings>('/agent-actions/settings').then(setS).catch(() => setS(null))
  }, [])

  const save = async (enabled: boolean, userId?: string) => {
    setBusy(true)
    setError('')
    try {
      setS(await api.put<Settings>('/agent-actions/settings', userId ? { enabled, user_id: userId } : { enabled }))
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  if (!s) return null
  return (
    <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-3" data-agent-actions-setting>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-text-0">{t('Let AI change settings for me')}</h2>
          <p className="mt-0.5 text-xs text-text-2">{t('When this is on, you can ask a bot in chat to change HandySwarm settings for you, such as creating a workspace or turning on Start hidden. The bot shows what it is about to do, and nothing changes until you click Confirm. Looking things up never needs a confirmation.')}</p>
        </div>
        <button type="button" role="switch" aria-checked={s.enabled} aria-label={t('Let AI change settings for me')} disabled={busy || s.is_kid} onClick={() => void save(!s.enabled)}
          className={'shrink-0 rounded-md border px-3 py-1.5 text-xs font-semibold disabled:opacity-60 ' + (s.enabled ? 'border-accent bg-bg-3 text-text-0' : 'border-line bg-bg-0 text-text-2')} data-agent-actions-toggle>
          {s.enabled ? t('On') : t('Off')}
        </button>
      </div>
      {s.is_kid && <p className="text-xs text-text-2">{t('A parent or administrator controls this for a child account.')}</p>}
      {s.children && s.children.length > 0 && (
        <div className="space-y-1" data-agent-actions-children>
          <div className="text-xs font-semibold text-text-1">{t('Child accounts')}</div>
          {s.children.map((c) => (
            <div key={c.id} className="flex items-center justify-between gap-3 text-sm text-text-1">
              <span>{c.name}</span>
              <button type="button" role="switch" aria-checked={c.enabled} disabled={busy} onClick={() => void save(!c.enabled, c.id)}
                className={'rounded-md border px-3 py-1 text-xs font-semibold disabled:opacity-60 ' + (c.enabled ? 'border-accent bg-bg-3 text-text-0' : 'border-line bg-bg-0 text-text-2')} data-agent-actions-child-toggle={c.id}>
                {c.enabled ? t('On') : t('Off')}
              </button>
            </div>
          ))}
        </div>
      )}
      {s.recent && s.recent.length > 0 && (
        <details data-agent-actions-history>
          <summary className="cursor-pointer text-xs font-semibold text-text-1">{t('Recent changes you asked AI to make')}</summary>
          <ul className="mt-2 space-y-2 text-xs text-text-2">
            {s.recent.map((r) => (
              <li key={r.id}><span className="text-text-1">{new Date(r.created_at).toLocaleString()}</span>{' — '}{r.detail}</li>
            ))}
          </ul>
        </details>
      )}
      {error && <div className="text-xs text-danger" role="alert">{error}</div>}
    </section>
  )
}
