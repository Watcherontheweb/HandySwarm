import { useEffect, useState } from 'react'
import { api } from '../lib/api'
import Toggle from './Toggle'
import { useT } from '../lib/i18n'

interface BackgroundSettings {
  enabled: boolean
  setting: 'auto' | 'on' | 'off'
  configured_fast_model?: string
  fast_model_now?: string
  recommended_fast?: string
  models?: Array<{ model: string; label: string; idle: boolean }>
}

/** "Quick chat while big jobs run in the background" switch, shown where Frontman is configured. */
export default function FrontmanBackgroundToggle() {
  const t = useT()
  const [s, setS] = useState<BackgroundSettings | null>(null)
  const [fast, setFast] = useState('')
  const [note, setNote] = useState('')
  const load = () => api.get<BackgroundSettings>('/frontman/background').then((v) => { setS(v); setFast(v.configured_fast_model ?? '') }).catch(() => undefined)
  useEffect(() => { void load() }, [])
  if (!s) return null
  const save = async (body: Record<string, unknown>) => {
    try {
      const v = await api.put<BackgroundSettings>('/frontman/background', body)
      setS(v)
      setFast(v.configured_fast_model ?? '')
      setNote(t('Saved.'))
    } catch (e) {
      setNote((e as Error).message)
    }
  }
  return (
    <div className="rounded-xl border border-line bg-bg-2 p-4 space-y-3" data-frontman-background>
      <div className="flex items-center justify-between gap-3">
        <div>
          <div className="text-sm font-semibold text-text-0">{t('Quick chat while big jobs run in the background')}</div>
          <div className="text-[11px] text-text-2">
            {t('A fast model chats with you right away. Big tasks go to a bigger model in the background, and your lead model tells you when they finish. You can ask "how\'s that going?", cancel a job, or add instructions while it runs.')}
          </div>
        </div>
        <Toggle checked={s.enabled} onChange={(v) => void save({ enabled: v })} />
      </div>
      <div className="text-[11px] text-text-2" data-frontman-background-state>
        {s.setting === 'auto'
          ? (s.enabled ? t('Automatic: on, because a fast model and a bigger model are available.') : t('Automatic: off, because there is no separate bigger model or swarm available yet.'))
          : (s.setting === 'on' ? t('Turned on by you.') : t('Turned off by you.'))}
        {s.setting !== 'auto' && (
          <button type="button" className="ml-2 text-accent hover:underline" onClick={() => void save({ auto: true })} data-frontman-background-auto>{t('Use automatic')}</button>
        )}
      </div>
      <label className="block space-y-1 text-xs text-text-2">
        <span>{t('Fast model for quick chat')}</span>
        <div className="flex flex-wrap gap-2">
          <select value={fast} onChange={(e) => setFast(e.target.value)} data-frontman-fast-model className="min-w-[14rem] rounded-md border border-line bg-bg-1 px-2 py-1 text-xs text-text-0">
            <option value="">{t('Automatic (recommended)')}{s.recommended_fast ? ': ' + s.recommended_fast : ''}</option>
            {(s.models ?? []).map((m) => <option key={m.label} value={m.model}>{m.label}{m.idle ? '' : ' (' + t('busy') + ')'}</option>)}
          </select>
          <button type="button" onClick={() => void save({ fast_model: fast })} className="rounded-md border border-line px-2 py-1 text-xs text-text-1 hover:border-accent" data-frontman-fast-save>{t('Use this model')}</button>
        </div>
        {s.recommended_fast && <span className="block text-[11px]">{t('Recommended fast model')}: {s.recommended_fast}</span>}
      </label>
      {note && <div className="text-[11px] text-success">{note}</div>}
    </div>
  )
}
