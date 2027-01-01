import { useEffect, useState } from 'react'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'

interface Candidate { id: string; machine: string; model: string; local?: boolean; idle: boolean; params_b?: number; context_tokens?: number; tokens_per_sec?: number }
interface SettingsReply {
  mode: 'auto' | 'always' | 'off'
  model: string
  adapter?: string
  training: boolean
  models: Candidate[]
  recommended: { id: string; reason: string }
  recommended_label?: string
  better_note?: string
  training_count: number
  is_owner: boolean
}

/** Per-person prompt intake settings: mode, intake model (with a recommendation), adapter, and private training data. */
export default function IntakeSettingsPanel() {
  const t = useT()
  const [s, setS] = useState<SettingsReply | null>(null)
  const [adapter, setAdapter] = useState('')
  const [msg, setMsg] = useState('')
  const load = () => api.get<SettingsReply>('/intake/settings').then((r) => { setS(r); setAdapter(r.adapter ?? '') }).catch(() => setS(null))
  useEffect(() => { void load() }, [])
  if (!s) return null
  const save = async (patch: Record<string, unknown>) => {
    try { const r = await api.put<SettingsReply>('/intake/settings', patch); setS(r); setMsg(t('Saved')) } catch (e) { setMsg((e as Error).message) }
  }
  const rec = s.recommended?.id
  return (
    <section className="space-y-3 rounded-lg border border-line bg-bg-1 p-4 text-sm" data-intake-settings>
      <h3 className="font-semibold text-text-0">{t('Understanding your requests')}</h3>
      <p className="text-xs text-text-2">{t('Before a bigger request goes to the bots or the swarm, a small fast model reads it, asks a few quick questions if something important is unclear, and rewrites it as a clear brief. Start a message with /raw to send it exactly as written.')}</p>
      <label className="flex flex-col gap-1">
        <span>{t('When to do this')}</span>
        <select value={s.mode} onChange={(e) => { void save({ mode: e.target.value }) }} className="rounded-md border border-line bg-bg-2 px-2 py-1" data-intake-mode>
          <option value="auto">{t('Auto: swarm jobs, bigger jobs and long messages')}</option>
          <option value="always">{t('Always (except short chit-chat)')}</option>
          <option value="off">{t('Off')}</option>
        </select>
      </label>
      <label className="flex flex-col gap-1">
        <span>{t('Model that reads your requests')}</span>
        <select value={s.model} onChange={(e) => { void save({ model: e.target.value }) }} className="rounded-md border border-line bg-bg-2 px-2 py-1" data-intake-model>
          <option value="auto">{t('Auto: follow the recommendation')}{rec ? ' (' + rec.split('|').slice(1).join('|') + ')' : ''}</option>
          {s.models.map((m) => (
            <option key={m.id} value={m.id}>{(m.id === rec ? '★ ' : '') + m.model + ' — ' + (m.local ? t('this computer') : m.machine) + (m.idle ? '' : ' (' + t('busy') + ')')}</option>
          ))}
        </select>
      </label>
      {rec && (
        <p className="rounded-md border border-accent/40 bg-bg-2 px-2 py-1 text-xs" data-intake-recommended>
          <strong>{t('Recommended for your setup')}:</strong> {rec.split('|').slice(1).join('|')} — {s.recommended.reason}
        </p>
      )}
      {s.better_note && (
        <p className="text-xs text-text-2" data-intake-better>
          {s.better_note}{' '}
          <button type="button" className="underline" onClick={() => { void save({ model: rec, seen_recommendation: rec }) }}>{t('Use it')}</button>{' '}
          <button type="button" className="underline" onClick={() => { void save({ seen_recommendation: rec }) }}>{t('Keep my choice')}</button>
        </p>
      )}
      <label className="flex flex-col gap-1">
        <span>{t('Fine-tuned adapter (optional)')}</span>
        <div className="flex gap-1">
          <input value={adapter} onChange={(e) => setAdapter(e.target.value)} placeholder={t('Adapter name, if you have one')} className="min-w-0 flex-1 rounded-md border border-line bg-bg-2 px-2 py-1" data-intake-adapter />
          <button type="button" className="rounded-md border border-line px-2 py-1" onClick={() => { void save({ adapter }) }}>{t('Save')}</button>
        </div>
      </label>
      <label className="flex items-start gap-2">
        <input type="checkbox" checked={s.training} onChange={(e) => { void save({ training: e.target.checked }) }} data-intake-training />
        <span>{t('Keep my requests as private training examples to improve this step later. Stored only on this computer, never uploaded; passwords and secrets are removed.')}{s.is_owner ? '' : ' ' + t('(Off unless you turn it on.)')}</span>
      </label>
      <div className="flex items-center gap-2 text-xs text-text-2">
        <span data-intake-count>{t('Saved examples')}: {s.training_count}</span>
        <button type="button" className="text-danger underline" data-intake-delete onClick={() => { void api.delete('/intake/data').then(() => load()).catch((e) => setMsg((e as Error).message)) }}>{t('Delete my intake data')}</button>
      </div>
      {msg && <p className="text-xs text-text-2" role="status">{msg}</p>}
    </section>
  )
}
