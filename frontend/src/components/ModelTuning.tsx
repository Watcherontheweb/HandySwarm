import { useEffect, useState } from 'react'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { Link, useSearchParams } from '../lib/router'
import { fetchModelServers, MODEL_SERVERS_CHANGED, type LocalModelProfile, type LocalModelSettings } from '../lib/modelServersApi'
import { modelButton, modelPrimaryButton } from '../lib/modelDownloadsApi'

interface Variant {
  id: string
  label: string
  settings: LocalModelSettings
  status: string
  correct: number
  asked: number
  elapsed_ms: number
  difference_percent: number
  verdict: string
  error?: string
}
interface Run {
  id: string
  profile_id: string
  revision: number
  status: string
  tasks: string[]
  rounds: number
  completed: number
  total: number
  variants: Variant[]
  applied?: string
  error?: string
}
interface State { run: Run | null; candidates: Variant[]; busy: boolean }

const message = (e: unknown) => e instanceof Error ? e.message : String(e)

export default function ModelTuning() {
  const t = useT()
  const [search] = useSearchParams()
  const [profiles, setProfiles] = useState<LocalModelProfile[]>([])
  const [selected, setSelected] = useState(search.get('tune') ?? '')
  const [state, setState] = useState<State | null>(null)
  const [chosen, setChosen] = useState<string[]>(['fewer-threads', 'flash-on'])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [loadError, setLoadError] = useState('')

  useEffect(() => {
    let alive = true
    let timer: ReturnType<typeof setTimeout> | undefined
    const load = async () => {
      try {
        const data = await fetchModelServers()
        if (!alive) return
        const list = data.profiles ?? []
        setProfiles(list)
        setLoadError('')
        let id = selected
        if (!id || !list.some((p) => p.id === id)) {
          id = list[0]?.id ?? ''
          if (id) setSelected(id)
        }
        if (id) {
          const next = await api.post<State>('/node/v1/models/servers/tuning/state', { id })
          if (alive && id === selected) setState(next)
        }
      } catch (e) {
        if (alive) setLoadError(message(e))
      }
      if (alive) timer = setTimeout(() => void load(), 1500)
    }
    void load()
    return () => { alive = false; if (timer) clearTimeout(timer) }
  }, [selected])

  const profile = profiles.find((p) => p.id === selected)
  const run = state?.run && state.run.profile_id === selected ? state.run : null
  const running = run?.status === 'running'
  const candidates = state?.candidates ?? []

  const act = async (action: string, body: Record<string, unknown> = {}, success = '') => {
    if (!profile) return
    setBusy(true); setError(''); setNotice('')
    try {
      await api.post('/node/v1/models/servers/tuning/' + action, { id: profile.id, ...body })
      const data = await fetchModelServers()
      setProfiles(data.profiles ?? [])
      setState(await api.post<State>('/node/v1/models/servers/tuning/state', { id: profile.id }))
      if (success) setNotice(success)
      window.dispatchEvent(new Event(MODEL_SERVERS_CHANGED))
    } catch (e) {
      setError(message(e))
    } finally {
      setBusy(false)
    }
  }

  const verdicts: Record<string, string> = {
    baseline: t('Baseline'),
    faster: t('Faster'),
    slower: t('Slower'),
    too_close: t('Too close to call'),
    less_accurate: t('Fewer correct answers'),
    incomplete: t('Incomplete'),
  }
  const statuses: Record<string, string> = {
    waiting: t('Waiting'), running: t('Running'), completed: t('Completed'), failed: t('Failed'),
    cancelled: t('Cancelled'), interrupted: t('Interrupted'),
  }
  const describe = (s: LocalModelSettings) => [
    t('Context size') + ': ' + s.context_size,
    t('CPU threads') + ': ' + s.threads,
    t('Batch size') + ': ' + s.batch_size,
    t('Flash attention') + ': ' + t(s.flash_attention === 'on' ? 'On' : s.flash_attention === 'off' ? 'Off' : 'Automatic'),
    s.cache_type.toUpperCase(),
  ].join(' · ')

  const [initialized, setInitialized] = useState('')
  useEffect(() => {
    if (state && profile && initialized !== profile.id + ':' + profile.revision) {
      setInitialized(profile.id + ':' + profile.revision)
      if (!state.run || state.run.status !== 'running') {
        const defaults = state.candidates.filter((c) => c.id !== 'baseline').slice(0, 2).map((c) => c.id)
        setChosen(defaults)
      }
    }
  }, [state, profile, initialized])

  const available = chosen.filter((id) => candidates.some((c) => c.id === id))
  const base = run?.variants[0]

  return (
    <section className="space-y-3 rounded-xl border border-line bg-bg-1 p-5" data-model-tuning>
      <div className="text-base font-semibold text-text-0">{t('Compare tuning settings')}</div>
      <p className="text-sm text-text-2">{t('Run the same tasks with each setting. The original settings are restored afterward, and nothing changes unless you choose a result.')}</p>
      <p className="text-xs text-text-2">{t('The model server restarts during the comparison, so chats with this model may be interrupted. Each comparison counts as one run toward the daily benchmark limit.')}</p>
      {loadError && <p role="alert" className="text-sm text-text-2">{t(loadError)}</p>}
      {error && <p role="alert" className="text-sm text-danger">{t(error)}</p>}
      {notice && <p role="status" className="text-sm text-text-0">{notice}</p>}
      {profiles.length === 0 && (
        <p className="text-sm text-text-2"><Link className="underline" to="/models?tab=downloads">{t('Set up a model server first')}</Link></p>
      )}
      {profile && (
        <>
          <label className="block text-sm">
            <span className="block text-xs text-text-2">{t('Model server')}</span>
            <select className="input" value={selected} disabled={busy || running}
              onChange={(e) => { setState(null); setSelected(e.target.value); setError(''); setNotice('') }}>
              {profiles.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
          </label>
          <p className="text-xs text-text-2">{t('Current settings')}: {describe(profile.settings)}</p>
          <div className="flex flex-wrap gap-2">
            {candidates.filter((c) => c.id !== 'baseline').map((c) => (
              <label key={c.id} className="flex items-center gap-2 text-sm text-text-0">
                <input type="checkbox" disabled={busy || running} checked={chosen.includes(c.id)}
                  onChange={(e) => setChosen(e.target.checked ? [...chosen, c.id] : chosen.filter((x) => x !== c.id))} />
                {t(c.label)}
              </label>
            ))}
          </div>
          <div className="flex flex-wrap gap-2">
            <button type="button" className={modelPrimaryButton} disabled={busy || running || available.length === 0}
              onClick={() => void act('run', { variants: available })}>{t('Run comparison')}</button>
            {running && <button type="button" className={modelButton} disabled={busy} onClick={() => void act('cancel')}>{t('Cancel comparison')}</button>}
            {profile.previous_settings && <button type="button" className={modelButton} disabled={busy || running}
              onClick={() => void act('undo', { confirm: true, revision: profile.revision }, t('Previous settings restored and the model server restarted.'))}>{t('Undo tuning')}</button>}
          </div>
          {run && (
            <div className="space-y-3" data-tuning-status={run.status}>
              <p role="status" className="text-sm text-text-1">{statuses[run.status] ?? run.status} · {run.completed} / {run.total}</p>
              {run.error && <p role="alert" className="text-sm text-danger">{t(run.error)}</p>}
              <div className="overflow-x-auto rounded-lg border border-line">
                <table className="w-full text-left text-sm">
                  <thead className="bg-bg-3 text-xs text-text-2">
                    <tr>
                      <th className="px-3 py-2">{t('Settings')}</th>
                      <th className="px-3 py-2">{t('Correct answers')}</th>
                      <th className="px-3 py-2">{t('Time')}</th>
                      <th className="px-3 py-2">{t('Difference from current settings')}</th>
                      <th className="px-3 py-2"></th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line bg-bg-2">
                    {run.variants.map((v) => (
                      <tr key={v.id} data-tuning-variant={v.id}>
                        <td className="px-3 py-2 text-text-0">
                          <div>{t(v.label)}</div>
                          <div className="text-xs text-text-2">{describe(v.settings)}</div>
                          {v.error && <div className="text-xs text-danger">{t(v.error)}</div>}
                        </td>
                        <td className="px-3 py-2">{v.asked ? v.correct + ' / ' + v.asked : '—'}</td>
                        <td className="px-3 py-2">{v.elapsed_ms ? (v.elapsed_ms / 1000).toFixed(2) + ' s' : '—'}</td>
                        <td className="px-3 py-2" data-tuning-verdict={v.verdict}>
                          {run.status === 'running' ? (statuses[v.status] ?? v.status) : (
                            <>
                              <div>{verdicts[v.verdict] ?? '—'}</div>
                              {v.id !== 'baseline' && v.status === 'completed' && base?.status === 'completed' && (
                                <div className="text-xs text-text-2">
                                  {(v.elapsed_ms - base.elapsed_ms) / 1000 >= 0 ? '+' : ''}{((v.elapsed_ms - base.elapsed_ms) / 1000).toFixed(2)} s
                                  {' ('}{v.difference_percent >= 0 ? '+' : ''}{v.difference_percent.toFixed(1)}%{')'}
                                  {' · '}{t('Correct answers')}: {v.correct - base.correct >= 0 ? '+' : ''}{v.correct - base.correct}
                                </div>
                              )}
                            </>
                          )}
                        </td>
                        <td className="px-3 py-2">
                          {run.applied === v.id ? <span className="text-xs text-text-2">{t('Applied')}</span> :
                            v.id !== 'baseline' && run.status === 'completed' && v.status === 'completed' && !run.applied && run.revision === profile.revision ? (
                              <button type="button" className={modelButton} disabled={busy}
                                onClick={() => void act('apply', { run_id: run.id, variant: v.id, confirm: true }, t('Selected settings applied and the model server restarted.'))}>
                                {t('Apply and start')}
                              </button>
                            ) : null}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <details>
                <summary className="text-xs text-text-2">{t('Tasks used')}</summary>
                <ul className="text-xs text-text-2">{run.tasks.map((task) => <li key={task}>{task}</li>)}</ul>
              </details>
              {run.status === 'completed' && (
                <p className="text-xs text-text-2">{t('A difference of less than 10%, or one that changes direction between rounds, is too close to call.')}</p>
              )}
            </div>
          )}
        </>
      )}
    </section>
  )
}
