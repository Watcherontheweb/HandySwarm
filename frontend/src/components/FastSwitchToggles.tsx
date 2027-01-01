import { useEffect, useState } from 'react'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { useStore } from '../store'
import { FAST_SWITCH_PATH, shouldFetchFastSwitch, techniqueLine, toggleBody, type FastSwitchMachine, type FastSwitchView } from '../lib/fastSwitch'

export default function FastSwitchToggles() {
  const t = useT()
  const chatOnly = useStore((s) => s.chatAccess.chatOnly)
  const [view, setView] = useState<FastSwitchView | null>(null)

  const load = () => api.get<FastSwitchView>(FAST_SWITCH_PATH).then(setView).catch(() => setView(null))

  useEffect(() => {
    if (!shouldFetchFastSwitch(chatOnly)) return
    void load()
    const onChange = () => { void load() }
    window.addEventListener('hs-fast-switch-changed', onChange)
    return () => window.removeEventListener('hs-fast-switch-changed', onChange)
  }, [chatOnly])

  if (chatOnly || !view || !view.admin) return null
  const machines: FastSwitchMachine[] = view.machines.length > 0 ? view.machines : [{ machine_id: 'local', machine_name: 'This computer', enabled: false, technique: '', technique_description: '', supported: true }]

  const toggle = async (m: FastSwitchMachine) => {
    try {
      const v = await api.post<FastSwitchView>(FAST_SWITCH_PATH, toggleBody(m.machine_id, !m.enabled))
      setView(v)
      window.dispatchEvent(new Event('hs-fast-switch-changed'))
    } catch {
      void load()
    }
  }

  return (
    <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-3" data-fast-switch-toggles>
      <div className="text-base font-semibold text-text-0">{t('Fast model switching')}</div>
      <p className="text-sm text-text-1">{t('Turn on faster swapping between models on a swarm machine. You can change this at any time.')}</p>
      {machines.map((m) => (
        <label key={m.machine_id} className="flex items-start gap-3 text-sm text-text-0">
          <input type="checkbox" checked={m.enabled} data-fast-switch-toggle={m.machine_id} onChange={() => { void toggle(m) }} />
          <span>
            <span className="font-medium">{m.machine_name === 'This computer' ? t('This computer') : (m.machine_name || m.machine_id)}</span>
            {m.technique && <span className="block text-text-1">{t(techniqueLine(m))}</span>}
          </span>
        </label>
      ))}
    </section>
  )
}
