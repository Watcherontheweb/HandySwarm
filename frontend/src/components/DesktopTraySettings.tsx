import { useEffect, useState } from 'react'
import { EyeOff } from '../lib/icons'
import { useT } from '../lib/i18n'
import { fetchStartHidden, saveStartHidden, triggerRunHeadless, type StartHiddenState } from '../lib/desktopHeadless'
import { useStore } from '../store'

export default function DesktopTraySettings({ onClose }: { onClose: () => void }) {
  const t = useT()
  const pushToast = useStore((s) => s.pushToast)
  const [state, setState] = useState<StartHiddenState | null>(null)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let active = true
    void fetchStartHidden().then((s) => {
      if (active) { setState(s); setLoading(false) }
    })
    return () => { active = false }
  }, [])

  const change = async (hidden: boolean) => {
    setBusy(true)
    setError(null)
    try {
      setState(await saveStartHidden(hidden))
    } catch (e) {
      setError(e instanceof Error && e.message === 'background_disabled'
        ? t('Background mode is turned off by this computer\'s device policy.')
        : t('Could not save this setting. Try again.'))
    } finally {
      setBusy(false)
    }
  }

  const hideNow = async () => {
    setBusy(true)
    setError(null)
    const s = await triggerRunHeadless(true)
    setBusy(false)
    if (!s.run_headless) { setError(t('Could not hide the window. Try again.')); return }
    pushToast(t('HandySwarm is now hidden in the system tray.'))
    onClose()
  }

  return (
    <section className="space-y-3 rounded-lg border border-line bg-bg-0/60 p-3" data-general-headless>
      <div className="flex items-center justify-between gap-4">
        <div>
          <h3 id="general-start-hidden-label" className="flex items-center gap-2 text-sm font-semibold text-text-0"><EyeOff size={16} className="text-text-2" /> {t('Start hidden every time')}</h3>
          <p id="general-start-hidden-description" className="mt-0.5 text-xs text-text-2">{t('Opens HandySwarm in the system tray on every start and keeps it running there when you close the window.')}</p>
        </div>
        <button type="button" role="switch" aria-labelledby="general-start-hidden-label" aria-describedby="general-start-hidden-description" aria-checked={state?.start_hidden ?? false} disabled={!state || busy} onClick={() => void change(!(state?.start_hidden ?? false))} className={'shrink-0 rounded-md border px-3 py-1.5 text-xs font-semibold disabled:opacity-60 ' + (state?.start_hidden ? 'border-accent bg-bg-3 text-text-0' : 'border-line bg-bg-0 text-text-2')} data-general-start-hidden>
          {state ? (state.start_hidden ? t('On') : t('Off')) : t('Off')}
        </button>
      </div>
      {state?.start_hidden && !state.background_mode && <p className="text-xs text-text-2">{t('Background mode is turned off, so HandySwarm will still open its window.')}</p>}
      <div className="flex items-center justify-between gap-4 border-t border-line pt-3">
        <div>
          <h3 className="text-sm font-semibold text-text-0">{t('Hide now')}</h3>
          <p className="mt-0.5 text-xs text-text-2">{t('Hides the window for now without changing how HandySwarm starts next time.')}</p>
        </div>
        <button type="button" disabled={!state || busy} onClick={() => void hideNow()} className="shrink-0 rounded-md border border-line bg-bg-3 px-3 py-1.5 text-xs font-semibold text-text-0 hover:border-text-0 disabled:opacity-60" data-general-headless-btn>{t('Hide now')}</button>
      </div>
      {!loading && !state && <p className="text-xs text-text-2" data-general-tray-unavailable>{t('These options are only available in the HandySwarm desktop app.')}</p>}
      {error && <p className="text-xs text-danger" role="alert">{error}</p>}
    </section>
  )
}
