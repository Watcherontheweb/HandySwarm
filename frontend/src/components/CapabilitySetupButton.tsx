import { useState } from 'react'
import { api } from '../lib/api'

interface Plan {
  managed_by_handyswarm: boolean
  actions: string[]
  changes: string[]
  route_choices: string[]
  notes: string[]
}
interface ApplyResult { ok: boolean; steps: string[]; rolled_back?: boolean }

/** Guided setup for a capability gap. Nothing changes until the user clicks Run. */
export default function CapabilitySetupButton({ engineId, capability, t }: { engineId: string; capability: string; t: (s: string) => string }) {
  const [plan, setPlan] = useState<Plan | null>(null)
  const [routeTo, setRouteTo] = useState('')
  const [result, setResult] = useState<ApplyResult | null>(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)

  const openPlan = async () => {
    setBusy(true); setErr(null); setResult(null)
    try {
      const p = await api.get<Plan>('/node/v1/frontman/capability-setup/plan?engine_id=' + encodeURIComponent(engineId) + '&capability=' + encodeURIComponent(capability))
      setPlan(p)
      setRouteTo('')
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    } finally { setBusy(false) }
  }
  const run = async (action: string) => {
    setBusy(true); setErr(null)
    try {
      setResult(await api.post<ApplyResult>('/node/v1/frontman/capability-setup/apply', { engine_id: engineId, capability, action, route_to: action === 'route' ? routeTo : undefined }))
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    } finally { setBusy(false) }
  }

  return (
    <div className="mt-1 space-y-1" data-capability-setup>
      {!plan && (
        <button type="button" disabled={busy} onClick={() => void openPlan()} className="rounded border border-line bg-bg-1 px-2 py-1 text-xs text-text-0 disabled:opacity-50" data-capability-setup-open>
          {busy ? t('Checking what can be changed…') : t('Guided setup')}
        </button>
      )}
      {plan && !result && (
        <div className="rounded border border-line bg-bg-1 p-2 space-y-1" data-capability-setup-plan>
          <div className="font-semibold">{t('What guided setup will change')}</div>
          {plan.changes.map((c, i) => <div key={i}>• {c}</div>)}
          {plan.notes.map((n, i) => <div key={'n' + i} className="text-text-2">{n}</div>)}
          {plan.actions.includes('add_vision') && (
            <button type="button" disabled={busy} onClick={() => void run('add_vision')} className="rounded bg-accent px-2 py-1 text-xs font-medium text-white disabled:opacity-50" data-capability-setup-run="add_vision">
              {busy ? t('Working…') : t('Run guided setup')}
            </button>
          )}
          {plan.route_choices.length > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              <select value={routeTo} onChange={(e) => setRouteTo(e.target.value)} className="rounded border border-line bg-bg-2 px-2 py-1 text-xs text-text-0" data-capability-setup-route-choice>
                <option value="">{t('Choose a model that can do this')}</option>
                {plan.route_choices.map((c) => <option key={c} value={c}>{c}</option>)}
              </select>
              <button type="button" disabled={busy || !routeTo} onClick={() => void run('route')} className="rounded bg-accent px-2 py-1 text-xs font-medium text-white disabled:opacity-50" data-capability-setup-run="route">
                {t('Send these tasks to that model')}
              </button>
            </div>
          )}
          {plan.actions.length === 0 && <div>{t('There is no automatic fix available for this engine.')}</div>}
          <button type="button" onClick={() => setPlan(null)} className="rounded border border-line px-2 py-1 text-xs" data-capability-setup-cancel>{t('Cancel')}</button>
        </div>
      )}
      {result && (
        <div className="rounded border border-line bg-bg-1 p-2" data-capability-setup-result={result.ok ? 'ok' : 'failed'} role="status">
          {result.steps.map((s, i) => <div key={i}>• {s}</div>)}
        </div>
      )}
      {err && <div role="alert" className="text-danger">{err}</div>}
    </div>
  )
}
