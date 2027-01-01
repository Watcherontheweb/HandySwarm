import { useCallback, useEffect, useMemo, useState } from 'react'
import { api } from '../lib/api'

// Benchmark run controls: pick tests and models before running, then watch
// progress and pause, resume or stop. Nothing is pre-selected.

interface ControlTest { id: string; label: string; group: string; items: number }
interface ControlTarget { endpoint: string; model: string; source: string; ready: boolean }
interface ControlStep { target: { endpoint: string; model: string }; test: string; label: string; status: string; asked: number; correct: number; errors: number; elapsed_ms: number; detail?: string }
interface ControlView {
  job: null | { id: string; state: string; steps: ControlStep[]; note?: string }
  done?: number
  total?: number
  current?: string
  elapsed_ms?: number
  remaining?: number
  can_resume?: boolean
}

function call<T>(path: string, body?: unknown): Promise<T> {
  return body === undefined ? api.get<T>('/node/v1/bench/control/' + path) : api.post<T>('/node/v1/bench/control/' + path, body)
}

function fmtDur(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000))
  const m = Math.floor(s / 60)
  return m > 0 ? m + ' min ' + (s % 60) + ' s' : s + ' s'
}

const GROUPS: Array<[string, string]> = [['generalized', 'Generalized benchmarks'], ['task_specialist', 'Task-specialist benchmarks']]

export default function BenchRunControls({ kind, fallbackEndpoint, fallbackModel, t, onFinished }: {
  kind: 'generalized' | 'specialist' | null
  fallbackEndpoint: string
  fallbackModel: string
  t: (s: string) => string
  onFinished?: () => void
}) {
  const [tests, setTests] = useState<ControlTest[]>([])
  const [targets, setTargets] = useState<ControlTarget[]>([])
  const [avg, setAvg] = useState<number | null>(null)
  const [pickedTests, setPickedTests] = useState<string[]>([])
  const [pickedTargets, setPickedTargets] = useState<string[]>([])
  const [manualEndpoint, setManualEndpoint] = useState('')
  const [manualModel, setManualModel] = useState('')
  const [view, setView] = useState<ControlView>({ job: null })
  const [err, setErr] = useState<string | null>(null)
  const [open, setOpen] = useState(false)

  const key = (tg: { endpoint: string; model: string }) => tg.endpoint.replace(/\/$/, '') + '|' + tg.model

  useEffect(() => {
    if (kind) setOpen(true)
  }, [kind])

  const loadCatalog = useCallback(async () => {
    try {
      const c = await call<{ tests: ControlTest[]; targets: ControlTarget[]; avg_seconds_per_test?: number }>('catalog')
      setTests(c.tests ?? [])
      const list = [...(c.targets ?? [])]
      if (fallbackEndpoint && fallbackModel && !list.some((x) => key(x) === key({ endpoint: fallbackEndpoint, model: fallbackModel }))) {
        list.push({ endpoint: fallbackEndpoint, model: fallbackModel, source: 'entered', ready: true })
      }
      setTargets(list)
      setAvg(typeof c.avg_seconds_per_test === 'number' ? c.avg_seconds_per_test : null)
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    }
  }, [fallbackEndpoint, fallbackModel])

  const loadStatus = useCallback(async () => {
    try {
      setView(await call<ControlView>('status'))
    } catch {
      // Older nodes have no run controls.
    }
  }, [])

  useEffect(() => { void loadCatalog(); void loadStatus() }, [loadCatalog, loadStatus])

  const state = view.job?.state ?? ''
  useEffect(() => {
    if (state !== 'running' && state !== 'paused') return
    const id = window.setInterval(() => { void loadStatus() }, 1000)
    return () => window.clearInterval(id)
  }, [state, loadStatus])

  const allTargets = useMemo(() => {
    const list = [...targets]
    if (manualEndpoint.trim() && manualModel.trim()) list.push({ endpoint: manualEndpoint.trim(), model: manualModel.trim(), source: 'entered', ready: true })
    return list
  }, [targets, manualEndpoint, manualModel])

  const chosenTargets = allTargets.filter((tg) => pickedTargets.includes(key(tg)))
  const estimate = avg !== null && pickedTests.length > 0 && chosenTargets.length > 0 ? avg * pickedTests.length * chosenTargets.length * 1000 : null

  const act = async (path: string, body: unknown = {}) => {
    setErr(null)
    try {
      setView(await call<ControlView>(path, body))
      if (path !== 'start') onFinished?.()
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    }
  }

  const toggle = (list: string[], v: string) => (list.includes(v) ? list.filter((x) => x !== v) : [...list, v])
  const active = state === 'running' || state === 'paused'
  const steps = view.job?.steps ?? []

  return (
    <section className="rounded-xl border border-line bg-bg-1 p-4 space-y-3" data-bench-controls>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-sm font-semibold text-text-0">{t('Choose and control benchmark runs')}</div>
        <button type="button" className="rounded-lg border border-line bg-bg-2 px-3 py-1 text-xs text-text-0" onClick={() => setOpen((o) => !o)} data-bench-controls-toggle>
          {open ? t('Hide choices') : t('Choose tests and models')}
        </button>
      </div>
      {err && <p role="alert" className="text-xs text-danger" data-bench-controls-error>{err}</p>}

      {open && !active && (
        <div className="grid gap-4 md:grid-cols-2">
          <div className="space-y-2" data-bench-test-chooser>
            <div className="flex items-center gap-2 text-xs text-text-1">
              <span className="font-semibold">{t('Which tests to run')}</span>
              <button type="button" className="rounded border border-line px-2 py-0.5" onClick={() => setPickedTests(tests.map((x) => x.id))} data-bench-tests-all>{t('Select all')}</button>
              <button type="button" className="rounded border border-line px-2 py-0.5" onClick={() => setPickedTests([])} data-bench-tests-none>{t('Select none')}</button>
            </div>
            {GROUPS.map(([g, label]) => (
              <fieldset key={g} className="rounded-lg border border-line bg-bg-2 p-2" data-bench-test-group={g}>
                <legend className="px-1 text-xs font-semibold text-text-0">{t(label)}</legend>
                {tests.filter((x) => x.group === g).map((x) => (
                  <label key={x.id} className="flex items-center gap-2 py-0.5 text-xs text-text-1">
                    <input type="checkbox" checked={pickedTests.includes(x.id)} onChange={() => setPickedTests((p) => toggle(p, x.id))} data-bench-test={x.id} />
                    <span>{t(x.label)}{x.items > 0 ? ' (' + x.items + ' ' + t('questions') + ')' : ''}</span>
                  </label>
                ))}
              </fieldset>
            ))}
          </div>
          <div className="space-y-2" data-bench-model-chooser>
            <div className="flex items-center gap-2 text-xs text-text-1">
              <span className="font-semibold">{t('Which models to run them on')}</span>
              <button type="button" className="rounded border border-line px-2 py-0.5" onClick={() => setPickedTargets(allTargets.map(key))} data-bench-models-all>{t('Select all')}</button>
              <button type="button" className="rounded border border-line px-2 py-0.5" onClick={() => setPickedTargets([])} data-bench-models-none>{t('Select none')}</button>
            </div>
            {allTargets.length === 0 && <p className="text-xs text-text-2">{t('No local models were found. Enter a model below.')}</p>}
            {allTargets.map((tg) => (
              <label key={key(tg)} className="flex items-center gap-2 text-xs text-text-1">
                <input type="checkbox" checked={pickedTargets.includes(key(tg))} onChange={() => setPickedTargets((p) => toggle(p, key(tg)))} data-bench-model={tg.model} />
                <span>{tg.model} <span className="text-text-2">({tg.endpoint}{tg.ready ? '' : ', ' + t('not running')})</span></span>
              </label>
            ))}
            <div className="flex flex-wrap gap-2">
              <input value={manualEndpoint} onChange={(e) => setManualEndpoint(e.target.value)} placeholder={t('Another model address, e.g. http://127.0.0.1:8080')} className="min-w-[200px] flex-1 rounded border border-line bg-bg-2 px-2 py-1 text-xs text-text-0" data-bench-manual-endpoint />
              <input value={manualModel} onChange={(e) => setManualModel(e.target.value)} placeholder={t('Model name')} className="w-40 rounded border border-line bg-bg-2 px-2 py-1 text-xs text-text-0" data-bench-manual-model />
            </div>
          </div>
          <div className="md:col-span-2 flex flex-wrap items-center gap-3">
            <button
              type="button"
              disabled={pickedTests.length === 0 || chosenTargets.length === 0}
              onClick={() => void act('start', { tests: pickedTests, targets: chosenTargets.map((tg) => ({ endpoint: tg.endpoint, model: tg.model })) })}
              className="rounded-lg bg-accent px-4 py-1.5 text-sm font-medium text-white disabled:opacity-50"
              data-bench-controls-start
            >
              {t('Start selected benchmarks')}
            </button>
            <span className="text-xs text-text-2" data-bench-estimate>
              {pickedTests.length === 0 || chosenTargets.length === 0
                ? t('Pick at least one test and one model.')
                : estimate !== null
                  ? t('Estimated time') + ': ' + fmtDur(estimate)
                  : t('No time estimate yet; one appears after a run has finished.')}
            </span>
          </div>
        </div>
      )}

      {view.job && (
        <div className="space-y-2" data-bench-progress data-bench-progress-state={state}>
          <div className="flex flex-wrap items-center gap-3 text-xs text-text-1">
            <span className="font-semibold text-text-0">{t('Run status')}: {t(state === 'running' ? 'Running' : state === 'paused' ? 'Paused' : state === 'stopped' ? 'Stopped' : 'Finished')}</span>
            <span data-bench-progress-count>{view.done ?? 0} / {view.total ?? 0} {t('done')}</span>
            <span data-bench-progress-elapsed>{t('Elapsed')}: {fmtDur(view.elapsed_ms ?? 0)}</span>
            {view.current && <span data-bench-progress-current>{t('Now')}: {view.current}</span>}
          </div>
          <div className="h-2 w-full overflow-hidden rounded bg-bg-3">
            <div className="h-2 bg-accent" style={{ width: ((view.total ?? 0) > 0 ? ((view.done ?? 0) / (view.total ?? 1)) * 100 : 0) + '%' }} />
          </div>
          <div className="flex flex-wrap gap-2">
            {state === 'running' && <button type="button" onClick={() => void act('pause')} className="rounded-lg border border-line bg-bg-2 px-3 py-1 text-xs text-text-0" data-bench-pause>{t('Pause')}</button>}
            {(state === 'paused' || (state === 'stopped' && view.can_resume)) && <button type="button" onClick={() => void act('resume')} className="rounded-lg bg-accent px-3 py-1 text-xs font-medium text-white" data-bench-resume>{t('Resume')}</button>}
            {active && <button type="button" onClick={() => void act('stop')} className="rounded-lg border border-danger/50 bg-bg-2 px-3 py-1 text-xs text-danger" data-bench-stop>{t('Stop')}</button>}
          </div>
          {view.job.note && <p className="text-xs text-text-2">{t(view.job.note)}</p>}
          <ul className="max-h-48 overflow-y-auto text-xs text-text-1" data-bench-progress-steps>
            {steps.map((s, i) => (
              <li key={i} className="flex flex-wrap gap-2 border-b border-line py-0.5" data-bench-step-status={s.status}>
                <span className="w-16 text-text-2">{t(s.status === 'done' ? 'Done' : s.status === 'running' ? 'Running' : s.status === 'error' ? 'Failed' : 'Waiting')}</span>
                <span>{s.label} · {s.target.model}</span>
                {(s.status === 'done' || s.status === 'error') && <span className="text-text-2">{s.correct}/{s.asked} {t('correct')}{s.detail ? ' · ' + s.detail : ''}</span>}
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  )
}
