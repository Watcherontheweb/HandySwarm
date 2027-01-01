import { readableValue } from '../lib/displayLabels'
import { CheckCircle2, Cpu, Gauge, Play, RefreshCw, ShieldCheck, SkipForward, Sparkles } from '../lib/icons'
import { useCallback, useEffect, useState } from 'react'
import { useNavigate } from '../lib/router'
import {
  SetupAIInterview,
  SetupGuidedPreferences,
  SetupPathPicker,
  SetupReview,
  SetupSwitchBar,
} from '../components/SetupTwoPath'
import {
  applySetup,
  askSetupAssistant,
  chooseSetupPath,
  DEFAULT_SETUP_ANSWERS,
  fetchSetupWizard,
  previewSetup,
  type SetupAnswers,
  type SetupPath,
  type SetupReviewLine,
  type SetupWizardResponse,
} from '../lib/nodeSetupWizardApi'
import { useT, t as translate } from '../lib/i18n'
import { hardwareTierLabel, wizardStatusLabel, statusLabel } from '../lib/plainLabels'
import { api } from '../lib/api'
import type { User } from '../lib/types'
import { useStore } from '../store'
import EnginePicker from '../components/EnginePicker'
import {
  fetchWizardBenchStatus,
  runWizardBenchmark,
  type WizardBenchRunRequest,
  type WizardBenchStatusResponse,
} from '../lib/nodeWizardBenchApi'

export type SetupWizardStep = 1 | 2 | 3 | 4

export interface SetupWizardBodyProps {
  step: SetupWizardStep
  onStep: (step: SetupWizardStep) => void
  data: WizardBenchStatusResponse | null
  loading: boolean
  busy: boolean
  error: string | null
  notice: string | null
  communityOptIn: boolean
  onCommunityOptIn: (checked: boolean) => void
  onRefresh: () => void
  onRunBenchmark: (req: WizardBenchRunRequest) => void
  onSkip: () => void
  onComplete: () => void
  t: (s: string) => string
}

const STEPS: Array<{ id: SetupWizardStep; label: string }> = [
  { id: 1, label: '1. Node & Security' },
  { id: 2, label: '2. Computers & Models' },
  { id: 3, label: '3. Model Benchmarking' },
  { id: 4, label: '4. Name Your Bot' },
]

export function SetupWizardPageBody({
  step,
  onStep,
  data,
  loading,
  busy,
  error,
  notice,
  communityOptIn,
  onCommunityOptIn,
  onRefresh,
  onRunBenchmark,
  onSkip,
  onComplete,
  t,
}: SetupWizardBodyProps) {
  const hw = data?.hardware
  const discovered = data?.discovered_models ?? []
  const recs = data?.recommendations ?? []
  const wiz = data?.wizard
  const tested = wiz?.models_tested ?? []

  return (
    <div className="flex-1 overflow-y-auto bg-bg-2 p-6" data-setup-wizard-page>
      <div className="mx-auto max-w-5xl space-y-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="flex items-center gap-2 text-2xl font-bold text-text-0">
              <Sparkles size={24} className="text-accent" />
              {t('First-Run Setup Wizard')}
            </h1>
            <p className="mt-1 text-sm text-text-2">
              {t('Get your local node ready, verify your computers, and benchmark models head-to-head for your hardware.')}
            </p>
          </div>
          <button
            type="button"
            onClick={onRefresh}
            disabled={loading || busy}
            className="inline-flex items-center gap-2 rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50"
            data-wizard-refresh
          >
            <RefreshCw size={15} className={loading ? 'animate-spin' : ''} />
            {t('Refresh')}
          </button>
        </div>

        <div className="flex flex-wrap gap-2 border-b border-line pb-3" role="tablist">
          {STEPS.map((s) => (
            <button
              key={s.id}
              type="button"
              role="tab"
              aria-selected={step === s.id}
              onClick={() => onStep(s.id)}
              data-wizard-step={s.id}
              className={`rounded-lg px-3.5 py-2 text-sm font-medium transition-colors ${step === s.id ? 'bg-accent text-white' : 'bg-bg-1 text-text-1 hover:bg-bg-3'}`}
            >
              {t(s.label)}
            </button>
          ))}
        </div>

        {error && (
          <div role="alert" className="rounded-lg border border-danger/40 bg-danger/10 px-4 py-3 text-sm text-danger" data-wizard-error>
            {error}
          </div>
        )}
        {notice && (
          <div role="status" className="rounded-lg border border-success/40 bg-success/10 px-4 py-3 text-sm text-success" data-wizard-notice>
            {notice}
          </div>
        )}

        {step === 1 && (
          <section className="rounded-xl border border-line bg-bg-1 p-6 space-y-4" data-wizard-step-panel="1">
            <div className="flex items-center gap-2 text-lg font-semibold text-text-0">
              <ShieldCheck size={20} className="text-success" />
              {t('Local Node & Safety Boundaries Ready')}
            </div>
            <p className="text-sm text-text-2">
              {t('Your node is configured for single-user loopback operation by default. Model calls, tool grants and passkey approvals stay under your control. Egress firewall enforcement is not enabled yet.')}
            </p>
            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => onStep(2)}
                className="rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white hover:opacity-90"
              >
                {t('Next: Inspect Computers & Models')}
              </button>
            </div>
          </section>
        )}

        {step === 2 && (
          <section className="rounded-xl border border-line bg-bg-1 p-6 space-y-4" data-wizard-step-panel="2">
            <div className="flex items-center gap-2 text-lg font-semibold text-text-0">
              <Cpu size={20} className="text-accent" />
              {t('Detected Hardware & Local Models')}
            </div>
            {hw && (
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div className="rounded-lg border border-line bg-bg-2 p-3">
                  <div className="text-xs uppercase text-text-2">{t('CPU Cores')}</div>
                  <div className="mt-1 text-base font-bold text-text-0">{hw.cpu_cores > 0 ? hw.cpu_cores : t('Unknown')}</div>
                </div>
                <div className="rounded-lg border border-line bg-bg-2 p-3">
                  <div className="text-xs uppercase text-text-2">{t('System RAM')}</div>
                  <div className="mt-1 text-base font-bold text-text-0">{hw.ram_gb > 0 ? `${hw.ram_gb} GB` : t('Unknown')}</div>
                </div>
                <div className="rounded-lg border border-line bg-bg-2 p-3">
                  <div className="text-xs uppercase text-text-2">{t('GPU / VRAM')}</div>
                  <div className="mt-1 text-base font-bold text-text-0">{hw.vram_gb > 0 ? `${hw.vram_gb} GB (${hw.gpu_count}x)` : t('CPU only')}</div>
                </div>
                <div className="rounded-lg border border-line bg-bg-2 p-3">
                  <div className="text-xs uppercase text-text-2">{t('Hardware Tier')}</div>
                  <div className="mt-1 text-base font-bold text-accent" data-wizard-hw-tier>{hardwareTierLabel(hw.hardware_tier)}</div>
                </div>
              </div>
            )}
            <div className="space-y-2" data-wizard-models-section>
              <div className="text-sm font-medium text-text-0">{t('Step 2a: Discovered Local Models')} ({discovered.length})</div>
              {discovered.length === 0 ? (
                <p className="text-sm text-text-2" data-wizard-no-models>
                  {t('No local models are registered yet. You can still continue to choose an engine and view hardware-tier recommendations.')}
                </p>
              ) : (
                <ul className="space-y-1.5">
                  {discovered.map((m) => (
                    <li key={m.model_id} className="flex items-center justify-between rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm">
                      <span className="font-medium text-text-0">{m.model_id}</span>
                      <span className="text-xs text-text-2">{m.ready ? t('Ready') : readableValue(m.source)}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            <div className="space-y-1.5 pt-2 border-t border-line" data-wizard-engine-picker>
              <div className="text-sm font-medium text-text-0">{t('Step 2b: Engine Choice')}</div>
              <p className="text-xs text-text-2">{t('Chosen after your models, because your model guides which engine runs it best.')}</p>
              <EnginePicker />
            </div>
            <div className="flex items-center justify-between pt-2">
              <button
                type="button"
                onClick={() => onStep(1)}
                className="rounded-lg border border-line bg-bg-2 px-4 py-2 text-sm font-medium text-text-0 hover:bg-bg-3"
              >
                {t('Back')}
              </button>
              <button
                type="button"
                onClick={() => onStep(3)}
                className="rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white hover:opacity-90"
              >
                {t('Final Step: Model Benchmarking')}
              </button>
            </div>
          </section>
        )}

        {step === 3 && (
          <div className="space-y-6" data-wizard-step-panel="3">
            <section className="rounded-xl border border-line bg-bg-1 p-6 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xl font-bold text-text-0" data-wizard-framing>
                  <Gauge size={22} className="text-accent" />
                  {data?.framing ? t(data.framing) : t("Let's figure out exactly which models to use on your computers.")}
                </div>
                {wiz && (
                  <span className="rounded-full border border-line bg-bg-2 px-3 py-1 text-xs font-medium text-text-1" data-wizard-status-badge>
                    {t('Status')}: {wizardStatusLabel(wiz.status)}
                  </span>
                )}
              </div>

              <p className="text-sm text-text-1 leading-relaxed">
                {t('Your node inspects your system hardware and runs local models head-to-head to find the fastest, most reliable setup for your machines. If you opt in to community sharing, those anonymized local benchmark scores let the node match your hardware tier against what the community network reports and bring back tailored recommendations on which models to use and how to tune them so they run better and faster.')}
              </p>

              <div className="rounded-lg border border-success/30 bg-success/10 px-4 py-3 text-xs text-text-1" data-wizard-privacy>
                <strong className="text-success">{t('Privacy & Safety Guarantee')}:</strong>{' '}
                {data?.privacy_guarantee ? t(data.privacy_guarantee) : t('Community sharing is strictly opt-in under zero-IP-logging collector rules. Raw prompts and skill text are never transmitted, and community recommendations remain unproven until verified locally by the scout.')}
              </div>

              {hw && (
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                  <div className="rounded-lg border border-line bg-bg-2 p-3">
                    <div className="text-xs text-text-2">{t('Hardware Tier')}</div>
                    <div className="mt-0.5 text-sm font-semibold text-text-0">{hardwareTierLabel(hw.hardware_tier)}</div>
                  </div>
                  <div className="rounded-lg border border-line bg-bg-2 p-3">
                    <div className="text-xs text-text-2">{t('GPU / VRAM')}</div>
                    <div className="mt-0.5 text-sm font-semibold text-text-0">{hw.vram_gb > 0 ? `${hw.gpu_class} (${hw.vram_gb} GB)` : t('CPU only')}</div>
                  </div>
                  <div className="rounded-lg border border-line bg-bg-2 p-3">
                    <div className="text-xs text-text-2">{t('CPU / RAM')}</div>
                    <div className="mt-0.5 text-sm font-semibold text-text-0">{hw.cpu_cores > 0 ? `${hw.cpu_cores} ${t('cores')}` : t('Unknown')} / {hw.ram_gb > 0 ? `${hw.ram_gb} GB` : t('Unknown')}</div>
                  </div>
                  <div className="rounded-lg border border-line bg-bg-2 p-3">
                    <div className="text-xs text-text-2">{t('Local Models Found')}</div>
                    <div className="mt-0.5 text-sm font-semibold text-text-0">{discovered.length}</div>
                  </div>
                </div>
              )}

              {wiz?.status === 'no_models' && (
                <div className="rounded-lg border border-line bg-bg-2 px-4 py-3 text-sm text-text-1" data-wizard-no-models-notice>
                  {t('No reachable local models were found yet. You can install a model later from the Models page, or click "Do this later" to finish setup now.')}
                </div>
              )}

              {wiz?.status === 'slot_busy' && (
                <div className="rounded-lg border border-danger/30 bg-danger/10 px-4 py-3 text-sm text-danger" data-wizard-slot-busy>
                  {t('A model slot or benchmark run is currently busy. Wait a moment and retry, or click "Do this later" to finish setup.')}
                </div>
              )}

              <label className="flex items-start gap-2.5 rounded-lg border border-line bg-bg-2 p-3 text-sm text-text-1 cursor-pointer">
                <input
                  type="checkbox"
                  checked={communityOptIn}
                  onChange={(e) => onCommunityOptIn(e.target.checked)}
                  data-wizard-community-optin
                  className="mt-0.5"
                />
                <span>
                  <strong className="text-text-0">{t('Opt in to anonymized community benchmark sharing')}</strong>{' '}
                  <span className="text-text-2">
                    {t('(off by default; zero-IP collector; sends only hardware tier, activity labels, runtime-knob hashes, and scores—never raw prompts or skill text).')}
                  </span>
                </span>
              </label>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => onRunBenchmark({ max_prompts: 4, community_share_opt_in: communityOptIn })}
                    data-wizard-run-btn
                    className="inline-flex items-center gap-2 rounded-lg bg-accent px-4 py-2 text-sm font-semibold text-white hover:opacity-90 disabled:opacity-50"
                  >
                    <Play size={15} />
                    {busy ? t('Running Benchmark...') : t('Run Model Benchmark')}
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={onSkip}
                    data-wizard-skip-btn
                    className="inline-flex items-center gap-2 rounded-lg border border-line bg-bg-2 px-4 py-2 text-sm font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50"
                  >
                    <SkipForward size={15} />
                    {t('Do this later')}
                  </button>
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={onComplete}
                  data-wizard-complete-btn
                  className="inline-flex items-center gap-2 rounded-lg border border-success/40 bg-success/15 px-4 py-2 text-sm font-semibold text-success hover:bg-success/25 disabled:opacity-50"
                >
                  <CheckCircle2 size={15} />
                  {t('Finish Setup')}
                </button>
              </div>
            </section>

            {tested.length > 0 && (
              <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-3" data-wizard-results>
                <div className="text-base font-semibold text-text-0">{t('Head-to-Head Benchmark Results')}</div>
                <div className="space-y-2">
                  {tested.map((m, idx) => (
                    <div key={m.model_id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-bg-2 px-4 py-3 text-sm">
                      <div className="flex items-center gap-2">
                        <span className="rounded bg-accent/15 px-2 py-0.5 text-xs font-bold text-accent">#{idx + 1}</span>
                        <span className="font-semibold text-text-0">{m.model_id}</span>
                        <span className="text-xs text-text-2">({statusLabel(m.status)})</span>
                      </div>
                      <div className="flex items-center gap-4 text-xs text-text-1">
                        <span>{t('Pass rate')}: <strong>{Math.round(m.pass_rate * 100)}%</strong> ({m.passed}/{m.prompts_run})</span>
                        <span>{t('Avg latency')}: <strong>{m.avg_latency_ms} ms</strong></span>
                      </div>
                    </div>
                  ))}
                </div>
              </section>
            )}

            <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-3" data-wizard-recommendations>
              <div className="text-base font-semibold text-text-0">{t('Recommendations for Your Hardware Tier')}</div>
              <div className="space-y-2">
                {recs.map((rec) => (
                  <div key={rec.id} className="rounded-lg border border-line bg-bg-2 p-4 space-y-1">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-sm text-text-0">{wizardRecommendationText(rec.title)}</span>
                      <span className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${rec.proven_locally ? 'bg-success/15 text-success' : 'bg-bg-3 text-text-2'}`}>
                        {rec.proven_locally ? t('Verified locally') : t('Unproven until local scout verifies')}
                      </span>
                    </div>
                    <p className="text-xs text-text-2">{wizardRecommendationText(rec.tuning_note)}</p>
                  </div>
                ))}
              </div>
            </section>
          </div>
        )}
        {step === 4 && (
          <NameAssistantWizardStep t={t} onDone={() => onComplete()} />
        )}
      </div>
    </div>
  )
}

type SetupScreen = 'picker' | 'flow' | 'review'

/** Built-in recommendation text is translated; community-written text stays as published. */
function wizardRecommendationText(text: string): string {
  if (text.startsWith('Scout status: ')) return translate('Scout status: {status}', { status: readableValue(text.slice(14)) })
  return translate(text)
}

export default function SetupWizardPage() {
  const t = useT()
  const navigate = useNavigate()
  const [step, setStep] = useState<SetupWizardStep>(1)
  const [data, setData] = useState<WizardBenchStatusResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [communityOptIn, setCommunityOptIn] = useState(false)

  const [setup, setSetup] = useState<SetupWizardResponse | null>(null)
  const [path, setPath] = useState<SetupPath>('')
  const [screen, setScreen] = useState<SetupScreen>('picker')
  const [answers, setAnswers] = useState<SetupAnswers>(DEFAULT_SETUP_ANSWERS)
  const [aiStep, setAiStep] = useState(0)
  const [assistantMsg, setAssistantMsg] = useState('')
  const [assistantMode, setAssistantMode] = useState('builtin')
  const [review, setReview] = useState<SetupReviewLine[]>([])

  const refresh = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const res = await fetchWizardBenchStatus()
      setData(res)
      setCommunityOptIn(Boolean(res.community_share_opt_in))
    } catch (e) {
      setError(e instanceof Error ? e.message : t('Failed to load setup wizard benchmark status'))
    } finally {
      setLoading(false)
    }
  }, [t])

  useEffect(() => { void refresh() }, [refresh])

  useEffect(() => {
    fetchSetupWizard()
      .then((res) => {
        setSetup(res)
        setAssistantMode(res.assistant?.mode ?? 'builtin')
        if (res.answers && Array.isArray(res.answers.use_cases)) {
          setAnswers({ ...DEFAULT_SETUP_ANSWERS, ...res.answers, engine_id: res.answers.engine_id ?? '' })
        }
      })
      .catch(() => setSetup(null))
  }, [])

  const say = async (s: string, a: SetupAnswers) => {
    try {
      const r = await askSetupAssistant(s, a)
      setAssistantMsg(r.message)
      setAssistantMode(r.mode)
    } catch {
      setAssistantMsg('')
    }
  }

  const pickPath = async (p: SetupPath) => {
    setError(null)
    setPath(p)
    setScreen('flow')
    setAiStep(0)
    try {
      const res = await chooseSetupPath(p, answers)
      setSetup(res)
    } catch (e) {
      setError(e instanceof Error ? e.message : t('Failed to save setup path'))
    }
    if (p === 'ai') void say('start', answers)
  }

  const switchPath = () => { void pickPath(path === 'ai' ? 'guided' : 'ai') }

  const backToPicker = () => {
    setScreen('picker')
    setPath('')
  }

  const aiGo = (i: number) => {
    const qs = setup?.questions ?? []
    const answered = qs[aiStep]?.id ?? 'start'
    setAiStep(i)
    void say(answered, answers)
  }

  const openReview = async (bench?: string) => {
    setBusy(true)
    setError(null)
    const a = bench ? { ...answers, benchmarking: bench } : answers
    if (bench) setAnswers(a)
    try {
      const res = await previewSetup(a)
      setReview(res.review)
      setAnswers({ ...DEFAULT_SETUP_ANSWERS, ...res.answers, engine_id: res.answers.engine_id ?? '' })
      setScreen('review')
      if (path === 'ai') void say('benchmarking', a)
    } catch (e) {
      setError(e instanceof Error ? e.message : t('Some answers could not be used. Please check them and try again.'))
    } finally {
      setBusy(false)
    }
  }

  const confirmApply = async () => {
    setBusy(true)
    setError(null)
    try {
      const res = await applySetup(path || 'guided', answers)
      setSetup(res)
      if (res.next === 'benchmark') {
        setScreen('flow')
        setPath('guided')
        setStep(3)
        setNotice(t('Your settings were applied. Run the model benchmark below, or choose "Do this later".'))
        void refresh()
      } else {
        navigate('/channels/@me')
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : t('Failed to apply setup settings'))
    } finally {
      setBusy(false)
    }
  }

  const handleRun = async (req: WizardBenchRunRequest) => {
    setBusy(true)
    setError(null)
    setNotice(null)
    try {
      const res = await runWizardBenchmark(req)
      setData(res)
      setCommunityOptIn(Boolean(res.community_share_opt_in))
      setNotice(res.wizard.status === 'no_models' ? t('No local models installed yet.') : t('Wizard benchmark pass completed.'))
    } catch (e) {
      setError(e instanceof Error ? e.message : t('Benchmark run failed'))
    } finally {
      setBusy(false)
    }
  }



  const adjust = (i: number) => {
    setScreen('flow')
    if (path === 'ai') setAiStep(i)
  }

  return (
    <div data-setup-two-path>
      {screen === 'picker' && (
        <div className="flex-1 overflow-y-auto bg-bg-2 p-6">
          <div className="mx-auto max-w-5xl space-y-6">
            <div>
              <h1 className="flex items-center gap-2 text-2xl font-bold text-text-0">
                <Sparkles size={24} className="text-accent" />
                {t('First-Run Setup Wizard')}
              </h1>
              <p className="mt-1 text-sm text-text-2">{t('Get your local node ready your way: let the assistant ask, or click through each step yourself.')}</p>
            </div>
            {error && <div role="alert" className="rounded-lg border border-danger/40 bg-danger/10 px-4 py-3 text-sm text-danger">{error}</div>}
            <SetupPathPicker data={setup} onPick={(p) => void pickPath(p)} t={t} />
          </div>
        </div>
      )}

      {screen !== 'picker' && (
        <div className="bg-bg-2 px-6 pt-6">
          <div className="mx-auto max-w-5xl">
            <SetupSwitchBar path={path} onSwitch={switchPath} onRestart={backToPicker} t={t} />
          </div>
        </div>
      )}

      {screen === 'review' && (
        <div className="flex-1 overflow-y-auto bg-bg-2 p-6">
          <div className="mx-auto max-w-5xl space-y-4">
            {error && <div role="alert" className="rounded-lg border border-danger/40 bg-danger/10 px-4 py-3 text-sm text-danger" data-wizard-error>{error}</div>}
            <SetupReview review={review} path={path} busy={busy} onAdjust={adjust} onConfirm={() => void confirmApply()} onBack={() => setScreen('flow')} t={t} />
          </div>
        </div>
      )}

      {screen === 'flow' && path === 'ai' && (
        <div className="flex-1 overflow-y-auto bg-bg-2 p-6">
          <div className="mx-auto max-w-5xl space-y-4">
            {error && <div role="alert" className="rounded-lg border border-danger/40 bg-danger/10 px-4 py-3 text-sm text-danger" data-wizard-error>{error}</div>}
            <SetupAIInterview
              data={setup}
              answers={answers}
              onChange={setAnswers}
              stepIndex={aiStep}
              onStepIndex={aiGo}
              message={assistantMsg}
              assistantMode={assistantMode}
              busy={busy}
              onReview={() => void openReview()}
              t={t}
            />
          </div>
        </div>
      )}

      {screen === 'flow' && path === 'guided' && (
        <>
          <SetupWizardPageBody
            step={step}
            onStep={setStep}
            data={data}
            loading={loading}
            busy={busy}
            error={error}
            notice={notice}
            communityOptIn={communityOptIn}
            onCommunityOptIn={setCommunityOptIn}
            onRefresh={() => void refresh()}
            onRunBenchmark={(req) => void handleRun(req)}
            onSkip={() => void openReview('later')}
            onComplete={() => void openReview()}
            t={t}
          />
          <div className="bg-bg-2 px-6 pb-6">
            <div className="mx-auto max-w-5xl space-y-4">
              <SetupGuidedPreferences
                data={setup}
                answers={{ ...answers, privacy: communityOptIn ? 'community_share' : answers.privacy }}
                onChange={(a) => { setAnswers(a); setCommunityOptIn(a.privacy === 'community_share') }}
                onReview={() => void openReview()}
                busy={busy}
                t={t}
              />
            </div>
          </div>
        </>
      )}
    </div>
  )
}

function NameAssistantWizardStep({ t, onDone }: { t: (s: string) => string; onDone: () => void }) {
  const [botName, setBotName] = useState('')
  const [mode, setMode] = useState<'auto' | 'pinned'>('auto')
  const [pinned, setPinned] = useState('')
  const [saving, setSaving] = useState(false)
  const [msg, setMsg] = useState<string | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const create = async (e: React.FormEvent) => {
    e.preventDefault()
    const trimmed = botName.trim()
    if (!trimmed) { setErr(t('Give your personal assistant a name first.')); return }
    setSaving(true); setErr(null); setMsg(null)
    try {
      const created = await api.post<User>('/agents', {
        display_name: trimmed,
        title: 'Personal Assistant (Lead model)',
        model: mode === 'pinned' && pinned.trim() ? pinned.trim() : 'auto',
      })
      useStore.setState((st) => ({ users: { ...st.users, [created.id]: created } }))
      setMsg(t('Your personal assistant bot is ready!'))
      onDone()
    } catch (e2) {
      setErr((e2 as Error).message || t('Could not create bot'))
    } finally { setSaving(false) }
  }
  return (
    <section className="rounded-xl border border-line bg-bg-1 p-6 space-y-4" data-wizard-step-panel="4">
      <div>
        <h2 className="text-lg font-semibold text-text-0">{t('Name Your Personal Assistant')}</h2>
        <p className="mt-1 text-sm text-text-2">{t('Lead model is the role — give your personal assistant its own name. You can let it use Dynamic Swarm Routing (party line) or pin it to a single local model.')}</p>
      </div>
      {err && <div className="rounded-lg border border-danger/40 bg-danger/10 px-3 py-2 text-xs text-danger">{err}</div>}
      {msg && <div className="rounded-lg border border-success/40 bg-success/10 px-3 py-2 text-xs text-success">{msg}</div>}
      <form onSubmit={(e) => void create(e)} className="space-y-4">
        <div className="rounded-xl border border-line bg-bg-3 p-4 space-y-3">
          <label className="block">
            <span className="label">{t('Assistant name')}</span>
            <input value={botName} onChange={(e) => setBotName(e.target.value)} placeholder={t('e.g. Atlas, Nova, Sage')} maxLength={40} className="input" data-wizard-bot-name />
          </label>
          <div className="text-xs text-text-2">{t('Role: Personal Assistant (Lead model)')}</div>
        </div>
        <div className="rounded-xl border border-line bg-bg-0 p-4 space-y-2">
          <div className="text-xs font-bold uppercase tracking-wider text-text-2">{t('Model routing')}</div>
          <label className="flex items-center gap-2 text-sm text-text-0">
            <input type="radio" checked={mode === 'auto'} onChange={() => setMode('auto')} />
            <span>{t('Dynamic Swarm Routing (Party line — recommended)')}</span>
          </label>
          <label className="flex items-center gap-2 text-sm text-text-0">
            <input type="radio" checked={mode === 'pinned'} onChange={() => setMode('pinned')} />
            <span>{t('Pin to one specific model')}</span>
          </label>
          {mode === 'pinned' && <input value={pinned} onChange={(e) => setPinned(e.target.value)} placeholder="e.g. qwen4" className="input mt-1" />}
        </div>
        <div className="flex justify-end gap-2">
          <button type="button" onClick={onDone} className="btn-ghost">{t('Skip for now')}</button>
          <button type="submit" disabled={saving} className="btn-primary" data-wizard-create-bot>{saving ? t('Creating…') : t('Create Bot & Finish')}</button>
        </div>
      </form>
    </section>
  )
}
