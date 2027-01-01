import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Activity,
  CheckCircle2,
  Clock,
  Cpu,
  Plus,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  XCircle,
} from '../lib/icons'
import { useT } from '../lib/i18n'
import { useStore } from '../store'
import { effectivePerms, type World } from '../lib/guardrails'
import { has, P } from '../lib/perms'
import { fetchSwarmOverview, type SwarmOverviewMachine } from '../lib/nodeSwarmOverviewApi'
import {
  applySwarmJob,
  cancelSwarmJob,
  evaluateMachineEligibility,
  fetchAllowedJobProjects,
  getSwarmJob,
  getSwarmJobDiff,
  recheckSwarmJob,
  type SwarmJobDiffResult,
  isTerminalSwarmJob,
  listSwarmJobs,
  parseVerifyCommand,
  startSwarmJob,
  supportedSwarmJobKinds,
  type AllowedJobProject,
  type SwarmJobState,
  type SwarmJobSummary,
} from '../lib/nodeSwarmJobsApi'

const SELECTED_JOB_KEY = 'hs.swarmJobs.selectedId'

function loadSavedJobId(): string | null {
  try {
    return sessionStorage.getItem(SELECTED_JOB_KEY)
  } catch {
    return null
  }
}

function saveJobId(id: string | null) {
  try {
    if (id) sessionStorage.setItem(SELECTED_JOB_KEY, id)
    else sessionStorage.removeItem(SELECTED_JOB_KEY)
  } catch { /* ignore */ }
}

function jobStatusText(status: string, t: ReturnType<typeof useT>): string {
  switch (status) {
    case 'queued': return t('Queued')
    case 'planning': return t('Planning parts')
    case 'running': return t('Running')
    case 'recombining': return t('Putting parts together')
    case 'checking': return t('Checking with another model')
    case 'completed': return t('Completed')
    case 'failed': return t('Failed')
    case 'canceled': return t('Cancelled')
    case 'interrupted': return t('Interrupted')
    default: return status
  }
}

function unitStatusText(status: string, t: ReturnType<typeof useT>): string {
  switch (status) {
    case 'pending': return t('Waiting')
    case 'running': return t('Running')
    case 'verifying': return t('Running tests')
    case 'retrying': return t('Retrying')
    case 'completed': return t('Done')
    case 'failed': return t('Failed')
    case 'canceled': return t('Cancelled')
    default: return status
  }
}

function swapStatusText(status: string, t: ReturnType<typeof useT>): string {
  switch (status) {
    case 'requested': return t('Swap requested')
    case 'swapping': return t('Swapping model')
    case 'ready': return t('Model ready')
    case 'refused': return t('Swap refused')
    case 'rolled_back': return t('Rolled back')
    case 'failed': return t('Swap failed')
    default: return status
  }
}

function statusPillClass(status: string): string {
  switch (status) {
    case 'completed':
    case 'approved':
    case 'ready':
      return 'border-line bg-bg-3 text-text-0 font-semibold'
    case 'running':
    case 'planning':
    case 'verifying':
    case 'recombining':
    case 'checking':
    case 'swapping':
      return 'border-accent/50 bg-accent/15 text-accent font-semibold'
    case 'retrying':
    case 'skipped':
    case 'conflict':
    case 'refused':
    case 'rolled_back':
    case 'interrupted':
      return 'border-warn/50 bg-warn/15 text-warn font-semibold'
    case 'failed':
    case 'rejected':
    case 'error':
      return 'border-danger/50 bg-danger/15 text-danger font-semibold'
    default:
      return 'border-line bg-bg-2 text-text-1'
  }
}

export default function SwarmJobsPanel() {
  const t = useT()
  const meId = useStore((s) => s.meId)
  const users = useStore((s) => s.users)
  const guilds = useStore((s) => s.guilds)
  const roles = useStore((s) => s.roles)
  const members = useStore((s) => s.members)

  const me = meId ? users[meId] : undefined
  const isMinor = Boolean(me?.is_minor || me?.account_profile === 'kid')
  const canStart = Boolean(me && me.account_type === 'human' && !isMinor)

  // Adult with USE_TOOLS (or workspace administrator) may enter an optional sandboxed test command
  const canRunTestCommand = useMemo(() => {
    if (!canStart || !me) return false
    for (const g of Object.values(guilds)) {
      if (g.owner_id === me.id) return true
      const gm = members[g.id] ?? {}
      if (!gm[me.id]) continue
      const w: World = {
        guild: g,
        roles: roles[g.id] ?? [],
        members: gm,
        users,
      }
      const eff = effectivePerms(w, me.id).effective
      if (has(eff, P.ADMINISTRATOR) || has(eff, P.USE_TOOLS)) return true
    }
    return false
  }, [canStart, me, guilds, roles, members, users])

  const [jobs, setJobs] = useState<SwarmJobSummary[]>([])
  const [selectedId, setSelectedId] = useState<string | null>(() => loadSavedJobId())
  const [activeJob, setActiveJob] = useState<SwarmJobState | null>(null)
  const [loadingList, setLoadingList] = useState(true)
  const [error, setError] = useState('')

  const [showStart, setShowStart] = useState(false)
  const [projects, setProjects] = useState<AllowedJobProject[]>([])
  const [machines, setMachines] = useState<SwarmOverviewMachine[]>([])
  const [loadingFormMeta, setLoadingFormMeta] = useState(false)

  const [objective, setObjective] = useState('')
  const [passCondition, setPassCondition] = useState('')
  const [projectId, setProjectId] = useState('')
  const [selectedFiles, setSelectedFiles] = useState<string[]>([])
  const [verifyRaw, setVerifyRaw] = useState('')
  const [forceDecompose, setForceDecompose] = useState(false)
  const [rechecking, setRechecking] = useState(false)
  const [diffData, setDiffData] = useState<SwarmJobDiffResult | null>(null)
  const [showDiff, setShowDiff] = useState(false)
  const [starting, setStarting] = useState(false)
  const [formError, setFormError] = useState('')

  const [cancelling, setCancelling] = useState(false)
  const [confirmApply, setConfirmApply] = useState(false)
  const [applying, setApplying] = useState(false)
  const [applyNote, setApplyNote] = useState('')

  const refreshList = useCallback(async () => {
    try {
      const list = await listSwarmJobs()
      setJobs(list)
      setError('')
      setSelectedId((prev) => {
        if (prev && list.some((j) => j.job_id === prev)) return prev
        const first = list[0]?.job_id ?? null
        saveJobId(first)
        return first
      })
    } catch (e) {
      setError(e instanceof Error ? e.message : t('Could not load cross-machine jobs.'))
    } finally {
      setLoadingList(false)
    }
  }, [t])

  const refreshSelected = useCallback(async (id: string) => {
    try {
      const st = await getSwarmJob(id)
      setActiveJob(st)
      setError('')
    } catch (e) {
      setError(e instanceof Error ? e.message : t('Could not load job progress.'))
    }
  }, [t])

  useEffect(() => {
    void refreshList()
  }, [refreshList])

  useEffect(() => {
    if (!selectedId) {
      setActiveJob(null)
      return
    }
    saveJobId(selectedId)
    void refreshSelected(selectedId)
  }, [selectedId, refreshSelected])

  // Poll live progress every 1.5s while the selected job is non-terminal
  useEffect(() => {
    if (!selectedId) return
    if (activeJob && activeJob.job_id === selectedId && isTerminalSwarmJob(activeJob.status)) return
    const timer = window.setInterval(() => {
      void refreshSelected(selectedId)
      void refreshList()
    }, 1500)
    return () => window.clearInterval(timer)
  }, [selectedId, activeJob, refreshSelected, refreshList])

  const openStartForm = async () => {
    setShowStart(true)
    setFormError('')
    setLoadingFormMeta(true)
    try {
      const [projs, ov] = await Promise.all([
        fetchAllowedJobProjects(),
        fetchSwarmOverview().catch(() => null),
      ])
      // Chat workspaces are not job folders. Showing them here offered a
      // project with no files, and Start then failed with
      // "at least one file or input item is required".
      const fallbackProjects: AllowedJobProject[] = projs
      setProjects(fallbackProjects)
      if (fallbackProjects.length > 0 && !projectId) {
        setProjectId(fallbackProjects[0].id)
        setSelectedFiles(fallbackProjects[0].files.slice(0, 3))
      }
      setMachines(ov?.machines ?? [])
    } finally {
      setLoadingFormMeta(false)
    }
  }

  const currentProject = useMemo(
    () => projects.find((p) => p.id === projectId) ?? null,
    [projects, projectId],
  )

  const eligibility = useMemo(() => evaluateMachineEligibility(machines), [machines])
  const readyMachines = useMemo(() => eligibility.filter((m) => m.eligible), [eligibility])
  const unavailableMachines = useMemo(() => eligibility.filter((m) => !m.eligible), [eligibility])
  const parsedVerify = useMemo(() => parseVerifyCommand(verifyRaw), [verifyRaw])

  const toggleFile = (file: string) => {
    setSelectedFiles((prev) =>
      prev.includes(file) ? prev.filter((f) => f !== file) : [...prev, file],
    )
  }

  const submitStart = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!objective.trim()) {
      setFormError(t('Describe what you want done.'))
      return
    }
    if (!passCondition.trim()) {
      setFormError(t('Describe how to know the result is right.'))
      return
    }
    if (!currentProject) {
      setFormError(t('Pick an allowed project workspace.'))
      return
    }
    if (currentProject.files.length > 0 && selectedFiles.length === 0) {
      setFormError(t('Pick at least one file from this project.'))
      return
    }
    setStarting(true)
    setFormError('')
    try {
      const created = await startSwarmJob({
        job: {
          objective: objective.trim(),
          pass_condition: passCondition.trim(),
          task_class: supportedSwarmJobKinds()[0]?.id ?? 'code',
          repo_dir: currentProject.repo_dir,
          base_ref: 'HEAD',
          files: selectedFiles,
          verify_command: canRunTestCommand && parsedVerify.length > 0 ? parsedVerify : undefined,
          force_decompose: forceDecompose && readyMachines.length >= 2,
        },
        sync: false,
      })
      setShowStart(false)
      setObjective('')
      setPassCondition('')
      setVerifyRaw('')
      setActiveJob(created)
      setSelectedId(created.job_id)
      saveJobId(created.job_id)
      await refreshList()
    } catch (err) {
      setFormError(err instanceof Error ? err.message : t('Could not start job.'))
    } finally {
      setStarting(false)
    }
  }

  const handleCancel = async () => {
    if (!activeJob) return
    setCancelling(true)
    try {
      const updated = await cancelSwarmJob(activeJob.job_id)
      setActiveJob(updated)
      await refreshList()
    } catch (err) {
      setError(err instanceof Error ? err.message : t('Could not cancel job.'))
    } finally {
      setCancelling(false)
    }
  }

  const handleApply = async () => {
    if (!activeJob) return
    setApplying(true)
    setApplyNote('')
    try {
      const res = await applySwarmJob(activeJob.job_id)
      setConfirmApply(false)
      setApplyNote(res.message || t('Changes applied locally to your project. Nothing was pushed.'))
      const refreshed = await getSwarmJob(activeJob.job_id)
      setActiveJob(refreshed)
    } catch (err) {
      setApplyNote(
        err instanceof Error
          ? err.message
          : t('Automatic apply is not wired on this runner yet; your changes remain safely on the review branch.'),
      )
    } finally {
      setApplying(false)
    }
  }

  const allModifiedFiles = useMemo(() => {
    if (!activeJob) return []
    const set = new Set<string>()
    for (const u of activeJob.units ?? []) {
      for (const f of u.modified_paths ?? []) set.add(f)
    }
    return Array.from(set).sort()
  }, [activeJob])

  useEffect(() => {
    if (!activeJob || activeJob.recombine?.status !== 'completed') { setDiffData(null); return }
    let cancelled = false
    void getSwarmJobDiff(activeJob.job_id).then((d) => { if (!cancelled) setDiffData(d) }).catch(() => { if (!cancelled) setDiffData(null) })
    return () => { cancelled = true }
  }, [activeJob?.job_id, activeJob?.status, activeJob?.recombine?.status, activeJob?.checker?.status, activeJob?.applied_at])

  async function handleRecheck() {
    if (!activeJob || rechecking) return
    setRechecking(true)
    setError('')
    try {
      const updated = await recheckSwarmJob(activeJob.job_id)
      setActiveJob(updated)
    } catch (e) {
      setError(e instanceof Error ? e.message : t('Could not re-run check.'))
    } finally {
      setRechecking(false)
    }
  }

  return (
    <div className="space-y-4" data-swarm-jobs-panel>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <h2 className="text-base font-bold text-text-0">{t('Jobs across machines')}</h2>
          <p className="text-xs text-text-2">
            {t('Split larger work across your paired machines, verify the combined result, and review changes before anything touches your project.')}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => { void refreshList(); if (selectedId) void refreshSelected(selectedId) }}
            data-sj-refresh
            className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-bg-1 px-3 py-2 text-xs font-medium text-text-1 hover:text-text-0"
          >
            <RefreshCw size={13} aria-hidden="true" />
            <span>{t('Refresh')}</span>
          </button>
          {canStart && !showStart && (
            <button
              type="button"
              onClick={() => void openStartForm()}
              data-sj-open-start
              className="inline-flex items-center gap-1.5 rounded-lg bg-accent px-3.5 py-2 text-xs font-semibold text-white hover:opacity-90 focus:outline-none focus:ring-2 focus:ring-accent/60"
            >
              <Plus size={14} aria-hidden="true" />
              <span>{t('Start cross-machine job')}</span>
            </button>
          )}
        </div>
      </div>

      {isMinor && (
        <p className="rounded-lg border border-line bg-bg-1 px-3 py-2 text-xs text-text-2" data-sj-minor-note>
          {t('Only an adult member can start or cancel cross-machine jobs.')}
        </p>
      )}

      {error && (
        <p className="rounded-lg border border-danger/40 bg-danger/10 px-3 py-2 text-xs text-danger" role="alert">
          {error}
        </p>
      )}

      {showStart && canStart && (
        <form
          onSubmit={(e) => void submitStart(e)}
          className="rounded-xl border border-line bg-bg-1 p-4 p-4 space-y-4"
          data-sj-start-form
        >
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-text-0">{t('Start a job across machines')}</h3>
            <button
              type="button"
              onClick={() => setShowStart(false)}
              className="rounded-md border border-line bg-bg-0 px-2.5 py-1 text-xs text-text-1 hover:text-text-0"
            >
              {t('Close')}
            </button>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="sj-objective" className="block text-xs font-medium text-text-1 mb-1">
                {t('What to do')}
              </label>
              <textarea
                id="sj-objective"
                rows={3}
                value={objective}
                disabled={starting}
                onChange={(e) => { setObjective(e.target.value); setFormError('') }}
                placeholder={t('Describe the task in plain words')}
                data-sj-objective
                className="w-full rounded-lg border border-line bg-bg-0 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-text-2"
              />
            </div>

            <div>
              <label htmlFor="sj-pass" className="block text-xs font-medium text-text-1 mb-1">
                {t('How to know it’s right')}
              </label>
              <textarea
                id="sj-pass"
                rows={3}
                value={passCondition}
                disabled={starting}
                onChange={(e) => { setPassCondition(e.target.value); setFormError('') }}
                placeholder={t('e.g. All unit tests pass and no existing behavior changes')}
                data-sj-pass
                className="w-full rounded-lg border border-line bg-bg-0 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-text-2"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="sj-project" className="block text-xs font-medium text-text-1 mb-1">
                {t('Project (allowed workspaces only)')}
              </label>
              <select
                id="sj-project"
                value={projectId}
                disabled={starting || loadingFormMeta}
                onChange={(e) => {
                  const nextId = e.target.value
                  setProjectId(nextId)
                  const proj = projects.find((p) => p.id === nextId)
                  setSelectedFiles(proj ? proj.files.slice(0, 3) : [])
                  setFormError('')
                }}
                data-sj-project
                className="w-full rounded-lg border border-line bg-bg-0 px-3 py-2 text-sm text-text-0 focus:outline-none focus:border-text-2"
              >
                {projects.length === 0 && <option value="">{t('No allowed workspaces found')}</option>}
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>{p.name}</option>
                ))}
              </select>
            </div>

            <div>
              <div className="text-xs font-medium text-text-1 mb-1">{t('Files in this project')}</div>
              {currentProject && currentProject.files.length > 0 ? (
                <div className="max-h-40 overflow-auto rounded-lg border border-line bg-bg-0 p-2 space-y-1" data-sj-files>
                  {currentProject.files.map((f) => (
                    <label key={f} className="flex items-center gap-2 text-xs text-text-1 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={selectedFiles.includes(f)}
                        onChange={() => toggleFile(f)}
                        disabled={starting}
                      />
                      <span className="truncate">{f}</span>
                    </label>
                  ))}
                </div>
              ) : (
                <p className="rounded-lg border border-line bg-bg-0 px-3 py-2 text-xs text-text-2" data-sj-files-empty>
                  {t('File list is provided by the workspace runner; arbitrary folders cannot be typed.')}
                </p>
              )}
            </div>
          </div>

          {readyMachines.length >= 2 && (
            <div className="rounded-lg border border-line bg-bg-0 p-3 space-y-2" data-sj-split-choice>
              <div className="text-xs font-medium text-text-1">{t('How to run across machines')}</div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => setForceDecompose(false)}
                  data-sj-split-mode="auto"
                  className={'rounded-lg px-3 py-1.5 text-xs font-medium border ' + (!forceDecompose ? 'border-accent bg-accent/15 text-text-0' : 'border-line bg-bg-1 text-text-1 hover:text-text-0')}
                >
                  {t('Let HandySwarm decide')}
                </button>
                <button
                  type="button"
                  onClick={() => setForceDecompose(true)}
                  data-sj-split-mode="split"
                  className={'rounded-lg px-3 py-1.5 text-xs font-medium border ' + (forceDecompose ? 'border-accent bg-accent/15 text-text-0' : 'border-line bg-bg-1 text-text-1 hover:text-text-0')}
                >
                  {t('Split across machines')}
                </button>
              </div>
            </div>
          )}
          <div className="rounded-lg border border-warn/40 bg-warn/10 p-3 space-y-2" data-sj-verify-box>
            <div className="flex items-center gap-1.5 text-xs font-semibold text-warn">
              <Terminal size={14} aria-hidden="true" />
              <span>{t('Optional test command (sandboxed)')}</span>
            </div>
            {canRunTestCommand ? (
              <>
                <input
                  id="sj-verify"
                  type="text"
                  value={verifyRaw}
                  disabled={starting}
                  onChange={(e) => setVerifyRaw(e.target.value)}
                  placeholder={t('e.g. go test ./pkg/...')}
                  data-sj-verify
                  className="w-full rounded-lg border border-line bg-bg-0 px-3 py-1.5 text-xs text-text-0 focus:outline-none focus:border-text-2"
                />
                <p className="text-xs text-text-1">
                  {t('Commands run only inside the isolated project sandbox with no internet access.')}
                </p>
                {parsedVerify.length > 0 && (
                  <div className="rounded border border-line bg-bg-0 px-2.5 py-1.5 text-xs text-text-0" data-sj-verify-preview>
                    <span className="text-text-2">{t('Exact command that will run:')} </span>
                    <code>{parsedVerify.join(' ')}</code>
                  </div>
                )}
              </>
            ) : (
              <p className="text-xs text-text-1">
                {t('Only an adult with command permission can set a test command.')}
              </p>
            )}
          </div>

          <div className="rounded-lg border border-line bg-bg-0 p-3 space-y-2" data-sj-machines-preview>
            <div className="flex items-center gap-1.5 text-xs font-semibold text-text-0">
              <Server size={14} aria-hidden="true" />
              <span>{t('Paired machines & models')}</span>
            </div>
            {loadingFormMeta ? (
              <p className="text-xs text-text-2">{t('Checking paired machines…')}</p>
            ) : eligibility.length === 0 ? (
              <p className="text-xs text-text-2">{t('No paired machines reported yet.')}</p>
            ) : (
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 text-xs">
                <div className="space-y-1">
                  <div className="font-medium text-text-1">
                    {t('Can take part ({n})', { n: readyMachines.length })}
                  </div>
                  {readyMachines.length === 0 ? (
                    <p className="text-text-2">{t('None ready right now')}</p>
                  ) : (
                    readyMachines.map((m) => (
                      <div key={m.node_id} className="rounded border border-line bg-bg-1 px-2.5 py-1.5">
                        <div className="font-semibold text-text-0">{m.label}</div>
                        <div className="text-text-2 truncate">{m.models.join(', ')}</div>
                      </div>
                    ))
                  )}
                </div>
                <div className="space-y-1">
                  <div className="font-medium text-text-1">
                    {t('Cannot take part ({n})', { n: unavailableMachines.length })}
                  </div>
                  {unavailableMachines.length === 0 ? (
                    <p className="text-text-2">{t('All paired machines are ready')}</p>
                  ) : (
                    unavailableMachines.map((m) => (
                      <div key={m.node_id} className="rounded border border-line bg-bg-1 px-2.5 py-1.5">
                        <div className="font-semibold text-text-1">{m.label}</div>
                        <div className="text-warn">{t(m.reason)}</div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}
          </div>

          {formError && (
            <p className="text-xs text-danger" role="alert" data-sj-form-error>{formError}</p>
          )}

          <div className="flex flex-wrap justify-end gap-2">
            <button
              type="button"
              disabled={starting}
              onClick={() => setShowStart(false)}
              className="rounded-lg border border-line bg-bg-0 px-3 py-1.5 text-xs font-medium text-text-1 hover:text-text-0"
            >
              {t('Cancel')}
            </button>
            <button
              type="submit"
              disabled={starting}
              data-sj-submit
              className="rounded-lg bg-accent px-4 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50"
            >
              {starting ? t('Starting…') : t('Start job')}
            </button>
          </div>
        </form>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="rounded-xl border border-line bg-bg-1 p-3.5 space-y-2.5" data-sj-list>
          <div className="text-xs font-semibold uppercase tracking-wider text-text-2">
            {t('Recent jobs')}
          </div>
          {loadingList ? (
            <p className="text-xs text-text-2">{t('Loading jobs…')}</p>
          ) : jobs.length === 0 ? (
            <p className="text-xs text-text-2" data-sj-list-empty>
              {t('No cross-machine jobs yet. Start one to split work across your paired machines.')}
            </p>
          ) : (
            <ul className="space-y-1.5">
              {jobs.map((j) => {
                const selected = j.job_id === selectedId
                return (
                  <li key={j.job_id}>
                    <button
                      type="button"
                      onClick={() => setSelectedId(j.job_id)}
                      data-sj-item={j.job_id}
                      className={
                        'w-full text-left rounded-lg border p-2.5 transition space-y-1 ' +
                        (selected
                          ? 'border-text-0 bg-bg-3 text-text-0'
                          : 'border-line bg-bg-0 text-text-1 hover:text-text-0')
                      }
                    >
                      <div className="text-xs font-semibold break-words">{j.objective}</div>
                      <div className="flex flex-wrap items-center justify-between gap-1 text-[11px]">
                        <span className={'inline-flex items-center rounded-full border px-2 py-0.5 ' + statusPillClass(j.status)}>
                          {jobStatusText(j.status, t)}
                        </span>
                        <span className="text-text-2">
                          {t('{done}/{total} parts', { done: j.completed_units, total: j.total_units })}
                        </span>
                      </div>
                    </button>
                  </li>
                )
              })}
            </ul>
          )}
        </div>

        <div className="md:col-span-2 rounded-xl border border-line bg-bg-1 p-4 space-y-4" data-sj-detail>
          {!activeJob ? (
            <div className="py-6 text-center text-xs text-text-2">
              {t('Select a job to inspect live progress, tests, and review changes.')}
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-line pb-3">
                <div className="space-y-1 min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-sm font-bold text-text-0 break-words">{activeJob.objective}</h3>
                    <span
                      data-sj-detail-status
                      className={'inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] ' + statusPillClass(activeJob.status)}
                    >
                      {jobStatusText(activeJob.status, t)}
                    </span>
                  </div>
                  {activeJob.pass_condition && (
                    <p className="text-xs text-text-2">
                      <span className="font-medium text-text-1">{t('Success check:')} </span>
                      {activeJob.pass_condition}
                    </p>
                  )}
                </div>
                {canStart && !isTerminalSwarmJob(activeJob.status) && (
                  <button
                    type="button"
                    disabled={cancelling}
                    onClick={() => void handleCancel()}
                    data-sj-cancel
                    className="rounded-lg border border-danger/40 bg-danger/10 px-3 py-1.5 text-xs font-semibold text-danger hover:opacity-90 disabled:opacity-50"
                  >
                    {cancelling ? t('Cancelling…') : t('Cancel job')}
                  </button>
                )}
              </div>

              {activeJob.waiting_for_model && !isTerminalSwarmJob(activeJob.status) && (
                <div className="rounded-lg border border-warn/40 bg-warn/10 px-3 py-2 text-xs text-warn flex items-center gap-2" data-sj-waiting>
                  <Clock size={14} aria-hidden="true" />
                  <span>{t('Waiting for {model} to be free', { model: activeJob.waiting_for_model })}</span>
                </div>
              )}
              {activeJob.split_reason && (
                <p className="text-xs text-text-2" data-sj-split-reason>
                  <span className="font-medium text-text-1">{t('Why this job wasn’t split:')} </span>{activeJob.split_reason}
                </p>
              )}
              {activeJob.error && (
                <div className="rounded-lg border border-danger/40 bg-danger/10 px-3 py-2 text-xs text-danger" role="alert">
                  {activeJob.error}
                </div>
              )}

              {activeJob.active_swaps && activeJob.active_swaps.length > 0 && (
                <div className="rounded-lg border border-warn/40 bg-warn/10 p-3 space-y-1.5" data-sj-swaps>
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-warn">
                    <Activity size={13} aria-hidden="true" />
                    <span>{t('Model swaps')}</span>
                  </div>
                  {activeJob.active_swaps.map((sw, idx) => (
                    <div key={sw.machine_id + '-' + idx} className="flex flex-wrap items-center gap-2 text-xs text-text-1">
                      <strong className="text-text-0">{sw.machine_id}</strong>
                      <span>→ {sw.profile_name}</span>
                      <span className={'rounded-full border px-2 py-0.5 text-[11px] ' + statusPillClass(sw.status)}>
                        {swapStatusText(sw.status, t)}
                      </span>
                      {sw.reason && <span className="text-text-2">{sw.reason}</span>}
                    </div>
                  ))}
                </div>
              )}

              <div className="space-y-2" data-sj-units>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-text-2">
                  {t('Parts ({n})', { n: activeJob.units?.length ?? 0 })}
                </h4>
                {(activeJob.units ?? []).length === 0 ? (
                  <p className="text-xs text-text-2">{t('Planning parts across paired machines…')}</p>
                ) : (
                  <ul className="space-y-2">
                    {activeJob.units.map((u) => (
                      <li key={u.unit_id} data-sj-unit={u.unit_id} className="rounded-lg border border-line bg-bg-0 p-3 space-y-1.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-text-0">{u.title}</span>
                          <span className={'inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] ' + statusPillClass(u.status)}>
                            {unitStatusText(u.status, t)}
                          </span>
                        </div>
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-text-2">
                          <span className="inline-flex items-center gap-1">
                            <Server size={11} aria-hidden="true" />
                            <span>{u.machine_id || t('Unassigned')}</span>
                          </span>
                          <span className="inline-flex items-center gap-1">
                            <Cpu size={11} aria-hidden="true" />
                            <span>
                              {u.model_id || t('Pending model')}
                              {u.model_family ? ` (${u.model_family})` : ''}
                            </span>
                          </span>
                          {u.attempts > 1 && (
                            <span className="text-warn">
                              {t('Attempt {n}', { n: u.attempts })}
                            </span>
                          )}
                        </div>
                        {u.failure_reason && (
                          <div className="rounded bg-danger/10 px-2 py-1 text-xs text-danger">
                            {u.failure_reason}
                          </div>
                        )}
                        {u.failure_history && u.failure_history.length > 0 && (
                          <details className="text-[11px] text-text-2">
                            <summary className="cursor-pointer">{t('Previous retry notes ({n})', { n: u.failure_history.length })}</summary>
                            <ul className="mt-1 list-disc pl-5 space-y-0.5">
                              {u.failure_history.map((fh, i) => <li key={i}>{fh}</li>)}
                            </ul>
                          </details>
                        )}
                        {u.verification && u.verification.length > 0 && (
                          <div className="space-y-1 pt-1 border-t border-line/60">
                            {u.verification.map((v, i) => (
                              <div key={i} className="flex flex-wrap items-center gap-2 text-[11px]">
                                {v.exit_code === 0 ? (
                                  <CheckCircle2 size={12} className="text-success" aria-hidden="true" />
                                ) : (
                                  <XCircle size={12} className="text-danger" aria-hidden="true" />
                                )}
                                <span className="font-medium text-text-1">{v.check_name}</span>
                                <span className="text-text-2 truncate">{v.output_summary}</span>
                              </div>
                            ))}
                          </div>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              {activeJob.recombine && (
                <div className="rounded-lg border border-line bg-bg-0 p-3 space-y-1.5" data-sj-recombine>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h4 className="text-xs font-semibold text-text-0">{t('Putting parts together & combined tests')}</h4>
                    <span className={'rounded-full border px-2 py-0.5 text-[11px] ' + statusPillClass(activeJob.recombine.status)}>
                      {activeJob.recombine.status}
                    </span>
                  </div>
                  {activeJob.recombine.conflict_events && activeJob.recombine.conflict_events.length > 0 && (
                    <p className="text-xs text-warn">
                      {t('{n} merge conflict bounce-back(s) handled.', { n: activeJob.recombine.conflict_events.length })}
                    </p>
                  )}
                  {activeJob.recombine.combined_verification && (
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      {activeJob.recombine.combined_verification.exit_code === 0 ? (
                        <CheckCircle2 size={13} className="text-success" aria-hidden="true" />
                      ) : (
                        <XCircle size={13} className="text-danger" aria-hidden="true" />
                      )}
                      <span className="font-medium text-text-0">
                        {activeJob.recombine.combined_verification.exit_code === 0 ? t('Combined tests passed') : t('Combined tests failed')}
                      </span>
                      <span className="text-text-2">{activeJob.recombine.combined_verification.output_summary}</span>
                    </div>
                  )}
                  {activeJob.recombine.error && (
                    <p className="text-xs text-danger">{activeJob.recombine.error}</p>
                  )}
                </div>
              )}

              {activeJob.checker && (
                <div className="rounded-lg border border-line bg-bg-0 p-3 space-y-1.5" data-sj-checker>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h4 className="flex items-center gap-1.5 text-xs font-semibold text-text-0">
                      {activeJob.checker.status === 'approved' ? (
                        <ShieldCheck size={14} className="text-success" aria-hidden="true" />
                      ) : activeJob.checker.status === 'skipped' ? (
                        <ShieldAlert size={14} className="text-warn" aria-hidden="true" />
                      ) : (
                        <Clock size={14} className="text-text-2" aria-hidden="true" />
                      )}
                      <span>{t('Check by a different model')}</span>
                    </h4>
                    <span
                      data-sj-checker-status
                      className={'rounded-full border px-2 py-0.5 text-[11px] ' + statusPillClass(activeJob.checker.status)}
                    >
                      {activeJob.checker.status === 'approved'
                        ? t('Approved by another model')
                        : activeJob.checker.status === 'rejected'
                          ? t('Issues found by another model')
                          : activeJob.checker.status === 'skipped'
                            ? t('Not checked (skipped)')
                            : activeJob.checker.status === 'incomplete' || activeJob.checker.status === 'error' || activeJob.status === 'failed'
                              ? t('Check didn’t finish')
                              : t('Waiting for check')}
                    </span>
                  </div>
                  {activeJob.checker.status === 'skipped' ? (
                    <p className="text-xs text-warn" data-sj-checker-skipped>
                      {t('Independent check was skipped: {reason}', {
                        reason: activeJob.checker.reason || t('no second model family was available'),
                      })}
                    </p>
                  ) : (
                    <>
                      {(activeJob.checker.machine_id || activeJob.checker.model_id) && (
                        <p className="text-[11px] text-text-2">
                          {activeJob.checker.machine_id} · {activeJob.checker.model_id}
                          {activeJob.checker.model_family ? ` (${activeJob.checker.model_family})` : ''}
                        </p>
                      )}
                      {activeJob.checker.reason && (
                        <p className="text-xs text-danger" data-sj-checker-reason>{activeJob.checker.reason}</p>
                      )}
                      {(() => {
                        // Offer a re-run only when the job has stopped, its parts were combined,
                        // and the independent check ended without a verdict.
                        const jobStopped = isTerminalSwarmJob(activeJob.status) && activeJob.status !== 'canceled'
                        const partsCombined = activeJob.recombine?.status === 'completed'
                        const checkDidNotFinish = activeJob.checker.status === 'incomplete' || activeJob.checker.status === 'error'
                        return canStart && jobStopped && partsCombined && checkDidNotFinish
                      })() && (
                        <button
                          type="button"
                          disabled={rechecking}
                          onClick={() => void handleRecheck()}
                          data-sj-recheck
                          className="mt-1 rounded-lg border border-line bg-bg-1 px-3 py-1.5 text-xs font-medium text-text-0 hover:bg-bg-2 disabled:opacity-50"
                        >
                          {rechecking ? t('Re-running check…') : t('Run the check again')}
                        </button>
                      )}
                      {activeJob.checker.summary && (
                        <p className="text-xs text-text-1">{activeJob.checker.summary}</p>
                      )}
                    </>
                  )}
                </div>
              )}

              {activeJob.status === 'completed' && (
                <div className="rounded-lg border border-line bg-bg-0 p-3.5 space-y-2.5" data-sj-review>
                  <div className="text-xs font-semibold text-text-0">{t('Review changes before applying')}</div>
                  <p className="text-xs text-text-2">
                    {t('Nothing has been applied to your project yet. Review the modified files and test results, then approve if you want to apply them.')}
                  </p>
                  {activeJob.recombine?.merged_branch && (
                    <div className="text-xs text-text-1">
                      <span className="text-text-2">{t('Review branch:')} </span>
                      <code>{activeJob.recombine.merged_branch}</code>
                    </div>
                  )}
                  {allModifiedFiles.length > 0 && (
                    <ul className="list-disc pl-5 text-xs text-text-1 space-y-0.5" data-sj-modified-files>
                      {allModifiedFiles.map((f) => <li key={f}><code>{f}</code></li>)}
                    </ul>
                  )}
                  {applyNote && (
                    <p className="text-xs text-text-1 rounded border border-line bg-bg-1 px-2.5 py-1.5" data-sj-apply-note>
                      {applyNote}
                    </p>
                  )}
                  {diffData && diffData.files && diffData.files.length > 0 && (
                    <div className="space-y-2" data-sj-diff>
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-medium text-text-1">{t('Changes to review ({n} files)', { n: diffData.files.length })}</span>
                        <button
                          type="button"
                          onClick={() => setShowDiff((v) => !v)}
                          data-sj-toggle-diff
                          className="text-xs font-medium text-accent hover:underline"
                        >
                          {showDiff ? t('Hide unified diff') : t('Show unified diff')}
                        </button>
                      </div>
                      <ul className="space-y-0.5 text-xs text-text-1">
                        {diffData.files.map((f) => (
                          <li key={f.path} className="flex items-center justify-between gap-2">
                            <code>{f.path}</code>
                            <span className="text-[11px] text-text-2">+{f.additions} / -{f.deletions}</span>
                          </li>
                        ))}
                      </ul>
                      {showDiff && diffData.diff && (
                        <pre className="max-h-48 overflow-auto rounded border border-line bg-bg-1 p-2 text-[11px] text-text-1 whitespace-pre-wrap" data-sj-diff-pre>{diffData.diff}</pre>
                      )}
                    </div>
                  )}
                  {!canStart && (
                    <p className="text-xs text-text-2" data-sj-guardian-note>{t('Ask your guardian to review and apply these changes.')}</p>
                  )}
                  {canStart && diffData && !diffData.can_apply && diffData.cannot_apply_reason && (
                    <p className="text-xs text-warn" data-sj-apply-blocked>{diffData.cannot_apply_reason}</p>
                  )}
                  {canStart && (!diffData || diffData.can_apply) && !activeJob.applied_at && !confirmApply && (
                    <button
                      type="button"
                      onClick={() => setConfirmApply(true)}
                      data-sj-apply-open
                      className="rounded-lg bg-accent px-3.5 py-1.5 text-xs font-semibold text-white hover:opacity-90"
                    >
                      {t('Approve & apply changes')}
                    </button>
                  )}
                  {canStart && confirmApply && (
                    <div className="rounded-lg border border-warn/40 bg-warn/10 p-3 space-y-2 text-xs" role="alert" data-sj-apply-confirm-box>
                      <p className="font-semibold text-text-0">
                        {t('Apply these reviewed changes to your project?')}
                      </p>
                      <div className="flex flex-wrap gap-2">
                        <button
                          type="button"
                          disabled={applying}
                          onClick={() => void handleApply()}
                          data-sj-apply-confirm
                          className="rounded-md bg-accent px-3 py-1 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50"
                        >
                          {applying ? t('Applying…') : t('Yes, apply changes')}
                        </button>
                        <button
                          type="button"
                          disabled={applying}
                          onClick={() => setConfirmApply(false)}
                          className="rounded-md border border-line bg-bg-1 px-3 py-1 text-xs text-text-1 hover:text-text-0"
                        >
                          {t('Keep on review branch')}
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  )
}
