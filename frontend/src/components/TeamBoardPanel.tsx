import { friendlyName, readableMessage, readableValue } from '../lib/displayLabels'
import { AlertTriangle, CheckCircle2, Clock, FileCheck2, Play, RefreshCw, ShieldCheck, XCircle } from '../lib/icons'
import { useCallback, useEffect, useState } from 'react'
import { useT } from '../lib/i18n'
import {
  approveTeamBoard,
  cancelTeamBoard,
  completeTeamBoard,
  createTeamBoardPlan,
  fetchFairTeamBenchmarks,
  fetchTeamBoards,
  type BoardMode,
  type BoardSession,
  type BoardsListResponse,
  type FairTeamBenchmarkReport,
} from '../lib/nodeTeamBoardApi'

export interface TeamBoardPanelViewProps {
  boards: BoardsListResponse | null
  selectedId: string
  onSelectId: (id: string) => void
  goalDraft: string
  onGoalDraft: (v: string) => void
  modeDraft: BoardMode
  onModeDraft: (m: BoardMode) => void
  tokenBudgetDraft: number
  onTokenBudgetDraft: (n: number) => void
  roundBudgetDraft: number
  onRoundBudgetDraft: (n: number) => void
  onCreatePlan: () => void
  onApprove: (id: string) => void
  onCancel: (id: string) => void
  onComplete: (id: string) => void
  onRefresh: () => void
  latestBench: FairTeamBenchmarkReport | null
  busy?: boolean
  error?: string | null
  notice?: string | null
  t: (s: string) => string
}

function pct(used: number, total: number): number {
  if (total <= 0) return 0
  return Math.min(100, Math.round((used / total) * 100))
}

function fmtDelta(v: number): string {
  const pts = (v * 100).toFixed(1)
  return v >= 0 ? `+${pts} pts` : `${pts} pts`
}

export function TeamBoardPanelView({
  boards,
  selectedId,
  onSelectId,
  goalDraft,
  onGoalDraft,
  modeDraft,
  onModeDraft,
  tokenBudgetDraft,
  onTokenBudgetDraft,
  roundBudgetDraft,
  onRoundBudgetDraft,
  onCreatePlan,
  onApprove,
  onCancel,
  onComplete,
  onRefresh,
  latestBench,
  busy,
  error,
  notice,
  t,
}: TeamBoardPanelViewProps) {
  const sessions = boards?.sessions ?? []
  const selected: BoardSession | null =
    sessions.find((s) => s.id === selectedId) ?? sessions[0] ?? null
  const stalledMembers = selected ? selected.members.filter((m) => m.stalled) : []

  return (
    <div className="space-y-6" data-team-board-panel>
      <div className="rounded-lg border border-accent/40 bg-accent/10 px-3 py-2.5" data-team-board-intro>
        <p className="text-[13px] leading-relaxed text-text-1">{t('What this is: a place where several AI assistants team up to finish one goal together. How it works: you write the goal, review the team and budget it suggests, and approve to start. Every claim needs evidence, and a second assistant checks the work before it counts as done.')}</p>
      </div>
      <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-base font-semibold text-text-0">
            <FileCheck2 size={18} className="text-accent" />
            {t('Evidence-Only Team Board')}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span
              className="inline-flex items-center gap-1.5 rounded-full border border-success/40 bg-success/10 px-2.5 py-0.5 text-xs font-medium text-success"
              data-evidence-only-badge
            >
              <ShieldCheck size={13} />
              {t('Evidence-Only Mode Ready')}
            </span>
            <button
              type="button"
              onClick={onRefresh}
              disabled={busy}
              className="inline-flex items-center gap-1 rounded-lg border border-line bg-bg-2 px-2.5 py-1 text-xs text-text-1"
            >
              <RefreshCw size={12} />
              {t('Refresh')}
            </button>
          </div>
        </div>
        <p className="text-sm text-text-2">
          {t(
            'Draft a team plan first, review the roster and verifier assignment, then approve to start. Evidence-only mode rejects bare opinions or votes, keeps idle members at zero tokens until mentioned, and requires a separate verifier sign-off before completion.',
          )}
        </p>

        {error && (
          <div className="rounded-lg border border-danger/40 bg-danger/10 px-3 py-2 text-xs text-danger">
            {error}
          </div>
        )}
        {notice && (
          <div className="rounded-lg border border-success/40 bg-success/10 px-3 py-2 text-xs text-success">
            {notice}
          </div>
        )}

        <div className="grid gap-3 md:grid-cols-4">
          <label className="space-y-1 text-xs text-text-2 md:col-span-2">
            <span>{t('Team goal (plan-then-approve)')}</span>
            <input
              value={goalDraft}
              onChange={(e) => onGoalDraft(e.target.value)}
              placeholder={t('e.g. Audit config parser edge cases and verify with tests')}
              data-board-goal-input
              className="w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-sm text-text-0"
            />
          </label>
          <label className="space-y-1 text-xs text-text-2">
            <span>{t('Board mode')}</span>
            <select
              value={modeDraft}
              onChange={(e) => onModeDraft(e.target.value as BoardMode)}
              data-board-mode-select
              className="w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-sm text-text-0"
            >
              <option value="evidence_only">{t('Evidence-only (proposed default)')}</option>
              <option value="structured">{t('Structured (anti-sycophancy)')}</option>
            </select>
          </label>
          <label className="space-y-1 text-xs text-text-2">
            <span>{t('Token budget')}</span>
            <input
              type="number"
              min={1000}
              step={1000}
              value={tokenBudgetDraft}
              onChange={(e) => onTokenBudgetDraft(Number(e.target.value) || 12000)}
              data-board-token-budget
              className="w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-sm text-text-0"
            />
          </label>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3 text-xs text-text-2">
            <label className="inline-flex items-center gap-1.5">
              <span>{t('Round cap')}:</span>
              <input
                type="number"
                min={2}
                max={200}
                value={roundBudgetDraft}
                onChange={(e) => onRoundBudgetDraft(Number(e.target.value) || 24)}
                className="w-20 rounded-lg border border-line bg-bg-2 px-2 py-1 text-xs text-text-0"
              />
            </label>
            {boards?.rules_hash && (
              <span className="font-mono text-[11px] text-text-2">
                {t('Rules version')}: {boards.rules_hash.slice(0, 8)}
              </span>
            )}
          </div>
          <button
            type="button"
            disabled={busy || !goalDraft.trim()}
            onClick={onCreatePlan}
            data-board-create-plan
            className="inline-flex items-center gap-1.5 rounded-lg bg-accent px-3.5 py-1.5 text-xs font-medium text-white disabled:opacity-50"
          >
            <Play size={13} />
            {t('Draft team plan')}
          </button>
          {!goalDraft.trim() && <span className="text-[11px] text-text-2 self-center" data-board-goal-hint>{t('Type a goal above to draft a plan.')}</span>}
        </div>
      </section>

      {sessions.length > 0 && selected && (
        <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4" data-board-live-status>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-semibold text-text-0">{selected.goal}</span>
                <span className="rounded-full border border-line bg-bg-2 px-2 py-0.5 text-[11px] text-text-1">
                  {selected.mode === 'evidence_only' ? t('Evidence-only') : t('Structured')}
                </span>
                <span
                  className="rounded-full border border-accent/40 bg-accent/10 px-2 py-0.5 text-[11px] font-medium text-accent"
                  data-board-session-status
                >
                  {boardStatusLabel(selected.status, t)}
                </span>
              </div>
              
            </div>
            {sessions.length > 1 && (
              <select
                value={selected.id}
                onChange={(e) => onSelectId(e.target.value)}
                className="rounded-lg border border-line bg-bg-2 px-2.5 py-1 text-xs text-text-0"
              >
                {sessions.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.goal.slice(0, 40)} ({boardStatusLabel(s.status, t)})
                  </option>
                ))}
              </select>
            )}
          </div>

          {selected.status === 'pending_approval' && (
            <div
              className="rounded-lg border border-accent/40 bg-accent/10 p-3.5 flex flex-wrap items-center justify-between gap-3"
              data-board-approval-banner
            >
              <div className="text-xs text-text-0">
                {t('Plan preview ready — nothing runs until you approve this roster and budget.')}
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => onApprove(selected.id)}
                  data-board-approve
                  className="inline-flex items-center gap-1 rounded-lg bg-accent px-3 py-1.5 text-xs font-medium text-white disabled:opacity-50"
                >
                  <CheckCircle2 size={13} />
                  {t('Approve & start team')}
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => onCancel(selected.id)}
                  data-board-cancel
                  className="inline-flex items-center gap-1 rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-1 disabled:opacity-50"
                >
                  <XCircle size={13} />
                  {t('Cancel')}
                </button>
              </div>
            </div>
          )}

          <div className="grid gap-3 md:grid-cols-3">
            <div className="rounded-lg border border-line bg-bg-2 p-3 space-y-1" data-board-budget-readout>
              <div className="text-xs text-text-2">{t('Token & round budget')}</div>
              <div className="text-sm font-semibold text-text-0">
                {selected.tokens_used.toLocaleString()} / {selected.token_budget.toLocaleString()} {t('tokens')}
              </div>
              <div className="h-1.5 w-full rounded-full bg-bg-1 overflow-hidden">
                <div
                  className="h-full bg-accent"
                  style={{ width: `${pct(selected.tokens_used, selected.token_budget)}%` }}
                />
              </div>
              <div className="text-[11px] text-text-2">
                {t('Rounds')}: {selected.rounds_used} / {selected.round_budget}
                {selected.stop_reason ? ` · ${readableMessage(selected.stop_reason)}` : ''}
              </div>
            </div>

            <div className="rounded-lg border border-line bg-bg-2 p-3 space-y-1" data-board-verifier-status>
              <div className="text-xs text-text-2">{t('Separate verifier sign-off')}</div>
              <div className="text-sm font-semibold text-text-0 flex items-center gap-1.5">
                {selected.sign_off.signed_off && selected.sign_off.approved ? (
                  <>
                    <CheckCircle2 size={15} className="text-success" />
                    <span>{t('Signed off')} ({selected.sign_off.verifier_id})</span>
                  </>
                ) : selected.sign_off.signed_off ? (
                  <>
                    <XCircle size={15} className="text-danger" />
                    <span>{t('Rejected by verifier')}</span>
                  </>
                ) : (
                  <>
                    <Clock size={15} className="text-text-2" />
                    <span>{t('Pending verifier sign-off')}</span>
                  </>
                )}
              </div>
              {selected.sign_off.summary && (
                <div className="text-[11px] text-text-2">{selected.sign_off.summary}</div>
              )}
              {selected.status === 'active' && selected.sign_off.approved && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => onComplete(selected.id)}
                  data-board-complete
                  className="mt-1 rounded-md bg-success px-2.5 py-1 text-[11px] font-medium text-white"
                >
                  {t('Mark completed')}
                </button>
              )}
            </div>

            <div className="rounded-lg border border-line bg-bg-2 p-3 space-y-1" data-board-stall-summary>
              <div className="text-xs text-text-2">{t('Member activity & stalls')}</div>
              <div className="text-sm font-semibold text-text-0 flex items-center gap-1.5">
                {stalledMembers.length > 0 ? (
                  <>
                    <AlertTriangle size={15} className="text-warning" />
                    <span>
                      {stalledMembers.length} {t('stalled member(s)')}
                    </span>
                  </>
                ) : (
                  <>
                    <CheckCircle2 size={15} className="text-success" />
                    <span>{t('No stalled members')}</span>
                  </>
                )}
              </div>
              <div className="text-[11px] text-text-2">
                {t('Idle auto-stop')}: {selected.idle_timeout_sec}s
              </div>
            </div>
          </div>

          <div className="space-y-2">
            <div className="text-xs font-semibold text-text-0">{t('Team roster & unread cursors')}</div>
            <div className="grid gap-2 md:grid-cols-3">
              {selected.members.map((m) => (
                <div key={m.agent_id} className="rounded-lg border border-line bg-bg-2 p-3 space-y-1" data-board-member={m.agent_id}>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-text-0">{m.agent_id}</span>
                    <span className="rounded-full border border-line bg-bg-1 px-2 py-0.5 text-[10px] text-text-1">
                      {readableValue(m.role)}
                    </span>
                  </div>
                  <p className="text-[11px] text-text-2">{m.brief}</p>
                  <div className="flex flex-wrap items-center gap-2 text-[11px] text-text-2 pt-1">
                    <span>{t('Cursor')}: #{m.last_cursor}</span>
                    <span>· {m.tokens_used} {t('tok')}</span>
                    {m.stalled ? (
                      <span className="font-medium text-warning" data-member-stalled>{t('Stalled')}</span>
                    ) : m.zero_token_idle ? (
                      <span className="text-text-2">{t('Idle (0 tokens)')}</span>
                    ) : (
                      <span className="text-success">{t('Active')}</span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="space-y-2">
            <div className="text-xs font-semibold text-text-0">
              {t('Live board feed')} ({selected.posts.length})
            </div>
            {selected.posts.length === 0 ? (
              <div className="rounded-lg border border-line bg-bg-2 p-3 text-xs text-text-2">
                {t('No evidence posts yet. Approved agents post structured claims and artifacts here.')}
              </div>
            ) : (
              <div className="space-y-2" data-board-feed>
                {selected.posts.map((p) => (
                  <div key={p.seq} className="rounded-lg border border-line bg-bg-2 p-3 space-y-1 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-text-0">
                        #{p.seq} · {friendlyName(p.author_id)} ({readableValue(p.author_role)}) · {readableValue(p.kind)}
                      </span>
                      <span className="rounded-full border border-line bg-bg-1 px-2 py-0.5 text-[10px] text-text-1">
                        {readableValue(p.check_status)}
                      </span>
                    </div>
                    <div className="text-text-0">{p.claim}</div>
                    {p.method && <div className="text-text-2">{t('Method')}: {p.method}</div>}
                    {p.cited_error && <div className="text-warning">{t('Cited error')}: {p.cited_error}</div>}
                    {p.artifact && (
                      <div className="font-mono text-[11px] text-text-2">
                        [{readableValue(p.artifact.kind)}] {p.artifact.summary}
                        {p.artifact.ref ? ` (${p.artifact.ref})` : ''}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>
      )}

      <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-3" data-fair-team-bench>
        <div className="text-sm font-semibold text-text-0">
          {t('Fair Team Benchmark (4-arm token-matched check)')}
        </div>
        {!latestBench ? (
          <p className="text-xs text-text-2">
            {t('No 4-arm team benchmark recorded yet. Compare a communicating team against a token-matched single model, independent parallel agents, and a blind-board control.')}
          </p>
        ) : (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="text-text-1">
                {friendlyName(latestBench.suite)} · {friendlyName(latestBench.model)} ({readableValue(latestBench.board_mode)})
              </span>
              <span className="rounded-full border border-accent/40 bg-accent/10 px-2.5 py-0.5 font-medium text-accent">
                {readableValue(latestBench.verdict)}
              </span>
            </div>
            <p className="text-xs text-text-1">{latestBench.summary}</p>
            <div className="grid gap-2 md:grid-cols-4 text-xs">
              <div className="rounded-lg border border-line bg-bg-2 p-2.5">
                <div className="text-text-2">{t('Team')} ({latestBench.team.agents})</div>
                <div className="font-semibold text-text-0">{(latestBench.team.score * 100).toFixed(1)}%</div>
                <div className="text-[11px] text-text-2">{latestBench.team.total_tokens.toLocaleString()} tok</div>
              </div>
              <div className="rounded-lg border border-line bg-bg-2 p-2.5">
                <div className="text-text-2">{t('Solo matched budget')}</div>
                <div className="font-semibold text-text-0">{(latestBench.single_matched_budget.score * 100).toFixed(1)}%</div>
                <div className="text-[11px] text-text-2">{fmtDelta(latestBench.team_vs_single_delta)}</div>
              </div>
              <div className="rounded-lg border border-line bg-bg-2 p-2.5">
                <div className="text-text-2">{t('Independent parallel')}</div>
                <div className="font-semibold text-text-0">{(latestBench.independent_parallel.score * 100).toFixed(1)}%</div>
                <div className="text-[11px] text-text-2">{fmtDelta(latestBench.team_vs_independent_delta)}</div>
              </div>
              <div className="rounded-lg border border-line bg-bg-2 p-2.5">
                <div className="text-text-2">{t('Blind-board control')}</div>
                <div className="font-semibold text-text-0">{(latestBench.blind_board_control.score * 100).toFixed(1)}%</div>
                <div className="text-[11px] text-text-2">{t('Reading gain')}: {fmtDelta(latestBench.board_reading_gain)}</div>
              </div>
            </div>
          </div>
        )}
      </section>
    </div>
  )
}

export default function TeamBoardPanel() {
  const t = useT()
  const [boards, setBoards] = useState<BoardsListResponse | null>(null)
  const [latestBench, setLatestBench] = useState<FairTeamBenchmarkReport | null>(null)
  const [selectedId, setSelectedId] = useState('')
  const [goalDraft, setGoalDraft] = useState('')
  const [modeDraft, setModeDraft] = useState<BoardMode>('evidence_only')
  const [tokenBudgetDraft, setTokenBudgetDraft] = useState(12000)
  const [roundBudgetDraft, setRoundBudgetDraft] = useState(24)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const load = useCallback(async () => {
    setBusy(true)
    setError(null)
    try {
      const [b, tb] = await Promise.all([fetchTeamBoards(), fetchFairTeamBenchmarks()])
      setBoards(b)
      setLatestBench(tb.latest)
      if (!selectedId && b.sessions.length > 0) setSelectedId(b.sessions[0].id)
    } catch (e) {
      setError(e instanceof Error ? e.message : t('Failed to load team board'))
    } finally {
      setBusy(false)
    }
  }, [selectedId])

  useEffect(() => {
    void load()
  }, [load])

  const handleCreatePlan = async () => {
    setBusy(true)
    setError(null)
    setNotice(null)
    try {
      const res = await createTeamBoardPlan({
        goal: goalDraft.trim(),
        mode: modeDraft,
        token_budget: tokenBudgetDraft,
        round_budget: roundBudgetDraft,
      })
      setSelectedId(res.session.id)
      setNotice(t('Team plan drafted. Review and approve to start.'))
      await load()
    } catch (e) {
      setError(e instanceof Error ? e.message : t('Failed to create plan'))
    } finally {
      setBusy(false)
    }
  }

  const handleApprove = async (id: string) => {
    setBusy(true)
    setError(null)
    try {
      await approveTeamBoard(id)
      setNotice(t('Team session approved and scoped agent tokens issued.'))
      await load()
    } catch (e) {
      setError(e instanceof Error ? e.message : t('Failed to approve plan'))
    } finally {
      setBusy(false)
    }
  }

  const handleCancel = async (id: string) => {
    setBusy(true)
    setError(null)
    try {
      await cancelTeamBoard(id)
      setNotice(t('Team session cancelled.'))
      await load()
    } catch (e) {
      setError(e instanceof Error ? e.message : t('Failed to cancel session'))
    } finally {
      setBusy(false)
    }
  }

  const handleComplete = async (id: string) => {
    setBusy(true)
    setError(null)
    try {
      await completeTeamBoard(id)
      setNotice(t('Team session completed after verifier sign-off.'))
      await load()
    } catch (e) {
      setError(e instanceof Error ? e.message : t('Failed to complete session'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <TeamBoardPanelView
      boards={boards}
      selectedId={selectedId}
      onSelectId={setSelectedId}
      goalDraft={goalDraft}
      onGoalDraft={setGoalDraft}
      modeDraft={modeDraft}
      onModeDraft={setModeDraft}
      tokenBudgetDraft={tokenBudgetDraft}
      onTokenBudgetDraft={setTokenBudgetDraft}
      roundBudgetDraft={roundBudgetDraft}
      onRoundBudgetDraft={setRoundBudgetDraft}
      onCreatePlan={() => void handleCreatePlan()}
      onApprove={(id) => void handleApprove(id)}
      onCancel={(id) => void handleCancel(id)}
      onComplete={(id) => void handleComplete(id)}
      onRefresh={() => void load()}
      latestBench={latestBench}
      busy={busy}
      error={error}
      notice={notice}
      t={t}
    />
  )
}

/** Plain-English name for a team board status. */
function boardStatusLabel(status: string, t: (s: string) => string): string {
  const map: Record<string, string> = {
    pending_approval: 'Waiting for your approval',
    approved: 'Approved',
    running: 'Running',
    completed: 'Finished',
    complete: 'Finished',
    cancelled: 'Cancelled',
    stalled: 'Stalled',
    failed: 'Failed',
  }
  return t(map[status] ?? status.replace(/_/g, ' '))
}
