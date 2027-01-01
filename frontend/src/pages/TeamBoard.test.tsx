import { beforeEach, describe, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { TeamBoardPanelView } from '../components/TeamBoardPanel'
import {
  approveTeamBoard,
  cancelTeamBoard,
  createTeamBoardPlan,
  fetchFairTeamBenchmarks,
  fetchTeamBoards,
  signOffTeamBoard,
  completeTeamBoard,
} from '../lib/nodeTeamBoardApi'
import { resetMockNodeState } from '../mock/nodeRoutes'

vi.mock('../lib/i18n', async (orig) => ({ ...(await orig<typeof import('../lib/i18n')>()), useT: () => (s: string) => s }))

const noop = () => {}

describe('Evidence-Only Team Board & Fair Team Benchmark UI', () => {
  beforeEach(() => {
    resetMockNodeState()
  })

  it('supports plan-then-approve lifecycle, verifier sign-off gate, and cancellation', async () => {
    const created = await createTeamBoardPlan({
      goal: 'Verify config parser edge cases',
      mode: 'evidence_only',
      token_budget: 6000,
      round_budget: 12,
    })
    expect(created.session.status).toBe('pending_approval')
    expect(created.session.mode).toBe('evidence_only')
    expect(created.session.members.some((m) => m.role === 'verifier')).toBe(true)

    const approved = await approveTeamBoard(created.session.id)
    expect(approved.session.status).toBe('active')
    expect(approved.agent_tokens.length).toBeGreaterThanOrEqual(3)

    await expect(completeTeamBoard(created.session.id)).rejects.toBeTruthy()

    const signed = await signOffTeamBoard(created.session.id, {
      verifier_id: 'verifier-1',
      approved: true,
      summary: 'Sandbox tests passed independently',
      artifact: { kind: 'sandbox_run', summary: 'go test ./... PASS', passed: true },
    })
    expect(signed.session.sign_off.approved).toBe(true)

    const completed = await completeTeamBoard(created.session.id)
    expect(completed.session.status).toBe('completed')

    const second = await createTeamBoardPlan({ goal: 'Cancelable plan' })
    const cancelled = await cancelTeamBoard(second.session.id, 'no longer needed')
    expect(cancelled.session.status).toBe('cancelled')
  })

  it('renders plan-then-approve preview, evidence-only badge, stalled indicator, verifier status, budget readout, and 4-arm benchmark', async () => {
    const created = await createTeamBoardPlan({
      goal: 'Audit parser safety',
      mode: 'evidence_only',
      token_budget: 8000,
      round_budget: 16,
    })
    const boards = await fetchTeamBoards()
    boards.sessions[0].members[1].stalled = true
    const bench = await fetchFairTeamBenchmarks()

    const html = renderToStaticMarkup(
      <TeamBoardPanelView
        boards={boards}
        selectedId={created.session.id}
        onSelectId={noop}
        goalDraft=""
        onGoalDraft={noop}
        modeDraft="evidence_only"
        onModeDraft={noop}
        tokenBudgetDraft={12000}
        onTokenBudgetDraft={noop}
        roundBudgetDraft={24}
        onRoundBudgetDraft={noop}
        onCreatePlan={noop}
        onApprove={noop}
        onCancel={noop}
        onComplete={noop}
        onRefresh={noop}
        latestBench={bench.latest}
        t={(s) => s}
      />,
    )

    expect(html).toContain('Evidence-Only Team Board')
    expect(html).toContain('Evidence-Only Mode Ready')
    expect(html).toContain('Approve &amp; start team')
    expect(html).toContain('8,000')
    expect(html).toContain('Pending verifier sign-off')
    expect(html).toContain('1 stalled member(s)')
    expect(html).toContain('Fair Team Benchmark (4-arm token-matched check)')
    expect(html).toContain('Team justified')
  })
})
