import { beforeEach, describe, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { ApprovalsPageBody, type ApprovalsTab, type ApprovalsViewData } from './ApprovalsPage'
import {
  changeApprovalDirection,
  decideApprovalBatch,
  decideDesktopQuitRequest,
  fetchApprovalBatches,
  fetchDesktopQuitRequests,
  fetchApprovalDirections,
  fetchApprovalJournal,
  fetchApprovalStatus,
  fetchApprovalTiers,
  updateApprovalSettings,
  widenApprovalTier,
} from '../lib/nodeApprovalsApi'
import { resetMockNodeState } from '../mock/nodeRoutes'

vi.mock('../lib/i18n', async (orig) => ({ ...(await orig<typeof import('../lib/i18n')>()), useT: () => (s: string) => s }))

const t = (s: string) => s
const noop = () => {}

function renderTab(tab: ApprovalsTab, data: ApprovalsViewData) {
  return renderToStaticMarkup(
    <ApprovalsPageBody
      tab={tab}
      onTab={noop}
      data={data}
      loading={false}
      busy={false}
      error={null}
      notice={null}
      onRefresh={noop}
      onDecideBatch={noop}
      onDecideQuitRequest={noop}
      onWidenTier={noop}
      onRevokeDirection={noop}
      onEndScope={noop}
      onRegisterKey={noop}
      onUpdateSettings={noop}
      t={t}
    />,
  )
}

describe('Gate 12 Approvals UI & /node/v1/approvals/* client', () => {
  beforeEach(() => {
    resetMockNodeState()
  })

  it('fetches status, tiers, batches, directions, and local-only journal from /node/v1/approvals/*', async () => {
    const [status, tiers, batches, directions, journal] = await Promise.all([
      fetchApprovalStatus(),
      fetchApprovalTiers(),
      fetchApprovalBatches(),
      fetchApprovalDirections(),
      fetchApprovalJournal(),
    ])
    expect(status.method).toBe('rules_only')
    expect(status.tighten_only).toBe(true)
    expect(status.journal_local).toBe(true)
    expect(tiers.tiers.some((r) => r.hard_gate_point)).toBe(true)
    expect(batches.batches.length).toBe(1)
    expect(directions.directions.length).toBe(1)
    expect(journal.local_only).toBe(true)
    expect(journal.shareable).toBe(false)
  })

  it('decides pending batches with approve_selected and records journal entries', async () => {
    const res = await decideApprovalBatch({
      batch_id: 'batch-demo-1',
      decision: 'approve_selected',
      selected: ['ask-101-a'],
    })
    expect(res.records).toHaveLength(2)
    expect(res.records.find((r) => r.ask_id === 'ask-101-a')?.decision).toBe('approve_selected')
    expect(res.records.find((r) => r.ask_id === 'ask-101-b')?.decision).toBe('deny')

    const after = await fetchApprovalBatches()
    expect(after.batches).toHaveLength(0)
    expect(after.decided).toHaveLength(2)
  })

  it('enforces signed tier widenings and refuses lowering hard gates', async () => {
    await expect(
      widenApprovalTier({ op: 'add', point: 'key.sign', action: '', signature: 'c2ln' }),
    ).rejects.toThrow('hard_gate_never_lowered')

    await expect(
      widenApprovalTier({ op: 'add', point: 'file.write', action: 'workspace', signature: '' }),
    ).rejects.toThrow('signature_required')

    const ok = await widenApprovalTier({ op: 'add', point: 'file.write', action: 'workspace', signature: 'c2ln' })
    expect(ok.level).toBe('auto_allow')
    expect(ok.widenings).toHaveLength(1)
  })

  it('revokes standing directions and registers Ed25519 approval keys + loopback judge settings', async () => {
    await expect(
      changeApprovalDirection({ op: 'revoke', grant_id: 'dir-1', signature: '' }),
    ).rejects.toThrow('signature_required')

    const rev = await changeApprovalDirection({ op: 'revoke', grant_id: 'dir-1', signature: 'c2ln' })
    expect(rev.revoked).toBe('dir-1')

    const s1 = await updateApprovalSettings({
      register_public_key: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      judge_endpoint: 'http://127.0.0.1:8090',
    })
    expect(s1.judge_configured).toBe(true)

    await expect(
      updateApprovalSettings({ judge_endpoint: 'http://192.0.2.10:8090' }),
    ).rejects.toThrow('judge_endpoint_not_loopback')
  })

  it('renders batches, tiers, directions, local-only journal, and settings tabs cleanly', async () => {
    const [status, batches, tiers, directions, journal] = await Promise.all([
      fetchApprovalStatus(),
      fetchApprovalBatches(),
      fetchApprovalTiers(),
      fetchApprovalDirections(),
      fetchApprovalJournal(),
    ])
    const data: ApprovalsViewData = { status, batches, tiers, directions, journal }

    const batchesHtml = renderTab('batches', data)
    expect(batchesHtml).toContain('data-approvals-page')
    expect(batchesHtml).toContain('data-batch-card="batch-demo-1"')
    expect(batchesHtml).toContain('data-batch-approve="batch-demo-1"')
    expect(batchesHtml).toContain('data-batch-modify="batch-demo-1"')
    expect(batchesHtml).toContain('data-batch-deny="batch-demo-1"')

    const tiersHtml = renderTab('tiers', data)
    expect(tiersHtml).toContain('data-approvals-panel="tiers"')
    expect(tiersHtml).toContain('Always needs your approval')

    const dirHtml = renderTab('directions', data)
    expect(dirHtml).toContain('data-direction-row="dir-1"')

    const journalHtml = renderTab('journal', data)
    expect(journalHtml).toContain('Local-only decision journal')

    const settingsHtml = renderTab('settings', data)
    expect(settingsHtml).toContain('data-register-approval-key')
    expect(settingsHtml).toContain('data-save-approval-settings')
  })

  it('lists and decides guardian desktop quit requests and renders cards', async () => {
    const before = await fetchDesktopQuitRequests()
    expect(before.requests).toHaveLength(1)
    expect(before.requests[0].state).toBe('pending')

    const html = renderTab('batches', {
      status: null,
      batches: { batches: [], decided: [] },
      tiers: null,
      directions: null,
      journal: null,
      quitRequests: before,
    })
    expect(html).toContain('Desktop Quit Requests')
    expect(html).toContain('Approve Quit')
    expect(html).toContain('desktop-workstation-2')

    const decided = await decideDesktopQuitRequest(before.requests[0].id, 'approve')
    expect(decided.request.state).toBe('approved')
    expect(decided.request.decided_by).toBe('owner-1')
  })
})
