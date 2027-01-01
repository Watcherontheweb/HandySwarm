import { friendlyName, readableMessage, readableValue } from '../lib/displayLabels'
import { CheckCircle2, KeyRound, Lock, RefreshCw, ScrollText, ShieldAlert, ShieldCheck, SlidersHorizontal, XCircle } from '../lib/icons'
import { useCallback, useEffect, useState } from 'react'
import { useT } from '../lib/i18n'
import { APPROVAL_POINT_OPTIONS, approvalActionLabel, approvalLevelLabel, approvalPointLabel, statusLabel } from '../lib/plainLabels'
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
  type ApprovalBatchesResponse,
  type ApprovalDirectionsResponse,
  type ApprovalJournalResponse,
  type ApprovalMethod,
  type ApprovalStatus,
  type ApprovalTiersResponse,
  type BatchDecision,
  type DesktopQuitRequestsResponse,
} from '../lib/nodeApprovalsApi'

export type ApprovalsTab = 'batches' | 'tiers' | 'directions' | 'journal' | 'settings'

export interface ApprovalsViewData {
  status: ApprovalStatus | null
  batches: ApprovalBatchesResponse | null
  tiers: ApprovalTiersResponse | null
  directions: ApprovalDirectionsResponse | null
  journal: ApprovalJournalResponse | null
  quitRequests?: DesktopQuitRequestsResponse | null
}

export interface ApprovalsBodyProps {
  tab: ApprovalsTab
  onTab: (tab: ApprovalsTab) => void
  data: ApprovalsViewData
  loading: boolean
  busy: boolean
  error: string | null
  notice: string | null
  onRefresh: () => void
  onDecideBatch: (batchId: string, decision: BatchDecision, selected: string[], signature: string) => void
  onDecideQuitRequest?: (id: string, decision: 'approve' | 'deny') => void
  onWidenTier: (op: 'add' | 'remove', point: string, action: string, signature: string) => void
  onRevokeDirection: (grantId: string, signature: string) => void
  onEndScope: (op: 'end_task' | 'end_project', id: string) => void
  onRegisterKey: (publicKey: string) => void
  onUpdateSettings: (req: {
    method?: ApprovalMethod
    methodSignature?: string
    askCap?: number
    askCapSignature?: string
    judgeEndpoint?: string
  }) => void
  t: (s: string) => string
}

const TABS: Array<{ id: ApprovalsTab; label: string }> = [
  { id: 'batches', label: 'Pending Batches' },
  { id: 'tiers', label: 'Risk Tiers' },
  { id: 'directions', label: 'Standing Directions' },
  { id: 'journal', label: 'Decision history' },
  { id: 'settings', label: 'Settings & Keys' },
]

export function ApprovalsPageBody({
  tab,
  onTab,
  data,
  loading,
  busy,
  error,
  notice,
  onRefresh,
  onDecideBatch,
  onDecideQuitRequest,
  onWidenTier,
  onRevokeDirection,
  onEndScope,
  onRegisterKey,
  onUpdateSettings,
  t,
}: ApprovalsBodyProps) {
  const [selectedByBatch, setSelectedByBatch] = useState<Record<string, string[]>>({})
  const [sigByBatch, setSigByBatch] = useState<Record<string, string>>({})
  const [widenOp, setWidenOp] = useState<'add' | 'remove'>('add')
  const [widenPoint, setWidenPoint] = useState('')
  const [widenAction, setWidenAction] = useState('')
  const [widenSig, setWidenSig] = useState('')
  const [dirSigByGrant, setDirSigByGrant] = useState<Record<string, string>>({})
  const [endScopeId, setEndScopeId] = useState('')
  const [pubKey, setPubKey] = useState('')
  const [method, setMethod] = useState<ApprovalMethod>(data.status?.method ?? 'rules_only')
  const [methodSig, setMethodSig] = useState('')
  const [askCap, setAskCap] = useState(String(data.status?.ask_cap ?? 6))
  const [askCapSig, setAskCapSig] = useState('')
  const [judgeEndpoint, setJudgeEndpoint] = useState('')

  const status = data.status
  const openBatches = data.batches?.batches ?? []
  const quitRequests = data.quitRequests?.requests ?? []
  const decidedBatches = data.batches?.decided ?? []
  const tierRows = data.tiers?.tiers ?? []
  const directions = data.directions?.directions ?? []
  const journalRecords = data.journal?.records ?? []

  const toggleItem = (batchId: string, askId: string) => {
    setSelectedByBatch((prev) => {
      const cur = prev[batchId] ?? []
      return { ...prev, [batchId]: cur.includes(askId) ? cur.filter((x) => x !== askId) : [...cur, askId] }
    })
  }

  return (
    <div className="flex-1 overflow-y-auto bg-bg-2 p-6" data-approvals-page>
      <div className="mx-auto max-w-6xl space-y-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="flex items-center gap-2 text-2xl font-bold text-text-0">
              <ShieldCheck size={24} className="text-accent" />
              {t('Approvals for the whole app')}
            </h1>
            <p className="mt-1 text-sm text-text-2">
              {t('Review pending requests, risk levels, standing instructions, and the local decision history. Required safety checks always stay in place, and only you can approve changes with your signature.')}
            </p>
          </div>
          <button
            type="button"
            onClick={onRefresh}
            disabled={loading || busy}
            className="inline-flex items-center gap-2 rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50"
            data-approvals-refresh
          >
            <RefreshCw size={15} className={loading ? 'animate-spin' : ''} />
            {t('Refresh')}
          </button>
        </div>

        {error && (
          <div role="alert" className="rounded-lg border border-danger/40 bg-danger/10 px-4 py-3 text-sm text-danger" data-approvals-error>
            {error}
          </div>
        )}
        {notice && (
          <div role="status" className="rounded-lg border border-success/40 bg-success/10 px-4 py-3 text-sm text-success" data-approvals-notice>
            {notice}
          </div>
        )}

        {status && (
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-6" data-approvals-summary>
            <StatCard label={t('Mode')} value={approvalMethodLabel(status.method, t)} sub={status.tighten_only ? t('Can only make rules stricter') : t('Model may approve')} />
            <StatCard label={t('Open Batches')} value={String(status.open_batches)} sub={`${t('Ask cap')}: ${status.ask_cap}`} />
            <StatCard label={t('Directions')} value={String(status.direction_grants)} sub={t('Active grants')} />
            <StatCard label={t('Widenings')} value={String(status.widenings)} sub={t('Admin signed')} />
            <StatCard label={t('Journal')} value={String(status.journal_entries)} sub={status.journal_local ? t('Local only') : ''} />
            <StatCard label={t('Approval signing keys')} value={String(status.approval_keys)} sub={status.judge_configured ? t('Judge set') : t('Rules default')} />
          </div>
        )}

        <div role="tablist" aria-label={t('Approval sections')} className="flex flex-wrap gap-2 border-b border-line pb-2">
          {TABS.map((item) => (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={tab === item.id}
              onClick={() => onTab(item.id)}
              data-approvals-tab={item.id}
              className={`rounded-lg px-3 py-1.5 text-sm font-medium transition-colors ${
                tab === item.id ? 'bg-accent text-white' : 'bg-bg-1 text-text-1 hover:bg-bg-3 hover:text-text-0'
              }`}
            >
              {t(item.label)}
            </button>
          ))}
        </div>

        {tab === 'batches' && (
          <section className="space-y-4" data-approvals-panel="batches">
            <div className="space-y-3" data-desktop-quit-requests>
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-text-0">{t('Desktop Quit Requests')}</h2>
                {data.quitRequests?.quit_policy && (
                  <span className="rounded bg-bg-3 px-2 py-0.5 text-xs text-text-2">
                    {t('Policy')}: {readableValue(data.quitRequests.quit_policy)}
                  </span>
                )}
              </div>
              {quitRequests.length === 0 ? (
                <div className="rounded-xl border border-line bg-bg-1 p-4 text-sm text-text-2">
                  {t('No desktop quit requests right now.')}
                </div>
              ) : (
                quitRequests.map((qr) => (
                  <div
                    key={qr.id}
                    className="rounded-xl border border-line bg-bg-1 p-4 shadow-sm"
                    data-quit-request-card={qr.id}
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <details className="text-xs text-text-2"><summary>{t('Details')}</summary>{t('ID')}: {qr.id}</details>
                          <span
                            className={`rounded px-2 py-0.5 text-xs font-semibold ${
                              qr.state === 'pending'
                                ? 'bg-warning/15 text-warning'
                                : qr.state === 'approved'
                                  ? 'bg-success/15 text-success'
                                  : 'bg-bg-3 text-text-2'
                            }`}
                          >
                            {statusLabel(qr.state)}
                          </span>
                        </div>
                        <div className="text-sm font-medium text-text-0">
                          {t('Desktop app quit request')}
                          {qr.device ? ` · ${qr.device}` : ''}
                        </div>
                        <div className="text-xs text-text-2">
                          {qr.requested_by ? `${t('Requested by')}: ${friendlyName(qr.requested_by)} · ` : ''}
                          {t('Requested')}: {new Date(qr.requested_ms).toLocaleString()}
                          {qr.decided_by ? ` · ${t('Decided by')}: ${friendlyName(qr.decided_by)}` : ''}
                        </div>
                      </div>
                      {qr.state === 'pending' && onDecideQuitRequest && (
                        <div className="flex flex-wrap gap-2">
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => onDecideQuitRequest(qr.id, 'approve')}
                            data-quit-approve={qr.id}
                            className="inline-flex items-center gap-1.5 rounded-lg bg-success px-3 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50"
                          >
                            <CheckCircle2 size={14} />
                            {t('Approve Quit')}
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => onDecideQuitRequest(qr.id, 'deny')}
                            data-quit-deny={qr.id}
                            className="inline-flex items-center gap-1.5 rounded-lg bg-danger px-3 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50"
                          >
                            <XCircle size={14} />
                            {t('Deny')}
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                ))
              )}
            </div>
            {openBatches.length === 0 ? (
              <div className="rounded-xl border border-line bg-bg-1 p-6 text-sm text-text-2">
                {t('No pending approval batches right now.')}
              </div>
            ) : (
              openBatches.map((batch) => {
                const selected = selectedByBatch[batch.batch_id] ?? batch.items.map((it) => it.ask_id)
                const sig = sigByBatch[batch.batch_id] ?? ''
                return (
                  <div key={batch.batch_id} className="rounded-xl border border-line bg-bg-1 p-4 space-y-3" data-batch-card={batch.batch_id}>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-text-0">{readableValue(batch.tool)}</span>
                          <span className="rounded bg-bg-3 px-2 py-0.5 text-xs text-text-1">{statusLabel(batch.kind)}</span>
                          <span className={`rounded px-2 py-0.5 text-xs font-medium ${batch.hard_gate ? 'bg-danger/20 text-danger' : 'bg-warn/20 text-warn'}`}>
                            {batch.hard_gate ? t('Always needs your approval') : statusLabel(batch.risk)}
                          </span>
                        </div>
                        <p className="mt-0.5 text-xs text-text-2">
                          {t('Task')}: {readableValue(batch.task)} · {t('Scope')}: {readableValue(batch.scope)} · <span className="text-text-2">{t('ID')}: {batch.batch_id}</span>
                        </p>
                      </div>
                      {batch.needs_signature && (
                        <span className="inline-flex items-center gap-1 rounded bg-bg-3 px-2 py-1 text-xs text-text-1">
                          <KeyRound size={12} /> {t('Ed25519 signature required')}
                        </span>
                      )}
                    </div>

                    <ul className="space-y-2">
                      {batch.items.map((it) => {
                        const checked = selected.includes(it.ask_id)
                        return (
                          <li key={it.ask_id} className="rounded-lg border border-line/70 bg-bg-2 p-3 text-sm">
                            <label className="flex items-start gap-2.5">
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => toggleItem(batch.batch_id, it.ask_id)}
                                disabled={batch.hard_gate || busy}
                                className="mt-1"
                              />
                              <div className="min-w-0 flex-1">
                                <div className="font-medium text-text-0">
                                  {t(it.card?.what || '') || `${readableValue(it.tool)} — ${readableValue(it.scope)}`}
                                </div>
                                <div className="mt-0.5 text-xs text-text-2">
                                  {t('Tier')}: {statusLabel(it.tier)} · {t('Scope')}: {readableValue(it.scope)}
                                  {it.card?.reason_code ? ` · ${statusLabel(it.card.reason_code)}` : ''}<details><summary>{t('Details')}</summary>{t('ID')}: {it.ask_id}</details>
                                </div>
                                {it.card?.bidi_flagged && (
                                  <div className="mt-1 inline-flex items-center gap-1 text-xs text-danger">
                                    <ShieldAlert size={12} /> {t('Hidden bidirectional characters flagged')}
                                  </div>
                                )}
                              </div>
                            </label>
                          </li>
                        )
                      })}
                    </ul>

                    {batch.needs_signature && !batch.hard_gate && (
                      <div>
                        <label htmlFor={`sig-${batch.batch_id}`} className="block text-xs font-medium text-text-1">
                          {t('Your signature')}
                        </label>
                        <input
                          id={`sig-${batch.batch_id}`}
                          type="text"
                          value={sig}
                          onChange={(e) => setSigByBatch((prev) => ({ ...prev, [batch.batch_id]: e.target.value }))}
                          placeholder={t('Paste the signature from your signing tool')}
                          className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0"
                        />
                        <p className="mt-1 text-xs text-text-2">{t('Paste the signature made by your approval signing tool or offline signer. The app does not keep your private signing key, so it cannot make this signature for you.')}</p>
                      </div>
                    )}

                    {batch.hard_gate && (
                      <p className="text-xs text-danger">
                        {t('Hard-gate items cannot be batch-approved. Deny here or approve individually with a signed hard-gate approval.')}
                      </p>
                    )}

                    <div className="flex flex-wrap gap-2">
                      {!batch.hard_gate && (
                        <>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => onDecideBatch(batch.batch_id, 'approve_all', [], sig)}
                            className="inline-flex items-center gap-1.5 rounded-lg bg-success px-3 py-1.5 text-xs font-semibold text-black hover:opacity-90 disabled:opacity-50"
                            data-batch-approve={batch.batch_id}
                          >
                            <CheckCircle2 size={14} /> {t('Approve All')}
                          </button>
                          <button
                            type="button"
                            disabled={busy || selected.length === 0}
                            onClick={() => onDecideBatch(batch.batch_id, 'approve_selected', selected, sig)}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs font-semibold text-text-0 hover:bg-bg-3 disabled:opacity-50"
                            data-batch-modify={batch.batch_id}
                          >
                            <SlidersHorizontal size={14} /> {t('Approve Selected')} ({selected.length})
                          </button>
                        </>
                      )}
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => onDecideBatch(batch.batch_id, 'deny', [], '')}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-danger px-3 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50"
                        data-batch-deny={batch.batch_id}
                      >
                        <XCircle size={14} /> {t('Deny')}
                      </button>
                    </div>
                  </div>
                )
              })
            )}

            {decidedBatches.length > 0 && (
              <div className="rounded-xl border border-line bg-bg-1 p-4">
                <h2 className="text-sm font-semibold text-text-0">{t('Recent Batch Decisions')}</h2>
                <ul className="mt-2 space-y-1 text-xs text-text-2">
                  {decidedBatches.slice(-10).reverse().map((r, i) => (
                    <li key={`${r.ask_id ?? r.AskID ?? i}-${i}`}>
                      <strong className="text-text-0">{readableValue(r.decision ?? r.Decision)}</strong> ({friendlyName(r.principal ?? r.Principal)})<details className="text-text-2"><summary>{t('Details')}</summary>{t('Batch')}: {r.batch_id ?? r.BatchID} · {t('ID')}: {r.ask_id ?? r.AskID}</details>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </section>
        )}

        {tab === 'tiers' && (
          <section className="space-y-4" data-approvals-panel="tiers">
            <div className="overflow-x-auto rounded-xl border border-line bg-bg-1">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-line text-xs uppercase text-text-2">
                  <tr>
                    <th className="px-4 py-2.5">{t('Kind of action')}</th>
                    <th className="px-4 py-2.5">{t('Action')}</th>
                    <th className="px-4 py-2.5">{t('Level')}</th>
                    <th className="px-4 py-2.5">{t('Status')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line/60">
                  {tierRows.map((row) => (
                    <tr key={`${row.point}:${row.action}`}>
                      <td className="px-4 py-2 text-xs text-text-0" title={approvalPointLabel(row.point)}>{approvalPointLabel(row.point)}</td>
                      <td className="px-4 py-2 text-xs text-text-1">{approvalActionLabel(row.action)}</td>
                      <td className="px-4 py-2 text-xs font-semibold text-text-0">{approvalLevelLabel(row.level)}</td>
                      <td className="px-4 py-2 text-xs">
                        {row.hard_gate_point ? (
                          <span className="inline-flex items-center gap-1 text-danger"><Lock size={12} /> {t('Always needs your approval')}</span>
                        ) : row.widened ? (
                          <span className="text-warn">{t('Widened by admin')}</span>
                        ) : (
                          <span className="text-text-2">{t('Default')}</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <form
              className="rounded-xl border border-line bg-bg-1 p-4 space-y-3"
              onSubmit={(e) => {
                e.preventDefault()
                onWidenTier(widenOp, widenPoint.trim(), widenAction.trim(), widenSig.trim())
              }}
            >
              <h2 className="text-sm font-semibold text-text-0">{t('Signed Tier Widening (Co-Owner+ Admin)')}</h2>
              <div className="grid gap-3 sm:grid-cols-3">
                <div>
                  <label htmlFor="widen-op" className="block text-xs text-text-2">{t('Operation')}</label>
                  <select id="widen-op" value={widenOp} onChange={(e) => setWidenOp(e.target.value as 'add' | 'remove')} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-sm text-text-0">
                    <option value="add">{t('Add auto-allow widening')}</option>
                    <option value="remove">{t('Remove widening')}</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="widen-point" className="block text-xs text-text-2">{t('Kind of action')}</label>
                  <select id="widen-point" value={widenPoint} onChange={(e) => setWidenPoint(e.target.value)} title={widenPoint ? approvalPointLabel(widenPoint) : t('Choose the kind of action')} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-sm text-text-0">
                    <option value="">{t('Choose the kind of action')}</option>
                    {Array.from(new Set([...tierRows.map((row) => row.point), ...APPROVAL_POINT_OPTIONS])).map((point) => (
                      <option key={point} value={point} title={approvalPointLabel(point)}>{approvalPointLabel(point)}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label htmlFor="widen-action" className="block text-xs text-text-2">{t('Action')}</label>
                  <input id="widen-action" type="text" value={widenAction} onChange={(e) => setWidenAction(e.target.value)} placeholder={t('Workspace')} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-sm text-text-0" />
                </div>
              </div>
              <div>
                <label htmlFor="widen-sig" className="block text-xs text-text-2">{t('Your admin signature')}</label>
                <input id="widen-sig" type="text" value={widenSig} onChange={(e) => setWidenSig(e.target.value)} placeholder={t('Paste the signature from your signing tool')} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" />
              </div>
              <button type="submit" disabled={busy || !widenPoint.trim() || !widenSig.trim()} className="rounded-lg bg-accent px-4 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50">
                {t('Submit Signed Widening')}
              </button>
            </form>
          </section>
        )}

        {tab === 'directions' && (
          <section className="space-y-4" data-approvals-panel="directions">
            {directions.length === 0 ? (
              <div className="rounded-xl border border-line bg-bg-1 p-6 text-sm text-text-2">
                {t('No active standing directions.')}
              </div>
            ) : (
              <div className="space-y-3">
                {directions.map((d) => (
                  <div key={d.grant_id} className="rounded-xl border border-line bg-bg-1 p-4 space-y-2" data-direction-row={d.grant_id}>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <span className="font-semibold text-text-0">{d.tool ? readableValue(d.tool) : t('Any tool')}</span>
                        <span className="ml-2 rounded bg-bg-3 px-2 py-0.5 text-xs text-text-1">{statusLabel(d.kind)}</span>
                      </div>
                      <details className="text-xs text-text-2"><summary>{t('Details')}</summary>{t('ID')}: {d.grant_id}</details>
                    </div>
                    <p className="text-xs text-text-2">
                      {t('Principal')}: {friendlyName(d.principal)}
                      {d.task_id ? ` · ${t('Task')}: ${readableValue(d.task_id)}` : ''}
                      {d.project_id ? ` · ${t('Project')}: ${d.project_id}` : ''}
                      {d.domain ? ` · ${t('Domain')}: ${d.domain}` : ''}
                    </p>
                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      <input
                        type="text"
                        aria-label={`${t('Revoke signature for')} ${d.grant_id}`}
                        value={dirSigByGrant[d.grant_id] ?? ''}
                        onChange={(e) => setDirSigByGrant((prev) => ({ ...prev, [d.grant_id]: e.target.value }))}
                        placeholder={t('Paste the revoke signature from your signing tool')}
                        className="flex-1 min-w-[200px] rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0"
                      />
                      <button
                        type="button"
                        disabled={busy || !(dirSigByGrant[d.grant_id] ?? '').trim()}
                        onClick={() => onRevokeDirection(d.grant_id, (dirSigByGrant[d.grant_id] ?? '').trim())}
                        className="rounded-lg bg-danger px-3 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50"
                      >
                        {t('Revoke')}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}

            <div className="rounded-xl border border-line bg-bg-1 p-4 space-y-2">
              <h2 className="text-sm font-semibold text-text-0">{t('End Task or Project Scope')}</h2>
              <div className="flex flex-wrap gap-2">
                <input
                  type="text"
                  value={endScopeId}
                  onChange={(e) => setEndScopeId(e.target.value)}
                  placeholder={t('Task ID or Project ID')}
                  className="flex-1 min-w-[200px] rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-sm text-text-0"
                />
                <button type="button" disabled={busy || !endScopeId.trim()} onClick={() => onEndScope('end_task', endScopeId.trim())} className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs font-semibold text-text-0 hover:bg-bg-3 disabled:opacity-50">
                  {t('End Task')}
                </button>
                <button type="button" disabled={busy || !endScopeId.trim()} onClick={() => onEndScope('end_project', endScopeId.trim())} className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs font-semibold text-text-0 hover:bg-bg-3 disabled:opacity-50">
                  {t('End Project')}
                </button>
              </div>
            </div>
          </section>
        )}

        {tab === 'journal' && (
          <section className="space-y-3" data-approvals-panel="journal">
            <div className="flex items-center justify-between rounded-xl border border-line bg-bg-1 px-4 py-3 text-xs text-text-1">
              <span className="inline-flex items-center gap-2 font-medium">
                <ScrollText size={15} className="text-accent" />
                {t('Local-only decision journal — never synced or shared off this node.')}
              </span>
              <span className="rounded bg-bg-3 px-2 py-0.5 font-mono">{journalRecords.length} {t('entries')}</span>
            </div>
            {journalRecords.length === 0 ? (
              <div className="rounded-xl border border-line bg-bg-1 p-6 text-sm text-text-2">{t('No journal entries yet.')}</div>
            ) : (
              <div className="overflow-x-auto rounded-xl border border-line bg-bg-1">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-line uppercase text-text-2">
                    <tr>
                      <th className="px-4 py-2">{t('Task')}</th>
                      <th className="px-4 py-2">{t('Kind')}</th>
                      <th className="px-4 py-2">{t('Outcome')}</th>
                      <th className="px-4 py-2">{t('Method')}</th>
                      <th className="px-4 py-2">{t('Reason')}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line/60">
                    {journalRecords.slice(-50).reverse().map((rec, idx) => (
                      <tr key={rec.id ?? rec.ID ?? idx}>
                        <td className="px-4 py-2 text-text-0">{(rec.task_id ?? rec.TaskID) ? <><span>{t('Recorded task')}</span><details className="text-text-2"><summary>{t('Details')}</summary>{t('ID')}: {rec.task_id ?? rec.TaskID}</details></> : '—'}</td>
                        <td className="px-4 py-2 text-text-1">{statusLabel(rec.kind ?? rec.Kind) || '—'}</td>
                        <td className="px-4 py-2 font-semibold text-text-0">{readableValue(rec.outcome ?? rec.Outcome) || '—'}</td>
                        <td className="px-4 py-2 text-text-2">{rec.method || rec.Method ? approvalMethodLabel(String(rec.method ?? rec.Method), t) : '—'}</td>
                        <td className="px-4 py-2 text-text-1">{readableMessage(rec.reason ?? rec.Reason) || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        )}

        {tab === 'settings' && (
          <section className="grid gap-4 lg:grid-cols-2" data-approvals-panel="settings">
            <form
              className="rounded-xl border border-line bg-bg-1 p-4 space-y-3"
              onSubmit={(e) => {
                e.preventDefault()
                onRegisterKey(pubKey.trim())
              }}
            >
              <h2 className="flex items-center gap-2 text-sm font-semibold text-text-0">
                <KeyRound size={16} className="text-accent" />
                {t('Register Ed25519 Approval Public Key')}
              </h2>
              <p className="text-xs text-text-2">
                {t('Paste the public half of your approval signing key, copied from your signing tool or offline signer. It lets the node check that signed approvals and settings changes really came from you. It is safe to share. The private half must stay in your signing tool and is never entered here.')}
              </p>
              <label htmlFor="approval-pubkey" className="block text-xs text-text-2">{t('Your approval public key')}</label>
              <input
                id="approval-pubkey"
                type="text"
                value={pubKey}
                onChange={(e) => setPubKey(e.target.value)}
                placeholder={t('Paste your approval public key')}
                className="w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 font-mono text-xs text-text-0"
              />
              <button type="submit" disabled={busy || !pubKey.trim()} className="rounded-lg bg-accent px-4 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50" data-register-approval-key>
                {t('Register Key')}
              </button>
            </form>

            <form
              className="rounded-xl border border-line bg-bg-1 p-4 space-y-3"
              onSubmit={(e) => {
                e.preventDefault()
                onUpdateSettings({
                  method: methodSig.trim() ? method : undefined,
                  methodSignature: methodSig.trim() || undefined,
                  askCap: askCapSig.trim() ? Number(askCap) : undefined,
                  askCapSignature: askCapSig.trim() || undefined,
                  judgeEndpoint: judgeEndpoint.trim() || undefined,
                })
              }}
            >
              <h2 className="flex items-center gap-2 text-sm font-semibold text-text-0">
                <SlidersHorizontal size={16} className="text-accent" />
                {t('Signed Engine Settings')}
              </h2>
              <div className="grid gap-2 sm:grid-cols-2">
                <div>
                  <label htmlFor="approval-method" className="block text-xs text-text-2">{t('Decision Method')}</label>
                  <select id="approval-method" value={method} onChange={(e) => setMethod(e.target.value as ApprovalMethod)} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0">
                    <option value="rules_only">{t('Rules only')}</option>
                    <option value="single_judge">{t('One judge model')}</option>
                    <option value="council">{t('Council of models')}</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="approval-method-sig" className="block text-xs text-text-2">{t('Your signature for this change')}</label>
                  <input id="approval-method-sig" type="text" value={methodSig} onChange={(e) => setMethodSig(e.target.value)} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" />
                </div>
                <div>
                  <label htmlFor="approval-askcap" className="block text-xs text-text-2">{t('Per-Task Ask Cap')}</label>
                  <input id="approval-askcap" type="number" min={1} value={askCap} onChange={(e) => setAskCap(e.target.value)} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" />
                </div>
                <div>
                  <label htmlFor="approval-askcap-sig" className="block text-xs text-text-2">{t('Your signature for the ask cap change')}</label>
                  <input id="approval-askcap-sig" type="text" value={askCapSig} onChange={(e) => setAskCapSig(e.target.value)} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" />
                </div>
              </div>
              <div>
                <label htmlFor="approval-judge-ep" className="block text-xs text-text-2">{t('Local Loopback Judge Endpoint (optional)')}</label>
                <input id="approval-judge-ep" type="text" value={judgeEndpoint} onChange={(e) => setJudgeEndpoint(e.target.value)} placeholder="http://127.0.0.1:8090" className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 font-mono text-xs text-text-0" />
              </div>
              <button type="submit" disabled={busy} className="rounded-lg bg-accent px-4 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50" data-save-approval-settings>
                {t('Save Settings')}
              </button>
            </form>
          </section>
        )}
      </div>
    </div>
  )
}

function StatCard({ label, value, sub }: { label: string; value: string; sub?: string }) {
  return (
    <div className="rounded-xl border border-line bg-bg-1 p-3">
      <div className="text-[11px] font-semibold uppercase tracking-wide text-text-2">{label}</div>
      <div className="mt-1 text-lg font-bold text-text-0" style={{ whiteSpace: 'normal', overflowWrap: 'anywhere' }}>{value}</div>
      {sub && <div className="mt-0.5 text-xs text-text-2" style={{ whiteSpace: 'normal', overflowWrap: 'anywhere' }}>{sub}</div>}
    </div>
  )
}

export default function ApprovalsPage() {
  const t = useT()
  const [tab, setTab] = useState<ApprovalsTab>('batches')
  const [data, setData] = useState<ApprovalsViewData>({ status: null, batches: null, tiers: null, directions: null, journal: null, quitRequests: null })
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const refresh = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [status, batches, tiers, directions, journal, quitRequests] = await Promise.all([
        fetchApprovalStatus(),
        fetchApprovalBatches(),
        fetchApprovalTiers(),
        fetchApprovalDirections(),
        fetchApprovalJournal(),
        fetchDesktopQuitRequests().catch(() => ({ requests: [], quit_policy: '' })),
      ])
      setData({ status, batches, tiers, directions, journal, quitRequests })
    } catch (err) {
      setError(err instanceof Error ? err.message : t('Failed to load approvals data'))
    } finally {
      setLoading(false)
    }
  }, [t])

  useEffect(() => {
    void refresh()
  }, [refresh])

  const runAction = async (fn: () => Promise<void>, okMsg: string) => {
    setBusy(true)
    setError(null)
    setNotice(null)
    try {
      await fn()
      setNotice(okMsg)
      await refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : t('Action failed'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <ApprovalsPageBody
      tab={tab}
      onTab={setTab}
      data={data}
      loading={loading}
      busy={busy}
      error={error}
      notice={notice}
      onRefresh={() => void refresh()}
      onDecideBatch={(batchId, decision, selected, signature) =>
        void runAction(async () => {
          await decideApprovalBatch({
            batch_id: batchId,
            decision,
            selected: decision === 'approve_selected' ? selected : undefined,
            signature: signature || undefined,
          })
        }, t('Batch decision recorded.'))
      }
      onDecideQuitRequest={(id, decision) =>
        void runAction(async () => {
          await decideDesktopQuitRequest(id, decision)
        }, decision === 'approve' ? t('Desktop quit approved.') : t('Desktop quit denied.'))
      }
      onWidenTier={(op, point, action, signature) =>
        void runAction(async () => {
          await widenApprovalTier({ op, point, action, signature })
        }, t('Tier widening updated.'))
      }
      onRevokeDirection={(grantId, signature) =>
        void runAction(async () => {
          await changeApprovalDirection({ op: 'revoke', grant_id: grantId, signature })
        }, t('Standing direction revoked.'))
      }
      onEndScope={(op, id) =>
        void runAction(async () => {
          await changeApprovalDirection(op === 'end_task' ? { op, task_id: id } : { op, project_id: id })
        }, t('Scope ended.'))
      }
      onRegisterKey={(publicKey) =>
        void runAction(async () => {
          await updateApprovalSettings({ register_public_key: publicKey })
        }, t('Approval public key registered.'))
      }
      onUpdateSettings={(req) =>
        void runAction(async () => {
          await updateApprovalSettings({
            method: req.method,
            method_signature: req.methodSignature,
            ask_cap: req.askCap,
            ask_cap_signature: req.askCapSignature,
            judge_endpoint: req.judgeEndpoint,
          })
        }, t('Approval settings saved.'))
      }
      t={t}
    />
  )
}

/** Plain-English name for an approval decision method. */
function approvalMethodLabel(method: string, t: (s: string) => string): string {
  const map: Record<string, string> = { rules_only: 'Rules only', single_judge: 'One judge model', council: 'Council of models' }
  return t(map[method] ?? method.replace(/_/g, ' '))
}
