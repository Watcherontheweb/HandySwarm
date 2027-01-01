import { approvalReason } from '../lib/displayLabels'
import { ShieldAlert, ShieldCheck, ShieldX } from '../lib/icons'
import { useStore } from '../store'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { AgentSandboxBadge } from './SandboxBadge'

/** M6: child approvals route to the child's guardian only. Others see who it went to and why, but can't act. */
export default function ApprovalCard({ approvalId }: { approvalId: string }) {
  const t = useT()
  const ap = useStore((s) => s.approvals[approvalId])
  const meId = useStore((s) => s.meId)
  const users = useStore((s) => s.users)
  const guilds = useStore((s) => s.guilds)
  const pushToast = useStore((s) => s.pushToast)
  if (!ap) return null
  const approver = users[ap.approver_id]
  const requester = users[ap.requester_id]
  // A child's time-extension card can also be decided by the Workspace Owner (server-checked fallback).
  const childTimeCard = /asks for \d+ more minutes of play time/.test(ap.summary ?? '')
  // A drafted custom plan card: the workspace owner may also decide it (server-checked), and the buttons say what they do.
  const planDraftCard = /^Plan draft for /.test(ap.summary ?? '')
  const ownerFallback = (childTimeCard || planDraftCard) && !!meId && guilds[ap.guild_id]?.owner_id === meId
  const mine = meId === ap.approver_id || ownerFallback
  const decide = async (decision: 'approve' | 'deny') => { try { await api.post(`/approvals/${ap.id}`, { decision }) } catch (e) { pushToast((e as Error).message, 'error') } }
  const tone = ap.status === 'approved' ? 'border-success/50' : ap.status === 'denied' ? 'border-danger/50' : 'border-warn/60'
  return (
    <div className={`mt-2 max-w-[560px] rounded-xl border-2 ${tone} bg-bg-0/40 p-3`} data-approval={ap.status} data-plan-draft-card={planDraftCard ? 'true' : undefined} data-approval-mine={mine ? 'true' : 'false'}>
      <div className="flex flex-wrap items-center gap-2 text-sm font-bold">
        {ap.status === 'pending' ? <ShieldAlert size={16} className="text-warn" /> : ap.status === 'approved' ? <ShieldCheck size={16} className="text-success" /> : <ShieldX size={16} className="text-danger" />}
        {ap.status === 'pending' ? t('Approval needed') : ap.status === 'approved' ? t('Approved by {name}', { name: approver?.display_name ?? '?' }) : ap.status === 'canceled' ? t('Request withdrawn') : t('Denied by {name}', { name: approver?.display_name ?? '?' })}
        <AgentSandboxBadge agentId={ap.requester_id} name={requester?.display_name} small />
      </div>
      <div className="mt-1 text-sm text-text-0">{ap.summary}</div>
      <div className="mt-1 text-xs text-text-2">{t('Routed to')} <b className="text-human">{approver?.display_name}</b> — {ap.reason ? approvalReason(ap.reason) : ''}</div>
      {ap.status === 'pending' && (
        <div className="mt-2.5 flex items-center gap-2">
          <button className="btn-primary bg-success hover:bg-success/80 text-black py-1.5" disabled={!mine} onClick={() => void decide('approve')} data-approve>{planDraftCard ? t('Approve & publish') : t('Approve')}</button>
          <button className="btn-ghost bg-bg-3 py-1.5" disabled={!mine} onClick={() => void decide('deny')} data-deny>{planDraftCard ? t('Reject') : t('Deny')}</button>
          {!mine && <span className="text-xs text-text-2">{t('Only {name} can decide this.', { name: approver?.display_name ?? '?' })}</span>}
        </div>
      )}
    </div>
  )
}
