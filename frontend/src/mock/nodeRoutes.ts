import { ApiError } from '../lib/apiError'
import { mockRestNodeRequest, resetMockRestNodeState } from './nodeRestRoutes'
import { mockTrainingNodeRequest, resetMockTrainingNodeState } from './nodeTrainingRoutes'
import type {
  ApprovalBatch,
  ApprovalDirection,
  ApprovalJournalRecord,
  ApprovalStatus,
  ApprovalTierRow,
  DecidedBatchRecord,
} from '../lib/nodeApprovalsApi'
import type {
  GuardianConversation,
  NodelinkPin,
} from '../lib/nodeHouseholdApi'

/**
 * In-page mock handlers for /node/v1/approvals/* and /node/v1/household/*.
 * Dropped completely from Go builds (VITE_SKEIN_BACKEND=go). Uses synthetic loopback/TEST-NET fixtures only.
 */

interface MockNodeState {
  method: ApprovalStatus['method']
  modelMayApprove: boolean
  askCap: number
  approvalKeys: string[]
  judgeEndpoint: string
  councilCount: number
  tiers: ApprovalTierRow[]
  batches: ApprovalBatch[]
  quitRequests: Array<{ id: string; state: string; requested_ms: number; decided_ms?: number; requested_by?: string; device?: string; decided_by?: string }>
  decided: DecidedBatchRecord[]
  directions: ApprovalDirection[]
  journal: ApprovalJournalRecord[]
  householdId: string
  nodeId: string
  onboardOffers: number
  usedHashes: number
  guardianConversations: GuardianConversation[]
  guardianKeys: Array<{ principal: string; kind: string }>
  pins: NodelinkPin[]
  convsync: Record<string, string[]>
  freshNonces: Record<string, { action_id: string; spent: boolean }>
}

function initialState(): MockNodeState {
  return {
    method: 'rules_only',
    modelMayApprove: false,
    askCap: 6,
    approvalKeys: [],
    judgeEndpoint: '',
    councilCount: 0,
    tiers: [
      { point: 'file.read', action: 'workspace', level: 'auto_allow', hard_gate_point: false, widened: false },
      { point: 'file.write', action: 'workspace', level: 'ask', hard_gate_point: false, widened: false },
      { point: 'net.egress', action: 'external', level: 'ask', hard_gate_point: false, widened: false },
      { point: 'key.sign', action: '', level: 'hard_gate', hard_gate_point: true, widened: false },
    ],
    batches: [
      {
        batch_id: 'batch-demo-1',
        task: 'task-101',
        kind: 'file.write',
        tool: 'write_file',
        scope: 'workspace/notes',
        risk: 'routine',
        batchable: true,
        hard_gate: false,
        needs_signature: false,
        items: [
          {
            ask_id: 'ask-101-a',
            task: 'task-101',
            kind: 'file.write',
            tool: 'write_file',
            scope: 'workspace/notes/summary.md',
            tier: 'routine',
            risk: 'routine',
            hard_gate: false,
            card: {
              id: 'ask-101-a',
              what: 'Write summary.md in workspace/notes',
              scope: 'workspace/notes/summary.md',
              requested_by: 'agent-1',
              reason_code: 'sensitive_change',
              model_reason: 'Save task summary',
              verdict: 'ask',
              verdict_reason: 'Writes outside auto-allow',
              bidi_flagged: false,
              truncated: false,
              options: [
                { id: 'approve_all', label: 'Approve', deny: false, needs_passkey: false },
                { id: 'deny', label: 'Deny', deny: true, needs_passkey: false },
              ],
              text: 'Write summary.md in workspace/notes',
            },
          },
          {
            ask_id: 'ask-101-b',
            task: 'task-101',
            kind: 'file.write',
            tool: 'write_file',
            scope: 'workspace/notes/index.md',
            tier: 'routine',
            risk: 'routine',
            hard_gate: false,
          },
        ],
      },
    ],
    decided: [],
    quitRequests: [
      {
        id: "quit-demo-1",
        state: "pending",
        requested_ms: Date.now() - 45_000,
        requested_by: "minor-1",
        device: "desktop-workstation-2",
      },
    ],
    directions: [
      {
        grant_id: 'dir-1',
        principal: 'owner-1',
        kind: 'task',
        task_id: 'task-101',
        project_id: 'proj-1',
        tool: 'read_file',
        paths: ['workspace/notes'],
        domain: '',
        revoked: false,
        voided: false,
        ended: false,
      },
    ],
    journal: [
      {
        id: 'j-1',
        task_id: 'task-101',
        kind: 'direction_grant',
        tier: 'routine',
        method: 'signed',
        outcome: 'allowed',
        approver: 'owner-1',
        reason: 'direction grant created by a signed human approval',
      },
    ],
    householdId: 'hh-local-1',
    nodeId: 'node-local-1',
    onboardOffers: 0,
    usedHashes: 0,
    guardianConversations: [],
    guardianKeys: [],
    pins: [
      {
        node_id: 'node-local-1',
        public_key: '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff',
        tailnet_id: 'tailnet-node-1',
        addr: '127.0.0.1:9443',
      },
    ],
    convsync: {},
    freshNonces: {},
  }
}

let state: MockNodeState = initialState()

export function resetMockNodeState(): void {
  state = initialState()
  resetMockRestNodeState()
  resetMockTrainingNodeState()
}

export function mockNodeRequest(method: string, fullPath: string, body: Record<string, unknown>): unknown {
  const [path, qs = ''] = fullPath.split('?')
  const params = new URLSearchParams(qs)

  // --- Gate 12 Approvals ---
  if (method === 'GET' && path === '/node/v1/approvals/status') {
    return {
      method: state.method,
      methods: ['rules_only', 'single_judge', 'council'],
      model_may_approve: state.modelMayApprove,
      tighten_only: !state.modelMayApprove,
      ask_cap: state.askCap,
      open_batches: state.batches.length,
      direction_grants: state.directions.filter((d) => !d.revoked && !d.ended).length,
      journal_entries: state.journal.length,
      widenings: state.tiers.filter((t) => t.widened).length,
      approval_keys: state.approvalKeys.length,
      judge_configured: state.judgeEndpoint !== '',
      council_members: state.councilCount,
      journal_local: true,
    }
  }
  if (method === 'GET' && path === '/node/v1/approvals/tiers') {
    return {
      tiers: state.tiers,
      widenings: state.tiers.filter((t) => t.widened).map((t) => ({ point: t.point, action: t.action })),
      widening_journal: [],
      hard_gate_points: state.tiers.filter((t) => t.hard_gate_point).map((t) => t.point),
    }
  }
  if (method === 'GET' && path === '/node/v1/approvals/quit-requests') {
    return { requests: state.quitRequests, quit_policy: 'approval' }
  }
  if (method === 'POST' && path === '/node/v1/approvals/quit-requests/decide') {
    const id = String(body.id ?? '')
    const decision = String(body.decision ?? '')
    const req = state.quitRequests.find((q) => q.id === id)
    if (!req || req.state !== 'pending') throw new ApiError(409, 'quit_request_conflict')
    if (req.requested_by === 'owner-1') throw new ApiError(403, 'self_approval_refused')
    if (decision !== 'approve' && decision !== 'deny') throw new ApiError(400, 'invalid_decision')
    req.state = decision === 'approve' ? 'approved' : 'denied'
    req.decided_by = 'owner-1'
    req.decided_ms = Date.now()
    state.journal.push({
      id: `j-${state.journal.length + 1}`,
      task_id: `desktop.quit:${req.id}`,
      kind: 'desktop_quit_decision',
      tier: 'hard_gate',
      method: 'signed',
      outcome: decision === 'approve' ? 'allowed' : 'denied',
      approver: 'owner-1',
      reason: `guardian ${decision} desktop quit request ${req.id}`,
    })
    return { request: { ...req } }
  }
  if (method === 'GET' && path === '/node/v1/approvals/batches') {
    return { batches: state.batches, decided: state.decided }
  }
  if (method === 'POST' && path === '/node/v1/approvals/batches/decide') {
    const batchId = String(body.batch_id ?? '')
    const decision = String(body.decision ?? '')
    const selected = Array.isArray(body.selected) ? body.selected.map(String) : []
    const idx = state.batches.findIndex((b) => b.batch_id === batchId)
    if (idx < 0) throw new ApiError(404, 'unknown_batch')
    const batch = state.batches[idx]
    if (batch.hard_gate && decision !== 'deny') throw new ApiError(403, 'hard_gate_needs_its_own_signed_approval')
    if (batch.needs_signature && decision !== 'deny' && !String(body.signature ?? '').trim()) {
      throw new ApiError(403, 'signature_required')
    }
    state.batches.splice(idx, 1)
    const records = batch.items.map((it) => {
      const effectiveDecision =
        decision === 'approve_selected' && !selected.includes(it.ask_id) ? 'deny' : decision
      return {
        batch_id: batch.batch_id,
        ask_id: it.ask_id,
        task: it.task,
        decision: effectiveDecision,
        principal: 'owner-1',
        signed: Boolean(String(body.signature ?? '').trim()),
      }
    })
    state.decided.push(...records)
    for (const r of records) {
      state.journal.push({
        id: `j-${state.journal.length + 1}`,
        task_id: r.task,
        kind: 'batch_decision',
        tier: 'routine',
        method: r.signed ? 'signed' : 'rule',
        outcome: r.decision === 'deny' ? 'denied' : 'allowed',
        approver: r.principal,
        reason: `batch ${r.decision} for ${r.ask_id}`,
      })
    }
    return { records }
  }
  if (method === 'POST' && path === '/node/v1/approvals/tiers/widen') {
    const op = String(body.op ?? 'add')
    const point = String(body.point ?? '')
    const action = String(body.action ?? '')
    const sig = String(body.signature ?? '').trim()
    const row = state.tiers.find((t) => t.point === point && t.action === action)
    if (row?.hard_gate_point) throw new ApiError(403, 'hard_gate_never_lowered')
    if (!sig) throw new ApiError(403, 'signature_required')
    if (row) {
      row.widened = op === 'add'
      row.level = op === 'add' ? 'auto_allow' : 'ask'
    }
    return {
      widenings: state.tiers.filter((t) => t.widened).map((t) => ({ point: t.point, action: t.action })),
      level: row?.level ?? 'ask',
    }
  }
  if (method === 'GET' && path === '/node/v1/approvals/directions') {
    return { directions: state.directions.filter((d) => !d.revoked && !d.ended), journal: [] }
  }
  if (method === 'POST' && path === '/node/v1/approvals/directions') {
    const op = String(body.op ?? '')
    if (op === 'revoke') {
      const gid = String(body.grant_id ?? '')
      if (!String(body.signature ?? '').trim()) throw new ApiError(403, 'signature_required')
      const d = state.directions.find((x) => x.grant_id === gid)
      if (!d) throw new ApiError(404, 'not_found')
      d.revoked = true
      return { revoked: gid }
    }
    if (op === 'end_task') {
      const tid = String(body.task_id ?? '')
      for (const d of state.directions) if (d.task_id === tid) d.ended = true
      return { ended: 'end_task' }
    }
    if (op === 'end_project') {
      const pid = String(body.project_id ?? '')
      for (const d of state.directions) if (d.project_id === pid) d.ended = true
      return { ended: 'end_project' }
    }
    if (op === 'grant') {
      if (!String(body.signature ?? '').trim()) throw new ApiError(403, 'signature_required')
      const scope = (body.scope ?? {}) as Record<string, unknown>
      const grant: ApprovalDirection = {
        grant_id: `dir-${state.directions.length + 1}`,
        principal: 'owner-1',
        kind: String(scope.kind ?? 'task'),
        task_id: String(scope.task_id ?? ''),
        project_id: String(scope.project_id ?? ''),
        tool: String(scope.tool ?? ''),
        paths: Array.isArray(scope.paths) ? scope.paths.map(String) : [],
        domain: String(scope.domain ?? ''),
        revoked: false,
        voided: false,
        ended: false,
      }
      state.directions.push(grant)
      return { grant }
    }
    throw new ApiError(400, 'unknown_op')
  }
  if (method === 'GET' && path === '/node/v1/approvals/journal') {
    return {
      records: state.journal,
      review: { total: state.journal.length },
      summary: { total: state.journal.length },
      direction_journal: [],
      widening_journal: [],
      local_only: true,
      shareable: false,
    }
  }
  if (method === 'POST' && path === '/node/v1/approvals/settings') {
    const pub = String(body.register_public_key ?? '').trim()
    if (pub) {
      if (state.approvalKeys.includes(pub)) throw new ApiError(409, 'approval_key_already_registered')
      state.approvalKeys.push(pub)
    }
    if (typeof body.method === 'string' && body.method) {
      if (!String(body.method_signature ?? '').trim()) throw new ApiError(403, 'signature_required')
      state.method = body.method as ApprovalStatus['method']
    }
    if (typeof body.ask_cap === 'number') {
      if (!String(body.ask_cap_signature ?? '').trim()) throw new ApiError(403, 'signature_required')
      state.askCap = body.ask_cap
    }
    if (typeof body.judge_endpoint === 'string') {
      if (body.judge_endpoint && !/^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?/.test(body.judge_endpoint)) {
        throw new ApiError(400, 'judge_endpoint_not_loopback')
      }
      state.judgeEndpoint = body.judge_endpoint
    }
    if (Array.isArray(body.council_endpoints)) {
      state.councilCount = body.council_endpoints.length
    }
    return {
      method: state.method,
      ask_cap: state.askCap,
      model_may_approve: state.modelMayApprove,
      judge_configured: state.judgeEndpoint !== '',
      council_members: state.councilCount,
    }
  }

  // --- Household, Guardian, Onboarding, Nodelink, Convsync, Freshness ---
  if (method === 'GET' && path === '/node/v1/household/status') {
    return {
      household: state.householdId,
      node_id: state.nodeId,
      active_pins: state.pins.length,
      registered_peers: state.pins.filter((p) => Boolean(p.addr)).length,
      onboard_offers: state.onboardOffers,
      guardian_conversations: state.guardianConversations.length,
      convsync_conversations: Object.keys(state.convsync).length,
      fresh_nonces_tracked: Object.keys(state.freshNonces).length,
    }
  }
  if (method === 'GET' && path === '/node/v1/household/onboard/status') {
    return { local_offers: state.onboardOffers, used_hashes: state.usedHashes, dump: {} }
  }
  if (method === 'POST' && path === '/node/v1/household/onboard/mint') {
    const offerId = String(body.offer_id ?? '').trim()
    const devices = Number(body.devices ?? 0)
    if (!offerId || devices < 1) throw new ApiError(400, 'invalid_offer')
    state.onboardOffers += 1
    const codes = Array.from({ length: devices }, (_, i) => `CODE-${offerId}-${i + 1}`)
    return {
      offer_id: offerId,
      codes,
      payloads: codes.map((c) => `payload:${c}`),
      hashes: codes.map((_, i) => `hash-${offerId}-${i + 1}`),
    }
  }
  if (method === 'POST' && path === '/node/v1/household/onboard/redeem') {
    const code = String(body.code ?? '').trim()
    if (!code) throw new ApiError(400, 'code_unknown')
    state.usedHashes += 1
    return {
      offer_id: 'offer-1',
      code_hash: `hash-${code}`,
      account: String(body.account ?? 'member-1'),
      device: String(body.device ?? 'device-1'),
      tier: String(body.tier ?? 'trusted'),
      tiers: ['trusted'],
      node_time_ms: 1700000000000,
      body: 'redeemed',
    }
  }
  if (method === 'GET' && path === '/node/v1/household/guardian/conversations') {
    return { conversations: state.guardianConversations }
  }
  if (method === 'POST' && path === '/node/v1/household/guardian/keys') {
    const principal = String(body.principal ?? '').trim()
    const kind = String(body.kind ?? '')
    const pub = String(body.public_key ?? '').trim()
    if (!principal || !/^[0-9a-fA-F]{64}$/.test(pub)) throw new ApiError(400, 'invalid_key')
    if (kind !== 'participant' && kind !== 'inspection') throw new ApiError(400, 'invalid_kind')
    state.guardianKeys.push({ principal, kind })
    return { principal, kind, stored: true }
  }
  if (method === 'GET' && path === '/node/v1/household/nodelink/pins') {
    return { pins: state.pins }
  }
  if (method === 'POST' && path === '/node/v1/household/nodelink/peers') {
    const nodeId = String(body.node_id ?? '').trim()
    const addr = String(body.addr ?? '').trim()
    if (!nodeId || !addr) throw new ApiError(400, 'invalid_peer')
    const pin = state.pins.find((p) => p.node_id === nodeId)
    if (!pin) throw new ApiError(403, 'no pin for node')
    pin.addr = addr
    return { node_id: pin.node_id, addr, tailnet_id: pin.tailnet_id, pinned: true }
  }
  if (method === 'POST' && path === '/node/v1/household/nodelink/verify-pin') {
    const nodeId = String(body.node_id ?? '').trim()
    const tid = String(body.tailnet_id ?? '').trim()
    const pin = state.pins.find((p) => p.node_id === nodeId)
    if (!pin) throw new ApiError(403, 'no pin for node')
    if (pin.tailnet_id !== tid) throw new ApiError(403, 'whois mismatch')
    return { ok: true, node_id: pin.node_id, tailnet_id: pin.tailnet_id, public_key: pin.public_key }
  }
  if (method === 'POST' && path === '/node/v1/household/convsync/conversations') {
    const id = String(body.id ?? '').trim()
    const participants = Array.isArray(body.participants) ? body.participants.map(String).filter(Boolean) : []
    if (!id || participants.length === 0) throw new ApiError(400, 'invalid_conversation')
    state.convsync[id] = participants
    return { id, entitled: participants }
  }
  if (method === 'GET' && path === '/node/v1/household/convsync/entitled') {
    const conv = params.get('conversation')?.trim() ?? ''
    if (!conv) throw new ApiError(400, 'missing_conversation')
    return { conversation: conv, entitled: state.convsync[conv] ?? [] }
  }
  if (method === 'POST' && path === '/node/v1/household/fresh/challenge') {
    const actionId = String(body.action_id ?? '').trim()
    if (!actionId) throw new ApiError(400, 'action_id_required')
    const nonce = '0123456789abcdef0123456789abcdef'
    state.freshNonces[nonce] = { action_id: actionId, spent: false }
    return { action_id: actionId, nonce }
  }
  if (method === 'POST' && path === '/node/v1/household/fresh/verify') {
    const actionId = String(body.action_id ?? '').trim()
    const nonce = String(body.nonce ?? '').trim()
    const risk = String(body.risk ?? 'high')
    const tracked = state.freshNonces[nonce]
    if (!tracked) throw new ApiError(409, 'unknown_nonce')
    if (tracked.spent) throw new ApiError(409, 'nonce_replayed')
    if (tracked.action_id !== actionId) throw new ApiError(409, 'action_mismatch')
    tracked.spent = true
    return { ok: true, reason: 'quorum_fresh', risk, action_id: actionId, quorum_size: 1 }
  }

  const trainRes = mockTrainingNodeRequest(method, path, body)
  if (trainRes !== undefined) return trainRes

  const restRes = mockRestNodeRequest(method, path, params, body)
  if (restRes !== undefined) return restRes

  throw new ApiError(404, `Mock: no route for ${method} ${path}`)
}
