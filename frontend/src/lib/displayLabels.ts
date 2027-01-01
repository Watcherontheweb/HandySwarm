import { PERMS } from './perms'
import { t, getLocale } from './i18n'
import { humanizeCode, statusLabel } from './plainLabels'

const MODELS: Record<string, string> = {
  'local-q4-coder': 'Local coding model',
  'local-llm': 'Local AI model',
  'local-builtin-1': 'Built-in benchmark (version 1)',
  'builtin-v1': 'Built-in benchmark (version 1)',
  'honesty-v1': 'Honesty benchmark (version 1)',
}

/** Friendly display name; the underlying model, worker, or benchmark ID is unchanged. */
export function friendlyName(value: string | null | undefined): string {
  if (!value) return ''
  if (MODELS[value]) return t(MODELS[value])
  return value
}

/** Format an internal code for display while preserving ordinary sentences. */
export function readableValue(value: string | null | undefined): string {
  if (!value) return ''
  if (MODELS[value]) return t(MODELS[value])
  const translated = t(value)
  if (translated !== value) return translated
  if (/^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)+$/.test(value)) {
    return t(humanizeCode(value))
  }
  if (/^[a-z]+$/.test(value)) {
    return t(value.charAt(0).toUpperCase() + value.slice(1))
  }
  return value
}

/** Preserve complete explanatory messages, but translate bare internal codes. */
export function readableMessage(value: string | null | undefined): string {
  if (!value) return ''
  if (/^[a-z][a-z0-9]*(?:[_.:-][a-z0-9]+)*$/.test(value)) return readableValue(value)
  return t(value)
}

const VERBS: Record<string, string> = {
  create: 'created', update: 'updated', delete: 'deleted', remove: 'removed',
  add: 'added', rename: 'renamed', reorder: 'reordered', apply: 'applied',
  cancel: 'cancelled', hold: 'held', resume: 'resumed', recover: 'recovered',
  reject: 'rejected', approve: 'approved', register: 'registered', revoke: 'revoked',
  enable: 'enabled', disable: 'disabled', start: 'started', stop: 'stopped',
  enroll: 'enrolled', enrol: 'enrolled', link: 'linked', unlink: 'unlinked',
  clear: 'cleared', view: 'viewed', launch: 'launched', assign: 'assigned',
  grant: 'granted', set: 'set', reset: 'reset', move: 'moved', leave: 'left',
  join: 'joined', accept: 'accepted', deny: 'denied', restore: 'restored',
  'export': 'exported', 'import': 'imported', send: 'sent', archive: 'archived',
}

export const AUDIT_ACTIONS: Record<string, [string, string]> = {
  "role.move": ["moved role", "移动了角色"],
  "companion.bonus": ["changed companion bonus time for", "更改了陪伴助手奖励时间"],
  "companion.child_notice": ["recorded a child notice for", "记录了儿童通知"],
  "companion.chore_confirm": ["confirmed a chore for", "确认了家务"],
  "companion.digest.view": ["viewed the activity report for", "查看了活动报告"],
  "companion.digest.weekly.view": ["viewed the weekly activity report for", "查看了每周活动报告"],
  "companion.digest_delivered": ["delivered an activity report", "发送了活动报告"],
  "companion.offline_code": ["changed an offline code for", "更改了离线代码"],
  "companion.plan": ["updated a companion plan for", "更新了陪伴助手计划"],
  "companion.plan_design": ["opened the plan designer for", "打开了计划设计器"],
  "companion.plan_draft": ["drafted a companion plan for", "起草了陪伴助手计划"],
  "companion.retention": ["changed data retention for", "更改了数据保留设置"],
  "companion.time_request": ["requested more time for", "请求了更多时间"],
  "companion.weekly_digest_delivered": ["delivered a weekly activity report", "发送了每周活动报告"],
  "dock.agent.lookup_grant": ["allowed website lookups for", "允许了网站查询"],
  "dock.agent.lookup_grant_refused": ["was refused website lookup permission for", "网站查询授权被拒绝"],
  "dock.agent.lookup_revoke": ["removed website lookup permission for", "撤销了网站查询权限"],
  "dock.agent.lookup_revoke_failed": ["could not remove website lookup permission for", "无法撤销网站查询权限"],
  "dock.agent.lookup_revoke_refused": ["was refused removal of website lookup permission for", "撤销网站查询权限的请求被拒绝"],
  "dock.agent.unsandboxed_refused": ["blocked unrestricted access for", "阻止了无限制访问"],
  'job.dispatch': ['sent a job to', '已将任务分配给'],
  'workspace.create': ['created workspace', '创建了工作区'],
  'workspace.update': ['updated workspace', '更新了工作区'],
  'workspace.delete': ['deleted workspace', '删除了工作区'],
  'account.bootstrap': ['set up the owner account', '设置了所有者账户'],
  'account.kid_attachments': ['changed attachment settings for', '更改了附件设置'],
  'account.profile': ['updated the profile of', '更新了个人资料'],
  'approval.decide': ['decided an approval for', '处理了审批'],
  'bootstrap.secret_used': ['used the initial setup code', '使用了初始设置码'],
  'chat_access.update': ['changed chat access for', '更改了聊天权限'],
  'backupkey.link': ['checked the Backup key', '检查了备用密钥'],
  'invite.create': ['created an invitation', '创建了邀请'],
  'job.cancel': ['cancelled job', '取消了任务'],
  'job.hold': ['put on hold the job', '暂停了任务'],
  'job.recover': ['recovered job', '恢复了任务'],
  'job.reject': ['rejected job', '拒绝了任务'],
  'job.resume': ['resumed job', '恢复了任务'],
  'job.tool_blocked': ['blocked a tool used by', '阻止了工具调用，相关对象：'],
  'member.add': ['added member', '添加了成员'],
  'member.enroll': ['enrolled member', '登记了成员'],
  'member.remove': ['removed member', '移除了成员'],
  'message.delete': ['deleted a message', '删除了消息'],
  'passkey.register': ['added a passkey', '添加了通行密钥'],
  'passkey.revoke': ['removed a passkey', '移除了通行密钥'],
  'recovery.secret_used': ['used a recovery key', '使用了恢复密钥'],
  'role.create': ['created role', '创建了角色'],
  'role.delete': ['deleted role', '删除了角色'],
  'role.update': ['updated role', '更新了角色'],
  'room.create': ['created room', '创建了房间'],
  'room.delete': ['deleted room', '删除了房间'],
  'room.reorder': ['reordered rooms', '调整了房间顺序'],
  'room.update': ['updated room', '更新了房间'],
  'template.apply': ['applied template', '应用了模板'],
  'dock.agent.launch': ['started docked agent', '启动了已接入的智能体'],
  'dock.agent.launch_failed': ['could not start docked agent', '无法启动已接入的智能体'],
  'dock.agent.launch_refused': ['was refused permission to start docked agent', '启动已接入智能体的请求被拒绝：'],
  'companion.activity.clear': ['cleared companion activity', '清除了陪伴助手活动'],
  'companion.activity.view': ['viewed companion activity', '查看了陪伴助手活动'],
  'companion.pair_offer': ['offered to pair a companion', '发起了陪伴助手配对'],
  'companion.unpair': ['unpaired a companion', '解除了陪伴助手配对'],
  'companion.plan_draft_approved': ['approved a companion plan draft', '批准了陪伴助手计划草稿'],
  'companion.plan_draft_refused': ['refused a companion plan draft', '拒绝了陪伴助手计划草稿'],
  'companion.plan_draft_rejected': ['rejected a companion plan draft', '驳回了陪伴助手计划草稿'],
}

export function auditActionLabel(action: string): string {
  if (!action) return ''
  const known = AUDIT_ACTIONS[action]
  if (known) return getLocale() === 'zh' ? known[1] : t(known[0])
  const parts = action.split('.')
  const verb = parts[parts.length - 1]
  let label: string
  if (parts.length > 1 && VERBS[verb]) {
    label = VERBS[verb] + ' ' + parts.slice(0, -1).join(' ').replace(/_/g, ' ')
  } else {
    label = action.replace(/[._-]+/g, ' ')
  }
  const translated = t(label)
  if (translated === label && getLocale() === 'zh') {
    const noun = ZH_WORDS[parts[0]] ?? '工作区'
    const zhVerb = ZH_WORDS[verb]
    return zhVerb ? zhVerb + noun : t('recorded an action') + '（' + noun + '）'
  }
  return translated
}

const ZH_WORDS: Record<string, string> = {
  companion: '陪伴助手', dock: '对接智能体', agent: '智能体', member: '成员',
  workspace: '工作区', room: '房间', channel: '频道', role: '角色', job: '任务',
  approval: '审批', account: '账户', message: '消息', permission: '权限',
  template: '模板', guardrail: '安全规则', invite: '邀请', passkey: '通行密钥',
  backupkey: '备用密钥', auth: '登录', session: '会话', tool: '工具',
  create: '创建了', update: '更新了', delete: '删除了', remove: '移除了',
  add: '添加了', apply: '应用了', revoke: '撤销了', view: '查看了',
  clear: '清除了', plan: '规划了', enabled: '启用了', enable: '启用了',
  disable: '禁用了', set: '设置了', launch: '启动了',
}

export function auditTargetLabel(value: string, names: Map<string, string>): string {
  if (!value) return ''
  if (names.has(value)) return names.get(value)!
  if (value === 'backupKey') return t('Backup key')
  if (value.includes(' → ')) {
    const [left, ...right] = value.split(' → ')
    const first = /^(?:job|j)[-_]/.test(left) ? t('Job') : auditTargetLabel(left, names)
    return [first, ...right.map((x) => readableValue(x))].join(' → ')
  }
  if (/^(?:job|j)[-_][a-zA-Z0-9_-]+$/.test(value)) return t('Job')
  const translated = t(value)
  return translated !== value ? translated : friendlyName(value)
}

export function displayStatus(value: string | null | undefined): string {
  if (!value) return ''
  const direct = t(value)
  if (direct !== value) return direct
  return statusLabel(value)
}

/** Translate audit details without changing the names or values recorded by the user. */
export function auditDetailLabel(detail: string): string {
  if (!detail) return ''
  const direct = readableMessage(detail)
  if (direct !== detail) return direct
  const count = /^(\d+) roles, (\d+) rooms$/.exec(detail)
  if (count) return t('{roles} roles, {rooms} rooms', { roles: count[1], rooms: count[2] })
  const job = /^(minor's DM|[\w-]+) job, tools: (.*)$/.exec(detail)
  if (job) return t('{kind} job, tools: {tools}', {
    kind: job[1] === "minor's DM" ? t("Minor's direct chat") : readableValue(job[1]),
    tools: job[2] === 'none' || job[2] === '' ? t('none') : job[2].split(/,\s*/).map(readableValue).join(', '),
  })
  const canceled = /^Canceled while (.+)$/.exec(detail)
  if (canceled) return t('Cancelled while {status}', { status: displayStatus(canceled[1]) })
  const approved = /^Approved by (.+); dispatching$/.exec(detail)
  if (approved) return t('Approved by {name}; sending job', { name: friendlyName(approved[1]) })
  const denied = /^Denied by (.+)$/.exec(detail)
  if (denied) return t('Denied by {name}', { name: friendlyName(denied[1]) })
  const awaiting = /^Awaiting (.+?): (.*)$/.exec(detail)
  if (awaiting) return t('Waiting for {name}: {reason}', { name: awaiting[1], reason: approvalReason(awaiting[2]) })
  const needs = /^Needs (.+)$/.exec(detail)
  if (needs) return t('Needs {permission}', { permission: t(needs[1]) })
  if (/^(?:name|color|permissions|scope|hoisted|unhoisted|position|no change)(?:$|\s|→|,)/.test(detail)) {
    const parts = detail.split(', ')
    return parts.map((part) => {
      if (part.startsWith('name → ')) return t('name') + ' → ' + part.slice('name → '.length)
      const pair = part.split(' → ')
      if (pair.length === 2) return t(pair[0]) + ' → ' + readableValue(pair[1])
      if (part.startsWith('permissions ') || part.startsWith('+') || part.startsWith('−')) {
        const body = part.startsWith('permissions ') ? part.slice('permissions '.length) : part
        const sign = body[0]
        const label = zhPermissionName(body.slice(1))
        return (part.startsWith('permissions ') ? t('permissions') + ' ' : '') + sign + label
      }
      return t(part)
    }).join(getLocale() === 'zh' ? '，' : ', ')
  }
  return approvalReason(detail)
}

function zhPermissionName(name: string): string {
  const permission = (name || '').toLowerCase()
  const known = PERMS.find((p) => p.label.toLowerCase() === permission || p.key.toLowerCase() === permission.replace(/[ -]/g, '_'))
  return known ? t(known.label) : readableValue(name)
}

export function approvalReason(reason: string): string {
  const minor = /^(.+) acts for (.+) \(a minor\), so only their guardian may approve$/.exec(reason)
  if (minor) return t('{agent} acts for {person} (a minor), so only their guardian may approve', { agent: minor[1], person: minor[2] })
  const person = /^(.+) is a minor, so only their guardian may approve$/.exec(reason)
  if (person) return t('{person} is a minor, so only their guardian may approve', { person: person[1] })
  const acts = /^(.+) acts for (.+)$/.exec(reason)
  if (acts) return t('{agent} acts for {person}', { agent: acts[1], person: acts[2] })
  return readableMessage(reason)
}
