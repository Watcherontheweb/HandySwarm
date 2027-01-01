/** Client-side records exchanged with the HandySwarm API and gateway. */

export type AccountType = 'human' | 'agent'
export type Presence = 'online' | 'idle' | 'busy' | 'offline'
export type TemplateId = 'family' | 'corporate' | 'religious' | 'team' | 'project' | 'personal' | 'blank'
export type ChannelKind = 'text' | 'category' | 'dm'
export type RoleScope = 'any' | 'human' | 'agent'
export type ApprovalStatus = 'pending' | 'approved' | 'denied' | 'canceled'
export type JobStatus = 'active' | 'queued' | 'review' | 'done' | 'failed' | 'running' | 'awaiting_approval' | 'canceled' | 'rejected'

export interface AgentInfo {
  title: string
  model: string
  host: string
  context_window: number
  output_reservation: number
  context_used: number
  tools: string[]
  current_job_id?: string | null
  directives?: string
  soul_file?: string
  voice?: string
  avatar_icon?: string
  approval_level?: 'ask' | 'auto-safe' | 'strict' | ''
  archived?: boolean
  agent_software?: 'hermes' | 'opencode' | 'openclaw' | ''
  own_line?: boolean
  tools_enabled?: boolean
  paused?: boolean
  paused_reason?: string
  tools_unsupported?: boolean
}

export interface User {
  id: string
  username: string
  display_name: string
  account_type: AccountType
  avatar_color: string
  status: Presence
  activity?: string | null
  guardian_id?: string | null
  is_minor?: boolean
  account_profile?: 'administrator' | 'standard' | 'kid'
  owner_id?: string | null
  agent?: AgentInfo
}

export interface Guild {
  id: string
  name: string
  icon_color: string
  owner_id: string
  template?: TemplateId | null
}

export interface Channel {
  id: string
  guild_id: string | null
  name: string
  kind: ChannelKind
  parent_id: string | null
  position: number
  topic?: string
  recipients?: string[]
  agent_ids?: string[]
}

export interface Role {
  id: string
  guild_id: string
  name: string
  color: string | null
  position: number
  permissions: number
  hoist: boolean
  scope: RoleScope
}

export interface Member {
  guild_id: string
  user_id: string
  roles: string[]
  nickname?: string | null
  joined_at: string
}

export type ToolCallStatus =
  | 'running'
  | 'waiting'
  | 'approved'
  | 'denied'
  | 'expired'
  | 'failed'
  | 'cancelled'
  | 'finished'
  | 'ok'
  | 'error'
  | 'blocked'

export interface ToolCall {
  id: string
  name: string
  args: string
  status: ToolCallStatus
  result?: string
  duration_ms?: number
  summary?: string
  detail?: string
  is_binary?: boolean
  binary_bytes?: number
  truncated?: boolean
  requester_id?: string
  agent_id?: string
  for_minor?: boolean
  guardian_id?: string
  action_preview?: string
  job_id?: string
}

export interface ToolCapabilities {
  workspace_files: boolean
  commands_available: boolean
  commands_reason?: string
  commands_detail?: string
  blockers?: string[]
}

export interface ReactionCount {
  emoji: string
  count: number
  me: boolean
  users: string[]
}

export interface Attachment {
  id: string
  channel_id: string
  message_id?: string
  filename: string
  content_type: string
  size: number
  width?: number
  height?: number
  created_at: string
  url: string
}

export interface Message {
  id: string
  channel_id: string
  author_id: string
  content: string
  created_at: string
  edited_at?: string | null
  streaming?: boolean
  tool_calls?: ToolCall[]
  kind?: 'default' | 'approval' | 'system' | 'frontman_job' | 'frontman_result'
  approval_id?: string
  job_id?: string
  model?: string
  archived?: boolean
  deleted?: boolean
  pinned?: boolean
  reactions?: ReactionCount[]
  attachments?: Attachment[]
  tools_unsupported?: boolean
  intake?: import('../components/IntakePanel').IntakeView
}

export interface Approval {
  id: string
  guild_id: string
  channel_id: string
  requester_id: string
  approver_id: string
  summary: string
  reason: string
  status: ApprovalStatus
  created_at: string
  decided_at?: string | null
}

export interface AuditEntry {
  id: string
  guild_id: string
  actor_id: string
  action: string
  target: string
  detail: string
  outcome: 'allowed' | 'blocked'
  created_at: string
}

export interface JobTransition {
  status: JobStatus
  at: string
  note?: string
}

export interface Job {
  id: string
  title: string
  project: string
  status: JobStatus
  worker_id: string | null
  requested_by: string
  phase: string
  progress: number
  tokens_in: number
  tokens_out: number
  created_at: string
  updated_at: string
  note?: string
  note_code?: string
  note_args?: Record<string, string>
  kind?: 'mention' | 'dm' | 'job'
  guild_id?: string
  channel_id?: string
  agent_id?: string
  adapter?: 'local' | 'skeind'
  worker?: string
  approval_id?: string
  approved_by?: string
  message_id?: string
  tool_calls?: ToolCall[]
  output?: string
  history?: JobTransition[]
}

export type LayoutItem =
  | { kind: 'guild'; id: string }
  | { kind: 'folder'; id: string; name: string; color: string | null; guilds: string[] }

export interface ReadyPayload {
  user_id: string
  users: User[]
  guilds: Guild[]
  channels: Channel[]
  roles: Role[]
  members: Member[]
  layout: LayoutItem[]
  approvals: Approval[]
  jobs: Job[]
  chat_only?: boolean
  rooms_limited?: boolean
  bots_limited?: boolean
  allowed_rooms?: string[]
  allowed_bots?: string[]
}

export type GatewayEvent =
  | { t: 'READY'; d: ReadyPayload }
  | { t: 'MESSAGE_CREATE' | 'MESSAGE_UPDATE'; d: Message }
  | { t: 'TYPING_START'; d: { channel_id: string; user_id: string } }
  | { t: 'PRESENCE_UPDATE'; d: { user_id: string; status: Presence; activity?: string | null } }
  | { t: 'CHANNEL_CREATE' | 'CHANNEL_UPDATE'; d: Channel }
  | { t: 'CHANNEL_DELETE'; d: { id: string } }
  | { t: 'WORKSPACE_ARCHIVE'; d: { id: string; archived: boolean } }
  | { t: 'ROLES_SYNC'; d: { guild_id: string; roles: Role[] } }
  | { t: 'GUILD_MEMBER_UPDATE'; d: Member }
  | { t: 'GUILD_UPDATE'; d: Guild }
  | { t: 'AUDIT_ENTRY'; d: AuditEntry }
  | { t: 'APPROVAL_UPDATE'; d: Approval }
  | { t: 'JOB_UPDATE'; d: Job }
  | { t: 'USER_UPDATE'; d: User }
  | { t: 'USER_DELETE'; d: { id: string } }
  | { t: 'MESSAGE_DELETE'; d: { id: string; channel_id: string } }
  | { t: 'MESSAGE_REACTION_ADD' | 'MESSAGE_REACTION_REMOVE'; d: { channel_id: string; message_id: string; user_id: string; emoji: string } }
  | { t: 'GUILD_MEMBER_REMOVE'; d: { guild_id: string; user_id: string } }

export interface BotSchedule {
  id: string
  bot_id: string
  created_by: string
  title: string
  kind: 'once' | 'daily' | 'weekly' | 'interval'
  run_at?: string
  time_of_day?: string
  weekday: number
  interval_minutes?: number
  timezone: string
  enabled: boolean
  cancelled_at?: string
  next_run_at?: string
  last_run_at?: string
  last_run_status?: string
  last_run_summary?: string
  last_run_channel_id?: string
  created_at: string
  updated_at: string
}
