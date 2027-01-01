import { t } from './i18n'

/**
 * Plain-English labels for internal codes the node sends (snake_case, dotted
 * ids, status words). Unknown codes fall back to readable words, so a new code
 * never shows up as raw programmer text.
 */

/** "some_code.here" -> "Some code here". Leaves normal words alone. */
export function humanizeCode(code: string): string {
  const words = code.replace(/^builtin[._-]/, '').replace(/[._-]+/g, ' ').trim()
  if (!words) return code
  return words.charAt(0).toUpperCase() + words.slice(1)
}

function pick(map: Record<string, string>, code: string | null | undefined): string {
  if (!code) return ''
  const known = map[code]
  return known ? t(known) : t(humanizeCode(code))
}

const TRAINING_BLOCKERS: Record<string, string> = {
  external_trainer_not_configured: 'No training program is set up yet. Enter the path to your external trainer program in the Training Policy settings above.',
  external_trainer_missing: 'The training program was not found at the path you entered. Check the path in the Training Policy settings above.',
  external_trainer_invalid_file: 'The training program path must point to a program file, not a folder or a shortcut.',
  training_disabled: 'Training is turned off. Turn on the local Training Suite above to use it.',
  insufficient_vram_under_6gb: 'This computer has less than 6 GB of graphics memory, which is not enough for training.',
  insufficient_system_ram_under_16gb: 'This computer has less than 16 GB of system memory, which is not enough for training.',
  low_bit_quant_blocked: 'This model is compressed too heavily to train safely. Choose a less compressed copy of the model.',
  base_model_unreadable: 'The base model file could not be read. Check that the file exists and can be opened.',
}

export function trainingBlockerText(code: string): string {
  return pick(TRAINING_BLOCKERS, code)
}

const MAX_OPT_SETTINGS: Record<string, { label: string; detail: string }> = {
  'settings.style_weight': { label: 'Writing style weight', detail: 'How much the preferred writing style counts.' },
  'settings.speed_mode': { label: 'Speed mode', detail: 'Whether replies favour speed or quality.' },
  'settings.category_order': { label: 'Task category order', detail: 'The order in which kinds of tasks are handled.' },
  'settings.cache_warm': { label: 'Keep the model ready', detail: 'Whether the model is kept loaded while the computer is idle.' },
  'settings.idle_batch_size': { label: 'Idle batch size', detail: 'How many background items are handled at once while idle.' },
}

export function maxOptSettingLabel(key: string): string {
  const known = MAX_OPT_SETTINGS[key]
  return known ? t(known.label) : t(humanizeCode(key.replace(/^settings\./, '')))
}

export function maxOptSettingDetail(key: string): string {
  const known = MAX_OPT_SETTINGS[key]
  return known ? t(known.detail) : ''
}

const APPROVAL_POINTS: Record<string, string> = {
  'file.write': 'Writing or changing a file',
  'file.read': 'Reading a file',
  'file.delete': 'Deleting a file',
  'tool.call': 'Using a tool',
  'egress.domain': 'Connecting to a website or online service',
  'dock.action': 'Docked agent action',
  'model.download': 'Downloading a model',
  'model.local_import': 'Importing a model file from this computer',
  'catalog.add': 'Adding a model to the catalog',
  'catalog.settings': 'Changing catalog settings',
  'catalog.retire': 'Retiring a catalog model',
  'cheatflag.clear': 'Clearing a benchmark cheat flag',
  'cheatflag.confirm': 'Confirming a benchmark cheat flag',
  'agent.model_change': "Changing a bot's model",
  'guard.release': 'Releasing a safety hold',
  'guard.task_override': 'Overriding a safety check for one task',
  'app.install': 'Installing an app',
  'app.enable': 'Turning on an app',
  'app.grant_widen': "Widening an app's permissions",
  'sharing.opt_in': 'Opting in to community sharing',
  'policy.settings': 'Changing policy settings',
  'cloud.settings': 'Changing cloud settings',
  'product.update': 'Updating HandySwarm',
  'product.rollback': 'Rolling HandySwarm back to an earlier version',
  spending: 'Spending money or credits',
  deleting: 'Deleting',
  going_public: 'Making something public',
  outbound: 'Sending something out of this computer',
}

export const APPROVAL_POINT_OPTIONS = Object.keys(APPROVAL_POINTS)

export function approvalPointLabel(point: string): string {
  return pick(APPROVAL_POINTS, point)
}

const APPROVAL_ACTIONS: Record<string, string> = {
  'dock.delete': 'Delete',
  'dock.install': 'Install',
  'dock.model_change': 'Change model',
  'dock.native_ui': 'Open its own window',
  'dock.send': 'Send a message',
  'dock.spend': 'Spend',
  'dock.tool': 'Use a tool',
  'egress.allow': 'Allow',
  'egress.new_domain': 'New website or service',
  'egress.outbound': 'Send data out',
  'tool.high': 'High-risk tool',
  'tool.medium': 'Medium-risk tool',
  'tool.low': 'Low-risk tool',
  'tool.low.irreversible': 'Low-risk tool that cannot be undone',
  'tool.low.out_of_scope': 'Low-risk tool outside the allowed area',
  'tool.low.reversible': 'Low-risk tool that can be undone',
  'tool.refuse': 'Refused tool',
}

export function approvalActionLabel(action: string): string {
  if (!action) return '—'
  return pick(APPROVAL_ACTIONS, action)
}

const APPROVAL_LEVELS: Record<string, string> = {
  hard_gate: 'Always needs your approval',
  ask: 'Ask me first',
  auto_allow: 'Allowed automatically',
  refuse: 'Always refused',
}

export function approvalLevelLabel(level: string): string {
  return pick(APPROVAL_LEVELS, level)
}

const PROTOCOL_PRESETS: Record<string, string> = {
  'builtin.single-model': 'Single model',
  'builtin.adversarial-review': 'Adversarial review',
  'builtin.draft-and-verify': 'Draft and verify',
  'builtin.council-vote': 'Council vote',
  'builtin.majority-vote': 'Majority vote',
  'builtin.debate': 'Debate',
  'builtin.mixture-of-agents': 'Mixture of agents',
  'builtin.side-by-side': 'Side by side',
}

export function protocolPresetLabel(id: string): string {
  return pick(PROTOCOL_PRESETS, id)
}

const MODEL_SOURCES: Record<string, string> = {
  engine_probe: 'Checked by asking the local model engine',
  lifecycle: 'Started by HandySwarm',
  none: 'No model',
  not_probed: 'Not checked yet',
  training_suite: 'Training Suite',
  benchmarker: 'Benchmark Lab',
  not_reported: 'Not reported',
  offline: 'Computer is offline',
}

export function modelSourceLabel(source: string): string {
  return pick(MODEL_SOURCES, source)
}

const HARDWARE_TIERS: Record<string, string> = {
  entry_8gb: 'Entry level (about 8 GB graphics memory)',
  mid_16gb: 'Mid-range (about 16 GB graphics memory)',
  high_24gb_plus: 'High end (24 GB graphics memory or more)',
  multi_gpu_48gb_plus: 'Multiple graphics cards (48 GB or more)',
  cpu_high_ram: 'Processor only, with 32 GB or more memory',
  cpu_only: 'Processor only (no graphics card)',
  unknown: 'Unknown',
}

export function hardwareTierLabel(tier: string): string {
  return pick(HARDWARE_TIERS, tier)
}

const WIZARD_STATUSES: Record<string, string> = {
  not_started: 'Not started',
  running: 'Running',
  completed: 'Finished',
  skipped: 'Skipped',
  no_models: 'No models found',
  slot_busy: 'Busy, try again shortly',
  error: 'Something went wrong',
}

export function wizardStatusLabel(status: string): string {
  return pick(WIZARD_STATUSES, status)
}

/** Plain sentence for the Benchmark Lab routing score note. */
export const ROUTING_SCORE_NOTE = 'These scores decide which of your models HandySwarm picks for each kind of job. They come from your benchmark results; models that seem to game a test get marked down. Style fit and real-world results are shown separately and never mixed into this score.'

const STATUS_WORDS: Record<string, string> = {
  pending: 'Waiting for your decision',
  approved: 'Approved',
  denied: 'Denied',
  rejected: 'Rejected',
  completed: 'Finished',
  partial: 'Partly finished',
  error: 'Something went wrong',
  failed: 'Failed',
  running: 'Running',
  queued: 'Waiting in line',
  cancelled: 'Cancelled',
  canceled: 'Cancelled',
  skipped: 'Skipped',
  unproven: 'Not proven yet',
  offered: 'Offered',
  promoted: 'Promoted',
  candidate: 'Waiting for review',
  active: 'In use',
  rolled_back: 'Rolled back',
  strict: 'Strict',
  balanced: 'Balanced',
  local_only_minimal: 'Local only, minimal scrubbing',
  local_only: 'Local only',
  not_started: 'Not started',
}

/** Plain words for a status, kind, tier, or category code. */
export function statusLabel(code: string | null | undefined): string {
  if (!code) return ''
  const known = STATUS_WORDS[code]
  if (known) return t(known)
  if (/[._]/.test(code) || code === code.toLowerCase()) return t(code) !== code ? t(code) : t(humanizeCode(code))
  return code
}
