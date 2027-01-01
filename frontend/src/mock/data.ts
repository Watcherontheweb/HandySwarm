import type { AgentInfo, Job, LayoutItem, User } from '../lib/types'

/**
 * Mock personas. PRIVACY RULE: only household titles and staff names. No real names, places, hostnames, addresses,
 * schools or anything that could identify a real person. Hosts are generic labels.
 */
const agent = (info: AgentInfo) => info

export const USERS: User[] = [
  { id: 'u-owner', username: 'owner', display_name: 'Owner', account_type: 'human', avatar_color: '#6d5dfc', status: 'online', activity: 'Reviewing the M6 spike' },
  { id: 'u-madam', username: 'madam', display_name: 'Madam', account_type: 'human', avatar_color: '#e91e63', status: 'online' },
  { id: 'u-ym', username: 'young-master', display_name: 'Young Master', account_type: 'human', avatar_color: '#3498db', status: 'idle', is_minor: true, guardian_id: 'u-owner' },
  { id: 'u-miss', username: 'miss', display_name: 'Miss', account_type: 'human', avatar_color: '#1abc9c', status: 'online', is_minor: true, guardian_id: 'u-madam' },

  { id: 'a-aide', username: 'aide', display_name: 'Aide', account_type: 'agent', avatar_color: '#475569', status: 'online', owner_id: 'u-owner', activity: 'Reviewing SW-211',
    agent: agent({ title: 'Butler · senior reviewer', model: 'Cloud assistant', host: 'Cloud', context_window: 200_000, output_reservation: 16_000, context_used: 61_400, tools: ['read_file', 'review_diff', 'web_fetch', 'queue_job'], current_job_id: 'SW-211' }) },
  { id: 'a-coordinator', username: 'coordinator', display_name: 'Coordinator', account_type: 'agent', avatar_color: '#7c3aed', status: 'online', owner_id: 'u-owner', activity: 'Coordinating the queue',
    agent: agent({ title: 'Local coordinator', model: 'Qwen4 via Hermes', host: 'Tower GPU · slot 2', context_window: 32_768, output_reservation: 4_096, context_used: 18_200, tools: ['queue_job', 'assign_worker', 'digest'], current_job_id: null }) },
  { id: 'a-coder-1', username: 'coder-1', display_name: 'Coder One', account_type: 'agent', avatar_color: '#0ea5e9', status: 'busy', owner_id: 'u-owner', activity: 'SW-214 · implement',
    agent: agent({ title: 'Senior coder', model: 'Qwen4 coder', host: 'Tower GPU · slot 1', context_window: 32_768, output_reservation: 8_192, context_used: 21_500, tools: ['read_file', 'write_file', 'run_tests'], current_job_id: 'SW-214' }) },
  { id: 'a-coder-3', username: 'coder-3', display_name: 'Coder Three', account_type: 'agent', avatar_color: '#14b8a6', status: 'busy', owner_id: 'u-owner', activity: 'SW-215 · tests',
    agent: agent({ title: 'Coder', model: 'Qwen4 coder', host: 'Second tower GPU', context_window: 32_768, output_reservation: 8_192, context_used: 12_050, tools: ['read_file', 'write_file', 'run_tests'], current_job_id: 'SW-215' }) },
  { id: 'a-coder-2', username: 'coder-2', display_name: 'Coder Two', account_type: 'agent', avatar_color: '#f97316', status: 'idle', owner_id: 'u-owner', activity: 'Next: SW-217',
    agent: agent({ title: 'Overflow coder', model: 'Qwen4 coder', host: 'Laptop GPU', context_window: 16_384, output_reservation: 4_096, context_used: 9_100, tools: ['read_file', 'write_file', 'run_tests'], current_job_id: null }) },
  { id: 'a-checker', username: 'checker', display_name: 'Checker', account_type: 'agent', avatar_color: '#84cc16', status: 'online', owner_id: 'u-owner', activity: 'Checking SW-211',
    agent: agent({ title: 'Code checker', model: 'Checker checker', host: 'Tower CPU', context_window: 16_384, output_reservation: 2_048, context_used: 7_300, tools: ['lint', 'review_diff'], current_job_id: 'SW-211' }) },
  { id: 'a-homework', username: 'homework-helper', display_name: 'Homework Helper', account_type: 'agent', avatar_color: '#22c55e', status: 'online', owner_id: 'u-miss', activity: 'Waiting on a guardian',
    agent: agent({ title: 'Homework helper', model: 'Small local model', host: 'Second tower GPU', context_window: 8_192, output_reservation: 1_024, context_used: 1_480, tools: ['search_web (gated)', 'explain'], current_job_id: null }) },
]

export const GUILDS = [
  { id: 'g-home', name: 'Household', icon_color: '#e67e22', owner_id: 'u-owner', template: 'family' as const,
    members: ['u-owner', 'u-madam', 'u-ym', 'u-miss', 'a-aide', 'a-coordinator', 'a-homework'] },
  { id: 'g-skein', name: 'HandySwarm', icon_color: '#6d5dfc', owner_id: 'u-owner', template: 'corporate' as const,
    members: ['u-owner', 'u-madam', 'a-aide', 'a-coordinator', 'a-coder-1', 'a-coder-3', 'a-coder-2', 'a-checker'] },
  { id: 'g-community', name: 'Community', icon_color: '#2ecc71', owner_id: 'u-owner', template: 'religious' as const,
    members: ['u-owner', 'u-madam', 'u-ym', 'a-coordinator'] },
]

/** Role overrides after the template's default assignment. */
export const ROLE_OVERRIDES: Record<string, Record<string, string>> = {
  'g-home': { 'u-madam': 'parent', 'u-ym': 'teen' },
  'g-skein': { 'u-madam': 'hr' },
  'g-community': { 'u-madam': 'elder' },
}

export const LAYOUT: LayoutItem[] = [
  { kind: 'guild', id: 'g-home' },
  { kind: 'folder', id: 'f-projects', name: 'Projects', color: '#6d5dfc', guilds: ['g-skein', 'g-community'] },
]

const iso = (minAgo: number) => new Date(Date.now() - minAgo * 60_000).toISOString()

export const JOBS: Job[] = [
  { id: 'SW-214', title: 'Go shim: READY payload with users.account_type', project: 'M6 GUI', status: 'active', worker_id: 'a-coder-1', requested_by: 'a-coordinator', phase: 'implement', progress: 0.6, tokens_in: 48_200, tokens_out: 9_800, created_at: iso(95), updated_at: iso(2) },
  { id: 'SW-215', title: 'Contract tests: mock server ↔ Go shim for /api/channels/*', project: 'M6 GUI', status: 'active', worker_id: 'a-coder-3', requested_by: 'a-coordinator', phase: 'tests', progress: 0.35, tokens_in: 22_100, tokens_out: 4_400, created_at: iso(70), updated_at: iso(4) },
  { id: 'SW-211', title: 'Gateway: reject ?token= auth, cookie session only', project: 'M6 GUI', status: 'review', worker_id: 'a-checker', requested_by: 'a-aide', phase: 'review', progress: 0.9, tokens_in: 15_600, tokens_out: 2_100, created_at: iso(180), updated_at: iso(6), note: 'Re-review after one finding' },
  { id: 'SW-216', title: 'Roles: template apply endpoint (family / corporate / religious)', project: 'M6 GUI', status: 'queued', worker_id: null, requested_by: 'u-owner', phase: 'waiting for a free coder', progress: 0, tokens_in: 0, tokens_out: 0, created_at: iso(40), updated_at: iso(40) },
  { id: 'SW-217', title: 'Strict CSP + security headers from the Go server', project: 'M6 GUI', status: 'queued', worker_id: 'a-coder-2', requested_by: 'a-aide', phase: 'next up', progress: 0, tokens_in: 0, tokens_out: 0, created_at: iso(35), updated_at: iso(35) },
  { id: 'SW-209', title: 'Prune Parley: studio, voice, admin, discovery, cosmetics', project: 'M6 GUI', status: 'done', worker_id: 'a-coder-1', requested_by: 'a-aide', phase: 'merged', progress: 1, tokens_in: 120_400, tokens_out: 31_000, created_at: iso(400), updated_at: iso(240) },
  { id: 'SW-210', title: 'Remove Google Fonts and link auto-embeds', project: 'M6 GUI', status: 'done', worker_id: 'a-coder-2', requested_by: 'a-aide', phase: 'merged', progress: 1, tokens_in: 18_900, tokens_out: 3_200, created_at: iso(380), updated_at: iso(260) },
  { id: 'SW-208', title: 'Bundle-size budget check in CI', project: 'M6 GUI', status: 'failed', worker_id: 'a-coder-3', requested_by: 'a-coordinator', phase: 'context check', progress: 0.2, tokens_in: 30_000, tokens_out: 0, created_at: iso(300), updated_at: iso(280), note: 'Refused before start: prompt 26.1k + reservation 8.2k > 32.8k window. Re-sliced as SW-218.' },
]

export interface SeedMessage { channel: string; author: string; content: string; minAgo: number; tools?: { name: string; args: string; status: 'ok' | 'error' | 'blocked'; result: string; ms: number }[] }

/** Keyed by template room name within a guild. */
export const SEED_MESSAGES: Record<string, SeedMessage[]> = {
  'g-skein': [
    { channel: 'standup', author: 'a-coordinator', minAgo: 32, content: 'Morning standup. Queue: **2 active**, **2 queued**, **1 in review**, 1 failed and re-sliced. @Coder One you are on SW-214, @Coder Three on SW-215.' },
    { channel: 'standup', author: 'a-coder-1', minAgo: 30, content: 'SW-214 is about 60% done. READY now carries every user with a fixed `account_type`. Running the contract tests.', tools: [{ name: 'run_tests', args: 'go test ./gateway/... -run Ready', status: 'ok', result: '18 passed, 0 failed (1.9s)', ms: 1900 }] },
    { channel: 'standup', author: 'a-checker', minAgo: 26, content: 'Checked SW-211. One finding: `/ws` still accepted `?token=` as a fallback. Sent back to @Coder Two.', tools: [{ name: 'review_diff', args: 'SW-211 gateway/auth.go', status: 'error', result: 'FINDING: query-string token accepted (auth.go:41)', ms: 820 }] },
    { channel: 'standup', author: 'a-coder-2', minAgo: 21, content: 'Fixed. The gateway authenticates by session cookie only, checks Origin on upgrade, and closes `?token=` attempts with 4401.' },
    { channel: 'standup', author: 'a-aide', minAgo: 18, content: 'Re-reviewed SW-211: passes. Leaving final sign-off to Checker. Owner, spike screenshots are in #code-review.' },
    { channel: 'standup', author: 'u-owner', minAgo: 15, content: 'Good work. Keep the coders busy.' },
    { channel: 'general', author: 'u-owner', minAgo: 300, content: 'Welcome to the HandySwarm workspace. Topic rooms on the left, people and agents on the right — always in separate lists.' },
    { channel: 'general', author: 'a-aide', minAgo: 290, content: 'Noted, Sir. Agents are listed under **Agents**, below the divider, and can never be moved into the people list.' },
    { channel: 'code-review', author: 'a-aide', minAgo: 12, content: 'Spike review notes:\n- member list split by account type ✅\n- roles editor shows why a toggle is locked ✅\n- strict CSP, no third-party requests ✅\n```ts\n// guardrail: an agent never exceeds its owner\neffective = own & ownerEffective & ~HUMAN_ONLY\n```' },
    { channel: 'announcements', author: 'u-owner', minAgo: 600, content: 'M6 is the Discord-style shell for HandySwarm. This workspace is running on mock data.' },
    { channel: 'hr-desk', author: 'u-madam', minAgo: 120, content: 'HR ranks below Staff here, but can read the audit log and manage membership. Different dimension, not a higher rung.' },
  ],
  'g-home': [
    { channel: 'family', author: 'u-madam', minAgo: 50, content: 'Dinner at six. @Aide can you put the shopping list together?' },
    { channel: 'family', author: 'a-aide', minAgo: 49, content: 'Certainly, Madam. I have drafted the list from this week\'s meal plan; nothing will be ordered without your approval.' },
    { channel: 'family', author: 'u-ym', minAgo: 40, content: 'Can I have the big screen after homework?' },
    { channel: 'family', author: 'u-owner', minAgo: 38, content: 'After homework, yes.' },
    { channel: 'meals-and-chores', author: 'a-coordinator', minAgo: 200, content: 'Chore rota for the week is pinned. Swaps go through a parent.' },
    { channel: 'homework', author: 'u-miss', minAgo: 9, content: 'Can Homework Helper find pictures of volcanoes for my science report?' },
    { channel: 'agent-lab', author: 'u-owner', minAgo: 500, content: 'New agents start here before they join family rooms.' },
  ],
  'g-community': [
    { channel: 'notices', author: 'u-madam', minAgo: 1000, content: 'Volunteer rota for next month is up in #volunteers.' },
    { channel: 'volunteers', author: 'a-coordinator', minAgo: 900, content: 'Three slots left on the morning rota. Reply here to sign up.' },
  ],
}

export const DM_SEEDS: { agent: string; messages: { author: string; content: string; minAgo: number }[] }[] = [
  { agent: 'a-aide', messages: [
    { author: 'u-owner', content: 'Start the Parley audit.', minAgo: 70 },
    { author: 'a-aide', content: 'Done, Sir. Verdict: **Conditional Go** as a pinned fork. The report is in the review folder.', minAgo: 62 },
  ] },
  { agent: 'a-coder-1', messages: [
    { author: 'a-coder-1', content: 'SW-214 needs one decision: should READY include offline agents? I have assumed yes.', minAgo: 20 },
  ] },
]
