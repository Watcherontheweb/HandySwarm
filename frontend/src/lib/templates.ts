import type { TemplateId } from './types'
import { P, bor } from './perms'

/**
 * Role-and-room templates for family, corporate, and religious workspaces.
 * A template is a snapshot of roles, categories, and channels, with no messages or members.
 * It is applied to an existing workspace. Assignment hints say which role each existing member gets, keyed
 * by account kind (owner, adult, minor, agent) so no template ever names a real person.
 */
export interface TemplateRole { key: string; name: string; color: string; position: number; permissions: number; hoist: boolean; scope: 'any' | 'human' | 'agent'; note?: string }
export interface TemplateRoom { name: string; topic: string }
export interface Template {
  id: TemplateId
  name: string
  blurb: string
  everyone: number
  roles: TemplateRole[]
  folders: { name: string; rooms: TemplateRoom[] }[]
  /** Which template role an existing member receives. */
  assign: { owner: string; adult: string; minor: string; agent: string }
  /** The thing this template shows off. */
  highlight: string
}

const READ = bor(P.VIEW_ROOMS, P.READ_HISTORY)
const TALK = bor(READ, P.SEND_MESSAGES, P.ATTACH_FILES)
const AGENT_WORK = bor(TALK, P.USE_TOOLS, P.QUEUE_JOBS)

export const TEMPLATES: Template[] = [
  {
    id: 'family',
    name: 'Family',
    blurb: 'A household: parents run things, kids get a safe space, agents help but never outrank the person they work for.',
    everyone: READ,
    roles: [
      { key: 'head', name: 'Head of Household', color: '#f1c40f', position: 6, hoist: true, scope: 'human', permissions: bor(TALK, P.MANAGE_WORKSPACE, P.MANAGE_ROLES, P.MANAGE_ROOMS, P.VIEW_AUDIT_LOG, P.INVITE_MEMBERS, P.REMOVE_MEMBERS, P.ADD_AGENTS, P.DIRECT_AGENTS, P.QUEUE_JOBS, P.APPROVE_JOBS, P.USE_TOOLS, P.WEB_ACCESS, P.SPEND_CREDITS, P.APPROVE_CHILD_REQUESTS, P.MENTION_EVERYONE, P.MANAGE_MESSAGES) },
      { key: 'parent', name: 'Parent', color: '#e67e22', position: 5, hoist: true, scope: 'human', permissions: bor(TALK, P.MANAGE_ROLES, P.MANAGE_ROOMS, P.VIEW_AUDIT_LOG, P.ADD_AGENTS, P.DIRECT_AGENTS, P.QUEUE_JOBS, P.APPROVE_JOBS, P.USE_TOOLS, P.WEB_ACCESS, P.APPROVE_CHILD_REQUESTS, P.MANAGE_MESSAGES) },
      { key: 'adult', name: 'Adult', color: '#3498db', position: 4, hoist: true, scope: 'human', permissions: bor(TALK, P.DIRECT_AGENTS, P.QUEUE_JOBS, P.USE_TOOLS, P.WEB_ACCESS) },
      { key: 'teen', name: 'Teen', color: '#9b59b6', position: 3, hoist: true, scope: 'human', permissions: bor(TALK, P.DIRECT_AGENTS) },
      { key: 'child', name: 'Child', color: '#1abc9c', position: 2, hoist: true, scope: 'human', permissions: bor(TALK, P.DIRECT_AGENTS), note: 'Agent requests from a child go to their guardian.' },
      { key: 'helper', name: 'Household Agent', color: '#2dd4bf', position: 1, hoist: false, scope: 'agent', permissions: bor(AGENT_WORK, P.WEB_ACCESS), note: 'Capped at the owning person: a child\'s agent gets a child\'s powers.' },
    ],
    folders: [
      { name: 'Home', rooms: [{ name: 'family', topic: 'Everyone in the house' }, { name: 'meals-and-chores', topic: 'Who is doing what this week' }] },
      { name: 'Kids', rooms: [{ name: 'homework', topic: 'Homework help with an agent; parents can see everything here' }] },
      { name: 'Agents', rooms: [{ name: 'agent-lab', topic: 'Try new agents before they join the family rooms' }] },
    ],
    assign: { owner: 'head', adult: 'adult', minor: 'child', agent: 'helper' },
    highlight: 'Child approvals route to the child\'s own guardian only',
  },
  {
    id: 'corporate',
    name: 'Corporate',
    blurb: 'A small business: a clear chain of command, plus HR that ranks low but can see and remove — power in a different dimension.',
    everyone: READ,
    roles: [
      { key: 'exec', name: 'Owner / Executive', color: '#e74c3c', position: 6, hoist: true, scope: 'human', permissions: bor(TALK, P.MANAGE_WORKSPACE, P.MANAGE_ROLES, P.MANAGE_ROOMS, P.VIEW_AUDIT_LOG, P.INVITE_MEMBERS, P.REMOVE_MEMBERS, P.ADD_AGENTS, P.DIRECT_AGENTS, P.QUEUE_JOBS, P.APPROVE_JOBS, P.USE_TOOLS, P.WEB_ACCESS, P.SPEND_CREDITS, P.MENTION_EVERYONE, P.MANAGE_MESSAGES) },
      { key: 'manager', name: 'Manager', color: '#e67e22', position: 5, hoist: true, scope: 'human', permissions: bor(TALK, P.MANAGE_ROLES, P.MANAGE_ROOMS, P.ADD_AGENTS, P.DIRECT_AGENTS, P.QUEUE_JOBS, P.APPROVE_JOBS, P.USE_TOOLS, P.WEB_ACCESS) },
      { key: 'staff', name: 'Staff', color: '#3498db', position: 4, hoist: true, scope: 'human', permissions: bor(TALK, P.DIRECT_AGENTS, P.QUEUE_JOBS, P.USE_TOOLS, P.WEB_ACCESS) },
      { key: 'hr', name: 'HR', color: '#9b59b6', position: 3, hoist: true, scope: 'human', permissions: bor(TALK, P.VIEW_AUDIT_LOG, P.REMOVE_MEMBERS, P.INVITE_MEMBERS), note: 'Ranks below Staff, but holds audit and membership powers Staff lacks.' },
      { key: 'contractor', name: 'Contractor', color: '#95a5a6', position: 2, hoist: false, scope: 'human', permissions: TALK },
      { key: 'worker', name: 'Agent Worker', color: '#2dd4bf', position: 1, hoist: false, scope: 'agent', permissions: bor(AGENT_WORK, P.WEB_ACCESS) },
    ],
    folders: [
      { name: 'Company', rooms: [{ name: 'announcements', topic: 'From leadership' }, { name: 'general', topic: 'Day-to-day' }] },
      { name: 'Delivery', rooms: [{ name: 'standup', topic: 'Daily agent and human standup' }, { name: 'code-review', topic: 'Review queue' }] },
      { name: 'People', rooms: [{ name: 'hr-desk', topic: 'HR questions' }] },
    ],
    assign: { owner: 'exec', adult: 'staff', minor: 'contractor', agent: 'worker' },
    highlight: 'HR: low rank, different powers',
  },
  {
    id: 'religious',
    name: 'Religious community',
    blurb: 'A congregation or community group: leaders, elders, volunteers and members, with a separate youth space.',
    everyone: READ,
    roles: [
      { key: 'leader', name: 'Leader', color: '#f1c40f', position: 6, hoist: true, scope: 'human', permissions: bor(TALK, P.MANAGE_WORKSPACE, P.MANAGE_ROLES, P.MANAGE_ROOMS, P.VIEW_AUDIT_LOG, P.INVITE_MEMBERS, P.REMOVE_MEMBERS, P.ADD_AGENTS, P.DIRECT_AGENTS, P.QUEUE_JOBS, P.APPROVE_JOBS, P.APPROVE_CHILD_REQUESTS, P.MENTION_EVERYONE, P.MANAGE_MESSAGES) },
      { key: 'elder', name: 'Elder', color: '#e67e22', position: 5, hoist: true, scope: 'human', permissions: bor(TALK, P.MANAGE_ROLES, P.MANAGE_ROOMS, P.VIEW_AUDIT_LOG, P.DIRECT_AGENTS, P.QUEUE_JOBS, P.MANAGE_MESSAGES) },
      { key: 'coordinator', name: 'Volunteer Coordinator', color: '#3498db', position: 4, hoist: true, scope: 'human', permissions: bor(TALK, P.INVITE_MEMBERS, P.DIRECT_AGENTS, P.QUEUE_JOBS) },
      { key: 'member', name: 'Member', color: '#2ecc71', position: 3, hoist: true, scope: 'human', permissions: TALK },
      { key: 'youth', name: 'Youth', color: '#1abc9c', position: 2, hoist: true, scope: 'human', permissions: TALK },
      { key: 'ministry', name: 'Ministry Agent', color: '#2dd4bf', position: 1, hoist: false, scope: 'agent', permissions: AGENT_WORK },
    ],
    folders: [
      { name: 'Community', rooms: [{ name: 'notices', topic: 'Schedules and notices' }, { name: 'prayer-and-care', topic: 'Requests for care and visits' }] },
      { name: 'Serve', rooms: [{ name: 'volunteers', topic: 'Sign-ups and rotas' }] },
      { name: 'Youth', rooms: [{ name: 'youth-group', topic: 'Supervised youth space' }] },
    ],
    assign: { owner: 'leader', adult: 'member', minor: 'youth', agent: 'ministry' },
    highlight: 'Youth space with guardian approvals',
  },
]

export const templateById = (id: string) => TEMPLATES.find((t) => t.id === id)
