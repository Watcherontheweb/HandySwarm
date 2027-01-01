import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describeSchedule, previewNextRun } from '../components/BotScheduledTasksSection'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import {
  describeBotActivity,
  formatBotModel,
  groupVisibleBotsByWorkspace,
  pendingApprovalsForBot,
} from './BotControlPage'
import type { Approval, Guild, Job, Member, User } from '../lib/types'

const identityT = ((k: string, vars?: Record<string, string | number>) => {
  if (!vars) return k
  return k.replace(/\{(\w+)\}/g, (_, name) => String(vars[name] ?? ''))
}) as unknown as ReturnType<typeof import('../lib/i18n').useT>

const makeBot = (id: string, name: string, patch?: Partial<User['agent']>): User => ({
  id,
  username: id,
  display_name: name,
  account_type: 'agent',
  avatar_color: '#14b8a6',
  status: 'online',
  agent: {
    title: 'Assistant',
    model: 'auto',
    host: 'workstation-1',
    context_window: 32768,
    output_reservation: 4096,
    context_used: 0,
    tools: [],
    ...patch,
  },
})

describe('Bot Control page helpers', () => {
  it('groups visible bots by workspace, includes unassigned bots, and respects chatAccess limits', () => {
    const users: Record<string, User> = {
      'b-1': makeBot('b-1', 'Alpha'),
      'b-2': makeBot('b-2', 'Beta'),
      'b-3': makeBot('b-3', 'Archived', { archived: true }),
      'b-4': makeBot('b-4', 'DirectOnly'),
    }
    const guilds: Record<string, Guild> = {
      'g-1': { id: 'g-1', name: 'Home', icon_color: '#2563eb', owner_id: 'u-1' },
      'g-2': { id: 'g-2', name: 'Empty Lab', icon_color: '#059669', owner_id: 'u-1' },
    }
    const members: Record<string, Record<string, Member>> = {
      'g-1': {
        'b-1': { guild_id: 'g-1', user_id: 'b-1', roles: [], joined_at: '2026-01-01' },
        'b-2': { guild_id: 'g-1', user_id: 'b-2', roles: [], joined_at: '2026-01-01' },
      },
      'g-2': {},
    }

    const full = groupVisibleBotsByWorkspace(users, guilds, members, {
      chatOnly: false,
      botsLimited: false,
      allowedBots: [],
    })
    expect(full.totalVisible).toBe(3)
    expect(full.groups.map((g) => g.guild?.name ?? 'unassigned')).toEqual(['Empty Lab', 'Home', 'unassigned'])
    expect(full.groups[1].bots.map((b) => b.id)).toEqual(['b-1', 'b-2'])
    expect(full.groups[2].bots.map((b) => b.id)).toEqual(['b-4'])

    // Child / limited access sees only permitted bots
    const limited = groupVisibleBotsByWorkspace(users, guilds, members, {
      chatOnly: true,
      botsLimited: true,
      allowedBots: ['b-1'],
    })
    expect(limited.totalVisible).toBe(1)
    expect(limited.groups[1].bots.map((b) => b.id)).toEqual(['b-1'])
  })

  it('describes real bot activity and counts pending approvals accurately', () => {
    const bot = makeBot('b-1', 'Alpha')
    const pausedBot = makeBot('b-2', 'Paused', { paused: true, paused_reason: 'tainted_blocks' })
    const jobs: Record<string, Job> = {
      'j-1': {
        id: 'j-1',
        title: 'Indexing notes',
        project: 'workspace',
        status: 'running',
        worker_id: null,
        agent_id: 'b-1',
        channel_id: 'c-1',
        requested_by: 'u-1',
        phase: 'running',
        progress: 50,
        tokens_in: 0,
        tokens_out: 0,
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
      },
    }
    const approvals: Record<string, Approval> = {
      'ap-1': {
        id: 'ap-1',
        guild_id: 'g-1',
        channel_id: 'c-1',
        requester_id: 'b-1',
        approver_id: 'u-1',
        summary: 'Save file',
        reason: 'Needs approval',
        status: 'pending',
        created_at: '2026-01-01T00:00:00Z',
      },
      'ap-2': {
        id: 'ap-2',
        guild_id: 'g-1',
        channel_id: 'c-1',
        requester_id: 'b-1',
        approver_id: 'u-1',
        summary: 'Old',
        reason: 'Done',
        status: 'approved',
        created_at: '2026-01-01T00:00:00Z',
      },
    }
    expect(describeBotActivity(bot, jobs, identityT)).toBe('Indexing notes')
    expect(describeBotActivity(pausedBot, {}, identityT)).toBe('Paused for safety')
    expect(describeBotActivity(makeBot('b-3', 'Idle'), {}, identityT)).toBe('Idle')
    expect(pendingApprovalsForBot('b-1', approvals)).toBe(1)
    expect(formatBotModel('auto', identityT)).toBe('Party line (auto)')
    expect(formatBotModel('qwen-coder', identityT)).toBe('qwen-coder')
    // Smoke-check JSX helper import doesn't break static rendering
    expect(renderToStaticMarkup(createElement('span', null, 'ok'))).toContain('ok')
  })
})

describe('Bot scheduled task helpers', () => {
  const t = ((k: string, v?: Record<string, string | number>) => k.replace(/\{(\w+)\}/g, (_, n) => String(v?.[n] ?? ''))) as Parameters<typeof describeSchedule>[1]
  it('formats plain-language schedules and validates next run preview', () => {
    const daily = describeSchedule({ id: 's1', bot_id: 'a1', created_by: 'u1', title: 'Check', kind: 'daily', time_of_day: '08:30', weekday: 0, timezone: 'UTC', enabled: true, created_at: '', updated_at: '' }, t)
    expect(daily).toContain('08:30')
    expect(daily).toContain('UTC')
    const past = previewNextRun('once', '2020-01-01T00:00', '', 0, 0, 'UTC', t)
    expect(past.nextIso).toBe(null)
    expect(past.error).toContain('future')
    const future = previewNextRun('interval', '', '', 0, 15, 'UTC', t)
    expect(future.error).toBe(null)
    expect(Boolean(future.nextIso)).toBe(true)
  })
})

describe('HomeMain empty chat New bot chat button', () => {
  it('wires New bot chat directly via callback instead of querying removed rail button', () => {
    const src = readFileSync(resolve(process.cwd(), 'src/App.tsx'), 'utf8')
    expect(src).toContain('onNewBotChat={() => setNewChat(true)}')
    expect(src).toContain('onClick={() => onNewBotChat?.()}')
    expect(src).not.toContain('data-new-agent-chat')
  })
})
