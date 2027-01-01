// Guardrail contract: the Go shim must pass the same assertions (port these 1:1 to Go tests against the HTTP API).
import { beforeEach, describe, expect, it } from 'vitest'
import { mockRequest, world } from './server'
import { effectivePerms } from '../lib/guardrails'
import { P, has, band } from '../lib/perms'
import type { AuditEntry, ReadyPayload, Role } from '../lib/types'

const as = (user_id: string) => mockRequest('POST', '/dev/act-as', { user_id })
const roleByName = async (gid: string, name: string) => {
  const r = await mockRequest<ReadyPayload>('GET', '/gateway/ready')
  return r.roles.find((x: Role) => x.guild_id === gid && x.name === name)!
}
const status = async (p: Promise<unknown>) => { try { await p; return 200 } catch (e) { return (e as { status: number }).status } }

describe('guardrails (mock server = executable spec for the Go shim)', () => {
  beforeEach(async () => { await as('u-owner') })

  it('agent roles can never hold human-only powers, even from the owner', async () => {
    const agentRole = await roleByName('g-home', 'Household Agent')
    expect(await status(mockRequest('PATCH', `/guilds/g-home/roles/${agentRole.id}`, { permissions: agentRole.permissions | P.ADMINISTRATOR }))).toBe(403)
  })

  it("an agent's effective permissions never exceed its owning human's", () => {
    for (const gid of ['g-home', 'g-skein', 'g-community']) {
      const w = world(gid)
      for (const m of Object.values(w.members)) {
        const u = w.users[m.user_id]
        if (u.account_type !== 'agent' || !u.owner_id || !w.members[u.owner_id]) continue
        const a = effectivePerms(w, u.id).effective, o = effectivePerms(w, u.owner_id).effective
        expect(band(a, ~o) >>> 0).toBe(0)
      }
    }
    // Miss's homework agent cannot browse: Miss lacks Web Access.
    expect(has(effectivePerms(world('g-home'), 'a-homework').effective, P.WEB_ACCESS)).toBe(false)
  })

  it('no editing or granting a role at or above your own', async () => {
    await as('u-madam') // Parent (rank 5) in the household
    const head = await roleByName('g-home', 'Head of Household')
    const parent = await roleByName('g-home', 'Parent')
    expect(await status(mockRequest('PATCH', `/guilds/g-home/roles/${head.id}`, { name: 'Mine now' }))).toBe(403)
    expect(await status(mockRequest('PUT', `/guilds/g-home/members/u-miss/roles/${parent.id}`))).toBe(403)
    const teen = await roleByName('g-home', 'Teen')
    expect(await status(mockRequest('PATCH', `/guilds/g-home/roles/${teen.id}`, { permissions: teen.permissions | P.MANAGE_WORKSPACE }))).toBe(403) // she lacks it
  })

  it("child approvals go to that child's guardian only", async () => {
    expect(await status(mockRequest('POST', '/approvals/ap-1', { decision: 'approve' }))).toBe(403) // Owner is not Miss's guardian
    await as('u-madam')
    expect(await status(mockRequest('POST', '/approvals/ap-1', { decision: 'deny' }))).toBe(200)
  })

  it('role changes are audited, including blocked attempts', async () => {
    const log = await mockRequest<AuditEntry[]>('GET', '/guilds/g-home/audit-log')
    expect(log.some((e) => e.outcome === 'blocked' && e.action.startsWith('role.'))).toBe(true)
    expect(log.some((e) => e.action === 'approval.decide' && e.outcome === 'allowed')).toBe(true)
  })

  it('only the owner applies templates', async () => {
    await as('u-madam')
    expect(await status(mockRequest('POST', '/guilds/g-home/templates/corporate/apply'))).toBe(403)
  })
})
