// Exports the single source of truth for the Go shim: permission catalogue, templates and the privacy-clean seed
// personas/data, as JSON. Run with `npm run export-seed`; writes ../backend/internal/seed/seed.json.
// Timestamps become relative minutes ("min_ago") so the Go server re-anchors them at start-up.
import { writeFileSync } from 'node:fs'
import { P, PERMS, HUMAN_ONLY, ALL } from '../src/lib/perms'
import { TEMPLATES } from '../src/lib/templates'
import { DM_SEEDS, GUILDS, JOBS, LAYOUT, ROLE_OVERRIDES, SEED_MESSAGES, USERS } from '../src/mock/data'

const now = Date.now()
const minAgo = (iso: string) => Math.round((now - Date.parse(iso)) / 60_000)
const out = {
  generated_by: 'frontend/tools/export-seed.ts',
  perms: PERMS.map((p) => ({ key: p.key, bit: P[p.key], label: p.label, human_only: !!p.humanOnly })),
  human_only: HUMAN_ONLY,
  all: ALL,
  templates: TEMPLATES,
  users: USERS,
  guilds: GUILDS,
  role_overrides: ROLE_OVERRIDES,
  layout: LAYOUT,
  jobs: JOBS.map(({ created_at, updated_at, ...j }) => ({ ...j, created_min_ago: minAgo(created_at), updated_min_ago: minAgo(updated_at) })),
  seed_messages: SEED_MESSAGES,
  dm_seeds: DM_SEEDS,
}
const target = process.argv[2]
if (!target) throw new Error('usage: export-seed <out.json>')
writeFileSync(target, JSON.stringify(out, null, 2) + '\n')
console.log('wrote', target)
