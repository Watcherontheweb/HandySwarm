import { spawnSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const tsc = spawnSync('npx', ['tsc', '-p', 'tsconfig.seed.json'], { cwd: root, stdio: 'inherit' })
const target = process.argv[2] || path.join(root, '..', 'backend', 'internal', 'seed', 'seed.json')
const out = spawnSync(process.execPath, ['--loader', './test-runner/ext-loader.mjs', path.join(root, '.bundle-seed', 'tools', 'export-seed.js'), target], { cwd: root, stdio: 'inherit' })
process.exit(out.status ?? tsc.status ?? 1)
