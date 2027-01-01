import { spawnSync } from 'node:child_process'
import { readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
rmSync(path.join(root, '.bundle-tests'), { recursive: true, force: true })
const tsc = spawnSync('npx', ['tsc', '-p', 'tsconfig.tests.json'], { cwd: root, stdio: 'inherit' })
function walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = path.join(dir, name)
    if (statSync(p).isDirectory()) walk(p)
    else if (p.endsWith('.js')) {
      const s = readFileSync(p, 'utf8')
      const ns = s.replaceAll('import.meta.env', '(globalThis.__viteEnv ?? {})')
      if (ns !== s) writeFileSync(p, ns)
    }
  }
}
walk(path.join(root, '.bundle-tests'))
const run = spawnSync(process.execPath, ['--loader', './test-runner/loader.mjs', './test-runner/run-built.mjs'], { cwd: root, stdio: 'inherit' })
process.exit(run.status ?? (tsc.status ?? 1))
