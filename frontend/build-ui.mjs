// Builds the served UI with the TypeScript compiler and the tiny Go bundler.
import { spawnSync } from 'node:child_process'
import { cpSync, mkdirSync, rmSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.dirname(fileURLToPath(import.meta.url))
const backend = process.env.VITE_SKEIN_BACKEND || 'mock'
const devnode = process.env.VITE_SKEIN_DEVNODE || ''

function run(cmd, args, cwd = root) {
  const res = spawnSync(cmd, args, { cwd, stdio: 'inherit', env: process.env })
  if (res.status !== 0) process.exit(res.status ?? 1)
}

run('npx', ['tsc', '-b'])
rmSync(path.join(root, '.bundle-src'), { recursive: true, force: true })
run('npx', ['tsc', '-p', 'tsconfig.bundle.json'])
// The compiler does not copy stylesheets.
cpSync(path.join(root, 'src', 'index.css'), path.join(root, '.bundle-src', 'index.css'))
cpSync(path.join(root, 'src', 'overview', 'overview.css'), path.join(root, '.bundle-src', 'overview', 'overview.css'))
rmSync(path.join(root, 'dist'), { recursive: true, force: true })
mkdirSync(path.join(root, 'dist'), { recursive: true })
run('go', ['run', '.', '-root', root, '-out', path.join(root, 'dist'), '-entry', '.bundle-src/main.js', '-backend', backend, '-devnode', devnode], path.join(root, '..', 'tools', 'hsbundle'))
