// Usage: node reach.mjs <srcDir> <entry...>  -> prints reachable file count/lines and list to stdout (--list)
import fs from 'node:fs'; import path from 'node:path'
const [src, ...rest] = process.argv.slice(2); const list = rest.includes('--list'); const entries = rest.filter(a => a !== '--list')
const exts = ['.ts', '.tsx', '/index.ts', '/index.tsx', '']
const seen = new Set()
function resolve(from, spec) {
  if (!spec.startsWith('.')) return null
  const base = path.resolve(path.dirname(from), spec)
  for (const e of exts) { const p = base + e; if (fs.existsSync(p) && fs.statSync(p).isFile()) return p }
  return null
}
function walk(f) {
  if (seen.has(f)) return; seen.add(f)
  if (!/\.(tsx?|css)$/.test(f)) return
  const s = fs.readFileSync(f, 'utf8')
  const re = /(?:import|export)\s[^'"]*?from\s*['"]([^'"]+)['"]|import\(\s*['"]([^'"]+)['"]\s*\)|import\s+['"]([^'"]+)['"]/g
  let m; while ((m = re.exec(s))) { const r = resolve(f, m[1] || m[2] || m[3]); if (r) walk(r) }
}
for (const e of entries) walk(path.resolve(e))
let lines = 0; const files = [...seen].filter(f => /\.(tsx?)$/.test(f))
for (const f of files) lines += fs.readFileSync(f, 'utf8').split('\n').length - 1
console.log(`files=${files.length} lines=${lines}`)
if (list) for (const f of files.sort()) console.log(path.relative(path.resolve(src), f))
