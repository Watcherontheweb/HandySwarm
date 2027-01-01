import { readdirSync, statSync } from 'node:fs'
import path from 'node:path'
import { pathToFileURL } from 'node:url'
const root = path.resolve('.bundle-tests')
const files = []
function walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = path.join(dir, name)
    if (statSync(p).isDirectory()) walk(p)
    else if (/\.test\.js$/.test(name)) files.push(p)
  }
}
walk(root)
for (const f of files) { globalThis.__viteEnv = {}; await import(pathToFileURL(f).href) }
