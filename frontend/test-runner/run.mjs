import { readdirSync, statSync } from 'node:fs'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

const root = path.resolve('src')
const files = []
function walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = path.join(dir, name)
    if (statSync(p).isDirectory()) walk(p)
    else if (/\.test\.tsx?$/.test(name)) files.push(p)
  }
}
walk(root)
for (const f of files) await import(pathToFileURL(f).href)
