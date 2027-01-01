import { readdirSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

/** Read source files listed by a test, relative to the test file. */
export function rawGlob(metaUrl: string, patterns: string | string[], _opts?: unknown): Record<string, string> {
  let dir = path.dirname(fileURLToPath(metaUrl))
  dir = dir.replace(`${path.sep}.bundle-tests${path.sep}`, `${path.sep}src${path.sep}`)
  if (dir.endsWith(`${path.sep}.bundle-tests`)) dir = dir.slice(0, -'.bundle-tests'.length) + 'src'
  const list = Array.isArray(patterns) ? patterns : [patterns]
  const out: Record<string, string> = {}
  for (const pattern of list) {
    out[pattern] = readFileSync(path.resolve(dir, pattern), 'utf8')
  }
  return out
}


/** All UI source files, for translation coverage checks. */
export function uiSources(metaUrl: string): Record<string, string> {
  let dir = path.dirname(fileURLToPath(metaUrl))
  dir = dir.replace(path.sep + '.bundle-tests', path.sep + 'src')
  const start = dir.lastIndexOf(path.sep + 'src')
  dir = dir.slice(0, start + 4)
  const out: Record<string, string> = {}
  const walk = (d: string) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const f = path.join(d, e.name)
      if (e.isDirectory()) {
        if (e.name !== 'mock') walk(f)
      } else if (/\.tsx?$/.test(e.name) && !/\.test\.tsx?$/.test(e.name)) {
        out[path.relative(dir, f).split(path.sep).join('/')] = readFileSync(f, 'utf8')
      }
    }
  }
  walk(dir)
  return out
}
