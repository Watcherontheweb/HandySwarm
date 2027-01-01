import { existsSync } from 'node:fs'
import { fileURLToPath, pathToFileURL } from 'node:url'
export async function resolve(specifier, context, next) {
  if (specifier.startsWith('.') && !path.extname(specifier)) {
    const base = new URL(specifier, context.parentURL)
    for (const ext of ['.js', '.mjs']) {
      const candidate = fileURLToPath(base) + ext
      if (existsSync(candidate)) return { url: pathToFileURL(candidate).href, shortCircuit: true }
    }
  }
  return next(specifier, context)
}
import path from 'node:path'
