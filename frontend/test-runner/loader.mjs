import { readFileSync } from 'node:fs'
import { fileURLToPath, pathToFileURL } from 'node:url'
import path from 'node:path'

const ui = new URL('../.bundle-tests/lib/ui/', import.meta.url)
const reactAlias = {
  react: new URL('react.js', ui).href,
  'react/jsx-runtime': new URL('jsx-runtime.js', ui).href,
  'react/jsx-dev-runtime': new URL('jsx-runtime.js', ui).href,
  'react-dom': new URL('dom.js', ui).href,
  'react-dom/client': new URL('client.js', ui).href,
  'react-dom/server': new URL('server.js', ui).href,
}

export async function resolve(specifier, context, next) {
  if (reactAlias[specifier]) return { url: reactAlias[specifier], shortCircuit: true }

  if (specifier === 'vitest') {
    return { url: new URL('./vitest-shim.mjs', import.meta.url).href, shortCircuit: true }
  }
  if (specifier.includes('?raw')) {
    const clean = specifier.replace(/\?raw$/, '')
    const parent = context.parentURL ? fileURLToPath(context.parentURL) : process.cwd()
    let abs = path.resolve(path.dirname(parent), clean)
    abs = abs.replace('/.bundle-tests/', '/src/')
    return { url: pathToFileURL(abs).href + '?raw', shortCircuit: true }
  }
  try {
    return await next(specifier, context)
  } catch (err) {
    if (specifier.startsWith('.') && !path.extname(specifier)) {
      for (const ext of ['.ts', '.tsx', '.js', '.mjs']) {
        try { return await next(specifier + ext, context) } catch {}
      }
    }
    throw err
  }
}

export async function load(url, context, next) {
  if (url.includes('?raw')) {
    const file = fileURLToPath(url.split('?')[0])
    const text = readFileSync(file, 'utf8')
    return { format: 'module', shortCircuit: true, source: 'export default ' + JSON.stringify(text) }
  }
  return next(url, context)
}
