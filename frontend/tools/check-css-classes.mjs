import { readdirSync, readFileSync } from 'node:fs'
import path from 'node:path'
import ts from 'typescript'

/**
 * Extracts every CSS class name defined in a stylesheet's selectors (including
 * nested @layer/@media/@supports blocks and CSS-escaped Tailwind v4 tokens).
 */
export function extractDefinedClasses(css) {
  const clean = css.replace(/\/\*[\s\S]*?\*\//g, '')
  const defined = new Set()
  let i = 0
  const n = clean.length

  function skipStr(q) {
    i++
    while (i < n && clean[i] !== q) {
      if (clean[i] === '\\') i++
      i++
    }
    i++
  }

  function readUntil(stops) {
    const start = i
    while (i < n && !stops.includes(clean[i])) {
      if (clean[i] === '\\') { i += 2; continue }
      if (clean[i] === '"' || clean[i] === "'") {
        skipStr(clean[i])
        continue
      }
      i++
    }
    return clean.slice(start, i)
  }

  function extractFromSelector(sel) {
    const re = /\.((?:\\.|[A-Za-z0-9_-])+)/g
    let m
    while ((m = re.exec(sel)) !== null) {
      const raw = m[1]
      if (/^[0-9]/.test(raw)) continue
      const unescaped = raw
        .replace(/\\([0-9a-fA-F]{1,6})\s?/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
        .replace(/\\(.)/g, '$1')
      defined.add(unescaped)
    }
  }

  function parseBlock(isTopLevel = false) {
    while (i < n) {
      while (i < n && /\s/.test(clean[i])) i++
      if (i >= n) return
      if (clean[i] === '}') {
        i++
        if (isTopLevel) continue
        return
      }
      const prelude = readUntil(['{', ';', '}']).trim()
      if (i >= n) return
      const ch = clean[i]
      if (ch === '}') {
        i++
        if (isTopLevel) continue
        return
      }
      if (ch === ';') {
        i++
        continue
      }
      i++ // '{'
      if (prelude.startsWith('@')) {
        if (/^@(?:media|supports|layer|container|starting-style|scope|document)\b/.test(prelude)) {
          parseBlock()
        } else {
          let depth = 1
          while (i < n && depth > 0) {
            if (clean[i] === '\\') { i += 2; continue }
            if (clean[i] === '"' || clean[i] === "'") {
              skipStr(clean[i])
              continue
            }
            if (clean[i] === '{') depth++
            else if (clean[i] === '}') depth--
            i++
          }
        }
      } else {
        extractFromSelector(prelude)
        let depth = 1
        while (i < n && depth > 0) {
          if (clean[i] === '\\') { i += 2; continue }
          if (clean[i] === '"' || clean[i] === "'") {
            skipStr(clean[i])
            continue
          }
          if (clean[i] === '{') depth++
          else if (clean[i] === '}') depth--
          i++
        }
      }
    }
  }

  parseBlock(true)
  return defined
}

const TW_STANDALONE = new Set([
  'block', 'inline-block', 'inline', 'flex', 'inline-flex', 'table', 'inline-table',
  'table-caption', 'table-cell', 'table-column', 'table-column-group', 'table-footer-group',
  'table-header-group', 'table-row-group', 'table-row', 'flow-root', 'grid', 'inline-grid',
  'contents', 'list-item', 'hidden', 'static', 'fixed', 'absolute', 'relative', 'sticky',
  'visible', 'invisible', 'collapse', 'isolate', 'isolation-auto', 'truncate', 'uppercase',
  'lowercase', 'capitalize', 'normal-case', 'italic', 'not-italic', 'underline', 'overline',
  'line-through', 'no-underline', 'antialiased', 'subpixel-antialiased', 'tabular-nums',
  'lining-nums', 'oldstyle-nums', 'proportional-nums', 'slashed-zero', 'ordinal',
  'diagonal-fractions', 'stacked-fractions', 'sr-only', 'not-sr-only', 'resize',
  'resize-none', 'resize-x', 'resize-y', 'container', 'prose', 'border', 'shadow', 'ring',
  'outline', 'rounded', 'transition', 'transform', 'filter', 'backdrop-filter', 'blur',
  'grayscale', 'invert', 'sepia', 'grow', 'shrink', 'flex-1', 'flex-auto', 'flex-initial',
  'flex-none', 'flex-wrap', 'flex-wrap-reverse', 'flex-nowrap', 'flex-row', 'flex-row-reverse',
  'flex-col', 'flex-col-reverse', 'justify-start', 'justify-end', 'justify-center',
  'justify-between', 'justify-around', 'justify-evenly', 'justify-stretch', 'justify-normal',
  'items-start', 'items-end', 'items-center', 'items-baseline', 'items-stretch',
  'self-auto', 'self-start', 'self-end', 'self-center', 'self-stretch', 'self-baseline',
  'content-start', 'content-end', 'content-center', 'content-between', 'content-around',
  'content-evenly', 'content-baseline', 'content-stretch', 'break-normal', 'break-words',
  'break-all', 'break-keep', 'whitespace-normal', 'whitespace-nowrap', 'whitespace-pre',
  'whitespace-pre-line', 'whitespace-pre-wrap', 'whitespace-break-spaces', 'select-none',
  'select-text', 'select-all', 'select-auto', 'pointer-events-none', 'pointer-events-auto',
  'appearance-none', 'appearance-auto', 'box-border', 'box-content', 'animate-none',
  'animate-spin', 'animate-ping', 'animate-pulse', 'animate-bounce',
])

const TW_PREFIX_RE = /^-?(?:m|mx|my|mt|mr|mb|ml|ms|me|p|px|py|pt|pr|pb|pl|ps|pe|w|h|size|min-w|max-w|min-h|max-h|inset|inset-x|inset-y|top|right|bottom|left|start|end|z|order|col|col-span|col-start|col-end|row|row-span|row-start|row-end|grid-cols|grid-rows|grid-flow|auto-cols|auto-rows|gap|gap-x|gap-y|space-x|space-y|divide|divide-x|divide-y|text|font|leading|tracking|indent|align|decoration|underline-offset|bg|from|via|to|border|border-x|border-y|border-t|border-r|border-b|border-l|rounded|rounded-t|rounded-r|rounded-b|rounded-l|rounded-tl|rounded-tr|rounded-br|rounded-bl|outline|ring|ring-offset|shadow|opacity|mix-blend|bg-blend|blur|brightness|contrast|drop-shadow|hue-rotate|saturate|backdrop-blur|transition|duration|ease|delay|scale|scale-x|scale-y|rotate|translate-x|translate-y|skew-x|skew-y|origin|accent|cursor|caret|scroll|snap|touch|will-change|fill|stroke|overflow|overflow-x|overflow-y|overscroll|object|float|clear|aspect|columns|break-after|break-before|break-inside|place-content|place-items|place-self|justify-items|justify-self|basis|grow|shrink|line-clamp|list|aria|data)-/

const TW_VARIANT_RE = /^(?:hover|focus|focus-visible|focus-within|active|visited|target|first|last|only|odd|even|first-of-type|last-of-type|empty|disabled|enabled|checked|indeterminate|default|required|valid|invalid|in-range|out-of-range|placeholder-shown|autofill|read-only|before|after|first-letter|first-line|marker|selection|file|backdrop|placeholder|sm|md|lg|xl|2xl|max-sm|max-md|max-lg|max-xl|max-2xl|dark|motion-safe|motion-reduce|contrast-more|contrast-less|portrait|landscape|print|rtl|ltr|open|group-hover|group-focus|peer-hover|peer-focus|peer-checked|aria-[a-z0-9_-]+|data-\[[^\]]+\]|\[[^\]]+\]):/

export function isLikelyTailwindClass(tok) {
  if (!tok || tok.length > 80) return false
  if (/[^A-Za-z0-9_:\/\[\]().#%+-]/.test(tok)) return false
  let base = tok
  let hadVariant = false
  while (TW_VARIANT_RE.test(base)) {
    hadVariant = true
    base = base.replace(TW_VARIANT_RE, '')
  }
  if (!base) return false
  if (base === 'group' || base === 'peer') return false
  if (TW_STANDALONE.has(base)) return true
  if (TW_PREFIX_RE.test(base)) return true
  if (hadVariant && /^[a-z]/.test(base)) return true
  return false
}

function collectStringsFromExpr(expr, sourceFile, out) {
  if (!expr) return
  if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) {
    out.push({ text: expr.text, pos: expr.getStart(sourceFile) })
  } else if (ts.isTemplateExpression(expr)) {
    out.push({ text: expr.head.text, pos: expr.head.getStart(sourceFile) })
    for (const span of expr.templateSpans) {
      collectStringsFromExpr(span.expression, sourceFile, out)
      out.push({ text: span.literal.text, pos: span.literal.getStart(sourceFile) })
    }
  } else if (ts.isBinaryExpression(expr)) {
    collectStringsFromExpr(expr.left, sourceFile, out)
    collectStringsFromExpr(expr.right, sourceFile, out)
  } else if (ts.isConditionalExpression(expr)) {
    collectStringsFromExpr(expr.whenTrue, sourceFile, out)
    collectStringsFromExpr(expr.whenFalse, sourceFile, out)
  } else if (ts.isParenthesizedExpression(expr)) {
    collectStringsFromExpr(expr.expression, sourceFile, out)
  } else if (ts.isArrayLiteralExpression(expr)) {
    for (const el of expr.elements) collectStringsFromExpr(el, sourceFile, out)
  } else if (ts.isCallExpression(expr)) {
    if (ts.isPropertyAccessExpression(expr.expression)) {
      collectStringsFromExpr(expr.expression.expression, sourceFile, out)
    }
    for (const arg of expr.arguments) collectStringsFromExpr(arg, sourceFile, out)
  } else if (ts.isObjectLiteralExpression(expr)) {
    for (const prop of expr.properties) {
      if (ts.isPropertyAssignment(prop)) {
        if (ts.isStringLiteral(prop.name)) {
          out.push({ text: prop.name.text, pos: prop.name.getStart(sourceFile) })
        }
        collectStringsFromExpr(prop.initializer, sourceFile, out)
      }
    }
  }
}

export function extractTailwindClassesFromSource(code, filePath = 'sample.tsx') {
  const sf = ts.createSourceFile(
    filePath,
    code,
    ts.ScriptTarget.Latest,
    true,
    filePath.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
  )

  const varInits = new Map()
  const fnNodes = new Map()
  function indexDecls(node) {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      varInits.set(node.name.text, node.initializer)
      if (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer)) {
        fnNodes.set(node.name.text, node.initializer)
      }
    }
    if (ts.isFunctionDeclaration(node) && node.name) {
      fnNodes.set(node.name.text, node)
    }
    ts.forEachChild(node, indexDecls)
  }
  indexDecls(sf)

  const rawChunks = []
  function visit(node) {
    if (ts.isJsxAttribute(node) && /Class(Name)?$/i.test(node.name.text) && node.initializer) {
      if (ts.isStringLiteral(node.initializer)) {
        rawChunks.push({ text: node.initializer.text, pos: node.initializer.getStart(sf) })
      } else if (ts.isJsxExpression(node.initializer) && node.initializer.expression) {
        collectStringsFromExpr(node.initializer.expression, sf, rawChunks)
        function resolveRefs(n) {
          if (ts.isIdentifier(n) && varInits.has(n.text)) {
            collectStringsFromExpr(varInits.get(n.text), sf, rawChunks)
          }
          if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && fnNodes.has(n.expression.text)) {
            const fn = fnNodes.get(n.expression.text)
            if (ts.isArrowFunction(fn) && !ts.isBlock(fn.body)) {
              collectStringsFromExpr(fn.body, sf, rawChunks)
            } else {
              function scanReturns(rn) {
                if (ts.isReturnStatement(rn) && rn.expression) {
                  collectStringsFromExpr(rn.expression, sf, rawChunks)
                }
                ts.forEachChild(rn, scanReturns)
              }
              scanReturns(fn)
            }
          }
          ts.forEachChild(n, resolveRefs)
        }
        resolveRefs(node.initializer.expression)
      }
    }
    if (
      ts.isPropertyAssignment(node) &&
      ts.isIdentifier(node.name) &&
      /^(className|badge|tone|cls|pill|dot|bar|chip|track|knob|classes)$/.test(node.name.text)
    ) {
      collectStringsFromExpr(node.initializer, sf, rawChunks)
    }
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      /(Class|Classes|Cls|Badge|Tone|Pill|Btn|Track|Knob)$/i.test(node.name.text) &&
      node.initializer
    ) {
      collectStringsFromExpr(node.initializer, sf, rawChunks)
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)

  const found = []
  for (const chunk of rawChunks) {
    const line = sf.getLineAndCharacterOfPosition(chunk.pos).line + 1
    for (const tok of chunk.text.split(/\s+/)) {
      if (!tok || !isLikelyTailwindClass(tok)) continue
      found.push({ cls: tok, line })
    }
  }
  return found
}

function walkTsFiles(dir, out = []) {
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name)
    if (ent.isDirectory()) {
      if (ent.name === 'mock' || ent.name === 'test-runner') continue
      walkTsFiles(full, out)
    } else if (/\.tsx?$/.test(ent.name) && !/\.test\.tsx?$/.test(ent.name)) {
      out.push(full)
    }
  }
  return out
}

export function findMissingTailwindClasses(srcDir, cssPath) {
  const defined = extractDefinedClasses(readFileSync(cssPath, 'utf8'))
  const missing = new Map()
  for (const file of walkTsFiles(srcDir)) {
    const rel = path.relative(srcDir, file)
    const entries = extractTailwindClassesFromSource(readFileSync(file, 'utf8'), file)
    for (const { cls, line } of entries) {
      if (!defined.has(cls)) {
        if (!missing.has(cls)) missing.set(cls, new Set())
        missing.get(cls).add(rel + ':' + line)
      }
    }
  }
  return Array.from(missing.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([cls, locs]) => ({ cls, locations: Array.from(locs) }))
}

export function findMissingRepoTailwindClasses() {
  const here = path.dirname(new URL(import.meta.url).pathname)
  const srcDir = path.resolve(here, '..', 'src')
  const cssPath = path.join(srcDir, 'index.css')
  return findMissingTailwindClasses(srcDir, cssPath)
}
