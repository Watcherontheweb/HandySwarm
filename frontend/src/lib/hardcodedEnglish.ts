import ts from 'typescript'


// Catches user-visible English written directly into the UI instead of going through t().

const ATTRS = new Set(['placeholder', 'title', 'aria-label', 'alt', 'aria-placeholder', 'aria-description', 'aria-valuetext', 'aria-roledescription', 'label'])
const MESSAGE_CALLS = /^(pushToast|toast|showToast|addToast|setBanner|showBanner|pushBanner|setError|setNotice|setMessage|setMsg|confirm|alert|prompt|window\.confirm|window\.alert|window\.prompt)$/
const TRANSLATORS = new Set(['t', 'tr', 'translate', 'translateSystem'])

// Real technical tokens that stay as written: model and product names, quant labels, units,
// identifiers, URLs, file names, and example values shown in placeholders.
const ALLOWED_TEXT = new Set([
  'e.g. qwen4',
  'HandySwarm 0.1 alpha',
  'fireworks, together, deepinfra',
  '{}ms',
  'Zzz',
  'ms (',
  'owner-1, member-2',
  'SHA-256:',
  '{} GB',
  '{} GB ({}x)',
  '{} ({} GB)',
  'GB',
  '{} (PID {})',
  'app-{}',
  'coder-bot, research-bot',
  'README.md, benchmark-card.json, adapter-metadata.json',
  'UD-Q4_K_XL',
])

// Strings that are translation keys or built-in descriptions looked up through t() where displayed.
const TRANSLATED_LATER = new Set([
  'All Hubs',
  'Workspace',
  'Rooms',
  'Agents & jobs',
  'Family & safety',
  'Headless Hermes reference adapter.',
  'Headless OpenClaw reference adapter.',
  'Headless OpenCode reference adapter.',
])

const TECH = /^(?:HandySwarm|Hermes|OpenClaw|OpenCode|OpenRouter|Ollama|LM Studio|vLLM|Honcho|Piper|Kokoro|XTTS|Hugging Face|llama\.cpp|CPU|GPU|RAM|VRAM|API|MCP|SHA-256|Ed25519|Tor|GGUF|JSON|HTTP|HTTPS|URL|ID|OK|AI|Ctrl|Shift|Alt|Enter|Esc|Tab)$/

function isEnglish(text: string): boolean {
  const s = text.replace(/\s+/g, ' ').trim()
  if (!/[A-Za-z]{2,}/.test(s)) return false
  if (ALLOWED_TEXT.has(s) || TRANSLATED_LATER.has(s) || TECH.test(s)) return false
  if (/^[a-z0-9_\-:.\/]+$/.test(s)) return false
  if (s.split(' ').every((w) => /^[a-z0-9_:./\[\]()%#!-]+$/.test(w) && /[-:/]/.test(w))) return false
  if (/^(https?:|\/|\.\/|#)/.test(s)) return false
  if (/^[A-Z0-9_]+$/.test(s)) return false
  return true
}

export type Hit = { file: string; line: number; kind: string; text: string }

function calleeName(e: ts.Expression): string {
  return e.getText()
}

function literals(node: ts.Node, out: string[], translated = false) {
  if (ts.isJsxAttribute(node) || ts.isJsxAttributes(node)) return
  if (ts.isBinaryExpression(node) && [ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.EqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken].includes(node.operatorToken.kind)) return
  if (ts.isCallExpression(node) && TRANSLATORS.has(calleeName(node.expression))) translated = true
  if (!translated) {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) out.push(node.text)
    else if (ts.isTemplateExpression(node)) out.push(node.head.text + node.templateSpans.map((s) => '{}' + s.literal.text).join(''))
  }
  ts.forEachChild(node, (c) => literals(c, out, translated))
}

export function findHardcodedEnglish(sources: Record<string, string>): Hit[] {
  const hits: Hit[] = []
  for (const [rel, src] of Object.entries(sources)) {
    if (/\.d\.ts$/.test(rel) || /^lib\/locales\.ts$|^lib\/locale/.test(rel)) continue
    const sf = ts.createSourceFile(rel, src, ts.ScriptTarget.Latest, true, rel.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS)
    const add = (node: ts.Node, kind: string, text: string) => {
      hits.push({ file: rel, line: sf.getLineAndCharacterOfPosition(node.getStart()).line + 1, kind, text: text.replace(/\s+/g, ' ').trim() })
    }
    const visit = (node: ts.Node) => {
      if (ts.isJsxText(node)) {
        if (isEnglish(node.text)) add(node, 'jsx-text', node.text)
      } else if (ts.isJsxAttribute(node)) {
        const name = node.name.getText()
        if (ATTRS.has(name) && node.initializer) {
          const init = node.initializer
          const out: string[] = []
          if (ts.isStringLiteral(init)) out.push(init.text)
          else if (ts.isJsxExpression(init) && init.expression) literals(init.expression, out)
          for (const s of out) if (isEnglish(s)) add(node, 'attr:' + name, s)
        }
      } else if (ts.isJsxExpression(node) && node.expression && (ts.isJsxElement(node.parent) || ts.isJsxFragment(node.parent))) {
        const out: string[] = []
        literals(node.expression, out)
        for (const s of out) if (isEnglish(s)) add(node, 'jsx-expr', s)
      } else if (ts.isCallExpression(node) && MESSAGE_CALLS.test(calleeName(node.expression)) && node.arguments.length) {
        const out: string[] = []
        for (const a of node.arguments) literals(a, out)
        for (const s of out) if (isEnglish(s)) add(node, 'message:' + calleeName(node.expression), s)
      }
      ts.forEachChild(node, visit)
    }
    visit(sf)
  }
  return hits
}

