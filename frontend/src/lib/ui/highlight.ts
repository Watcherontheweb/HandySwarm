// Clean-room syntax highlighter. Emits the same class names the stylesheet already colors.

export type LanguageFn = (hljs?: unknown) => { name?: string; keywords?: string }

type Lang = { name: string; keywords: Set<string> }

const languages = new Map<string, Lang>()
const aliases = new Map<string, string>()

function escapeHtml(s: string) {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
}

function words(text: string) {
  return new Set(text.split(/\s+/).filter(Boolean))
}

const COMMON = 'if else for while return break continue switch case default function class const let var new try catch finally throw import export from as async await true false null undefined'

export function registerLanguage(name: string, fn: LanguageFn) {
  const def = fn() || {}
  languages.set(name, { name: def.name || name, keywords: words((def.keywords || '') + ' ' + COMMON) })
}

export function registerAliases(list: string[], opts: { languageName: string }) {
  for (const a of list) aliases.set(a, opts.languageName)
}

export function getLanguage(name: string): { name: string } | undefined {
  const key = aliases.get(name) || name
  const lang = languages.get(key)
  return lang ? { name: lang.name } : undefined
}

function span(cls: string, text: string) {
  return '<span class="' + cls + '">' + escapeHtml(text) + '</span>'
}

export function highlight(code: string, opts: { language: string; ignoreIllegals?: boolean }) {
  const key = aliases.get(opts.language) || opts.language
  const lang = languages.get(key)
  const keywords = lang?.keywords || words(COMMON)
  let out = ''
  let i = 0
  const n = code.length
  while (i < n) {
    const c = code[i]
    const two = code.slice(i, i + 2)
    if (two === '//' || (c === '#' && (i === 0 || code[i - 1] === '\n') && key !== 'css')) {
      let j = code.indexOf('\n', i)
      if (j < 0) j = n
      out += span('hljs-comment', code.slice(i, j))
      i = j
      continue
    }
    if (two === '/*') {
      let j = code.indexOf('*/', i + 2)
      j = j < 0 ? n : j + 2
      out += span('hljs-comment', code.slice(i, j))
      i = j
      continue
    }
    if (c === '"' || c === "'" || c === '`') {
      let j = i + 1
      while (j < n && code[j] !== c) {
        if (code[j] === '\\') j++
        j++
      }
      j = Math.min(n, j + 1)
      out += span('hljs-string', code.slice(i, j))
      i = j
      continue
    }
    if (/[0-9]/.test(c)) {
      let j = i + 1
      while (j < n && /[0-9a-fA-FxX._]/.test(code[j])) j++
      out += span('hljs-number', code.slice(i, j))
      i = j
      continue
    }
    if (/[A-Za-z_]/.test(c)) {
      let j = i + 1
      while (j < n && /[A-Za-z0-9_]/.test(code[j])) j++
      const word = code.slice(i, j)
      out += keywords.has(word) ? span('hljs-keyword', word) : escapeHtml(word)
      i = j
      continue
    }
    out += escapeHtml(c)
    i++
  }
  return { value: out }
}

const hljs = { registerLanguage, registerAliases, getLanguage, highlight }
export default hljs

export function language(name: string, keywords = ''): LanguageFn {
  return () => ({ name, keywords })
}
