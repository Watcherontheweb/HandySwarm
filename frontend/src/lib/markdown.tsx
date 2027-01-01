import { Fragment, useEffect, useState, type ReactNode } from 'react'
import { Check, Copy } from '../lib/icons'
import hljs, { language } from './ui/highlight'
const javascript = language('javascript')
const typescript = language('typescript')
const json = language('json')
const bash = language('bash')
const python = language('python')
const rust = language('rust')
const go = language('go')
const java = language('java')
const csharp = language('csharp')
const c = language('c')
const cpp = language('cpp')
const css = language('css')
const xml = language('xml')
const sql = language('sql')
const yaml = language('yaml')
const markdown = language('markdown')
const diff = language('diff')
import { useT } from './i18n'

/** Chat markdown rendered as React nodes. Only http and https links become anchors. */

type LanguageFn = import('./ui/highlight').LanguageFn

function register(name: string, language: LanguageFn, aliases: string[] = []) {
  hljs.registerLanguage(name, language)
  if (aliases.length > 0) hljs.registerAliases(aliases, { languageName: name })
}

register('javascript', javascript, ['js', 'jsx', 'mjs'])
register('typescript', typescript, ['ts', 'tsx'])
register('json', json)
register('bash', bash, ['sh', 'shell', 'zsh', 'console'])
register('python', python, ['py'])
register('rust', rust, ['rs'])
register('go', go, ['golang'])
register('java', java)
register('csharp', csharp, ['cs', 'c#'])
register('c', c)
register('cpp', cpp, ['c++', 'cc', 'hpp'])
register('css', css)
register('xml', xml, ['html', 'svg'])
register('sql', sql)
register('yaml', yaml, ['yml'])
register('markdown', markdown, ['md'])
register('diff', diff)

const LAZY_LANGS: Record<string, { label: string; aliases?: string[]; load: () => Promise<{ default: LanguageFn }> }> = {
  php: { label: 'PHP', load: () => Promise.resolve({ default: language('php') }) },
  ruby: { label: 'Ruby', aliases: ['rb'], load: () => Promise.resolve({ default: language('ruby') }) },
  kotlin: { label: 'Kotlin', aliases: ['kt'], load: () => Promise.resolve({ default: language('kotlin') }) },
  swift: { label: 'Swift', load: () => Promise.resolve({ default: language('swift') }) },
  scala: { label: 'Scala', load: () => Promise.resolve({ default: language('scala') }) },
  lua: { label: 'Lua', load: () => Promise.resolve({ default: language('lua') }) },
  perl: { label: 'Perl', aliases: ['pl'], load: () => Promise.resolve({ default: language('perl') }) },
  r: { label: 'R', load: () => Promise.resolve({ default: language('r') }) },
  dart: { label: 'Dart', load: () => Promise.resolve({ default: language('dart') }) },
  dockerfile: { label: 'Dockerfile', aliases: ['docker'], load: () => Promise.resolve({ default: language('dockerfile') }) },
  nginx: { label: 'nginx', load: () => Promise.resolve({ default: language('nginx') }) },
  ini: { label: 'INI / TOML', aliases: ['toml'], load: () => Promise.resolve({ default: language('ini') }) },
  powershell: { label: 'PowerShell', aliases: ['ps', 'ps1'], load: () => Promise.resolve({ default: language('powershell') }) },
  makefile: { label: 'Makefile', aliases: ['make', 'mk'], load: () => Promise.resolve({ default: language('makefile') }) },
  graphql: { label: 'GraphQL', aliases: ['gql'], load: () => Promise.resolve({ default: language('graphql') }) },
  haskell: { label: 'Haskell', aliases: ['hs'], load: () => Promise.resolve({ default: language('haskell') }) },
  elixir: { label: 'Elixir', aliases: ['ex', 'exs'], load: () => Promise.resolve({ default: language('elixir') }) },
  erlang: { label: 'Erlang', aliases: ['erl'], load: () => Promise.resolve({ default: language('erlang') }) },
  clojure: { label: 'Clojure', aliases: ['clj'], load: () => Promise.resolve({ default: language('clojure') }) },
  objectivec: { label: 'Objective-C', aliases: ['objc', 'objective-c'], load: () => Promise.resolve({ default: language('objectivec') }) },
  scss: { label: 'SCSS', aliases: ['sass'], load: () => Promise.resolve({ default: language('scss') }) },
  less: { label: 'Less', load: () => Promise.resolve({ default: language('less') }) },
  vbnet: { label: 'VB.NET', aliases: ['vb'], load: () => Promise.resolve({ default: language('vbnet') }) },
  matlab: { label: 'MATLAB', load: () => Promise.resolve({ default: language('matlab') }) },
  julia: { label: 'Julia', aliases: ['jl'], load: () => Promise.resolve({ default: language('julia') }) },
  protobuf: { label: 'Protobuf', aliases: ['proto'], load: () => Promise.resolve({ default: language('protobuf') }) },
  http: { label: 'HTTP', load: () => Promise.resolve({ default: language('http') }) },
  latex: { label: 'LaTeX', aliases: ['tex'], load: () => Promise.resolve({ default: language('latex') }) },
  wasm: { label: 'WebAssembly', aliases: ['wat'], load: () => Promise.resolve({ default: language('wasm') }) },
}

const pendingLanguages = new Map<string, Promise<void>>()

function lazyKey(lang: string): string | null {
  if (Object.prototype.hasOwnProperty.call(LAZY_LANGS, lang)) return lang
  for (const name of Object.keys(LAZY_LANGS)) {
    if (LAZY_LANGS[name].aliases?.includes(lang)) return name
  }
  return null
}

export function ensureLanguage(lang: string): Promise<void> | null {
  const key = lazyKey(lang)
  if (!key || hljs.getLanguage(key)) return null
  const existing = pendingLanguages.get(key)
  if (existing) return existing
  const loading = LAZY_LANGS[key].load().then((mod) => {
    hljs.registerLanguage(key, mod.default)
    const aliases = LAZY_LANGS[key].aliases
    if (aliases) hljs.registerAliases(aliases, { languageName: key })
  }).catch(() => {
    pendingLanguages.delete(key)
  })
  pendingLanguages.set(key, loading)
  return loading
}

export interface MarkdownOptions {
  blocks?: boolean
}

type ListItem = { text: string; more: string[]; children: ListItem[]; ordered: boolean; start: number }
type Counter = { n: number }

function nextKey(counter: Counter): string {
  const key = 'b' + counter.n
  counter.n += 1
  return key
}

export function renderMarkdown(src: string, opts: MarkdownOptions = {}): ReactNode {
  const blocks = opts.blocks ?? true
  const counter: Counter = { n: 0 }
  const out: ReactNode[] = []
  for (const part of src.split(/(```[\s\S]*?```)/g)) {
    const fenced = part.startsWith('```') && part.endsWith('```') && part.length >= 6
    if (!fenced) {
      if (part) out.push(...renderLines(part.split('\n'), blocks, counter))
      continue
    }
    let inner = part.slice(3, -3)
    let lang = ''
    const match = /^([a-zA-Z0-9_+#-]*)\n/.exec(inner)
    if (match) {
      lang = match[1].toLowerCase()
      inner = inner.slice(match[0].length)
    }
    if (inner.endsWith('\n')) inner = inner.slice(0, -1)
    out.push(<CodeBlock key={nextKey(counter)} code={inner} lang={lang} />)
  }
  return <>{out}</>
}

function startsBlock(line: string): boolean {
  return /^\s*(?:[-*+]|\d{1,3}[.)])\s+\S/.test(line)
    || /^(#{1,3})\s+/.test(line)
    || line.startsWith('>')
    || /^\s*\|/.test(line)
    || /^-#\s+/.test(line)
}

function tableCells(line: string): string[] {
  return line.trim().replace(/^\|/, '').replace(/\|$/, '').split(/(?<!\\)\|/).map((cell) => cell.trim().replace(/\\\|/g, '|'))
}

function alignOf(cell: string): 'left' | 'center' | 'right' {
  if (/^:-+:$/.test(cell)) return 'center'
  if (/^-+:$/.test(cell)) return 'right'
  return 'left'
}

function renderLines(lines: string[], blocks: boolean, counter: Counter): ReactNode[] {
  const out: ReactNode[] = []
  let previousWasPlain = false
  const pushPlain = (node: ReactNode) => {
    if (previousWasPlain) out.push(<br key={nextKey(counter)} />)
    out.push(node)
    previousWasPlain = true
  }

  let index = 0
  while (index < lines.length) {
    const line = lines[index]
    const heading = blocks ? /^(#{1,3})\s+(.+)$/.exec(line) : null
    if (heading) {
      const Tag = ('h' + heading[1].length) as 'h1' | 'h2' | 'h3'
      out.push(<Tag key={nextKey(counter)}>{renderInline(heading[2])}</Tag>)
      previousWasPlain = false
      index += 1
      continue
    }

    const separator = index + 1 < lines.length && /^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?\s*$/.test(lines[index + 1])
    if (blocks && /^\s*\|.*\|\s*$/.test(line) && separator) {
      const head = tableCells(line)
      const align = tableCells(lines[index + 1]).map(alignOf)
      const rows: string[][] = []
      index += 2
      while (index < lines.length && /^\s*\|.*\|\s*$/.test(lines[index])) {
        rows.push(tableCells(lines[index]))
        index += 1
      }
      out.push(
        <table key={nextKey(counter)}>
          <thead>
            <tr>{head.map((cell, column) => <th key={column} style={{ textAlign: align[column] ?? 'left' }}>{renderInline(cell)}</th>)}</tr>
          </thead>
          <tbody>
            {rows.map((row, rowIndex) => (
              <tr key={rowIndex}>
                {head.map((_, column) => <td key={column} style={{ textAlign: align[column] ?? 'left' }}>{renderInline(row[column] ?? '')}</td>)}
              </tr>
            ))}
          </tbody>
        </table>,
      )
      previousWasPlain = false
      continue
    }

    const subtext = blocks ? /^-#\s+(.+)$/.exec(line) : null
    if (subtext) {
      out.push(<span key={nextKey(counter)} className="subtext">{renderInline(subtext[1])}</span>)
      previousWasPlain = false
      index += 1
      continue
    }

    if (blocks && /^>>>\s?/.test(line)) {
      const rest = [line.replace(/^>>>\s?/, ''), ...lines.slice(index + 1)]
      out.push(<blockquote key={nextKey(counter)}>{renderLines(rest, true, counter)}</blockquote>)
      previousWasPlain = false
      break
    }

    if (/^>\s?/.test(line)) {
      const quoted: string[] = []
      while (index < lines.length && /^>\s?/.test(lines[index]) && !lines[index].startsWith('>>>')) {
        quoted.push(lines[index].replace(/^>\s?/, ''))
        index += 1
      }
      out.push(<blockquote key={nextKey(counter)}>{renderLines(quoted, blocks, counter)}</blockquote>)
      previousWasPlain = false
      continue
    }

    if (blocks && /^\s{0,3}(?:[-*+]|\d{1,3}[.)])\s+\S/.test(line)) {
      const items: ListItem[] = []
      let last: ListItem | undefined
      while (index < lines.length) {
        const itemMatch = /^(\s*)([-*+]|\d{1,3}[.)])\s+(.*)$/.exec(lines[index])
        if (itemMatch) {
          const item: ListItem = {
            text: itemMatch[3],
            more: [],
            children: [],
            ordered: /\d/.test(itemMatch[2]),
            start: parseInt(itemMatch[2], 10) || 1,
          }
          if (itemMatch[1].length >= 2 && items.length > 0) items[items.length - 1].children.push(item)
          else items.push(item)
          last = item
          index += 1
          continue
        }
        if (last && lines[index].trim() && !startsBlock(lines[index])) {
          last.more.push(lines[index].trim())
          index += 1
          continue
        }
        break
      }
      out.push(renderList(items, counter))
      previousWasPlain = false
      continue
    }

    pushPlain(<Fragment key={nextKey(counter)}>{renderInline(line)}</Fragment>)
    index += 1
  }
  return out
}

function renderList(items: ListItem[], counter: Counter): ReactNode {
  const ordered = items[0].ordered
  const start = ordered && items[0].start !== 1 ? items[0].start : undefined
  const children = items.map((item) => renderItem(item, counter))
  if (ordered) return <ol key={nextKey(counter)} start={start}>{children}</ol>
  return <ul key={nextKey(counter)}>{children}</ul>
}

function renderItem(item: ListItem, counter: Counter): ReactNode {
  return (
    <li key={nextKey(counter)}>
      {renderInline(item.text)}
      {item.more.map((line) => <Fragment key={nextKey(counter)}><br />{renderInline(line)}</Fragment>)}
      {item.children.length > 0 && renderList(item.children, counter)}
    </li>
  )
}
const INLINE_SRC = [
  '\\\\[\\\\`*_~|#>\\-\\[\\]()<]',             // escape
  '``[^\\n]+?``|`[^`\\n]+`',                    // code (double backtick may contain single ones)
  '\\|\\|[\\s\\S]+?\\|\\|',                     // spoiler
  '@everyone|@here',
  '@(?:Mr |Young )?[A-Z][A-Za-z]+(?: Helper)?',  // @Display Name mentions
  '\\*\\*\\*(?=\\S)[\\s\\S]+?(?<=\\S)\\*\\*\\*', // bold italic
  '\\*\\*(?=\\S)[\\s\\S]+?(?<=\\S)\\*\\*',      // bold
  '__(?=\\S)[\\s\\S]+?(?<=\\S)__',              // underline
  '~~(?=\\S)[\\s\\S]+?(?<=\\S)~~',              // strike
  '\\*(?=\\S)[^*\\n]+?(?<=\\S)\\*',             // italic
  '(?<![\\w])_(?=\\S)[^_\\n]+?(?<=\\S)_(?![\\w])', // italic (underscore, word-bounded)
  '\\[[^\\]\\n]+\\]\\(https?:\\/\\/[^\\s)]+\\)', // masked link
  '<https?:\\/\\/[^\\s>]+>',                    // bracketed link
  'https?:\\/\\/[^\\s<]+',                      // bare url
].join('|')

export function renderInline(text: string, opts: { noLinks?: boolean } = {}): ReactNode[] {
  const nodes: ReactNode[] = []
  const pattern = new RegExp(INLINE_SRC, 'gu')
  let cursor = 0
  let key = 0
  let match: RegExpExecArray | null
  while ((match = pattern.exec(text))) {
    if (match.index > cursor) nodes.push(text.slice(cursor, match.index))
    const token = match[0]
    const linkToken = /^\[[^\]]+\]\(https?:/.test(token) || /^<https?:\/\//.test(token) || /^https?:\/\//.test(token)
    if (opts.noLinks && linkToken) {
      nodes.push(token)
      cursor = match.index + token.length
      continue
    }
    key += 1
    if (token.startsWith('\\')) nodes.push(token.slice(1))
    else if (token.startsWith('``')) nodes.push(<code key={key}>{token.slice(2, -2)}</code>)
    else if (token.startsWith('`')) nodes.push(<code key={key}>{token.slice(1, -1)}</code>)
    else if (token.startsWith('||')) nodes.push(<Spoiler key={key}>{renderInline(token.slice(2, -2))}</Spoiler>)
    else if (token.startsWith('@')) nodes.push(<span key={key} className="mention" data-mention={token.slice(1)}>{token}</span>)
    else if (token.startsWith('***')) nodes.push(<strong key={key}><em>{renderInline(token.slice(3, -3))}</em></strong>)
    else if (token.startsWith('**')) nodes.push(<strong key={key}>{renderInline(token.slice(2, -2))}</strong>)
    else if (token.startsWith('__')) nodes.push(<u key={key}>{renderInline(token.slice(2, -2))}</u>)
    else if (token.startsWith('~~')) nodes.push(<s key={key}>{renderInline(token.slice(2, -2))}</s>)
    else if (token.startsWith('*') || token.startsWith('_')) nodes.push(<em key={key}>{renderInline(token.slice(1, -1))}</em>)
    else if (token.startsWith('[')) {
      const link = /^\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)$/.exec(token)!
      nodes.push(<a key={key} href={link[2]} title={link[2]} target="_blank" rel="noopener noreferrer">{renderInline(link[1], { noLinks: true })}</a>)
    } else if (token.startsWith('<')) {
      const url = token.slice(1, -1)
      nodes.push(<a key={key} href={url} target="_blank" rel="noopener noreferrer">{url}</a>)
    } else if (!/^https?:/.test(token)) {
      nodes.push(token)
    } else {
      const trimmed = token.replace(/[.,;:!?'\"]+$/, '').replace(/\)+$/, (ending) => (token.includes('(') ? ending : ''))
      nodes.push(<a key={key} href={trimmed} target="_blank" rel="noopener noreferrer">{trimmed}</a>)
      if (trimmed.length < token.length) nodes.push(token.slice(trimmed.length))
    }
    cursor = match.index + token.length
  }
  if (cursor < text.length) nodes.push(text.slice(cursor))
  return nodes
}

function Spoiler({ children }: { children: ReactNode }) {
  const t = useT()
  const [open, setOpen] = useState(false)
  return (
    <span
      className={'spoiler' + (open ? ' open' : '')}
      role="button"
      tabIndex={0}
      aria-label={open ? undefined : t('Spoiler')}
      title={open ? undefined : t('Click to reveal')}
      onClick={(event) => { if (!open) { event.stopPropagation(); setOpen(true) } }}
      onKeyDown={(event) => {
        if (!open && (event.key === 'Enter' || event.key === ' ')) {
          event.preventDefault()
          setOpen(true)
        }
      }}
    >
      {children}
    </span>
  )
}

const LANG_LABELS: Record<string, string> = {
  javascript: 'JavaScript', typescript: 'TypeScript', json: 'JSON', bash: 'Shell', python: 'Python',
  rust: 'Rust', go: 'Go', java: 'Java', csharp: 'C#', c: 'C', cpp: 'C++', css: 'CSS', xml: 'HTML',
  sql: 'SQL', yaml: 'YAML', markdown: 'Markdown', diff: 'Diff',
}

function CodeBlock({ code, lang }: { code: string; lang: string }) {
  const t = useT()
  const [copied, setCopied] = useState(false)
  const [, bump] = useState(0)
  const pending = lang ? ensureLanguage(lang) : null
  useEffect(() => {
    let live = true
    pending?.then(() => { if (live) bump((value) => value + 1) })
    return () => { live = false }
  }, [pending])

  const registeredName = lang ? hljs.getLanguage(lang)?.name ?? null : null
  const labels: Record<string, string> = { ...LANG_LABELS }
  for (const [name, info] of Object.entries(LAZY_LANGS)) labels[name] = info.label
  const canonical = registeredName
    ? Object.keys(labels).find((name) => hljs.getLanguage(name)?.name === registeredName) ?? null
    : null
  const html = canonical ? hljs.highlight(code, { language: canonical, ignoreIllegals: true }).value : null

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(code)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch {
      /* clipboard unavailable */
    }
  }

  return (
    <div className="codeblock" data-lang={canonical ?? lang ?? ''}>
      <div className="codeblock-head">
        <span>{canonical ? labels[canonical] : lang || t('Code')}</span>
        <button type="button" onClick={copy} title={t('Copy code')} className="codeblock-copy">
          {copied ? <Check size={13} /> : <Copy size={13} />}
          <span>{copied ? t('Copied') : t('Copy')}</span>
        </button>
      </div>
      <pre>{html !== null ? <code className="hljs" dangerouslySetInnerHTML={{ __html: html }} /> : <code>{code}</code>}</pre>
    </div>
  )
}
