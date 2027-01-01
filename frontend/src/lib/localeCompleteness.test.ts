import { describe, expect, it } from 'vitest'
import { uiSources } from '../testRaw'
import { getLocale, setLocale, t, type LocaleCode } from './i18n'
import { EN_MESSAGES, LOCALE_CATALOGUES } from './locales'
import { ZH_EXTRA } from './localeZhExtra'

// Names, units, and technical tokens that are written the same way in every bundled language.
const SAME_IN_EVERY_LANGUAGE = new Set([
  'Less', 'Libre Hardware Monitor', 'LM Studio', 'vLLM', 'HWiNFO',
  'CPU', 'GPU', 'RAM', 'VRAM', 'Tor', 'ConvSync', 'Hermes', 'OpenClaw', 'OpenCode', 'Hugging Face', 'Hey Swarm',
  'Clojure', 'Dart', 'Dockerfile', 'Ed25519', 'Elixir', 'Erlang', 'GraphQL', 'Haskell', 'Julia', 'Kotlin', 'LaTeX',
  'Lua', 'MATLAB', 'Grok Bot', 'Makefile', 'Objective-C', 'PHP', 'Perl', 'PowerShell', 'Protobuf', 'Ruby', 'SCSS', 'Scala',
  'Swift', 'VB.NET', 'WebAssembly', 'nginx', 'INI / TOML', 'Piper · Kokoro · XTTS · Private',
])

// Words spelled the same in English and in that language, plus technical tokens, identifiers, and names.
const SAME_IN_LOCALE: Record<string, string[]> = {
  fr: ['Image', 'Destination', 'Microphone', 'questions', '1 minute', '5 minutes', '10 minutes', '15 minutes', '30 minutes', 'Strict', 'local', 'piper', 'Position', 'Local', 'ID', 'WebAssembly', 'Avatar', 'Less', 'Objective-C', 'OpenClaw', 'OpenCode', 'Ruby', 'Scala', 'Swift', 'Terminal', 'Dart', 'Dockerfile', 'Elixir', 'Hermes', 'Julia', 'Option', 'GPU / VRAM', 'Argument', 'Spoiler', 'Code', 'Minutes', 'Conversations', 'Agents', 'Question', 'Mode', 'Point', 'Action', 'Score', 'Suite', 'suite', 'Date', 'Versions', 'Provenance', 'Conversation', 'Participants', 'quorum', 'source', 'Agent', 'HTTP', 'Parent', 'Sites', 'min', 'Actions', 'Habitat', 'Bots', 'Bot', 'Direct', 'Vision', 'forum', 'Bandana'],
  ja: ['kokoro', 'piper', 'Tor', 'GB VRAM', 'WebAssembly', 'Kotlin', 'LaTeX', 'Less', 'Lua', 'Makefile', 'Objective-C', 'OpenClaw', 'OpenCode', 'Perl', 'PowerShell', 'Protobuf', 'Ruby', 'Scala', 'Swift', 'Clojure', 'Dart', 'Elixir', 'Erlang', 'GraphQL', 'Haskell', 'Hermes', 'Hugging Face', 'Julia', 'VRAM (GiB)', 'RAM (GiB)', 'GPU / VRAM', 'CPU / RAM', 'HTTP', 'run_tests', 'ID'],
  ko: ['VRAM (GiB)', 'RAM (GiB)', 'GPU / VRAM', 'CPU / RAM', 'HTTP', 'ID'],
  es: ['General', 'general', 'Objective-C', 'OpenCode', 'GraphQL', 'Roles', 'tokens', 'tok', '{n} min', 'Spoiler', 'Tokens', 'no', 'VRAM (GiB)', 'RAM (GiB)', 'GPU / VRAM', 'CPU / RAM', 'Hardware', 'HTTP', 'Terminal', 'run_tests', 'No', 'min', '{m} min', '+{m} min', 'Avatar', 'Bots', 'Debate', 'Bot', 'ID', 'local', 'color', 'Llama'],
  de: ['Name', 'Bot', 'Tokens', 'Workspaces', 'Chat', 'Cloud', 'Details', 'Workspace', 'Sandbox', 'Engines', 'Administrator', 'Community', 'Engine', 'Code', 'Passkey', 'Person', 'Online', 'Honcho offline', 'Status', 'Cursor', 'Team', 'Argument', '{n} min', 'Spoiler', 'Batch', 'Suite', 'VRAM (GiB)', 'RAM (GiB)', 'Agent', 'GPU / VRAM', 'CPU / RAM', 'Adapter', 'Option', 'App Store', 'Hardware', 'HTTP', 'Push-to-Talk (PTT)', 'Terminal', 'read_file', 'run_tests', 'Apps', 'Avatar', 'Bots', 'System', 'ID', 'Push-to-Talk', 'Browser', 'Offline', 'Position', 'GB VRAM', 'Bandana'],
}

function literalKeys(source: string): string[] {
  const out: string[] = []
  const call = /(?:^|[^\w$.])(?:t|translate)\(\s*(['"])/g
  let m: RegExpExecArray | null
  while ((m = call.exec(source))) {
    const quote = m[1]
    let i = call.lastIndex
    let lit = ''
    while (i < source.length && source[i] !== quote) {
      if (source[i] === '\\') { lit += source[i + 1]; i += 2; continue }
      lit += source[i]
      i++
    }
    out.push(lit)
  }
  return out
}

describe('every bundled language', () => {
  it('shows no English fallback for catalogue entries or labels used by the interface', () => {
    const previous: LocaleCode = getLocale()
    const keys = new Set<string>([...Object.keys(EN_MESSAGES), ...Object.keys(ZH_EXTRA)])
    for (const source of Object.values(uiSources(import.meta.url))) for (const k of literalKeys(source)) keys.add(k)
    const failures: string[] = []
    try {
      for (const locale of ['zh', 'fr', 'ja', 'ko', 'es', 'de'] as LocaleCode[]) {
        setLocale(locale)
        const english: string[] = []
        for (const key of keys) {
          if (SAME_IN_EVERY_LANGUAGE.has(key)) continue
          if ((SAME_IN_LOCALE[locale] ?? []).includes(key)) continue
          const visible = key.replace(/\{[^}]+\}/g, '')
          if (!/[A-Za-z]{2,}/.test(visible)) continue
          if (t(key) === key) english.push(key)
        }
        if (english.length) failures.push(locale + ': ' + english.length + ' ' + JSON.stringify(english.slice(0, 20)))
      }
    } finally {
      setLocale(previous)
    }
    expect(failures).toEqual([])
    expect(LOCALE_CATALOGUES.en).toBeDefined()
  })
})
