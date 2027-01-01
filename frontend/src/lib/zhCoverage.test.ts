import { describe, expect, it } from 'vitest'
import { rawGlob, uiSources } from '../testRaw'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import HelpModal from '../components/HelpModal'
import { dockDescription, dockStage } from './dockLabels'
import { setupReviewValue } from './setupLabels'
import { SANDBOXED_TEXT, UNSANDBOXED_TEXT } from '../components/SandboxModeRow'
import { FAMILIES } from '../overview/families'
import { PALETTES, PATTERNS, CORNERS, frameFromSeed } from '../overview/frames'
import { figureDescription, frameDescription } from '../overview/inspectorLabels'
import { resolveFigure } from '../overview/figureProtocol'
import { ACTION_LABEL } from '../overview/choreography'
import { localizedReply, NO_MODEL_REPLY } from './systemReplies'
import { getLocale, setLocale, t, type LocaleCode } from './i18n'
import { EN_MESSAGES, LOCALE_CATALOGUES } from './locales'
import { ZH_EXTRA } from './localeZhExtra'
import { swarmStatusLabel } from './nodeSwarmOverviewApi'
import { reasonSentence } from '../components/ToolApprovalCard'
import { CAPABILITY_LABELS } from './nodeRecommendationsApi'

// Restore synchronously so other test files never observe a leaked locale.
function zhTest(name: string, fn: () => void): void {
  it(name, () => {
    const previous: LocaleCode = getLocale()
    setLocale('zh')
    try { fn() } finally { setLocale(previous) }
  })
}

// Product, language, format, and protocol names that stay unchanged in Chinese.
const UNCHANGED_NAMES = new Set([
  'Grok Bot', 'Libre Hardware Monitor', 'LM Studio', 'vLLM', 'HWiNFO',
  'Less',
  'CPU', 'Tor', 'Clojure', 'ConvSync', 'Dart', 'Ed25519', 'Erlang', 'Haskell', 'Hermes', 'Hey Swarm', 'Julia', 'Kotlin', 'Lua', 'OpenCode', 'Perl', 'Ruby', 'Scala', 'Swift', 'Dockerfile', 'Elixir', 'GraphQL', 'Hugging Face', 'INI / TOML',
  'LaTeX', 'MATLAB', 'Makefile', 'Objective-C', 'OpenClaw', 'PHP', 'PowerShell',
  'Protobuf', 'SCSS', 'VB.NET', 'WebAssembly', 'nginx', 'Piper · Kokoro · XTTS · Private',
])

function fallsBackToEnglish(key: string): boolean {
  if (UNCHANGED_NAMES.has(key)) return false
  const visible = key.replace(/\{[^}]+\}/g, '')
  if (!/[A-Za-z]{2,}/.test(visible)) return false
  const translated = t(key)
  if (!translated.trim()) return true
  return translated === key || !/[\u3400-\u9fff]/.test(translated)
}

function decode(literal: string): string {
  return literal.slice(1, -1).replace(/\\(u[0-9a-fA-F]{4}|.)/g, (_all, c: string) => {
    if (c.startsWith('u') && c.length === 5) return String.fromCharCode(parseInt(c.slice(1), 16))
    if (c === 'n') return '\n'
    if (c === 't') return '\t'
    return c
  })
}

/** Read the quoted strings in the first argument of each translation call. */
function sourceKeys(source: string): string[] {
  const out: string[] = []
  const call = /(?:^|[^\w$.])(?:t|tr|translate)\(\s*/g
  while (call.exec(source)) {
    let i = call.lastIndex
    const start = i
    let depth = 0
    const literals: string[] = []
    for (; i < source.length; i++) {
      const c = source[i]
      if (c === "'" || c === '"' || c === String.fromCharCode(96)) {
        const begin = i
        i++
        while (i < source.length && source[i] !== c) {
          if (source[i] === '\\') i++
          i++
        }
        const literal = source.slice(begin, i + 1)
        if (!literal.includes('$' + '{')) literals.push(literal)
        else literals.push('')
        continue
      }
      if (c === '(' || c === '[' || c === '{') depth++
      else if (c === ')' || c === ']' || c === '}') {
        if (depth === 0) break
        depth--
      } else if (c === ',' && depth === 0) break
    }
    const arg = source.slice(start, i).trim()
    if (literals.length === 1 && literals[0] === arg) out.push(decode(arg))
    else {
      // Conditional labels: t(flag ? 'One label' : 'Another label').
      const cond = arg.match(/^[^?]+\?\s*(('(?:\\.|[^'\\])*')|("(?:\\.|[^"\\])*"))\s*:\s*(('(?:\\.|[^'\\])*')|("(?:\\.|[^"\\])*"))$/)
      if (cond) out.push(decode(cond[1]), decode(cond[4]))
    }
  }
  return out
}


function backendSection(source: string, start: string, end: string): string {
  const a = source.indexOf(start)
  const b = source.indexOf(end, a + start.length)
  expect(a).toBeGreaterThanOrEqual(0)
  expect(b).toBeGreaterThan(a)
  return source.slice(a, b)
}

function captured(source: string, pattern: RegExp): string[] {
  const out: string[] = []
  for (const m of source.matchAll(pattern)) {
    for (const value of m.slice(1)) {
      if (value !== undefined && value !== '') out.push(decode('"' + value + '"'))
    }
  }
  return out
}

function translatedTextMissing(values: string[]): string[] {
  return values.filter((value) => !/[\u3400-\u9fff]/.test(value))
}

describe('Chinese translation coverage', () => {
  zhTest('translates every entry in the Chinese catalogue', () => {
    const missing = Object.keys(EN_MESSAGES).filter(fallsBackToEnglish)
    expect(missing).toEqual([])
  })

  zhTest('translates every literal label used by the interface', () => {
    const sources = uiSources(import.meta.url)
    expect(Object.keys(sources).length).toBeGreaterThan(20)
    const missing: string[] = []
    let count = 0
    for (const [file, source] of Object.entries(sources)) {
      for (const key of sourceKeys(source)) {
        count++
        if (fallsBackToEnglish(key)) missing.push(file + ': ' + key)
      }
    }
    expect(count).toBeGreaterThan(500)
    expect(missing).toEqual([])
  })

  zhTest('translates labels that reach the interface indirectly', () => {
    const keys = [
      ...['training', 'benchmarking', 'busy', 'idle', 'unknown'].map((workload) => swarmStatusLabel({ connection: 'online', workload })),
      ...['offline', 'degraded', 'unknown'].map((connection) => swarmStatusLabel({ connection, workload: 'idle' })),
      ...['Coding', 'Writing', 'Research', 'General', 'Chat'],
      'Less than 32 GB system RAM detected; large offloaded GGUF training runs may be slow.',
      '1-bit and 2-bit quantized bases mostly absorb quantization rounding error during LoRA training; prefer 4-bit or higher (e.g. Q4_K_M or UD-Q4_K_XL).',
      ...Object.values(CAPABILITY_LABELS),
      ...['network_use', 'sends_out', 'write_outside_root', 'write_inside_root', 'write_vcs_config',
        'write_gitdir_pointer', 'write_worktree_metadata', 'write_nested_repository', 'interpreter_or_build_tool',
        'vcs_tool_not_pinned', 'vcs_pinned_form', 'process_unsafe_context', 'read_outside_root',
        'allowlisted_execution', 'unknown'].map(reasonSentence),
    ]
    expect(keys.filter(fallsBackToEnglish)).toEqual([])
  })

  zhTest('uses authorization wording instead of subsidy wording', () => {
    const all = {
      'catalogue': Object.entries(LOCALE_CATALOGUES.zh as Record<string, string>),
      'additional': Object.entries(ZH_EXTRA),
    }
    const wrong = Object.values(all).flat().filter(([, value]) => /补助/.test(value)).map(([key, value]) => key + ': ' + value)
    expect(wrong).toEqual([])
    expect(t('Active tool grants')).toBe('有效的工具授权')
    expect(t('No active standing tool grants.')).toBe('目前没有有效的长期工具授权。')
    expect(t('Change model')).toBe('更换模型')
  })

  zhTest('translates every Help topic and answer', () => {
    const help = uiSources(import.meta.url)['components/HelpModal.tsx'] ?? ''
    const topics = backendSection(help, 'const TOPICS', 'export default function HelpModal')
    const keys: string[] = []
    for (const m of topics.matchAll(/title:\s*('(?:\\.|[^'\\])*')\s*,\s*body:\s*\[([\s\S]*?)\]\s*\}/g)) {
      keys.push(decode(m[1]))
      for (const b of m[2].matchAll(/'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"/g)) keys.push(decode(b[0]))
    }
    expect(keys.length).toBeGreaterThanOrEqual(16)
    expect(keys.filter(fallsBackToEnglish)).toEqual([])
    const html = renderToStaticMarkup(createElement(HelpModal, { onClose: () => {} }))
    for (const key of keys) {
      expect(html).not.toContain(key)
    }
  })

  zhTest('translates the Setup Wizard questions, assistant and review', () => {
    const path = '../../../backend/cmd/skein-node/setupwizard.go'
    const go = rawGlob(import.meta.url, path)[path]
    const q = '"((?:\\\\.|[^"\\\\])*)"'
    const questions = backendSection(go, 'func setupQuestions()', 'func defaultSetupAnswers()')
    const option = new RegExp('opt\\(\\s*"' + '[^"]*"\\s*,\\s*' + q + '\\s*,\\s*' + q + '\\s*\\)', 'g')
    const fields = new RegExp('(?:Prompt|Help|Note):\\s*' + q, 'g')
    const review = backendSection(go, 'func (m *modelWiring) setupReview', 'func (m *modelWiring) setupView')
    // The engine review value is a product name and stays unchanged.
    const reviewTexts = captured(review, new RegExp(q, 'g')).filter((value) => /^[A-Z].* /.test(value) && !value.endsWith(': ') && !value.endsWith('('))
    const labels = captured(review, new RegExp('"label":\\s*' + q, 'g'))
    const useLabels = captured(backendSection(review, 'useLabels :=', 'uses :='), new RegExp(':\\s*' + q, 'g'))
    const paths = captured(backendSection(go, '"paths":', '"path":'), new RegExp('"(?:title|description)":\\s*' + q, 'g'))
    const builtin = backendSection(go, 'func setupBuiltinMessage', 'func (a setupAssistant) ask')
    const assistant = captured(builtin, new RegExp('"[a-z_]+":\\s*' + q, 'g'))
    const frontend = uiSources(import.meta.url)
    const choices = backendSection(frontend['components/SetupTwoPath.tsx'] ?? '', 'const TRAINING_OPTIONS', 'const AI_STEPS')
    const choiceLabels = Array.from(choices.matchAll(/label:\s*('(?:\\.|[^'\\])*')/g), (m) => decode(m[1]))
    const keys = [
      ...captured(questions, option),
      ...captured(go, fields),
      ...reviewTexts,
      ...labels,
      ...paths,
      ...assistant,
      ...choiceLabels,
      ...sourceKeys(frontend['components/SetupTwoPath.tsx'] ?? ''),
      ...sourceKeys(frontend['pages/SetupWizardPage.tsx'] ?? ''),
    ]
    expect(captured(questions, option).length).toBeGreaterThanOrEqual(30)
    expect(reviewTexts.length).toBeGreaterThanOrEqual(15)
    expect(assistant.length).toBeGreaterThanOrEqual(7)
    expect(keys.filter(fallsBackToEnglish)).toEqual([])

    const dynamic = [
      setupReviewValue('use_cases', useLabels.join(', ')),
      setupReviewValue('frontman', 'Your lead model answers everyday questions; harder tasks go to these specialists: research, coding.'),
      setupReviewValue('memory', 'Your own external Honcho server (http://localhost:8000), falling back to built-in memory if it is offline.'),
      ...reviewTexts.map((value) => setupReviewValue('privacy', value)),
    ]
    expect(translatedTextMissing(dynamic)).toEqual([])
    expect(dynamic.join(' ')).not.toMatch(/everyday chat|writing and research|creative projects|research|coding/)
    expect(setupReviewValue('engine', 'llama.cpp')).toBe('llama.cpp')
  })

  zhTest('translates Agent Dock descriptions and status messages', () => {
    const path = '../../../backend/internal/node/dock/installer.go'
    const go = rawGlob(import.meta.url, path)[path]
    const descriptions = captured(go, /Description:\s*"((?:\\.|[^"\\])*)"/g)
    const stages = captured(go, /StageMessage\s*[:=]\s*"((?:\\.|[^"\\])*)"/g)
    const swarm = uiSources(import.meta.url)['pages/SwarmControlPage.tsx'] ?? ''
    const fallback = Array.from(swarm.matchAll(/adapter_type:\s*'[^']+',\s*label:\s*'[^']+',\s*description:\s*'([^']+)'/g), (m) => m[1])
    expect(descriptions.length).toBeGreaterThanOrEqual(3)
    expect(stages.length).toBeGreaterThanOrEqual(8)
    expect(fallback.length).toBeGreaterThanOrEqual(3)
    const rendered = [
      ...[...descriptions, ...fallback].map((description) => dockDescription({ description, kind: 'reference' })),
      ...stages.map(dockStage),
      t(SANDBOXED_TEXT),
      t(UNSANDBOXED_TEXT),
      t('Point your local agent at HandySwarm (OpenAI-compatible loopback API):'),
      t('Chat completions'),
    ]
    expect(translatedTextMissing(rendered)).toEqual([])
    expect(dockDescription({ description: 'My own description', kind: 'custom' })).toBe('My own description')
    expect(swarm).toContain('dockDescription(ref)')
  })

  zhTest('translates the cube inspector and stored no-model replies', () => {
    const keys = [
      ...Object.values(FAMILIES).map((f) => f.blurb),
      ...PALETTES.map((p) => p.name),
      ...PATTERNS.map((p) => p.name),
      ...CORNERS.map((c) => c.name),
      ...Object.values(ACTION_LABEL),
    ]
    expect(keys.filter(fallsBackToEnglish)).toEqual([])
    for (const seed of ['0', '1', '2', '3', 'abc', 'ffff']) {
      const frame = frameFromSeed(seed)
      expect(translatedTextMissing([frameDescription(frame), t(frame.condition)])).toEqual([])
      expect(frameDescription(frame)).not.toMatch(/Cut #|Frame DNA/)
    }
    for (const name of ['unknown-model', 'qwen', 'llama']) {
      expect(translatedTextMissing([figureDescription(resolveFigure(name).provenance)])).toEqual([])
    }
    expect(translatedTextMissing([localizedReply(NO_MODEL_REPLY, true)])).toEqual([])
    expect(localizedReply(NO_MODEL_REPLY, false)).toBe(NO_MODEL_REPLY)
    expect(localizedReply('Hello from a bot', true)).toBe('Hello from a bot')
  })

  zhTest('detects an untranslated label', () => {
    expect(fallsBackToEnglish('A label that has no Chinese translation')).toBe(true)
    expect(sourceKeys("t('First label'); t(ok ? 'Second label' : 'Third label')")).toEqual(['First label', 'Second label', 'Third label'])
  })
})

