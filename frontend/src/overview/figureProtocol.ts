import { familyFor, type FamilyId } from './families'

export type FigureSource = 'custom' | 'roster' | 'newcomer' | 'empty'

export interface CustomFigure {
  modelId: string
  living: string
  greet: string
}

export interface FigureResolution {
  source: FigureSource
  modelId: string
  base: string
  livingSrc: string
  greetSrc: string
  hueShift: number
  edition: number
  editionTitle: string
  provenance: string
  note: string
}

const ROSTER: Array<[RegExp, string]> = [
  [/nemochonk|nemo-?chonk/i, 'chonk'],
  [/strata|qwen/i, 'qwen'],
  [/gemini|gemma|\bneon\b/i, 'gemini'],
  [/grok/i, 'grok'],
  [/\bgpt|openai|\bo[134]\b|chatgpt/i, 'gpt'],
  [/llama/i, 'llama'],
  [/deepseek/i, 'deepseek'],
  [/mistral|mixtral|magistral|ministral|codestral/i, 'mistral'],
]

const POOL = ['chonk', 'deepseek', 'llama', 'grok', 'qwen', 'gemini', 'mistral', 'gpt', 'sprite']

const TITLES = [
  'Day-One Pioneer',
  'First-Run Scout',
  'Vanguard Tinkerer',
  'Frontier Scholar',
  'Trailblazer Artisan',
  'Trailblazer Scholar',
]

const EDITION_TITLES = ['Classic Edition', 'Studio Edition', 'Workshop Edition', 'Garden Edition', 'Night Edition', 'Harbor Edition']

export function normalizeModelId(modelId: string | undefined | null): string {
  return (modelId || '').trim().toLowerCase().replace(/\s+/g, '-')
}

export function isEmptyModel(modelId: string | undefined | null): boolean {
  const id = normalizeModelId(modelId)
  return !id || id === 'none' || id === 'unloaded' || id === 'idle-empty' || id === 'no-model' || id === 'no model loaded'
}

function mix(text: string): number {
  let h = 2166136261
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i)
    h = Math.imul(h, 16777619)
  }
  h ^= h >>> 16
  h = Math.imul(h, 0x7feb352d)
  h ^= h >>> 15
  h = Math.imul(h, 0x846ca68b)
  h ^= h >>> 16
  return h >>> 0
}

function rosterBase(modelId: string): string | null {
  for (const [re, base] of ROSTER) if (re.test(modelId)) return base
  return null
}

function spritePath(base: string, living: boolean): string {
  return '/overview-art/chars/' + base + (living ? '-living' : '') + '.webp'
}

export function resolveFigure(modelId: string | undefined | null, custom: CustomFigure[] = []): FigureResolution {
  const id = normalizeModelId(modelId)
  if (isEmptyModel(id)) {
    return {
      source: 'empty', modelId: id, base: '', livingSrc: '', greetSrc: '', hueShift: 0, edition: 0,
      editionTitle: '', provenance: 'Room ready — load a model to welcome a resident', note: '',
    }
  }
  const hit = custom.find((c) => normalizeModelId(c.modelId) === id)
  const h = mix(id)
  const edition = h % 1000
  if (hit) {
    return {
      source: 'custom', modelId: id, base: 'custom', livingSrc: hit.living, greetSrc: hit.greet || hit.living,
      hueShift: 0, edition, editionTitle: 'Figure pack',
      provenance: 'Figure: Figure pack · #' + String(edition).padStart(3, '0'),
      note: '',
    }
  }
  const roster = rosterBase(id)
  if (roster) {
    const title = EDITION_TITLES[(h >>> 3) % EDITION_TITLES.length]
    const hue = ((h >>> 8) % 25) - 12
    return {
      source: 'roster', modelId: id, base: roster, livingSrc: spritePath(roster, true), greetSrc: spritePath(roster, false),
      hueShift: hue, edition, editionTitle: title,
      provenance: 'Figure: ' + title + ' · #' + String(edition).padStart(3, '0'),
      note: '',
    }
  }
  const base = POOL[h % POOL.length]
  const title = TITLES[(h >>> 5) % TITLES.length]
  const hue = ((h >>> 11) % 29) - 14
  return {
    source: 'newcomer', modelId: id, base,
    livingSrc: spritePath(base, true), greetSrc: spritePath(base, false),
    hueShift: hue, edition, editionTitle: title,
    provenance: 'Figure: Day-One Newcomer (' + title + ' · #' + String(edition).padStart(3, '0') + ')',
    note: 'Automatically upgrades when a dedicated figure arrives in an update or your figures folder.',
  }
}

export function familyHint(modelId: string): FamilyId {
  return familyFor(modelId)
}

export async function loadCustomFigureManifest(): Promise<CustomFigure[]> {
  try {
    const res = await fetch('/overview-art/custom/manifest.json', { cache: 'no-store' })
    if (!res.ok) return []
    const data = await res.json() as { figures?: CustomFigure[] } | CustomFigure[]
    const list = Array.isArray(data) ? data : data.figures
    if (!Array.isArray(list)) return []
    return list.filter((f) => f && typeof f.modelId === 'string' && typeof f.living === 'string')
  } catch {
    return []
  }
}
