/** Deterministic portrait frames from a one-way visual seed.
 *  Pattern family, craft finish, corner profile, and patina are independent streams. */

export type PatternId =
  | 'kintsugi'
  | 'geode'
  | 'damascus'
  | 'circuit'
  | 'stained-glass'
  | 'deco'
  | 'hammered'
  | 'woven'
  | 'terrazzo'
  | 'agate'
  | 'starfield'
  | 'fretwork'

export type CornerId =
  | 'mitered-bevel'
  | 'corner-rivets'
  | 'brass-brackets'
  | 'chamfered-lip'
  | 'double-pinstripe'
  | 'notched-filigree'
  | 'recessed-groove'

export interface Palette {
  id: string
  name: string
  base: string
  mid: string
  light: string
  dark: string
  accent: string
}

export interface FrameStyle {
  seed: string
  material: string
  trim: string
  corner: string
  cornerId: CornerId
  accent: string
  metal: string
  finish: string
  finishId: string
  pattern: PatternId
  patternName: string
  cutIndex: number
  conditionValue: number
  condition: string
  angle: number
  shiftX: number
  shiftY: number
  sheenPct: number
  depthBias: number
  scale: number
  density: number
  contrast: number
  hueShift: number
  palette: Palette
  label: string
  readout: string
  border: string
  shadow: string
}

export const PALETTES: Palette[] = [
  { id: 'molten-magma', name: 'Molten Magma', base: '#7a1d0c', mid: '#e24a12', light: '#ffb347', dark: '#2a0904', accent: '#ffe08a' },
  { id: 'hammered-copper', name: 'Hammered Copper', base: '#8a4b2a', mid: '#c46a3a', light: '#f0b080', dark: '#3d1e10', accent: '#ffd7b0' },
  { id: 'forged-bronze', name: 'Forged Bronze', base: '#6b4a22', mid: '#a67c3d', light: '#e0c07a', dark: '#2c1c0c', accent: '#f3e0a8' },
  { id: 'smoked-amber', name: 'Smoked Amber', base: '#6a3b12', mid: '#c47a22', light: '#f0c36a', dark: '#2a1608', accent: '#ffe6a8' },
  { id: 'burnished-brass', name: 'Burnished Brass', base: '#8a6a22', mid: '#d4b15a', light: '#f6e7b0', dark: '#3a2c0c', accent: '#fff4cc' },
  { id: 'ember-obsidian', name: 'Ember Obsidian', base: '#1a1210', mid: '#3a221c', light: '#ff6a3d', dark: '#070504', accent: '#ffb089' },
  { id: 'glacier-quartz', name: 'Glacier Quartz', base: '#9ec9e6', mid: '#d7eefb', light: '#ffffff', dark: '#3d6f8c', accent: '#e8fbff' },
  { id: 'cobalt-cloisonne', name: 'Cobalt Cloisonné', base: '#123a8c', mid: '#1f5fd1', light: '#8eb6ff', dark: '#07183d', accent: '#f0d27a' },
  { id: 'aurora-prism', name: 'Aurora Prism', base: '#16324a', mid: '#2f8f8a', light: '#b8f2d8', dark: '#0b1a28', accent: '#d7b6ff' },
  { id: 'seafoam-celadon', name: 'Seafoam Celadon', base: '#7fb8a4', mid: '#b7e0cf', light: '#e7fff6', dark: '#2f5d52', accent: '#f4fff9' },
  { id: 'deep-trench-reef', name: 'Deep Trench Reef', base: '#06263a', mid: '#0d4f6e', light: '#3ec6c0', dark: '#021018', accent: '#f2c14e' },
  { id: 'starlight-lacquer', name: 'Starlight Lacquer', base: '#12142e', mid: '#2a2f6b', light: '#c9d4ff', dark: '#070814', accent: '#ffe9a8' },
  { id: 'banded-malachite', name: 'Banded Malachite', base: '#0d4a32', mid: '#1f8a58', light: '#7ddea8', dark: '#052418', accent: '#d8ffe8' },
  { id: 'moss-slate', name: 'Moss Slate', base: '#4d5a4a', mid: '#6d7d62', light: '#b7c7a4', dark: '#232a22', accent: '#dfe8c8' },
  { id: 'carved-cedar-burl', name: 'Carved Cedar Burl', base: '#6a3a22', mid: '#a15a32', light: '#e0a56a', dark: '#2e180e', accent: '#f6d7a8' },
  { id: 'desert-sandstone', name: 'Desert Sandstone', base: '#b7844e', mid: '#d7ad74', light: '#f3ddb0', dark: '#6a4524', accent: '#fff1d2' },
  { id: 'olive-terrazzo', name: 'Olive Terrazzo', base: '#6d6a3a', mid: '#9a9458', light: '#d9d39a', dark: '#33311a', accent: '#f4efc8' },
  { id: 'jade-filigree', name: 'Jade Filigree', base: '#1d6b52', mid: '#3aa37a', light: '#b6f0d2', dark: '#0c3326', accent: '#f0d78a' },
  { id: 'amethyst-geode', name: 'Amethyst Geode', base: '#4a2a72', mid: '#7a4db0', light: '#d2b4f5', dark: '#221238', accent: '#f6e7ff' },
  { id: 'cathedral-ruby', name: 'Cathedral Ruby', base: '#6e1028', mid: '#b01d3e', light: '#ff7a8e', dark: '#2c0610', accent: '#ffd0d6' },
  { id: 'velvet-plum-brocade', name: 'Velvet Plum Brocade', base: '#4a2048', mid: '#7a3a72', light: '#d7a0cc', dark: '#220e22', accent: '#f3d48a' },
  { id: 'crimson-kiln-glaze', name: 'Crimson Kiln Glaze', base: '#8c1c1c', mid: '#d23a2a', light: '#ff9a6a', dark: '#3a0a0a', accent: '#ffe0b0' },
  { id: 'saffron-marigold', name: 'Saffron Marigold', base: '#c46a12', mid: '#f0a020', light: '#ffe08a', dark: '#6a3408', accent: '#fff6d0' },
  { id: 'tortoiseshell-inlay', name: 'Tortoiseshell Inlay', base: '#5a3214', mid: '#a86a28', light: '#e8b45a', dark: '#241208', accent: '#f6e0a0' },
  { id: 'damascus-ripple', name: 'Damascus Ripple', base: '#3a4048', mid: '#6d7682', light: '#d5dde6', dark: '#161a1e', accent: '#f2f6fa' },
  { id: 'kintsugi-porcelain', name: 'Kintsugi Porcelain', base: '#e7e1d6', mid: '#f7f3ea', light: '#ffffff', dark: '#8d8478', accent: '#d4af37' },
  { id: 'circuit-trace', name: 'Circuit Trace', base: '#12352c', mid: '#1d5a48', light: '#7dffc2', dark: '#061814', accent: '#f0c14a' },
  { id: 'brushed-titanium', name: 'Brushed Titanium', base: '#6e737a', mid: '#a7adb6', light: '#e6eaef', dark: '#2e3238', accent: '#f7f9fb' },
  { id: 'abalone-pearl', name: 'Abalone Pearl', base: '#3d6d78', mid: '#7eb8b0', light: '#f2d6f0', dark: '#1a343c', accent: '#ffe6a0' },
  { id: 'indigo-shibori', name: 'Indigo Shibori', base: '#1a2a62', mid: '#314a9a', light: '#c5d4ff', dark: '#0b1230', accent: '#eef3ff' },
]

export const PATTERNS: { id: PatternId; name: string }[] = [
  { id: 'kintsugi', name: 'Kintsugi Crackle' },
  { id: 'geode', name: 'Geode Facets' },
  { id: 'damascus', name: 'Damascus Flow' },
  { id: 'circuit', name: 'Circuit Trace' },
  { id: 'stained-glass', name: 'Stained Glass' },
  { id: 'deco', name: 'Art Deco Chevron' },
  { id: 'hammered', name: 'Hammered Metal' },
  { id: 'woven', name: 'Woven Textile' },
  { id: 'terrazzo', name: 'Terrazzo Stone' },
  { id: 'agate', name: 'Banded Agate' },
  { id: 'starfield', name: 'Starfield Lacquer' },
  { id: 'fretwork', name: 'Carved Fretwork' },
]

export const CORNERS: { id: CornerId; name: string }[] = [
  { id: 'mitered-bevel', name: 'Mitered gallery bevel' },
  { id: 'corner-rivets', name: 'Corner rivets' },
  { id: 'brass-brackets', name: 'Brass L-brackets' },
  { id: 'chamfered-lip', name: 'Chamfered inner lip' },
  { id: 'double-pinstripe', name: 'Double-pinstripe inlay' },
  { id: 'notched-filigree', name: 'Notched filigree corners' },
  { id: 'recessed-groove', name: 'Recessed shadow groove' },
]

const METALS = [
  { id: 'gold', color: '#e6c15a' },
  { id: 'silver', color: '#d9dee6' },
  { id: 'copper', color: '#d4844a' },
  { id: 'gunmetal', color: '#8b939c' },
  { id: 'rose-brass', color: '#e0a090' },
  { id: 'neon-rim', color: '#7dffe0' },
]

const PATINAS = ['Freshly Kilned', 'Hand-Burnished', 'Workshop-Seasoned', 'Heirloom Patina', 'Gallery Reserve']

function hexBytes(seed: string): number[] {
  const hex = (seed || '0').toLowerCase().replace(/[^0-9a-f]/g, '') || '0'
  const out: number[] = []
  for (let i = 0; i < hex.length; i += 2) {
    const n = parseInt(hex.slice(i, i + 2).padEnd(2, '0'), 16)
    out.push(Number.isFinite(n) ? n : 0)
  }
  while (out.length < 32) out.push(out[out.length % Math.max(1, out.length)] ^ (out.length * 37))
  return out
}

function u32(bytes: number[], i: number): number {
  return ((bytes[i] << 24) | (bytes[i + 1] << 16) | (bytes[i + 2] << 8) | bytes[i + 3]) >>> 0
}

function splitmix32(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x9e3779b9) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 16), 0x21f0aaad)
    t = Math.imul(t ^ (t >>> 15), 0x735a2d97)
    return (t ^ (t >>> 15)) >>> 0
  }
}

function stream(bytes: number[], lane: number): () => number {
  const a = u32(bytes, (lane * 4) % 28)
  const b = u32(bytes, ((lane * 7) + 3) % 28)
  const mixed = (a ^ Math.imul(b, 0x9e3779b1) ^ Math.imul(lane + 1, 0x85ebca6b)) >>> 0
  const next = splitmix32(mixed || 0x6d2b79f5)
  next(); next(); next()
  return next
}

function pick<T>(rng: () => number, list: T[]): T {
  return list[rng() % list.length]
}

export function conditionTier(conditionValue: number): string {
  const i = Math.min(PATINAS.length - 1, Math.floor(conditionValue * PATINAS.length))
  return PATINAS[i]
}

const cache = new Map<string, FrameStyle>()

export function frameFromSeed(seed: string): FrameStyle {
  const clean = (seed || '0').toLowerCase()
  const hit = cache.get(clean)
  if (hit) return hit
  const bytes = hexBytes(clean)
  const finish = pick(stream(bytes, 0), PALETTES)
  const pattern = pick(stream(bytes, 1), PATTERNS)
  const corner = pick(stream(bytes, 2), CORNERS)
  const metal = pick(stream(bytes, 3), METALS)
  const patinaRng = stream(bytes, 4)
  const cutIndex = stream(bytes, 5)() % 1000
  const conditionValue = Math.round((patinaRng() / 0xffffffff) * 10000) / 10000
  const condition = conditionTier(conditionValue)
  const detail = stream(bytes, 6)
  const angle = detail() % 360
  const shiftX = detail() % 48
  const shiftY = detail() % 36
  const scale = 0.72 + (detail() % 70) / 100
  const density = 0.65 + (detail() % 80) / 100
  const contrast = 0.55 + (detail() % 45) / 100
  const hueShift = (detail() % 49) - 24
  const sheenPct = 55 + (detail() % 46)
  const depthBias = (detail() % 100) / 100
  const cutLabel = String(cutIndex).padStart(3, '0')
  const readout = finish.name + ' · ' + pattern.name + ' · Cut #' + cutLabel + ' · ' + condition
  const style: FrameStyle = {
    seed: clean.replace(/[^0-9a-f]/g, '').slice(0, 16) || '0',
    material: finish.id,
    trim: pattern.id,
    corner: corner.name,
    cornerId: corner.id,
    accent: metal.color,
    metal: metal.id,
    finish: finish.name,
    finishId: finish.id,
    pattern: pattern.id,
    patternName: pattern.name,
    cutIndex,
    conditionValue,
    condition,
    angle,
    shiftX,
    shiftY,
    sheenPct,
    depthBias,
    scale,
    density,
    contrast,
    hueShift,
    palette: finish,
    label: readout,
    readout,
    border: '0 solid transparent',
    shadow: 'inset 0 0 0 1px rgba(255,255,255,0.08)',
  }
  cache.set(clean, style)
  return style
}

export function frameRng(seed: string, lane: number): () => number {
  return stream(hexBytes((seed || '0').toLowerCase()), lane)
}

export async function localVisualSeed(parts: string[]): Promise<string> {
  const text = 'handyswarm-visual-v1|' + parts.join('|')
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('')
}
