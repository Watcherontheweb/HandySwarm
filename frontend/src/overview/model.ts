/**
 * Overview logic: cube model, pluggable monitoring modes, layout and drag
 * persistence, touching-handshake detection, problem signaling,
 * and the customization overlay (avatars and backgrounds) with reset.
 */
import { STORAGE_PREFIX } from '../lib/brand'
import type { SwarmOverviewMachine } from '../lib/nodeSwarmOverviewApi'
import { familyFor, type BodyShape, type Effect, type Eyes, type FamilyId, type Vibe } from './families'

// ---------- pluggable monitoring view modes ----------

export interface MonitorViewMode {
  id: string
  label: string
  description: string
}

/** Modes that can be shown on the monitoring page. Overview is the only mode built for this release. */
export const MONITOR_VIEW_MODES: MonitorViewMode[] = [
  { id: 'overview', label: 'Overview', description: 'A living miniature world of cubes, one for each computer and linked cloud model.' },
]

export const DEFAULT_MONITOR_VIEW_MODE = 'overview'

export function resolveMonitorViewMode(requested?: string | null): MonitorViewMode {
  return MONITOR_VIEW_MODES.find((m) => m.id === requested)
    ?? MONITOR_VIEW_MODES.find((m) => m.id === DEFAULT_MONITOR_VIEW_MODE)
    ?? MONITOR_VIEW_MODES[0]
}

// ---------- cubes ----------

export type CubeMood = 'idle' | 'working' | 'resting' | 'hot' | 'stalled' | 'offline' | 'error'
export type ProblemKind = 'hot' | 'stalled' | 'offline' | 'error'

export interface Cube {
  id: string
  kind: 'machine' | 'cloud'
  label: string
  modelName: string
  family: FamilyId
  mood: CubeMood
  problem: ProblemKind | null
  activity: string
  connection: string
  workload: string
  engine?: string
  local: boolean
  queueCount: number
  hardware?: SwarmOverviewMachine['hardware']
  visualSeed?: string
  telemetry?: SwarmOverviewMachine['telemetry']
}

export function problemFor(m: Pick<SwarmOverviewMachine, 'connection' | 'workload' | 'activity' | 'node_status' | 'queue' | 'hardware'>): ProblemKind | null {
  const text = [m.activity, m.node_status, m.workload].filter(Boolean).join(' ').toLowerCase()
  if (m.connection === 'offline') return 'offline'
  if (/error|crash|fail|auth|unauthori[sz]ed|denied|api key/.test(text)) return 'error'
  if (m.connection === 'degraded') return 'error'
  if (/stall|stuck|loop|slow|hung|timeout|timed out/.test(text)) return 'stalled'
  if (/hot|thermal|throttl|vram|out of memory|oom|overload|heavy/.test(text)) return 'hot'
  if (m.queue?.known && m.queue.count >= 4) return 'hot'
  return null
}

export function moodFor(m: SwarmOverviewMachine): CubeMood {
  const p = problemFor(m)
  if (p) return p
  const modelName = m.model?.name || m.model?.models?.[0] || ''
  if (!modelName || m.model?.kind === 'none') return 'resting'
  if (m.workload === 'busy' || m.workload === 'training' || m.workload === 'benchmarking') return 'working'
  return 'idle'
}

export function machineCube(m: SwarmOverviewMachine): Cube {
  const modelName = m.model?.name || m.model?.models?.[0] || ''
  const problem = problemFor(m)
  return {
    id: 'machine:' + m.node_id,
    kind: 'machine',
    label: m.label || m.node_id,
    modelName,
    family: modelName ? familyFor(modelName, m.model?.engine) : 'sprite',
    mood: moodFor(m),
    problem,
    activity: m.activity || '',
    connection: String(m.connection),
    workload: String(m.workload),
    engine: m.model?.engine,
    local: !!m.local,
    queueCount: m.queue?.known ? m.queue.count : 0,
    hardware: m.hardware,
    visualSeed: m.visual_seed,
    telemetry: m.telemetry,
  }
}

export interface CloudSource {
  id: string
  name: string
  endpoint?: string
  models?: string[]
  reachable?: boolean
  paid?: boolean
}

export function isLocalEndpoint(endpoint?: string): boolean {
  if (!endpoint) return true
  try {
    const h = new URL(endpoint).hostname.toLowerCase()
    return h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '[::1]' || h === '0.0.0.0'
  } catch {
    return true
  }
}

const CLOUD_NAME = /gemini|gemma|\bneon\b|claude|anthropic|grok|\bgpt|openai|deepseek|mistral/i

/** A linked engine counts as a cloud model when it is paid, reached off this computer, or a known cloud family. */
export function isCloudSource(e: CloudSource): boolean {
  if (e.paid) return true
  if (!isLocalEndpoint(e.endpoint)) return true
  const text = (e.id + ' ' + e.name).replace(/openai[- ]compatible/ig, '')
  return CLOUD_NAME.test(text)
}

export function cloudCube(e: CloudSource): Cube {
  const modelName = e.models?.[0] || e.name || e.id
  const offline = e.reachable === false
  return {
    id: 'cloud:' + e.id,
    kind: 'cloud',
    label: e.name || e.id,
    modelName,
    family: familyFor(modelName, e.name, e.id),
    mood: offline ? 'offline' : 'idle',
    problem: offline ? 'offline' : null,
    activity: offline ? 'Not reachable right now' : 'Linked cloud model',
    connection: offline ? 'offline' : 'online',
    workload: 'idle',
    engine: e.id,
    local: false,
    queueCount: 0,
  }
}

export function buildCubes(machines: SwarmOverviewMachine[], clouds: CloudSource[]): Cube[] {
  const cubes = machines.map(machineCube)
  const seen = new Set<string>()
  for (const c of clouds) {
    if (!isCloudSource(c) || seen.has(c.id)) continue
    seen.add(c.id)
    cubes.push(cloudCube(c))
  }
  return cubes
}

// ---------- layout, drag persistence, touching ----------

export interface Point { x: number; y: number }
export type Positions = Record<string, Point>

export const CUBE_W = 188
export const CUBE_H = 164
export const TOUCH_GAP = 2

export interface CubeSize { w: number; h: number }
const BASE_SIZE: CubeSize = { w: CUBE_W, h: CUBE_H }

/** Largest pleasant cube that lets a flush grid fill the Overview viewport. */
export function fitCubeSize(count: number, canvasW: number, canvasH: number, margin = 8): CubeSize & { cols: number; rows: number } {
  const n = Math.max(1, count)
  const availW = Math.max(96, canvasW - margin * 2)
  const availH = Math.max(96, canvasH - margin * 2)
  // Three computers are a full-height 3x1 triptych, with no empty fourth cell.
  if (n === 3) {
    return { w: Math.max(96, Math.floor(availW / 3)), h: Math.max(84, Math.floor(availH)), cols: 3, rows: 1 }
  }
  const aspect = 1.16
  let best = { w: 120, h: 103, cols: 1, rows: n, score: -Infinity }
  for (let cols = 1; cols <= n; cols++) {
    const rows = Math.ceil(n / cols)
    const w = availW / cols
    const h = availH / rows
    const ratio = w / Math.max(1, h)
    const score = -Math.abs(Math.log(ratio / aspect)) - (cols * rows - n) * 0.45
    if (score > best.score) best = { w, h, cols, rows, score }
  }
  return { w: Math.max(96, Math.floor(best.w)), h: Math.max(84, Math.floor(best.h)), cols: best.cols, rows: best.rows }
}

export function defaultPositions(ids: string[], canvasW: number, size: CubeSize = BASE_SIZE, canvasH?: number, cols?: number): Positions {
  const out: Positions = {}
  const useCols = cols ?? Math.max(1, Math.min(ids.length || 1, Math.floor((canvasW - 24) / size.w) || 1))
  const rowW = useCols * size.w
  const rows = Math.max(1, Math.ceil((ids.length || 1) / useCols))
  const startX = Math.max(8, (canvasW - rowW) / 2)
  const startY = canvasH && canvasH > 0 ? Math.max(8, (canvasH - rows * size.h) / 2) : 8
  ids.forEach((id, i) => {
    const col = i % useCols
    const row = Math.floor(i / useCols)
    out[id] = { x: Math.round(startX + col * size.w), y: Math.round(startY + row * size.h) }
  })
  return out
}

export function clampPoint(p: Point, canvasW: number, canvasH: number, size: CubeSize = BASE_SIZE): Point {
  return {
    x: Math.round(Math.min(Math.max(0, p.x), Math.max(0, canvasW - size.w))),
    y: Math.round(Math.min(Math.max(0, p.y), Math.max(0, canvasH - size.h))),
  }
}

export function canvasHeight(pos: Positions, min = 420): number {
  let h = min
  for (const p of Object.values(pos)) h = Math.max(h, p.y + CUBE_H + 28)
  return h
}

/** Two cubes touch when their boxes are within TOUCH_GAP of each other (edges or corners). */
export function cubesTouch(a: Point, b: Point, gap = TOUCH_GAP, size: CubeSize = BASE_SIZE): boolean {
  const apartX = a.x + size.w + gap < b.x || b.x + size.w + gap < a.x
  const apartY = a.y + size.h + gap < b.y || b.y + size.h + gap < a.y
  return !apartX && !apartY
}

export function touchingPairs(ids: string[], pos: Positions, size: CubeSize = BASE_SIZE): Array<[string, string]> {
  const out: Array<[string, string]> = []
  for (let i = 0; i < ids.length; i++) {
    for (let j = i + 1; j < ids.length; j++) {
      const a = pos[ids[i]]
      const b = pos[ids[j]]
      if (a && b && cubesTouch(a, b, TOUCH_GAP, size)) out.push([ids[i], ids[j]])
    }
  }
  return out
}

/** Neighboring (not necessarily touching) cubes: centres within a short distance. */
export function neighborPairs(ids: string[], pos: Positions, reach = 150, size: CubeSize = BASE_SIZE): Array<[string, string]> {
  const out: Array<[string, string]> = []
  for (let i = 0; i < ids.length; i++) {
    for (let j = i + 1; j < ids.length; j++) {
      const a = pos[ids[i]]
      const b = pos[ids[j]]
      if (!a || !b) continue
      const d = Math.hypot(a.x - b.x, a.y - b.y)
      if (d <= size.w + reach) out.push([ids[i], ids[j]])
    }
  }
  return out
}

/** Collaboration proximity: working cubes drift a little toward the centre of the other working cubes. */
export function collaborationOffsets(cubes: Cube[], pos: Positions): Positions {
  const working = cubes.filter((c) => c.mood === 'working' && pos[c.id])
  const out: Positions = {}
  if (working.length < 2) return out
  const cx = working.reduce((s, c) => s + pos[c.id].x, 0) / working.length
  const cy = working.reduce((s, c) => s + pos[c.id].y, 0) / working.length
  for (const c of working) {
    const p = pos[c.id]
    out[c.id] = { x: Math.round((cx - p.x) * 0.12), y: Math.round((cy - p.y) * 0.12) }
  }
  return out
}

// ---------- customization overlay ----------

export interface AvatarCustom {
  family?: FamilyId
  body?: BodyShape
  eyes?: Eyes
  vibe?: Vibe
  color?: string
  accent?: string
  accessory?: 'none' | 'scarf' | 'goggles' | 'cap' | 'bow' | 'bandana'
  image?: string
  /** Outfit for the shared base boy character. */
  costume?: BoyCostume
}

export type BoyCostume = 'base' | 'teal' | 'orange' | 'purple'

export interface BackgroundCustom {
  habitat?: string
  sky?: string
  floor?: string
  glow?: string
  effect?: Effect
  mood?: 'night' | 'dawn' | 'dusk' | 'bright'
  image?: string
}

export interface CubeCustom {
  avatar?: AvatarCustom
  background?: BackgroundCustom
}

export type CustomMap = Record<string, CubeCustom>

export const POSITIONS_KEY = STORAGE_PREFIX + 'overview.positions'
export const CUSTOM_KEY = STORAGE_PREFIX + 'overview.custom'

type Store = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>

function safeStore(): Store | null {
  try { return typeof localStorage !== 'undefined' ? localStorage : null } catch { return null }
}

export function loadPositions(store: Store | null = safeStore()): Positions {
  try {
    const raw = store?.getItem(POSITIONS_KEY)
    if (!raw) return {}
    const parsed = JSON.parse(raw) as Positions | { v?: number; items?: Positions }
    if (!parsed || typeof parsed !== 'object' || (parsed as { v?: number }).v !== 2) return {}
    const v = ((parsed as { items?: Positions }).items ?? {}) as Positions
    const out: Positions = {}
    for (const [k, p] of Object.entries(v || {})) {
      if (p && Number.isFinite(p.x) && Number.isFinite(p.y)) out[k] = { x: p.x, y: p.y }
    }
    return out
  } catch { return {} }
}

export function savePositions(pos: Positions, store: Store | null = safeStore()): void {
  try { store?.setItem(POSITIONS_KEY, JSON.stringify({ v: 2, items: pos })) } catch { /* ignore */ }
}

export function loadCustom(store: Store | null = safeStore()): CustomMap {
  try {
    const raw = store?.getItem(CUSTOM_KEY)
    if (!raw) return {}
    const v = JSON.parse(raw) as CustomMap
    return v && typeof v === 'object' ? v : {}
  } catch { return {} }
}

export function saveCustom(map: CustomMap, store: Store | null = safeStore()): void {
  try { store?.setItem(CUSTOM_KEY, JSON.stringify(map)) } catch { /* ignore */ }
}

export function resetCubeCustom(map: CustomMap, id: string, part?: 'avatar' | 'background'): CustomMap {
  const next = { ...map }
  if (!next[id]) return next
  if (!part) { delete next[id]; return next }
  const entry = { ...next[id] }
  delete entry[part]
  if (!entry.avatar && !entry.background) delete next[id]
  else next[id] = entry
  return next
}

export const RELEASE_LABEL = '0.1 alpha'

export const PROBLEM_TEXT: Record<ProblemKind, { title: string; fix: string; link: string; linkLabel: string }> = {
  hot: { title: 'Working very hard', fix: 'This computer is under heavy load or running short on graphics memory. Try a smaller model, or move some work to another computer.', link: '/models', linkLabel: 'Open Model Library' },
  stalled: { title: 'Seems stuck or slow', fix: 'This model is taking much longer than usual or repeating itself. Refresh in a moment, or restart the model from the Model Library.', link: '/models', linkLabel: 'Open Model Library' },
  offline: { title: 'Resting: not reachable', fix: 'This computer or cloud model cannot be reached. Check that it is on, connected, and that its model server is running.', link: '/swarm', linkLabel: 'Open Computers & Overview' },
  error: { title: 'Needs a fix', fix: 'Something went wrong here, such as a crash or a missing sign-in or API key. Open the Model Library to check the connection.', link: '/models', linkLabel: 'Open Model Library' },
}
