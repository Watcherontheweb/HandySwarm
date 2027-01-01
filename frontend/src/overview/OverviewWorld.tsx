import { useEffect, useMemo, useRef, useState, type PointerEvent as ReactPointerEvent } from 'react'
import { Link } from '../lib/router'
import { Cloud, X } from '../lib/icons'
import { useT, t as translate } from '../lib/i18n'
import { figureDescription, frameDescription, inspectorActivity, inspectorConnection } from './inspectorLabels'
import { Backdrop, Mascot, type RigAction } from './Art'
import { HABITATS, Habitat, resolveHabitat } from './Habitat'
import { AmbientFx, LightingLayer } from './LivingLayers'
import { lightingFor } from './lighting'
import { ACTION_LABEL, lifeAction, strollLeft } from './choreography'
import { rigStateFor } from './rigState'
import { detectTransition, pickClickReaction, pickIdleVariation, phaseFor, type ClickReaction, type SocialBeat, type StateTransition } from './rigChoreography'
import { loadCustomFigureManifest, resolveFigure, type CustomFigure } from './figureProtocol'
import { frameFromSeed, localVisualSeed } from './frames'
import FrameArt from './FrameArt'
import { api } from '../lib/api'
import type { BoyCostume } from './model'
import { FAMILIES, FAMILY_IDS, type BodyShape, type Effect, type Eyes, type FamilyId, type Vibe } from './families'
import {
  PROBLEM_TEXT, clampPoint, defaultPositions, fitCubeSize,
  loadCustom, loadPositions, neighborPairs, saveCustom, savePositions, touchingPairs,
  type AvatarCustom, type BackgroundCustom, type Cube, type CubeCustom, type CustomMap, type Positions,
} from './model'
import './overview.css'

interface Props {
  cubes: Cube[]
}

type DrawerTab = 'details' | 'avatar' | 'background'

const BODIES: BodyShape[] = ['round', 'bean', 'block', 'tall', 'fish', 'spark', 'llama', 'whale']
const EYES: Eyes[] = ['happy', 'calm', 'cool', 'spark', 'sleepy']
const VIBES: Vibe[] = ['cozy', 'playful', 'tough']
const ACCESSORIES: Array<NonNullable<AvatarCustom['accessory']>> = ['none', 'scarf', 'bandana', 'goggles', 'cap', 'bow']
const EFFECTS: Effect[] = ['none', 'stars', 'fireflies', 'embers', 'rain', 'lanterns', 'currents', 'bubbles', 'dust', 'streaks']
const MOODS: Array<NonNullable<BackgroundCustom['mood']>> = ['night', 'dawn', 'dusk', 'bright']
const AVATAR_COLORS = ['#d9a066', '#7fbf5a', '#f2c94c', '#7fe3f0', '#3f8fe0', '#9b7bff', '#3b4250', '#d9c3a5', '#e6e8ea', '#e8dcc4', '#4d6bfe', '#f7a8c4']
const SKY_COLORS = ['#2a1d14', '#101d14', '#0d1a22', '#140f2b', '#07090d', '#241c14', '#06121f', '#1a1d2a', '#16181C']

function readImage(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => resolve(String(reader.result))
    reader.onerror = () => reject(reader.error)
    reader.readAsDataURL(file)
  })
}

export default function OverviewWorld({ cubes }: Props) {
  const t = useT()
  const canvasRef = useRef<HTMLDivElement>(null)
  const [canvasW, setCanvasW] = useState(900)
  const [canvasH, setCanvasH] = useState(700)
  const [saved, setSaved] = useState<Positions>(() => loadPositions())
  const [custom, setCustom] = useState<CustomMap>(() => loadCustom())
  // Unapplied customizer picks for the open drawer. Picks change only the preview until Apply.
  const [draft, setDraft] = useState<{ id: string; avatar?: AvatarCustom; background?: BackgroundCustom } | null>(null)
  const [leaveWarn, setLeaveWarn] = useState<null | { next: string | null }>(null)
  const [selected, setSelected] = useState<string | null>(null)
  const [tab, setTab] = useState<DrawerTab>('details')
  const [neighborTick, setNeighborTick] = useState(0)
  const [walkTick, setWalkTick] = useState(0)
  const [lifeTick, setLifeTick] = useState(0)
  const [clock, setClock] = useState(() => new Date())
  const [hovered, setHovered] = useState<string | null>(null)
  const [focused, setFocused] = useState<string | null>(null)
  const [customFigures, setCustomFigures] = useState<CustomFigure[]>([])
  const [greetUntil, setGreetUntil] = useState<Record<string, number>>({})
  const [visit, setVisit] = useState<{ from: string; to: string } | null>(null)
  const [propLit, setPropLit] = useState<Record<string, boolean>>({})
  const [react, setReact] = useState<Record<string, string>>({})
  const [clickCount, setClickCount] = useState<Record<string, number>>({})
  const [clickReact, setClickReact] = useState<Record<string, ClickReaction>>({})
  const [trans, setTrans] = useState<Record<string, StateTransition>>({})
  const prevStates = useRef<Record<string, string>>({})
  const prevBusy = useRef<Record<string, boolean>>({})
  const knownIds = useRef<Set<string> | null>(null)
  const prevModels = useRef<Record<string, string> | null>(null)
  const [socialBeat, setSocialBeat] = useState<Record<string, SocialBeat>>({})
  const [beat, setBeat] = useState<Record<string, string>>({})
  const [seeds, setSeeds] = useState<Record<string, string>>({})
  const preview = typeof location !== 'undefined' ? location.hash : ''
  const previewAlert = preview.includes('ov-alert')
  const previewVisit = preview.includes('ov-visit')
  const [cpuTempHelp, setCpuTempHelp] = useState<string | null>(null)
  const [telemetry, setTelemetry] = useState<{ cpu_temp_c?: number; gpu_temp_c?: number; ram_used_pct?: number; vram_used_pct?: number; load_pct?: number; alert?: string; cpu_model?: string } | null>(null)
  useEffect(() => {
    const nextTrans: Record<string, StateTransition> = {}
    for (const cube of cubes) {
      const life = lifeAction(cube.id, lifeTick, cube.mood, cube.activity, cube.local ? telemetry?.load_pct : undefined)
      const st = rigStateFor(cube.mood, isGreeting(cube.id), life, cube.workload, cube.activity)
      const tr = detectTransition(prevStates.current[cube.id], st)
      prevStates.current[cube.id] = st
      if (tr !== 'none') nextTrans[cube.id] = tr
    }
    if (Object.keys(nextTrans).length) {
      setTrans((p) => ({ ...p, ...nextTrans }))
      const tid = setTimeout(() => setTrans((p) => {
        const n = { ...p }
        for (const k of Object.keys(nextTrans)) delete n[k]
        return n
      }), 1300)
      return () => clearTimeout(tid)
    }
  }, [cubes, lifeTick, telemetry])

  // Job hand-off: one machine stops working while another starts -> sender passes, receiver catches.
  useEffect(() => {
    const busy = (c: (typeof cubes)[number]) => c.mood === 'working' || c.workload === 'busy' || c.workload === 'training' || c.workload === 'benchmarking'
    const stopped: string[] = []
    const started: string[] = []
    for (const cube of cubes) {
      const b = busy(cube)
      const p = prevBusy.current[cube.id]
      if (p === true && !b) stopped.push(cube.id)
      if (p === false && b) started.push(cube.id)
      prevBusy.current[cube.id] = b
    }
    if (stopped.length && started.length) {
      const next: Record<string, SocialBeat> = {}
      for (const id of stopped) next[id] = 'send'
      for (const id of started) next[id] = 'recv'
      setSocialBeat(next)
      const tid = window.setTimeout(() => setSocialBeat({}), 2200)
      return () => window.clearTimeout(tid)
    }
  }, [cubes])

  // A machine that appears after the first render is "moving in"; its resident arrives.
  useEffect(() => {
    if (knownIds.current === null || knownIds.current.size === 0) { knownIds.current = new Set(cubes.map((c) => c.id)); return }
    const fresh = cubes.filter((c) => !knownIds.current!.has(c.id)).map((c) => c.id)
    for (const c of cubes) knownIds.current.add(c.id)
    if (fresh.length) {
      setBeat((b) => ({ ...b, ...Object.fromEntries(fresh.map((id) => [id, 'movein'])) }))
      const tid = window.setTimeout(() => setBeat((b) => { const n = { ...b }; for (const id of fresh) delete n[id]; return n }), 2600)
      return () => window.clearTimeout(tid)
    }
  }, [cubes])

  // Model loaded into a habitat -> resident arrives; model unloaded -> resident leaves (caretaker stays).
  useEffect(() => {
    const now: Record<string, string> = {}
    for (const c of cubes) now[c.id] = c.modelName || ''
    if (prevModels.current === null || Object.keys(prevModels.current).length === 0) { prevModels.current = now; return }
    const next: Record<string, string> = {}
    for (const id of Object.keys(now)) {
      const before = prevModels.current[id]
      if (before === undefined) continue
      if (!before && now[id]) next[id] = 'arrive'
      else if (before && !now[id]) next[id] = 'leave'
    }
    prevModels.current = now
    const ids = Object.keys(next)
    if (ids.length) {
      setBeat((b) => ({ ...b, ...next }))
      const tid = window.setTimeout(() => setBeat((b) => { const n = { ...b }; for (const id of ids) if (n[id] === next[id]) delete n[id]; return n }), 1600)
      return () => window.clearTimeout(tid)
    }
  }, [cubes])

  const drag = useRef<{ id: string; dx: number; dy: number; startX: number; startY: number; moved: boolean } | null>(null)

  useEffect(() => {
    if (!selected) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        requestSelect(null)
        const cubes = canvasRef.current?.querySelectorAll<HTMLElement>('[data-cube]')
        const cube = cubes ? Array.from(cubes).find((el) => el.dataset.cube === selected) : undefined
        if (cube) cube.focus({ preventScroll: true })
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [selected])

  useEffect(() => {
    const el = canvasRef.current
    if (!el) return
    const update = () => {
      const rect = el.getBoundingClientRect()
      const visibleH = Math.max(0, window.innerHeight - Math.max(0, rect.top))
      const measuredH = el.clientHeight || 700
      setCanvasW(el.clientWidth || 900)
      setCanvasH(Math.max(96, Math.min(measuredH, visibleH || measuredH)))
    }
    update()
    const ro = new ResizeObserver(update)
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  useEffect(() => {
    const id = window.setInterval(() => setNeighborTick((n) => n + 1), 7000)
    return () => window.clearInterval(id)
  }, [])

  useEffect(() => {
    const id = window.setInterval(() => setWalkTick((n) => n + 1), 2800)
    return () => window.clearInterval(id)
  }, [])

  useEffect(() => {
    const id = window.setInterval(() => setLifeTick((n) => n + 1), 3200)
    return () => window.clearInterval(id)
  }, [])

  useEffect(() => {
    const id = window.setInterval(() => setClock(new Date()), 60000)
    return () => window.clearInterval(id)
  }, [])

  useEffect(() => {
    let stop = false
    void loadCustomFigureManifest().then((list) => { if (!stop) setCustomFigures(list) })
    return () => { stop = true }
  }, [])

  useEffect(() => {
    let stop = false
    const load = () => {
      api.get<{ cpu_temp_c?: number; gpu_temp_c?: number; ram_used_pct?: number; vram_used_pct?: number; load_pct?: number; alert?: string; cpu_model?: string }>('/node/v1/swarm/overview/telemetry')
        .then((d) => { if (!stop) setTelemetry(d) })
        .catch(() => undefined)
    }
    load()
    const id = window.setInterval(load, 20000)
    return () => { stop = true; window.clearInterval(id) }
  }, [])

  useEffect(() => {
    let stop = false
    void Promise.all(cubes.map(async (cube) => {
      if (cube.visualSeed) return [cube.id, cube.visualSeed] as const
      const hw = cube.hardware
      const seed = await localVisualSeed([
        hw?.gpu_class || '', hw?.runtime || '', String(hw?.ram_bytes || ''), String(hw?.cpu_cores || ''),
        cube.kind, cube.modelName || '',
      ])
      return [cube.id, seed] as const
    })).then((rows) => {
      if (stop) return
      const next: Record<string, string> = {}
      for (const [id, seed] of rows) next[id] = seed
      setSeeds((prev) => {
        const keys = Object.keys(next)
        if (keys.length === Object.keys(prev).length && keys.every((k) => prev[k] === next[k])) return prev
        return next
      })
    })
    return () => { stop = true }
  }, [cubes])

  const ids = useMemo(() => cubes.map((c) => c.id), [cubes])
  const solo = ids.length === 1
  const fit = useMemo(() => fitCubeSize(ids.length === 1 ? 3 : Math.max(1, ids.length), canvasW, canvasH), [ids.length, canvasW, canvasH])
  // One model: its box takes about 72% of the room, and "Add a model" sits at the far right.
  const soloLayout = useMemo(() => {
    const margin = 8
    const gap = 12
    const inner = Math.max(200, canvasW - margin * 2)
    let mainW = Math.round(canvasW * 0.72)
    let addW = inner - gap - mainW
    // Narrow rooms: let the Add box shrink (down to 80px) so the character keeps about 70%.
    if (addW < 110) { addW = Math.max(60, inner - gap - Math.round(canvasW * 0.7)); mainW = inner - gap - addW }
    const h = Math.max(84, Math.floor(Math.max(96, canvasH - margin * 2)))
    const y = canvasH > 0 ? Math.max(margin, Math.round((canvasH - h) / 2)) : margin
    return { main: { x: margin, y, w: mainW, h }, add: { x: canvasW - margin - addW, y, w: addW, h } }
  }, [canvasW, canvasH])
  const cubeSize = useMemo(() => (solo ? { w: soloLayout.main.w, h: soloLayout.main.h } : { w: fit.w, h: fit.h }), [fit.w, fit.h, solo, soloLayout])
  const positions = useMemo(() => {
    const base = defaultPositions(ids, canvasW, cubeSize, canvasH, fit.cols)
    const out: Positions = {}
    if (solo) { out[ids[0]] = { x: soloLayout.main.x, y: soloLayout.main.y }; return out }
    for (const id of ids) out[id] = saved[id] ? clampPoint(saved[id], canvasW, Math.max(canvasH, cubeSize.h), cubeSize) : base[id]
    return out
  }, [ids, saved, canvasW, canvasH, cubeSize, fit.cols, solo, soloLayout])
  const drift = useMemo<Positions>(() => ({}), [])
  const shown = useMemo(() => {
    const out: Positions = {}
    for (const id of ids) {
      const p = positions[id]
      const d = drift[id]
      out[id] = d ? { x: p.x + d.x, y: p.y + d.y } : p
    }
    return out
  }, [ids, positions, drift])
  
  const touching = useMemo(() => touchingPairs(ids, shown, cubeSize), [ids, shown, cubeSize])

  useEffect(() => {
    const idle = (id: string) => {
      const c = cubes.find((x) => x.id === id)
      return !!c && (c.mood === 'idle' || c.mood === 'resting') && resolveFigure(c.modelName, customFigures).source !== 'empty'
    }
    if (visit && (!idle(visit.from) || !touching.some(([a, b]) => (a === visit.from && b === visit.to) || (b === visit.from && a === visit.to)))) {
      setVisit(null)
      return
    }
    if (visit || touching.length === 0) return
    const pair = touching.find(([a, b]) => idle(a) && idle(b))
    if (!pair) return
    const start = window.setTimeout(() => setVisit({ from: pair![0], to: pair![1] }), previewVisit ? 200 : 1800)
    return () => window.clearTimeout(start)
  }, [visit, touching, cubes, walkTick])

  useEffect(() => {
    if (!visit) return
    const end = window.setTimeout(() => setVisit(null), previewVisit ? 60000 : 7000)
    return () => window.clearTimeout(end)
  }, [visit])

  const [greetClock, setGreetClock] = useState(0)
  useEffect(() => {
    const pending = Object.values(greetUntil).some((t) => t > Date.now())
    if (!pending) return
    const id = window.setTimeout(() => setGreetClock((n) => n + 1), 400)
    return () => window.clearTimeout(id)
  }, [greetUntil, greetClock])
  const greetNow = Date.now()
  const isGreeting = (id: string) => hovered === id || (greetUntil[id] ?? 0) > greetNow
  const greetBriefly = (id: string) => setGreetUntil((m) => ({ ...m, [id]: Date.now() + 2600 }))

  const socialFor = (id: string): SocialBeat => {
    if (socialBeat[id]) return socialBeat[id]
    if (visit && (visit.from === id || visit.to === id)) return 'wave'
    const a = neighborAction[id]
    if (a === 'peek') return neighborTick % 3 === 1 ? 'pass' : 'peek'
    if (a && a !== 'none') return 'wave'
    return 'none'
  }
  const handshakeIds = useMemo(() => new Set(touching.flat()), [touching])
  const neighbors = useMemo(() => neighborPairs(ids, shown, 150, cubeSize).filter(([a, b]) => !handshakeIds.has(a) || !handshakeIds.has(b)), [ids, shown, handshakeIds])
  const neighborAction = useMemo(() => {
    const map: Record<string, RigAction> = {}
    if (neighbors.length === 0) return map
    const pair = neighbors[neighborTick % neighbors.length]
    const kinds: RigAction[] = ['peek', 'none', 'peek']
    const kind = kinds[neighborTick % kinds.length]
    if (neighborTick % 2 === 0 || neighbors.length > 0) {
      if (!handshakeIds.has(pair[0])) map[pair[0]] = kind
      if (!handshakeIds.has(pair[1])) map[pair[1]] = kind === 'peek' ? 'peek' : 'none'
    }
    return map
  }, [neighbors, neighborTick, handshakeIds])

  const onPointerDown = (e: ReactPointerEvent<HTMLDivElement>, id: string) => {
    if (e.button !== 0) return
    const rect = canvasRef.current?.getBoundingClientRect()
    if (!rect) return
    const p = positions[id]
    drag.current = { id, dx: e.clientX - rect.left - p.x, dy: e.clientY - rect.top - p.y, startX: e.clientX, startY: e.clientY, moved: false }
    e.currentTarget.setPointerCapture(e.pointerId)
  }
  const onPointerMove = (e: ReactPointerEvent<HTMLDivElement>) => {
    const d = drag.current
    const rect = canvasRef.current?.getBoundingClientRect()
    if (!d || !rect) return
    if (!d.moved && Math.hypot(e.clientX - d.startX, e.clientY - d.startY) <= 6) return
    d.moved = true
    const next = clampPoint({ x: e.clientX - rect.left - d.dx, y: e.clientY - rect.top - d.dy }, canvasW, Math.max(canvasH, cubeSize.h), cubeSize)
    setSaved((s) => ({ ...s, [d.id]: next }))
  }
  const onPointerUp = (id: string) => {
    const d = drag.current
    drag.current = null
    if (!d) return
    if (d.moved) setSaved((s) => { savePositions(s); return s })
    else { if (selected && selected !== id && draftDirty()) requestSelect(id); else setSelected(id); setTab('details'); greetBriefly(id) }
  }
  const onPointerCancel = () => {
    drag.current = null
  }

  const applyDraft = () => {
    if (!draft) return
    setCustom((c) => {
      const entry: CubeCustom = { ...(c[draft.id] ?? {}) }
      if (draft.avatar) entry.avatar = draft.avatar; else delete entry.avatar
      if (draft.background) entry.background = draft.background; else delete entry.background
      const next = { ...c }
      if (!entry.avatar && !entry.background) delete next[draft.id]
      else next[draft.id] = entry
      saveCustom(next)
      return next
    })
    setDraft(null)
  }
  const draftDirty = () => {
    if (!draft || !selected || draft.id !== selected) return false
    return !sameCustom(draft.avatar, custom[selected]?.avatar) || !sameCustom(draft.background, custom[selected]?.background)
  }
  const requestSelect = (next: string | null) => {
    if (draftDirty() && next !== selected) { setLeaveWarn({ next }); return }
    setLeaveWarn(null)
    setDraft(null)
    setSelected(next)
  }

  const byId = useMemo(() => Object.fromEntries(cubes.map((c) => [c.id, c])), [cubes])
  const sel = selected ? byId[selected] : null
  const working = cubes.filter((c) => c.mood === 'working')

  return (
    <div className={"ov-world" + (sel ? " ov-world-drawer-open" : "")} data-overview-world data-drawer-open={sel ? "true" : "false"}>
      <div
        ref={canvasRef}
        className="ov-canvas"
        style={{ ['--ov-w' as string]: cubeSize.w + 'px', ['--ov-h' as string]: cubeSize.h + 'px', ['--ov-scale' as string]: String(cubeSize.w / 188) }}
        data-cube-w={cubeSize.w}
        data-cube-h={cubeSize.h}
        onPointerDown={(e) => { if (e.target === e.currentTarget) requestSelect(null) }}
        data-overview-canvas
        data-cube-count={cubes.length}
        data-touching-pairs={touching.length}
      >
        <svg className="ov-link" aria-hidden="true">
          {working.length > 1 && working.slice(1).map((c, i) => {
            const a = shown[working[0].id]
            const b = shown[c.id]
            if (!a || !b) return null
            return <line key={c.id + i} x1={a.x + cubeSize.w / 2} y1={a.y + cubeSize.h / 2} x2={b.x + cubeSize.w / 2} y2={b.y + cubeSize.h / 2} stroke="#5eead4" strokeWidth="3" opacity="0.35" strokeLinecap="round" data-collab-link />
          })}
          {touching.map(([a, b]) => {
            const pa = shown[a]
            const pb = shown[b]
            return <line key={a + b} x1={pa.x + cubeSize.w / 2} y1={pa.y + cubeSize.h / 2} x2={pb.x + cubeSize.w / 2} y2={pb.y + cubeSize.h / 2} stroke="#ffd678" strokeWidth="2" opacity="0.5" strokeDasharray="3 5" data-handshake-link />
          })}
        </svg>

        {solo && (() => {
          return (
            <div className="ov-empty-plot" data-empty-plot={1} data-solo-add="true" style={{ left: soloLayout.add.x, top: soloLayout.add.y, width: soloLayout.add.w, height: soloLayout.add.h }}>
              <Link to="/models" data-add-model><span className="ov-empty-plus" aria-hidden="true">+</span><span>{t('Add a model')}</span></Link>
            </div>
          )
        })()}
        {cubes.map((cube) => {
          const p = shown[cube.id]
          const look = FAMILIES[cube.family]
          const c = custom[cube.id] ?? {}
          const shaking = handshakeIds.has(cube.id) && cube.mood !== 'offline'
          const action: RigAction = shaking ? 'handshake' : cube.mood === 'idle' ? neighborAction[cube.id] ?? 'none' : 'none'
          const partner = touching.find(([a, b]) => a === cube.id || b === cube.id)
          const partnerId = partner ? (partner[0] === cube.id ? partner[1] : partner[0]) : null
          const facing: 'left' | 'right' = partnerId && shown[partnerId] && shown[partnerId].x < p.x ? 'left' : 'right'
          return (
            <div
              key={cube.id}
              className="ov-cube"
              style={(() => {
                const frame = frameFromSeed(seeds[cube.id] || cube.visualSeed || cube.id)
                const alert = (cube.local && telemetry?.alert) || (previewAlert && cube.local)
                return {
                  left: p.x,
                  top: p.y,
                  width: cubeSize.w,
                  height: cubeSize.h,
                  border: '0 solid transparent',
                  borderRadius: 2,
                  boxShadow: alert ? '0 0 0 2px #ff6b4a, 0 0 22px rgba(255, 90, 60, 0.75)' : frame.shadow,
                }
              })()}
              data-cube={cube.id}
              data-cube-kind={cube.kind}
              data-home={cubes.length >= 2 && cube.local ? 'true' : 'false'}
              data-cloud={cube.kind === 'cloud' ? 'true' : 'false'}
              data-family={cube.family}
              data-mood={cube.mood}
              data-problem={cube.problem ?? ''}
              data-handshake={handshakeIds.has(cube.id) ? 'true' : 'false'}
              data-collab={drift[cube.id] ? 'true' : 'false'}
              data-action={action} data-life={lifeAction(cube.id, lifeTick, cube.mood, cube.activity, cube.local ? telemetry?.load_pct : undefined)} data-figure={resolveFigure(cube.modelName, customFigures).source} data-habitat-choice={resolveHabitat(c.background?.habitat, cube.id + '|' + (cube.modelName || ''))}
              data-selected={selected === cube.id ? 'true' : 'false'}
              data-frame={frameFromSeed(seeds[cube.id] || cube.visualSeed || cube.id).label}
              data-visiting={visit?.from === cube.id ? visit.to : ''}
              data-hosting={visit?.to === cube.id ? visit.from : ''}
              data-alert={(cube.local && telemetry?.alert) || (previewAlert && cube.local) ? (telemetry?.alert || 'gpu_hot') : ''}
              data-custom-avatar={c.avatar ? 'true' : 'false'}
              data-custom-background={c.background ? 'true' : 'false'}
              role="button"
              tabIndex={0}
              aria-label={cube.label + ': ' + (cube.modelName || t('No model loaded'))}
              onPointerEnter={() => setHovered(cube.id)}
              onPointerLeave={() => setHovered((h) => (h === cube.id ? null : h))}
              onFocus={() => setFocused(cube.id)}
              onBlur={() => setFocused((f) => (f === cube.id ? null : f))}
              onPointerDown={(e) => onPointerDown(e, cube.id)}
              onPointerMove={onPointerMove}
              onPointerUp={() => onPointerUp(cube.id)}
              onPointerCancel={onPointerCancel}
              onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setSelected(cube.id); setTab('details') } }}
            >
              <div className="ov-cube-inner">
                {(() => {
                  const habitat = resolveHabitat(c.background?.habitat, cube.id + '|' + (cube.modelName || ''))
                  const light = lightingFor(clock)
                  return (
                    <>
                      {c.background?.image ? <Backdrop family={look} custom={c.background} rich /> : <Habitat id={habitat} lit={propLit[cube.id] !== false} />}
                      <AmbientFx habitat={habitat} phase={light.phase} />
                      <LightingLayer light={light} habitat={habitat} />
                      {c.background?.mood && <div className="ov-bg-mood" data-bg-mood-wash={c.background.mood} />}
                    </>
                  )
                })()}
                <div className="ov-cube-glass" />
                <div className="ov-status-accent" />
                
                {isGreeting(cube.id) && <div className="ov-bubble" data-greet-bubble data-greet-vibe={c.avatar?.vibe}>{t(greetLine(c.avatar?.vibe))}</div>}
                {cube.problem && <div className="ov-bubble" data-problem-bubble>{t(PROBLEM_TEXT[cube.problem].title)}</div>}
                
                <div
                  key="mascot-slot"
                  className={"ov-mascot-slot ov-life-" + lifeAction(cube.id, lifeTick, cube.mood, cube.activity, cube.local ? telemetry?.load_pct : undefined)}
                  data-waypoint={cube.mood === 'working' ? 'terminal' : cube.mood === 'offline' || cube.mood === 'resting' ? 'nap' : String(walkTick % 3)}
                  style={{ left: solo ? '16%' : visit?.from === cube.id ? '46%' : react[cube.id] === 'store' ? '8%' : react[cube.id] === 'balcony' ? '48%' : react[cube.id] === 'lamp' ? '36%' : (cube.mood === 'working' ? '34%' : strollLeft(cube.id, lifeTick)), top: react[cube.id] === 'balcony' ? '8%' : cube.mood === 'offline' || cube.mood === 'resting' ? '42%' : '22%' }}
                  onPointerUp={(e) => { e.stopPropagation(); const n = (clickCount[cube.id] || 0) + 1; setClickCount((p) => ({ ...p, [cube.id]: n })); const cr = pickClickReaction(cube.id, n); setClickReact((p) => ({ ...p, [cube.id]: cr })); setTimeout(() => setClickReact((p) => ({ ...p, [cube.id]: 'none' })), 1200); greetBriefly(cube.id); if (selected && selected !== cube.id && draftDirty()) requestSelect(cube.id); else setSelected(cube.id); setTab('details') }}
                >
                  {(() => {
                    const figure = resolveFigure(cube.modelName, customFigures)
                    if (visit?.from === cube.id) return null
                    const emptyCaretaker = figure.source === 'empty'
                    const livingSrc = emptyCaretaker ? "/overview-art/chars/sprite-living.webp" : figure.livingSrc
                    const greetSrc = emptyCaretaker ? "/overview-art/chars/sprite.webp" : figure.greetSrc
                    const effMood = (telemetry?.alert && cube.local) || (previewAlert && cube.local) ? 'hot' : cube.mood
                    const life = lifeAction(cube.id, lifeTick, effMood, cube.activity, cube.local ? telemetry?.load_pct : undefined)
                    const st = rigStateFor(effMood, isGreeting(cube.id), life, cube.workload, cube.activity)
                    const variation = pickIdleVariation(cube.id, lifeTick, st, cubes.length >= 2)
                    const propReact = react[cube.id] === 'lamp' || react[cube.id] === 'store' || react[cube.id] === 'balcony' ? (react[cube.id] as ClickReaction) : 'none'
                    const reaction = clickReact[cube.id] && clickReact[cube.id] !== 'none' ? clickReact[cube.id] : propReact
                    return <Mascot family={look} custom={c.avatar} mood={effMood} action={action} facing={facing} greet={isGreeting(cube.id)} livingSrc={livingSrc} greetSrc={greetSrc} hueShift={emptyCaretaker ? 0 : figure.hueShift} life={life} workload={cube.workload} activity={cube.activity} variation={variation} transition={trans[cube.id] || 'none'} reaction={reaction} social={socialFor(cube.id)} beat={beat[cube.id] || 'none'} phase={phaseFor(cube.id)} size={Math.round(Math.min(cubeSize.h * (cube.mood === 'resting' ? 0.48 : 0.62), cubeSize.w * 0.8))} />
                  })()}
                </div>
                {visit?.to === cube.id && byId[visit.from] && resolveFigure(cube.modelName, customFigures).source !== 'empty' && (
                  <div className="ov-visitor" data-visitor={visit.from}>
                    <Mascot family={FAMILIES[byId[visit.from].family]} mood="idle" greet={false} size={Math.round(Math.min(cubeSize.h * 0.56, cubeSize.w * 0.7))} />
                    <div className="ov-bubble" data-visit-bubble>{t('Chatting with a neighbor')}</div>
                  </div>
                )}
                {visit?.from === cube.id && <div className="ov-visit-home" data-visit-home>{t('Visiting neighbor')}</div>}
                <button type="button" className="ov-prop-hit ov-prop-store" data-habitat-prop="storefront" aria-label={t('Storefront')} onPointerDown={(e) => e.stopPropagation()} onPointerUp={(e) => { e.stopPropagation(); setReact((r) => ({ ...r, [cube.id]: 'store' })) }} />
                <button type="button" className="ov-prop-hit ov-prop-balcony" data-habitat-prop="balcony" aria-label={t('Balcony')} onPointerDown={(e) => e.stopPropagation()} onPointerUp={(e) => { e.stopPropagation(); setReact((r) => ({ ...r, [cube.id]: 'balcony' })) }} />
                <button type="button" className="ov-prop-hit ov-prop-lamp" data-habitat-prop="lamp" aria-label={t('Habitat lamp')} onPointerDown={(e) => e.stopPropagation()} onPointerUp={(e) => { e.stopPropagation(); setPropLit((m) => ({ ...m, [cube.id]: m[cube.id] === false })); setReact((r) => ({ ...r, [cube.id]: 'lamp' })) }} />
                {cube.kind === 'machine' && (() => {
                  const stats = cube.telemetry ?? (cube.local ? telemetry : null)
                  return (
                  <div className="ov-telemetry" data-telemetry data-telemetry-state={hovered === cube.id || focused === cube.id || selected === cube.id ? 'expanded' : 'compact'}>
                    <span data-stat="cpu" className={stats?.alert === 'cpu_hot' ? 'ov-stat-hot' : ''}><b>{t('CPU temp')}</b>{stats?.cpu_temp_c != null ? <em data-unknown="false">{Math.round(stats.cpu_temp_c) + '°'}</em> : <button type="button" className="ov-temp-unknown" data-unknown="true" data-cpu-temp-unknown onPointerUp={(e) => e.stopPropagation()} onClick={(e) => { e.stopPropagation(); setCpuTempHelp(telemetry?.cpu_model || '') }}>{t('Unknown')}</button>}</span>
                    <span className="ov-telemetry-dot" aria-hidden="true">·</span>
                    <span data-stat="gpu" className={stats?.alert === 'gpu_hot' ? 'ov-stat-hot' : ''}><b>{t('GPU temp')}</b><em data-unknown={stats?.gpu_temp_c == null ? 'true' : 'false'}>{stats?.gpu_temp_c != null ? Math.round(stats.gpu_temp_c) + '°' : t('Unknown')}</em></span>
                    <span className="ov-telemetry-dot" aria-hidden="true">·</span>
                    <span data-stat="ram" className={stats?.alert === 'memory_critical' ? 'ov-stat-hot' : ''}><b>RAM</b><em>{stats?.ram_used_pct != null ? Math.round(stats.ram_used_pct) + '%' : '—'}</em></span>
                    <span className="ov-telemetry-dot" aria-hidden="true">·</span>
                    <span data-stat="vram"><b>VRAM</b><em>{stats?.vram_used_pct != null ? Math.round(stats.vram_used_pct) + '%' : '—'}</em></span>
                    <span className="ov-telemetry-dot" aria-hidden="true">·</span>
                    <span data-stat="load"><b>{t('Load')}</b><em>{stats?.load_pct != null ? Math.round(stats.load_pct) + '%' : '—'}</em></span>
                  </div>
                  )
                })()}
                <div className="ov-label" data-label data-label-state={hovered === cube.id || focused === cube.id || selected === cube.id ? 'expanded' : 'compact'}>
                  <span className="font-semibold truncate">{cube.label}</span>
                  <span className="ov-model">{cube.modelName || t('Room ready')}</span>
                </div>
              </div>
              {cubes.length >= 2 && cube.local && (
                <>
                  <span className="ov-home-ring" data-home-ring aria-hidden="true" />
                  <span className="ov-home-pin" data-home-pin title={t('This computer')} aria-label={t('This computer')}>
                    <svg viewBox="0 0 24 24" width="26" height="26" aria-hidden="true"><path d="M3 11 L12 3 L21 11 V21 H14.5 V14.5 H9.5 V21 H3 Z" fill="#fff4dc" stroke="#7a4a12" strokeWidth="1.6" strokeLinejoin="round" /></svg>
                  </span>
                </>
              )}
              <FrameArt seed={seeds[cube.id] || cube.visualSeed || cube.id} thickness={Math.max(3.2, Math.min(6.5, 10 * 188 / cubeSize.w))} />
              {cube.kind === 'cloud' && (
                <div className="ov-cloud-badge" data-cloud-badge><Cloud size={11} /> {t('Cloud')}</div>
              )}
            </div>
          )
        })}

        {cubes.length === 0 && (
          <div className="absolute inset-0 flex items-center justify-center text-sm text-text-2">{t('Looking for your computers…')}</div>
        )}
      </div>

      {sel && (
        <div className="ov-sheet-backdrop" data-sheet-backdrop onClick={() => requestSelect(null)} />
      )}
      {sel && (
        <aside className="ov-drawer" data-overview-drawer data-drawer-cube={sel.id}>
          <div className="flex items-start justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-text-0">{sel.label}</h2>
              <p className="text-xs text-text-2">{sel.modelName || t('Room ready')}{sel.kind === 'cloud' ? ' · ' + t('Cloud model') : ''}</p>
            </div>
            <button type="button" className="rounded-md p-1 text-text-2 hover:text-text-0" aria-label={t('Close')} onClick={() => requestSelect(null)} data-drawer-close><X size={16} /></button>
          </div>
          <div className="mt-3 flex gap-1" role="tablist">
            {([['details', t('Details')], ['avatar', t('Avatar')], ['background', t('Background')]] as Array<[DrawerTab, string]>).map(([id, label]) => (
              <button key={id} type="button" role="tab" aria-selected={tab === id} onClick={() => setTab(id)} data-drawer-tab={id}
                className={'rounded-md border px-2.5 py-1 text-xs ' + (tab === id ? 'border-text-0 bg-bg-3 text-text-0' : 'border-line text-text-2 hover:text-text-0')}>
                {label}
              </button>
            ))}
          </div>

          {tab === 'details' && (
            <div className="mt-3 space-y-3 text-sm" data-drawer-details>
              {sel.problem ? (
                <div className="rounded-lg border border-line bg-bg-3 p-3" data-fix-panel>
                  <div className="font-semibold text-text-0">{t(PROBLEM_TEXT[sel.problem].title)}</div>
                  <p className="mt-1 text-xs text-text-1">{t(PROBLEM_TEXT[sel.problem].fix)}</p>
                  <Link to={PROBLEM_TEXT[sel.problem].link} className="mt-2 inline-block rounded-md bg-accent px-2.5 py-1 text-xs font-semibold text-white">{t(PROBLEM_TEXT[sel.problem].linkLabel)}</Link>
                </div>
              ) : (
                <p className="text-xs text-text-1">
                  {sel.mood === 'working' ? t('Busy working on something right now.') : sel.mood === 'resting' || resolveFigure(sel.modelName, customFigures).source === 'empty' ? t('Room ready — load a model to welcome a resident') : t('Online and ready.')}
                </p>
              )}
              <p className="text-xs text-text-2">{t(FAMILIES[sel.family].blurb)}</p>
              <dl className="grid grid-cols-2 gap-x-3 gap-y-1 text-xs" data-drawer-stats>
                <dt className="text-text-2">{t('Connection')}</dt><dd className="text-text-0">{inspectorConnection(sel.connection)}</dd>
                <dt className="text-text-2">{t('Activity')}</dt><dd className="text-text-0">{inspectorActivity(sel.activity || sel.workload)}</dd>
                {sel.engine && <><dt className="text-text-2">{t('Model server')}</dt><dd className="text-text-0">{sel.engine}</dd></>}
                <dt className="text-text-2">{t('Waiting jobs')}</dt><dd className="text-text-0">{sel.queueCount}</dd>
                {sel.hardware?.gpu_class && <><dt className="text-text-2">{t('Graphics')}</dt><dd className="text-text-0">{sel.hardware.gpu_class}</dd></>}
                {sel.hardware?.cpu_cores ? <><dt className="text-text-2">{t('CPU cores')}</dt><dd className="text-text-0">{sel.hardware.cpu_cores}</dd></> : null}
              </dl>
              <button type="button" className="cursor-pointer rounded-md border border-line px-2.5 py-1 text-xs text-text-0 hover:bg-bg-3 transition" data-wave-hi data-wave-active={isGreeting(sel.id) ? 'true' : 'false'} onClick={() => greetBriefly(sel.id)}>{t('Wave / Say hi')}</button>
              <p className="text-xs text-text-1" data-life-label>{t(ACTION_LABEL[lifeAction(sel.id, lifeTick, sel.mood, sel.activity, sel.local ? telemetry?.load_pct : undefined)])}</p>
                            {(() => {
                const figure = resolveFigure(sel.modelName, customFigures)
                if (figure.source === 'empty') return <p className="text-xs text-text-1" data-figure-provenance>{t('Room ready — load a model to welcome a resident')}</p>
                return (
                  <div data-figure-provenance>
                    <p className="text-xs text-text-1">{figureDescription(figure.provenance)}</p>
                    {figure.note && <p className="text-[11px] text-text-2">{t(figure.note)}</p>}
                    {figure.source === 'newcomer' && <span className="ov-newcomer-crest" data-newcomer-crest aria-hidden="true" />}
                  </div>
                )
              })()}
              <p className="text-xs text-text-1" data-frame-dna>{frameDescription(frameFromSeed(seeds[sel.id] || sel.visualSeed || sel.id))}</p>
              <p className="text-[11px] text-text-2">{t('Drag cubes to arrange them. Push two cubes together and their mascots say hello.')}</p>
            </div>
          )}

          {tab === 'avatar' && (
            <AvatarEditor
              cube={sel}
              value={draft && draft.id === sel.id ? draft.avatar : custom[sel.id]?.avatar}
              onChange={(avatar) => setDraft((d) => { const base = d && d.id === sel.id ? d : { id: sel.id, avatar: custom[sel.id]?.avatar, background: custom[sel.id]?.background }; return { ...base, avatar: { ...(base.avatar ?? {}), ...avatar } } })}
              onReset={() => setDraft((d) => { const base = d && d.id === sel.id ? d : { id: sel.id, avatar: custom[sel.id]?.avatar, background: custom[sel.id]?.background }; return { ...base, avatar: undefined } })}
            />
          )}
          {tab === 'background' && (
            <BackgroundEditor
              cube={sel}
              value={draft && draft.id === sel.id ? draft.background : custom[sel.id]?.background}
              onChange={(background) => setDraft((d) => { const base = d && d.id === sel.id ? d : { id: sel.id, avatar: custom[sel.id]?.avatar, background: custom[sel.id]?.background }; return { ...base, background: { ...(base.background ?? {}), ...background } } })}
              onReset={() => setDraft((d) => { const base = d && d.id === sel.id ? d : { id: sel.id, avatar: custom[sel.id]?.avatar, background: custom[sel.id]?.background }; return { ...base, background: undefined } })}
            />
          )}
          {(tab === 'avatar' || tab === 'background') && (() => {
            const d = draft && draft.id === sel.id ? draft : null
            const dirty = !!d && (!sameCustom(d.avatar, custom[sel.id]?.avatar) || !sameCustom(d.background, custom[sel.id]?.background))
            return (
              <div className="mt-3 space-y-2" data-custom-apply-bar>
                {dirty && <p className="text-[11px] text-warning" data-custom-unapplied>{t('Not applied yet. The preview shows your picks; press Apply to use them on the main screen.')}</p>}
                {leaveWarn && (
                  <div className="rounded-lg border border-line bg-bg-1 p-2 text-xs text-text-0" data-custom-leave-warn>
                    <p>{t('You have changes that are not applied yet.')}</p>
                    <div className="mt-2 flex flex-wrap gap-1">
                      <button type="button" className="rounded-md bg-accent px-2.5 py-1 text-xs font-semibold text-white" data-custom-leave-apply onClick={() => { applyDraft(); const n = leaveWarn.next; setLeaveWarn(null); setSelected(n) }}>{t('Apply')}</button>
                      <button type="button" className="rounded-md border border-line px-2.5 py-1 text-xs" data-custom-leave-discard onClick={() => { setDraft(null); const n = leaveWarn.next; setLeaveWarn(null); setSelected(n) }}>{t('Discard')}</button>
                      <button type="button" className="rounded-md border border-line px-2.5 py-1 text-xs" data-custom-leave-stay onClick={() => setLeaveWarn(null)}>{t('Keep editing')}</button>
                    </div>
                  </div>
                )}
                <div className="flex items-center justify-end gap-2">
                  <button type="button" className="rounded-md border border-line px-2.5 py-1 text-xs text-text-0 hover:bg-bg-3 disabled:opacity-50" data-custom-cancel disabled={!dirty} onClick={() => setDraft(null)}>{t('Cancel')}</button>
                  <button type="button" className="rounded-md bg-accent px-3 py-1 text-xs font-semibold text-white disabled:opacity-50" data-custom-apply disabled={!dirty} onClick={() => applyDraft()}>{t('Apply')}</button>
                </div>
              </div>
            )
          })()}
        </aside>
      )}
      {cpuTempHelp !== null && (
        <div className="ov-cpu-temp-help" role="dialog" aria-modal="true" data-cpu-temp-help onPointerUp={(e) => e.stopPropagation()} onClick={(e) => e.stopPropagation()}>
          <div className="ov-cpu-temp-help-card">
            <p>{/intel/i.test(cpuTempHelp) ? t("You're using an Intel CPU. Windows doesn't let apps read its temperature directly.") : /amd|ryzen/i.test(cpuTempHelp) ? t("You're using an AMD Ryzen CPU. Windows doesn't let apps read its temperature directly.") : t("Windows doesn't let apps read the CPU temperature directly.")}</p>
            <p>{t('To show it, install a free sensor app like Libre Hardware Monitor or HWiNFO and leave it running. HandySwarm reads Libre Hardware Monitor when it is running. HWiNFO is not read yet.')}</p>
            <p className="ov-cpu-temp-help-links">
              <a href="https://github.com/LibreHardwareMonitor/LibreHardwareMonitor/releases" target="_blank" rel="noreferrer">{t('Libre Hardware Monitor')}</a>
              <a href="https://www.hwinfo.com/download/" target="_blank" rel="noreferrer">{t('HWiNFO')}</a>
            </p>
            <button type="button" onClick={() => setCpuTempHelp(null)} data-cpu-temp-help-close>{t('Close')}</button>
          </div>
        </div>
      )}
    </div>
  )
}

const CHOICE_LABELS: Record<string, string> = {
  round: 'Round', bean: 'Bean', block: 'Block', tall: 'Tall', fish: 'Fish', spark: 'Spark', llama: 'Llama', whale: 'Whale',
  happy: 'Happy', calm: 'Calm', cool: 'Cool', sleepy: 'Sleepy',
  cozy: 'Cozy', playful: 'Playful', tough: 'Tough',
  none: 'None', scarf: 'Scarf', bandana: 'Bandana', goggles: 'Goggles', cap: 'Cap', bow: 'Bow',
  stars: 'Stars', fireflies: 'Fireflies', embers: 'Embers', rain: 'Rain', lanterns: 'Lanterns', currents: 'Currents', bubbles: 'Bubbles', dust: 'Dust', streaks: 'Streaks',
  night: 'Night', dawn: 'Dawn', dusk: 'Dusk', bright: 'Bright',
}

function choiceLabel(option: string): string {
  return CHOICE_LABELS[option] ? translate(CHOICE_LABELS[option]) : option
}

/** Styled replacement for the browser's native file picker, whose button text cannot be translated. */
function ImageFileButton({ label, onImage, attr }: { label: string; onImage: (image: string) => void; attr: string }) {
  const input = useRef<HTMLInputElement>(null)
  const [name, setName] = useState('')
  return (
    <div className="mt-1 flex flex-wrap items-center gap-2">
      <input ref={input} type="file" accept="image/*" style={{ position: "absolute", width: 1, height: 1, overflow: "hidden", clip: "rect(0 0 0 0)", whiteSpace: "nowrap" }} tabIndex={-1} aria-hidden="true" {...{ [attr]: true }}
        onChange={(e) => { const f = e.target.files?.[0]; if (f) { setName(f.name); void readImage(f).then(onImage) } e.target.value = '' }} />
      <button type="button" className="rounded-md border border-line bg-bg-2 px-2.5 py-1 text-xs text-text-0 hover:bg-bg-3" onClick={() => input.current?.click()} {...{ [attr + '-button']: true }}>
        {label}
      </button>
      <span className="min-w-0 truncate text-[11px] text-text-2" {...{ [attr + '-name']: true }}>{name || translate('No file chosen')}</span>
    </div>
  )
}

function Choice<T extends string>({ label, options, value, onPick, attr }: { label: string; options: T[]; value?: T; onPick: (v: T) => void; attr: string }) {
  return (
    <div>
      <div className="text-[11px] font-semibold uppercase tracking-wide text-text-2">{label}</div>
      <div className="mt-1 flex flex-wrap gap-1">
        {options.map((o) => (
          <button key={o} type="button" onClick={() => onPick(o)} {...{ [attr]: o }}
            className={'rounded-md border px-2 py-0.5 text-xs capitalize ' + (value === o ? 'border-text-0 bg-bg-3 text-text-0' : 'border-line text-text-2 hover:text-text-0')}>
            {choiceLabel(o)}
          </button>
        ))}
      </div>
    </div>
  )
}

function Swatches({ label, colors, value, onPick, attr }: { label: string; colors: string[]; value?: string; onPick: (v: string) => void; attr: string }) {
  return (
    <div>
      <div className="text-[11px] font-semibold uppercase tracking-wide text-text-2">{label}</div>
      <div className="mt-1 flex flex-wrap gap-1.5">
        {colors.map((c) => (
          <button key={c} type="button" aria-label={label + ' ' + c} onClick={() => onPick(c)} {...{ [attr]: c }}
            className={'h-6 w-6 rounded-full border-2 ' + (value === c ? 'border-text-0' : 'border-line')} style={{ background: c }} />
        ))}
      </div>
    </div>
  )
}

function greetLine(vibe?: string): string {
  if (vibe === 'cozy') return 'Hi there, friend.'
  if (vibe === 'playful') return 'Hey! Wanna play?'
  if (vibe === 'tough') return 'Hey. Ready when you are.'
  return 'Hi!'
}

function sameCustom(a: unknown, b: unknown): boolean {
  return JSON.stringify(a ?? null) === JSON.stringify(b ?? null)
}

const BOY_COSTUMES: Array<{ id: BoyCostume; label: string }> = [
  { id: 'base', label: 'Base boy' },
  { id: 'teal', label: 'Teal outfit' },
  { id: 'orange', label: 'Orange outfit' },
  { id: 'purple', label: 'Purple outfit' },
]

function AvatarEditor({ cube, value, onChange, onReset }: { cube: Cube; value?: AvatarCustom; onChange: (a: AvatarCustom) => void; onReset: () => void }) {
  const t = useT()
  const look = FAMILIES[cube.family]
  // The new base boy is one whole picture, so Body picks its outfit and Eyes (drawn only on the older layered art) is hidden for it.
  const onBoy = !value?.image && !value?.family && !value?.body
  const olderInUse = !!value?.family || !!value?.body
  const costume = value?.costume ?? 'base'
  const chip = (active: boolean) => 'rounded-md border px-2 py-0.5 text-xs ' + (active ? 'border-text-0 bg-bg-3 text-text-0' : 'border-line text-text-2 hover:text-text-0')
  return (
    <div className="mt-3 space-y-3" data-avatar-editor data-avatar-on-boy={onBoy ? 'true' : 'false'}>
      {!cube.modelName && <p className="rounded-lg border border-line bg-bg-1 px-3 py-2 text-xs text-text-1" data-avatar-no-model>{t('No model is loaded on this computer yet. The character you choose will appear in the room once a model is loaded.')}</p>}
      <div className="flex items-center justify-center rounded-xl border border-line bg-bg-0 py-2" data-avatar-preview>
        <Mascot family={look} custom={value} mood="idle" size={96} />
      </div>
      <div>
        <div className="text-[11px] font-semibold uppercase tracking-wide text-text-2">{t('Outfit')}</div>
        <div className="mt-1 flex flex-wrap gap-1">
          {BOY_COSTUMES.map((c) => (
            <button key={c.id} type="button" data-avatar-outfit={c.id}
              onClick={() => onChange({ costume: c.id, family: undefined, body: undefined, eyes: undefined, image: undefined })}
              className={chip(onBoy && costume === c.id)}>
              {t(c.label)}
            </button>
          ))}
          {olderInUse && FAMILY_IDS.map((f: FamilyId) => (
            <button key={f} type="button" onClick={() => onChange({ family: f, image: undefined })} data-avatar-family={f}
              className={chip(!value?.image && value?.family === f)}>
              {f === 'sprite' ? t(FAMILIES[f].name) : FAMILIES[f].name}
            </button>
          ))}
        </div>
      </div>
      {olderInUse && (
        <>
          <Choice label={t('Body')} options={BODIES} value={value?.body ?? look.body} onPick={(body) => onChange({ body })} attr="data-avatar-body" />
          <Choice label={t('Eyes')} options={EYES} value={value?.eyes ?? look.eyes} onPick={(eyes) => onChange({ eyes })} attr="data-avatar-eyes" />
        </>
      )}
      <Choice label={t('Personality')} options={VIBES} value={value?.vibe ?? look.vibe} onPick={(vibe) => onChange({ vibe })} attr="data-avatar-vibe" />
      <Choice label={t('Accessory')} options={ACCESSORIES} value={value?.accessory ?? 'none'} onPick={(accessory) => onChange({ accessory })} attr="data-avatar-accessory" />
      <Swatches label={t('Colour')} colors={AVATAR_COLORS} value={value?.color ?? look.color} onPick={(color) => onChange({ color })} attr="data-avatar-color" />
      <label className="block text-xs text-text-1">
        {t('Upload your own image…')}
        <ImageFileButton label={t('Choose file')} attr="data-avatar-upload" onImage={(image) => onChange({ image })} />
      </label>
      <p className="text-[11px] text-text-2">{t('Every avatar automatically gets all the animations: idle, working, hellos and problem signs.')}</p>
      <div className="flex items-center justify-between">
        <span className="text-[11px] text-success" data-avatar-saved>{t('Preview')}</span>
        <button type="button" className="rounded-md border border-line px-2.5 py-1 text-xs text-text-0 hover:bg-bg-3" onClick={onReset} data-avatar-reset>{t('Reset to default')}</button>
      </div>
    </div>
  )
}

function BackgroundEditor({ cube, value, onChange, onReset }: { cube: Cube; value?: BackgroundCustom; onChange: (b: BackgroundCustom) => void; onReset: () => void }) {
  const t = useT()
  const look = FAMILIES[cube.family]
  return (
    <div className="mt-3 space-y-3" data-background-editor>
      <div className="relative h-32 overflow-hidden rounded-xl border border-line" data-background-preview>
        <Backdrop family={look} custom={value} rich />
        {value?.mood && <div className="ov-bg-mood" data-bg-mood-wash={value.mood} />}
      </div>
      <div data-habitat-picker>
        <div className="text-xs text-text-1">{t('Habitat')}</div>
        <div className="mt-1 grid grid-cols-2 gap-1">
          <button type="button" className={'rounded-md border px-2 py-1 text-left text-[11px] ' + (!value?.habitat || value.habitat === 'auto' ? 'border-text-0 text-text-0' : 'border-line text-text-2')} data-habitat-option="auto" onClick={() => onChange({ habitat: 'auto' })}>{t('Auto')}</button>
          {HABITATS.map((h) => (
            <button key={h.id} type="button" className={'rounded-md border px-2 py-1 text-left text-[11px] ' + (value?.habitat === h.id ? 'border-text-0 text-text-0' : 'border-line text-text-2')} data-habitat-option={h.id} onClick={() => onChange({ habitat: h.id })}>{t(h.name)}</button>
          ))}
        </div>
      </div>
      <Choice label={t('Mood')} options={MOODS} value={value?.mood} onPick={(mood) => onChange({ mood })} attr="data-bg-mood" />
      <Choice label={t('Ambient effect')} options={EFFECTS} value={value?.effect ?? look.effect} onPick={(effect) => onChange({ effect })} attr="data-bg-effect" />
      <Swatches label={t('Sky colour')} colors={SKY_COLORS} value={value?.sky ?? look.sky} onPick={(sky) => onChange({ sky })} attr="data-bg-sky" />
      <label className="block text-xs text-text-1">
        {t('Or upload your own background')}
        <ImageFileButton label={t('Choose file')} attr="data-bg-upload" onImage={(image) => onChange({ image })} />
      </label>
      <div className="flex items-center justify-between">
        <span className="text-[11px] text-success" data-bg-saved>{t('Preview')}</span>
        <button type="button" className="rounded-md border border-line px-2.5 py-1 text-xs text-text-0 hover:bg-bg-3" onClick={onReset} data-bg-reset>{t('Reset to default')}</button>
      </div>
    </div>
  )
}
