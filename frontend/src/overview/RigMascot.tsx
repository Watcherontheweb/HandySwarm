import { useEffect, useRef, useState, type ReactNode } from 'react'
import { RIGS } from './rigManifest'
import type { RigState } from './rigState'
import type { LifeAction } from './choreography'
import type { CubeMood } from './model'
import type { IdleVariation, StateTransition, ClickReaction, SocialBeat } from './rigChoreography'
import { HeadFx, RigProp, fxFor, propFor } from './RigProps'

const HEAD_PARTS = new Set(['head', 'earL', 'earR'])

export function rigNameFor(src: string | undefined, greet: boolean, state?: RigState): string | null {
  if (!src) return null
  const m = src.match(/\/overview-art\/chars\/([a-z0-9-]+)\.webp$/i)
  if (!m) return null
  const base = m[1].replace(/-living$/, '')
  // Clean prop-free pose for greet, benchmark, working, and heavy so characters never hold an
  // idle book/mug/compass behind the exam desk or typing laptop.
  const useClean = greet || state === 'greet' || state === 'benchmark' || state === 'working' || state === 'heavy'
  const want = useClean ? base : base + '-living'
  if (RIGS[want]) return want
  return RIGS[base] ? base : null
}

export function RigMascot({ rig, state, mood, life, facing = 'right', size = 84, hueShift = 0, greet = false, variation = 'none', transition = 'none', reaction = 'none', social = 'none', beat = 'none', phase, overlay }: {
  social?: SocialBeat
  beat?: string
  phase?: number
  /** Drawn inside the animated body, e.g. the chest logo. */
  overlay?: ReactNode
  rig: string
  state: RigState
  mood: CubeMood
  life?: LifeAction
  facing?: 'left' | 'right'
  size?: number
  hueShift?: number
  greet?: boolean
  variation?: IdleVariation
  transition?: StateTransition
  reaction?: ClickReaction
}) {
  const def = RIGS[rig]
  const ref = useRef<HTMLSpanElement | null>(null)
  const [paused, setPaused] = useState(false)
  const [ghostRig, setGhostRig] = useState<string | null>(null)
  const prevRigRef = useRef<string | null>(null)

  useEffect(() => {
    let visible = true
    let inView = true
    const sync = () => setPaused(!visible || !inView)
    const onVis = () => { visible = typeof document === 'undefined' || !document.hidden; sync() }
    onVis()
    if (typeof document !== 'undefined') document.addEventListener('visibilitychange', onVis)
    let io: IntersectionObserver | null = null
    if (typeof IntersectionObserver !== 'undefined' && ref.current) {
      io = new IntersectionObserver((entries) => {
        inView = entries.some((e) => e.isIntersecting)
        sync()
      }, { threshold: 0.05 })
      io.observe(ref.current)
    }
    return () => {
      if (typeof document !== 'undefined') document.removeEventListener('visibilitychange', onVis)
      io?.disconnect()
    }
  }, [])

  useEffect(() => {
    const prev = prevRigRef.current
    prevRigRef.current = rig
    if (!prev || prev === rig) return
    const reduced = typeof window !== 'undefined' && typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches
    if (reduced) {
      setGhostRig(null)
      return
    }
    setGhostRig(prev)
    const t = setTimeout(() => setGhostRig(null), 260)
    return () => clearTimeout(t)
  }, [rig])

  if (!def) return null
  const scale = size / 320
  const w = Math.round(def.w * scale)
  const h = Math.round(def.h * scale)
  const base = '/overview-art/rigs/' + rig + '/'
  const names = Object.keys(def.parts)
  const behind = names.filter((p) => def.parts[p][2] === 1 && !HEAD_PARTS.has(p))
  const front = names.filter((p) => def.parts[p][2] === 0 && !HEAD_PARTS.has(p))
  const ears = names.filter((p) => p === 'earL' || p === 'earR')
  const headPivot = def.head ? def.parts[def.head] : null
  const pct = (x: number, total: number) => (x / total * 100).toFixed(2) + '%'
  const layer = (p: string) => {
    const d = def.parts[p]
    return <img key={p} src={base + p + '.webp'} alt="" draggable={false} className="ov-rig-layer" data-part={p} style={{ transformOrigin: pct(d[0], def.w) + ' ' + pct(d[1], def.h) }} />
  }
  const fx = fxFor(state, mood)
  const anchor = fx === 'sweat' ? def.fx : def.above
  const prop = propFor(state, life)
  const fxStyle = fx ? { left: pct(anchor[0], def.w), top: pct(anchor[1], def.h) } : undefined
  const headStyle = headPivot ? { transformOrigin: pct(headPivot[0], def.w) + ' ' + pct(headPivot[1], def.h) } : undefined
  const ghostDef = ghostRig ? RIGS[ghostRig] : null
  const ghostW = ghostDef ? Math.round(ghostDef.w * scale) : 0
  const ghostBase = ghostRig ? '/overview-art/rigs/' + ghostRig + '/' : ''
  return (
    <span
      ref={ref}
      className={'ov-rig' + (paused ? ' ov-rig-paused' : '')}
      data-rig={rig}
      data-state={state}
      data-sprite={rig}
      data-pose={greet ? 'greet' : 'living'}
      data-greet={greet ? 'true' : 'false'}
      data-var={variation !== "none" ? variation : undefined}
      data-trans={transition !== "none" ? transition : undefined}
      data-react={reaction !== "none" ? reaction : undefined}
      data-social={social !== 'none' ? social : undefined}
      data-beat={beat !== 'none' ? beat : undefined}
      data-phase={phase !== undefined ? String(phase) : undefined}
      style={{ width: w, height: h, transform: facing === 'left' ? 'scaleX(-1)' : undefined, filter: hueShift ? 'hue-rotate(' + hueShift + 'deg) saturate(1.05)' : undefined }}
    >
      <span className={'ov-rig-body' + (ghostDef ? ' ov-rig-fade-in' : '')}>
        {behind.map(layer)}
        <img src={base + 'base.webp'} alt="" draggable={false} className="ov-rig-layer" data-part="base" />
        {front.map(layer)}
        <span className="ov-rig-head" data-part={def.head ? 'head' : 'face'} style={headStyle}>
          {ears.map(layer)}
          {def.head && layer('head')}
          <img src={base + 'lids.webp'} alt="" draggable={false} className="ov-rig-layer ov-rig-lid" data-part="lids" />
          {fx && <span className="ov-rig-fx-anchor" style={fxStyle}><HeadFx kind={fx} /></span>}
        </span>
        {overlay}
      </span>
      {ghostDef && (
        <span className="ov-rig-ghost" data-ghost-rig={ghostRig} aria-hidden="true" style={{ width: ghostW, height: h }}>
          {Object.keys(ghostDef.parts).filter((p) => ghostDef.parts[p][2] === 1).map((p) => (
            <img key={p} src={ghostBase + p + '.webp'} alt="" draggable={false} className="ov-rig-layer" data-part={p} />
          ))}
          <img src={ghostBase + 'base.webp'} alt="" draggable={false} className="ov-rig-layer" data-part="base" />
          {Object.keys(ghostDef.parts).filter((p) => ghostDef.parts[p][2] !== 1).map((p) => (
            <img key={p} src={ghostBase + p + '.webp'} alt="" draggable={false} className="ov-rig-layer" data-part={p} />
          ))}
          <img src={ghostBase + 'lids.webp'} alt="" draggable={false} className="ov-rig-layer ov-rig-lid" data-part="lids" />
        </span>
      )}
      <RigProp kind={prop} rig={rig} />
    </span>
  )
}
