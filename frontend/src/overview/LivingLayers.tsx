import { habitatMeta, type FxProfile, type HabitatId } from './Habitat'
import type { Lighting } from './lighting'
import type { LifeAction } from './choreography'

function bits(n: number) {
  return Array.from({ length: n }, (_, i) => i)
}

export function AmbientFx({ habitat, phase }: { habitat: HabitatId; phase: string }) {
  const fx = habitatMeta(habitat).fx
  return (
    <div className={'ov-fx ov-fx-' + fx} data-ambient-fx={fx} data-fx-phase={phase} aria-hidden="true">
      {fx === 'hearth' && bits(8).map((i) => <i key={i} className="ov-ember" style={{ left: 18 + i * 8 + '%', animationDelay: i * 0.45 + 's' }} />)}
      {fx === 'bubbles' && bits(9).map((i) => <i key={i} className="ov-bubble-rise" style={{ left: 8 + i * 10 + '%', animationDelay: i * 0.5 + 's' }} />)}
      {fx === 'rain' && bits(12).map((i) => <i key={i} className="ov-rain" style={{ left: 4 + i * 8 + '%', animationDelay: (i % 5) * 0.25 + 's' }} />)}
      {fx === 'dust' && bits(10).map((i) => <i key={i} className="ov-mote" style={{ left: 6 + i * 9 + '%', top: 18 + (i % 5) * 12 + '%', animationDelay: i * 0.4 + 's' }} />)}
      {fx === 'petals' && bits(8).map((i) => <i key={i} className="ov-petal" style={{ left: 8 + i * 11 + '%', animationDelay: i * 0.55 + 's' }} />)}
      {fx === 'snow' && bits(12).map((i) => <i key={i} className="ov-snow" style={{ left: 4 + i * 8 + '%', animationDelay: i * 0.35 + 's' }} />)}
      {fx === 'stars' && bits(10).map((i) => <i key={i} className="ov-star" style={{ left: 8 + i * 9 + '%', top: 8 + (i % 4) * 10 + '%', animationDelay: i * 0.3 + 's' }} />)}
      {fx === 'clouds' && bits(3).map((i) => <i key={i} className="ov-cloud" style={{ top: 12 + i * 14 + '%', animationDelay: i * 1.4 + 's' }} />)}
      {fx === 'alchemy' && bits(8).map((i) => <i key={i} className="ov-spark" style={{ left: 16 + i * 8 + '%', animationDelay: i * 0.4 + 's' }} />)}
      {(fx === 'petals' || phase === 'night') && bits(5).map((i) => <i key={'f' + i} className="ov-firefly" style={{ left: 20 + i * 14 + '%', top: 30 + (i % 3) * 12 + '%', animationDelay: i * 0.6 + 's' }} />)}
      {habitat === 'alpine-cabin' && <i className="ov-hearth-glow" />}
      {habitat === 'ramen-stall' && bits(3).map((i) => <i key={'s' + i} className="ov-steam" style={{ left: 40 + i * 8 + '%' }} />)}
    </div>
  )
}

export function LightingLayer({ light, habitat }: { light: Lighting; habitat: HabitatId }) {
  const lamps = habitatMeta(habitat).lamps
  return (
    <div className="ov-light" data-day-phase={light.phase} aria-hidden="true">
      <div className="ov-light-tint" style={{ background: light.tint, opacity: light.tintOpacity }} />
      <div className="ov-light-beam" style={{ background: light.beam, opacity: light.beamOpacity, transform: 'rotate(' + light.beamAngle + 'deg)' }} />
      {light.mist > 0 && <div className="ov-light-mist" style={{ opacity: light.mist }} />}
      {lamps.map((lamp, i) => (
        <i key={i} className="ov-lamp-glow" style={{ left: lamp.x + '%', top: lamp.y + '%', background: lamp.color, opacity: Math.min(0.38, light.lampGlow * 0.38) }} />
      ))}
    </div>
  )
}

export function ActionProp({ action }: { action: LifeAction }) {
  if (action === 'read') return <span className="ov-act-prop ov-act-book" data-action-prop="read" />
  if (action === 'sip') return <span className="ov-act-prop ov-act-cup" data-action-prop="sip" />
  if (action === 'tinker') return <span className="ov-act-prop ov-act-gear" data-action-prop="tinker" />
  if (action === 'thinking') return <span className="ov-act-prop ov-act-bulb" data-action-prop="thinking" />
  if (action === 'researching') return <span className="ov-act-prop ov-act-glass" data-action-prop="researching" />
  if (action === 'coding') return <span className="ov-act-prop ov-act-code" data-action-prop="coding" />
  if (action === 'creating') return <span className="ov-act-prop ov-act-paint" data-action-prop="creating" />
  if (action === 'heavy-load') return <span className="ov-act-prop ov-act-steam" data-action-prop="heavy-load" />
  if (action === 'resting') return <span className="ov-act-prop ov-act-zzz" data-action-prop="resting">Zzz</span>
  return null
}

export type { FxProfile }
