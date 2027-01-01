import { useState } from 'react'
import type { FamilyLook } from './families'

export type HabitatId =
  | 'alley' | 'library' | 'reef' | 'observatory' | 'bazaar' | 'workshop'
  | 'greenhouse' | 'clockwork-attic' | 'alpine-cabin' | 'teahouse-garden' | 'lighthouse'
  | 'synth-loft' | 'desert-terrace' | 'record-shop' | 'apothecary' | 'skyship-deck'
  | 'bamboo-courtyard' | 'ramen-stall' | 'galleon-cabin' | 'hydroponics-bay'

export type FxProfile =
  | 'hearth' | 'bubbles' | 'rain' | 'dust' | 'petals' | 'snow' | 'stars' | 'clouds' | 'alchemy'

export interface HabitatMeta {
  id: HabitatId
  name: string
  fx: FxProfile
  lamps: Array<{ x: number; y: number; color: string }>
}

export const HABITATS: HabitatMeta[] = [
  { id: 'alley', name: 'Rainy alley', fx: 'rain', lamps: [{ x: 22, y: 38, color: '#ff6ad5' }, { x: 72, y: 30, color: '#ffe08a' }] },
  { id: 'library', name: 'Hearth library', fx: 'hearth', lamps: [{ x: 74, y: 62, color: '#ff9a3c' }, { x: 28, y: 34, color: '#ffd27a' }] },
  { id: 'reef', name: 'Coral reef', fx: 'bubbles', lamps: [{ x: 70, y: 40, color: '#7fe3f0' }] },
  { id: 'observatory', name: 'Star observatory', fx: 'stars', lamps: [{ x: 68, y: 48, color: '#c9b6ff' }] },
  { id: 'bazaar', name: 'Lantern bazaar', fx: 'hearth', lamps: [{ x: 30, y: 42, color: '#ffb15a' }, { x: 78, y: 36, color: '#f0c36a' }] },
  { id: 'workshop', name: 'Maker workshop', fx: 'hearth', lamps: [{ x: 24, y: 36, color: '#5eead4' }, { x: 70, y: 52, color: '#ffb15a' }] },
  { id: 'greenhouse', name: 'Glass greenhouse', fx: 'dust', lamps: [{ x: 50, y: 28, color: '#ffe6a0' }] },
  { id: 'clockwork-attic', name: 'Clockwork attic', fx: 'dust', lamps: [{ x: 62, y: 34, color: '#f0c36a' }] },
  { id: 'alpine-cabin', name: 'Alpine cabin', fx: 'snow', lamps: [{ x: 36, y: 58, color: '#ff9a3c' }] },
  { id: 'teahouse-garden', name: 'Teahouse garden', fx: 'petals', lamps: [{ x: 70, y: 40, color: '#ffd27a' }] },
  { id: 'lighthouse', name: 'Cliff lighthouse', fx: 'rain', lamps: [{ x: 74, y: 28, color: '#ffe08a' }] },
  { id: 'synth-loft', name: 'Synth loft', fx: 'rain', lamps: [{ x: 30, y: 36, color: '#7dffe0' }, { x: 68, y: 32, color: '#ff6ad5' }] },
  { id: 'desert-terrace', name: 'Desert terrace', fx: 'dust', lamps: [{ x: 58, y: 40, color: '#ffc56a' }] },
  { id: 'record-shop', name: 'Record shop', fx: 'rain', lamps: [{ x: 40, y: 34, color: '#ffb15a' }] },
  { id: 'apothecary', name: 'Apothecary', fx: 'alchemy', lamps: [{ x: 48, y: 42, color: '#9dffb0' }] },
  { id: 'skyship-deck', name: 'Skyship deck', fx: 'clouds', lamps: [{ x: 66, y: 36, color: '#ffe6a0' }] },
  { id: 'bamboo-courtyard', name: 'Bamboo courtyard', fx: 'petals', lamps: [{ x: 32, y: 38, color: '#ffe08a' }] },
  { id: 'ramen-stall', name: 'Ramen stall', fx: 'rain', lamps: [{ x: 52, y: 40, color: '#ff9a3c' }] },
  { id: 'galleon-cabin', name: 'Galleon cabin', fx: 'clouds', lamps: [{ x: 44, y: 36, color: '#ffd27a' }] },
  { id: 'hydroponics-bay', name: 'Hydroponics bay', fx: 'stars', lamps: [{ x: 60, y: 32, color: '#7dffe0' }] },
]

export const HABITAT_IDS = HABITATS.map((h) => h.id)

export function habitatMeta(id: HabitatId): HabitatMeta {
  return HABITATS.find((h) => h.id === id) ?? HABITATS[0]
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
  return h >>> 0
}

export function habitatForSeed(seed: string): HabitatId {
  return HABITAT_IDS[mix(seed) % HABITAT_IDS.length]
}

export function habitatFor(family: FamilyLook, seed?: string): HabitatId {
  if (seed) return habitatForSeed(seed)
  return habitatForSeed(family.id)
}

export function resolveHabitat(choice: string | undefined, seed: string): HabitatId {
  if (choice && (HABITAT_IDS as string[]).includes(choice)) return choice as HabitatId
  return habitatForSeed(seed)
}

export function Habitat({ id, lit }: { id: HabitatId; lit: boolean }) {
  const [failed, setFailed] = useState(false)
  const file = id
  return (
    <>
      {!failed && (
        <img
          className={'ov-habitat ov-habitat-paint' + (lit ? '' : ' ov-habitat-dim')}
          src={'/overview-art/habitats/' + file + '.webp'}
          alt=""
          draggable={false}
          data-habitat={id}
          data-habitat-paint={file}
          onError={() => setFailed(true)}
        />
      )}
      {failed && <div className="ov-habitat" data-habitat={id} style={{ background: '#12141c' }} />}
    </>
  )
}
