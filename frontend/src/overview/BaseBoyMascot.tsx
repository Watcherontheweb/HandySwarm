import { useEffect, useState, type CSSProperties, type ReactNode } from 'react'
import { BASE_BOY_RIG, baseBoySlot, makerFor } from './chestLogo'
import { ChestLogo } from './ChestLogo'
import type { RigState } from './rigState'
import type { AvatarCustom, BoyCostume } from './model'

const DIR = '/overview-art/' + BASE_BOY_RIG + '/'

/** Accessory positions on the 832 x 1216 base-boy image, as percentages. */
function BoyAccessory({ kind }: { kind?: AvatarCustom['accessory'] }) {
  if (!kind || kind === 'none') return null
  const box = (left: number, top: number, width: number, height: number) => ({
    position: 'absolute' as const, left: left + '%', top: top + '%', width: width + '%', height: height + '%', pointerEvents: 'none' as const, zIndex: 4,
  })
  const svg = (viewBox: string, children: ReactNode, style: CSSProperties) => (
    <svg viewBox={viewBox} style={style} aria-hidden="true" data-boy-accessory={kind}>{children}</svg>
  )
  switch (kind) {
    case 'cap':
      return svg('0 0 120 60', <>
        <path d="M 14 44 Q 18 6 62 6 Q 104 6 106 44 Z" fill="#d9483b" stroke="#8e2a22" strokeWidth="3" />
        <path d="M 96 38 Q 122 40 118 50 L 92 48 Z" fill="#b5372c" stroke="#8e2a22" strokeWidth="2" />
        <circle cx="62" cy="9" r="4" fill="#f2c1bb" />
      </>, box(33, 0.5, 36, 13))
    case 'goggles':
      return svg('0 0 120 40', <g fill="#9fd8ff" fillOpacity="0.6" stroke="#2b2b2b" strokeWidth="4">
        <path d="M 2 20 L 118 20" />
        <circle cx="40" cy="21" r="15" />
        <circle cx="80" cy="21" r="15" />
      </g>, box(33, 2, 34, 9))
    case 'bandana':
      return svg('0 0 120 30', <path d="M 6 22 Q 60 2 114 22 L 110 28 Q 60 12 10 28 Z" fill="#c0392b" stroke="#7d241b" strokeWidth="2" />, box(33, 9.5, 34, 6))
    case 'bow':
      return svg('0 0 60 36', <path d="M 30 18 L 56 4 L 56 32 Z M 30 18 L 4 4 L 4 32 Z" fill="#e0568a" stroke="#9c2f5b" strokeWidth="2" />, box(52, 6, 14, 7))
    case 'scarf':
      return svg('0 0 120 50', <>
        <path d="M 12 8 Q 60 30 108 8 L 106 24 Q 60 44 14 24 Z" fill="#d9483b" stroke="#8e2a22" strokeWidth="3" />
        <path d="M 70 26 L 82 50 L 64 48 Z" fill="#c23d31" stroke="#8e2a22" strokeWidth="2" />
      </>, box(36, 29, 28, 9))
    default:
      return null
  }
}


/** Small personality emote beside the head, so the chosen personality is visible at a glance. */
function BoyEmote({ vibe }: { vibe?: string }) {
  if (vibe !== 'cozy' && vibe !== 'playful' && vibe !== 'tough') return null
  const style: CSSProperties = { position: 'absolute', left: '66%', top: '3%', width: '22%', height: '15%', zIndex: 5, pointerEvents: 'none', overflow: 'visible' }
  if (vibe === 'cozy') return (
    <svg viewBox="0 0 40 40" style={style} aria-hidden="true" data-boy-emote="cozy" className="ov-emote">
      <path d="M 20 34 C 6 24 4 14 11 10 C 15 8 19 10 20 14 C 21 10 25 8 29 10 C 36 14 34 24 20 34 Z" fill="#ff7aa2" stroke="#b83b63" strokeWidth="2" />
    </svg>
  )
  if (vibe === 'playful') return (
    <svg viewBox="0 0 40 40" style={style} aria-hidden="true" data-boy-emote="playful" className="ov-emote">
      <path d="M 20 3 L 24 15 L 37 15 L 27 23 L 31 36 L 20 28 L 9 36 L 13 23 L 3 15 L 16 15 Z" fill="#ffd84d" stroke="#b8860b" strokeWidth="2" strokeLinejoin="round" />
    </svg>
  )
  return (
    <svg viewBox="0 0 40 40" style={style} aria-hidden="true" data-boy-emote="tough" className="ov-emote">
      <path d="M 23 2 L 8 22 L 18 22 L 15 38 L 32 16 L 21 16 Z" fill="#ff9f1c" stroke="#9a5200" strokeWidth="2" strokeLinejoin="round" />
    </svg>
  )
}

/**
 * The shared base boy character, drawn as one whole image per pose with the maker's
 * chest logo on top. Used for idle, sleeping and greet; other states use the rig art.
 * costume picks the outfit (base, teal, orange, purple) for the idle pose.
 */
export function BaseBoyMascot({ state, pose, family, facing = 'right', size = 84, costume = 'base', accessory, vibe, color }: {
  state: RigState
  pose: 'idle' | 'sleeping' | 'greet'
  family: string
  facing?: 'left' | 'right'
  size?: number
  costume?: BoyCostume
  accessory?: AvatarCustom['accessory']
  vibe?: string
  color?: string
}) {
  const [blink, setBlink] = useState(false)
  useEffect(() => {
    setBlink(false)
    if (pose !== 'idle' || costume !== 'base') return
    const reduced = typeof window !== 'undefined' && typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches
    if (reduced) return
    let close: ReturnType<typeof setTimeout> | undefined
    const timer = setInterval(() => {
      setBlink(true)
      close = setTimeout(() => setBlink(false), 160)
    }, 4600)
    return () => { clearInterval(timer); if (close) clearTimeout(close); setBlink(false) }
  }, [pose, costume])
  // The character itself fills about 96% of the image height; size it like the rig (height = size).
  const h = Math.round(size * 1.04)
  const w = Math.round(h * 832 / 1216)
  const costumeImage = costume !== 'base'
  const frame = pose === 'idle' && blink ? 'blink' : pose
  const src = DIR + (costumeImage ? costume : frame) + '.webp'
  const chestPose = costumeImage ? 'idle' : pose
  // Colour: shift the outfit hue toward the chosen colour.
  const filter = color ? 'hue-rotate(' + hueFor(color) + 'deg)' : undefined
  return (
    <span
      className={'ov-rig ov-base-boy' + (vibe ? ' ov-vibe-' + vibe : '')}
      data-rig={BASE_BOY_RIG}
      data-base-boy={pose}
      data-costume={costume}
      data-accessory={accessory && accessory !== 'none' ? accessory : undefined}
      data-vibe={vibe}
      data-state={state}
      data-sprite={BASE_BOY_RIG}
      data-pose={pose === 'greet' ? 'greet' : 'living'}
      data-greet={pose === 'greet' ? 'true' : 'false'}
      style={{ width: w, height: h, transform: facing === 'left' ? 'scaleX(-1)' : undefined }}
    >
      <span className="ov-rig-body">
        <img src={src} alt="" draggable={false} className="ov-rig-layer" data-part="base" style={{ width: '100%', height: '100%', objectFit: 'contain', filter }} />
        <BoyAccessory kind={accessory} />
        <BoyEmote vibe={vibe} />
        <ChestLogo maker={makerFor(family)} slot={baseBoySlot(chestPose)} facing={facing} />
      </span>
    </span>
  )
}

function hueFor(color: string): number {
  const m = color.trim().match(/^#([0-9a-f]{6})$/i)
  if (!m) return 0
  const n = parseInt(m[1], 16)
  const r = (n >> 16) / 255, g = ((n >> 8) & 255) / 255, b = (n & 255) / 255
  const max = Math.max(r, g, b), min = Math.min(r, g, b), d = max - min
  if (d === 0) return 0
  let h = max === r ? ((g - b) / d) % 6 : max === g ? (b - r) / d + 2 : (r - g) / d + 4
  h = Math.round(h * 60)
  if (h < 0) h += 360
  // The base shirt is dark navy (about 225deg). Rotate from there.
  return h - 225
}
