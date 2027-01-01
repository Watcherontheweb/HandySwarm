/**
 * Overview art: default mascots per model family, the shared procedural
 * animation rig (used by built-in and custom avatars alike), ambient
 * backdrops and props.
 * Design rule: mascots never raise an arm straight up in a clenched hand.
 */
import { useId, useState } from 'react'
import { BASE_BOY_STATES } from './chestLogo'
import { BaseBoyMascot } from './BaseBoyMascot'
import { rigStateFor, type RigState } from './rigState'
import type { IdleVariation, StateTransition, ClickReaction, SocialBeat } from './rigChoreography'
import { HeadFx, RigProp, fxFor, propFor } from './RigProps'
import type { LifeAction } from './choreography'
import { Chibi, poseFor } from './Chibi'
import { FAMILIES, type AmbientProp, type BodyShape, type Effect, type Eyes, type FamilyLook, type Scene } from './families'
import type { AvatarCustom, BackgroundCustom, CubeMood } from './model'

export type RigAction = 'none' | 'handshake' | 'wave' | 'peek'

export interface MascotProps {
  family: FamilyLook
  custom?: AvatarCustom
  mood: CubeMood
  action?: RigAction
  facing?: 'left' | 'right'
  size?: number
  greet?: boolean
  livingSrc?: string
  greetSrc?: string
  hueShift?: number
  life?: LifeAction
  workload?: string
  activity?: string
  variation?: IdleVariation
  transition?: StateTransition
  reaction?: ClickReaction
  social?: SocialBeat
  beat?: string
  phase?: number
}

function shade(hex: string, amt: number): string {
  const m = hex.replace('#', '')
  if (m.length !== 6) return hex
  const n = parseInt(m, 16)
  const f = (v: number) => Math.max(0, Math.min(255, Math.round(amt >= 0 ? v + (255 - v) * amt : v * (1 + amt))))
  const r = f((n >> 16) & 255), g = f((n >> 8) & 255), b = f(n & 255)
  return '#' + [r, g, b].map((v) => v.toString(16).padStart(2, '0')).join('')
}

function EyesArt({ eyes, mood, tough }: { eyes: Eyes; mood: CubeMood; tough: boolean }) {
  if (mood === 'offline') {
    return (
      <g stroke="#1b1b1b" strokeWidth="2.2" strokeLinecap="round" fill="none">
        <path d="M 29 45 Q 34 49 39 45" />
        <path d="M 45 45 Q 50 49 55 45" />
      </g>
    )
  }
  if (mood === 'stalled') {
    return (
      <g stroke="#1b1b1b" strokeWidth="1.8" fill="none">
        <path d="M 34 45 m -3.4 0 a 3.4 3.4 0 1 1 6.8 0 a 1.7 1.7 0 1 1 -3.4 0" />
        <path d="M 50 45 m -3.4 0 a 3.4 3.4 0 1 1 6.8 0 a 1.7 1.7 0 1 1 -3.4 0" />
      </g>
    )
  }
  const ry = eyes === 'sleepy' ? 2.4 : eyes === 'spark' ? 5.4 : 4.8
  const rx = eyes === 'spark' ? 4.4 : 4
  return (
    <g className="ov-eyes">
      <ellipse cx="34" cy="45" rx={rx + 0.6} ry={ry + 0.6} fill="#ffffff" opacity="0.95" />
      <ellipse cx="50" cy="45" rx={rx + 0.6} ry={ry + 0.6} fill="#ffffff" opacity="0.95" />
      <ellipse cx="34.4" cy="45.4" rx={rx - 0.8} ry={ry - 0.6} fill="#1a1420" />
      <ellipse cx="50.4" cy="45.4" rx={rx - 0.8} ry={ry - 0.6} fill="#1a1420" />
      <circle cx="35.8" cy="43.4" r="1.7" fill="#ffffff" />
      <circle cx="51.8" cy="43.4" r="1.7" fill="#ffffff" />
      <circle cx="33" cy="47" r="0.8" fill="#ffffff" opacity="0.8" />
      <circle cx="49" cy="47" r="0.8" fill="#ffffff" opacity="0.8" />
      {eyes === 'cool' && (
        <g>
          <path d="M 27 40 H 57" stroke="#0b0b0b" strokeWidth="1.6" />
          <rect x="27.5" y="40.5" width="13" height="8" rx="3" fill="#0b0b0b" opacity="0.9" />
          <rect x="43.5" y="40.5" width="13" height="8" rx="3" fill="#0b0b0b" opacity="0.9" />
          <path d="M 30 42.5 L 33 42.5" stroke="#ffffff" strokeWidth="1.2" opacity="0.7" strokeLinecap="round" />
          <path d="M 46 42.5 L 49 42.5" stroke="#ffffff" strokeWidth="1.2" opacity="0.7" strokeLinecap="round" />
        </g>
      )}
      {eyes === 'spark' && <path d="M 61 28 l 1.6 3.4 3.4 1.6 -3.4 1.6 -1.6 3.4 -1.6 -3.4 -3.4 -1.6 3.4 -1.6z" fill="#fff6c2" />}
      {/* brows */}
      {tough ? (
        <g stroke="#2a2118" strokeWidth="2" strokeLinecap="round">
          <path d="M 29 37.5 L 38 39.5" />
          <path d="M 55 36.5 L 46 39" />
        </g>
      ) : (
        <g stroke="#3a2a20" strokeWidth="1.5" strokeLinecap="round" fill="none" opacity="0.8">
          <path d="M 30 38 Q 34 36 38 38" />
          <path d="M 46 38 Q 50 36 54 38" />
        </g>
      )}
    </g>
  )
}

function Mouth({ mood, vibe }: { mood: CubeMood; vibe: string }) {
  if (mood === 'error') return <path d="M 37 57 Q 42 54 47 57" fill="none" stroke="#1b1b1b" strokeWidth="1.8" strokeLinecap="round" />
  if (mood === 'hot') return <ellipse cx="42" cy="56.5" rx="3.2" ry="2.6" fill="#7a2a2a" />
  if (mood === 'working') return <path d="M 38 55 Q 42 58 46 55" fill="none" stroke="#1b1b1b" strokeWidth="1.8" strokeLinecap="round" />
  if (vibe === 'tough') return (
    <g>
      <path d="M 36.5 55 Q 42 58.5 48.5 53.5" fill="none" stroke="#1b1b1b" strokeWidth="1.9" strokeLinecap="round" />
    </g>
  )
  if (vibe === 'playful') return <path d="M 36 54 Q 42 61 48 54 Z" fill="#7a2a2a" stroke="#1b1b1b" strokeWidth="1.2" strokeLinejoin="round" />
  return <path d="M 37 54 Q 42 59 47 54" fill="none" stroke="#1b1b1b" strokeWidth="1.8" strokeLinecap="round" />
}

function Body({ shape, fill, accent, line }: { shape: BodyShape; fill: string; accent: string; line: string }) {
  const stroke = { stroke: line, strokeWidth: 1.4, strokeLinejoin: 'round' as const }
  switch (shape) {
    case 'bean':
      return (
        <g>
          <path d="M 42 14 C 63 14 69 31 68 52 C 67 71 56 80 42 80 C 28 80 17 71 16 52 C 15 31 21 14 42 14 Z" fill={fill} {...stroke} />
          <ellipse cx="42" cy="61" rx="15" ry="12" fill={accent} opacity="0.55" />
          <ellipse cx="33" cy="27" rx="9" ry="5" fill="#ffffff" opacity="0.28" transform="rotate(-25 33 27)" />
        </g>
      )
    case 'block':
      return (
        <g>
          <rect x="17" y="19" width="50" height="59" rx="11" fill={fill} {...stroke} />
          <path d="M 20 30 Q 42 24 64 30 L 64 24 Q 64 20 59 20 L 25 20 Q 20 20 20 24 Z" fill="#ffffff" opacity="0.18" />
          <rect x="22" y="66" width="40" height="7" rx="3" fill={accent} opacity="0.5" />
          <circle cx="24" cy="26" r="1.4" fill={accent} />
          <circle cx="60" cy="26" r="1.4" fill={accent} />
        </g>
      )
    case 'tall':
      return (
        <g>
          <rect x="23" y="10" width="38" height="70" rx="17" fill={fill} {...stroke} />
          <path d="M 26 30 Q 42 37 58 30 L 58 35 Q 42 42 26 35 Z" fill={accent} opacity="0.85" />
          <ellipse cx="33" cy="20" rx="5" ry="3" fill="#ffffff" opacity="0.35" />
        </g>
      )
    case 'fish':
      return (
        <g>
          <path d="M 15 48 L 2 33 L 5 63 Z" fill={accent} {...stroke} />
          <path d="M 34 28 Q 44 14 53 29 Z" fill={accent} {...stroke} />
          <ellipse cx="43" cy="48" rx="29" ry="22" fill={fill} {...stroke} />
          <path d="M 20 52 Q 43 70 66 52 Q 60 68 43 69 Q 26 68 20 52 Z" fill="#ffffff" opacity="0.3" />
          <path d="M 30 38 Q 35 48 30 58" stroke={accent} strokeWidth="3.5" fill="none" strokeLinecap="round" />
          <ellipse cx="34" cy="34" rx="8" ry="4" fill="#ffffff" opacity="0.3" transform="rotate(-20 34 34)" />
        </g>
      )
    case 'spark':
      return (
        <g>
          <path d="M 4 50 Q 16 44 25 49" stroke={accent} strokeWidth="3" fill="none" opacity="0.75" strokeLinecap="round" />
          <path d="M 2 59 Q 14 57 23 60" stroke={accent} strokeWidth="2.2" fill="none" opacity="0.5" strokeLinecap="round" />
          <circle cx="44" cy="47" r="28" fill={fill} opacity="0.2" />
          <circle cx="44" cy="47" r="23" fill={fill} {...stroke} />
          <path d="M 36 14 L 40 6 L 44 14 L 50 8 L 50 16" fill="none" stroke={accent} strokeWidth="2" strokeLinejoin="round" />
          <ellipse cx="36" cy="34" rx="6" ry="3.5" fill="#ffffff" opacity="0.45" transform="rotate(-30 36 34)" />
        </g>
      )
    case 'llama':
      return (
        <g>
          <path d="M 29 40 L 26 10 L 37 24 Z" fill={fill} {...stroke} />
          <path d="M 55 40 L 58 10 L 47 24 Z" fill={fill} {...stroke} />
          <path d="M 30 36 L 29 18 L 34 26 Z" fill="#f2b8b8" opacity="0.8" />
          <path d="M 54 36 L 55 18 L 50 26 Z" fill="#f2b8b8" opacity="0.8" />
          <ellipse cx="42" cy="66" rx="25" ry="15" fill={fill} {...stroke} />
          <rect x="26" y="21" width="32" height="34" rx="13" fill={fill} {...stroke} />
          <path d="M 27 30 Q 42 20 57 30 Q 52 24 42 24 Q 32 24 27 30 Z" fill={accent} opacity="0.55" />
          <path d="M 20 62 Q 42 74 64 62 L 64 67 Q 42 79 20 67 Z" fill={accent} opacity="0.75" />
        </g>
      )
    case 'whale':
      return (
        <g>
          <path d="M 13 50 Q 2 38 7 31 Q 13 41 19 44 Z" fill={accent} {...stroke} />
          <path d="M 13 50 Q 2 62 7 69 Q 13 59 19 56 Z" fill={accent} {...stroke} />
          <path d="M 16 48 C 20 24 63 22 73 44 C 77 57 64 74 42 74 C 26 74 16 63 16 48 Z" fill={fill} {...stroke} />
          <path d="M 26 60 Q 44 72 66 57 Q 50 67 30 62 Z" fill="#ffffff" opacity="0.5" />
          <path d="M 44 24 Q 46 16 42 12 M 44 24 Q 50 18 52 12" stroke={accent} strokeWidth="1.8" fill="none" strokeLinecap="round" opacity="0.8" />
          <ellipse cx="36" cy="34" rx="9" ry="4" fill="#ffffff" opacity="0.25" transform="rotate(-15 36 34)" />
        </g>
      )
    case 'round':
    default:
      return (
        <g>
          <circle cx="42" cy="48" r="28" fill={fill} {...stroke} />
          <ellipse cx="42" cy="59" rx="16" ry="11" fill={accent} opacity="0.45" />
          <ellipse cx="32" cy="31" rx="9" ry="5" fill="#ffffff" opacity="0.32" transform="rotate(-30 32 31)" />
        </g>
      )
  }
}

function Accessory({ kind, accent }: { kind?: AvatarCustom['accessory']; accent: string }) {
  switch (kind) {
    case 'scarf':
      return <path d="M 24 66 Q 42 74 60 66 L 58 72 Q 42 79 26 72 Z M 52 72 L 56 84 L 50 83 Z" fill={accent} stroke={shade(accent, -0.3)} />
    case 'bandana':
      return <path d="M 19 34 Q 42 23 65 34 L 62 39 Q 42 30 22 39 Z" fill={accent} />
    case 'goggles':
      return (
        <g fill="none" stroke="#2b2b2b" strokeWidth="2">
          <circle cx="34" cy="33" r="6.5" fill="#9fd8ff" fillOpacity="0.55" />
          <circle cx="50" cy="33" r="6.5" fill="#9fd8ff" fillOpacity="0.55" />
          <path d="M 40.5 33 L 43.5 33" />
        </g>
      )
    case 'cap':
      return (
        <g>
          <path d="M 23 28 Q 42 10 61 28 Z" fill={accent} stroke={shade(accent, -0.3)} />
          <path d="M 56 27 L 72 30 L 56 32 Z" fill={shade(accent, -0.15)} />
          <circle cx="42" cy="15" r="2" fill={shade(accent, 0.4)} />
        </g>
      )
    case 'bow':
      return <path d="M 56 22 L 65 16 L 65 28 Z M 56 22 L 47 16 L 47 28 Z" fill={accent} />
    default:
      return null
  }
}

/** Arms stay low, reach sideways, or wave out to the side. Never straight up in a clenched hand. */
function Arms({ action, color, line }: { action: RigAction; color: string; line: string }) {
  if (action === 'handshake') {
    return (
      <g className="ov-arm-shake">
        <path d="M 56 58 Q 70 60 78 55" stroke={line} strokeWidth="9" strokeLinecap="round" fill="none" />
        <path d="M 56 58 Q 70 60 78 55" stroke={color} strokeWidth="6.5" strokeLinecap="round" fill="none" />
        <circle cx="79" cy="54.5" r="5.2" fill={color} stroke={line} strokeWidth="1.2" />
      </g>
    )
  }
  if (action === 'wave') {
    return (
      <g className="ov-arm-wave" style={{ transformOrigin: '62px 56px' }}>
        <path d="M 62 58 Q 74 52 77 42" stroke={line} strokeWidth="8.5" strokeLinecap="round" fill="none" />
        <path d="M 62 58 Q 74 52 77 42" stroke={color} strokeWidth="6" strokeLinecap="round" fill="none" />
        <circle cx="78" cy="40" r="5" fill={color} stroke={line} strokeWidth="1.2" />
      </g>
    )
  }
  return (
    <g>
      <ellipse cx="15.5" cy="60" rx="5.5" ry="7.5" fill={color} stroke={line} strokeWidth="1.2" transform="rotate(15 15.5 60)" />
      <ellipse cx="68.5" cy="60" rx="5.5" ry="7.5" fill={color} stroke={line} strokeWidth="1.2" transform="rotate(-15 68.5 60)" />
    </g>
  )
}

export function Mascot({ family, custom, mood, action = 'none', facing = 'right', size = 84, greet = false, livingSrc: _livingSrc, greetSrc: _greetSrc, hueShift: _hueShift = 0, life, workload, activity, variation = 'none', transition = 'none', reaction = 'none', social = 'none', beat = 'none', phase }: MascotProps) {
  const uid = useId().replace(/:/g, '')
  const look = custom?.family ? FAMILIES[custom.family] : family
  const shape = custom?.body ?? look.body
  const eyes = custom?.eyes ?? look.eyes
  const vibe = custom?.vibe ?? look.vibe
  const color = custom?.color ?? look.color
  const accent = custom?.accent ?? look.accent
  const line = shade(color, -0.45)
  const cls = ['ov-mascot', 'ov-mood-' + mood, 'ov-action-' + action, 'ov-vibe-' + vibe].join(' ')
  const flip = facing === 'left' ? { transform: 'scaleX(-1)' } : undefined
  if (custom?.image) {
    const state = rigStateFor(mood, greet, life, workload, activity)
    return (
      <span className="ov-rig ov-rig-fallback" data-rig="custom-image" data-state={state} style={{ width: size, height: size * 90 / 84, position: 'relative', display: 'inline-block' }}>
      <svg viewBox="0 0 84 90" width={size} height={size * 90 / 84} className={cls} aria-hidden="true">
        <defs><clipPath id={'clip-' + uid}><circle cx="42" cy="46" r="30" /></clipPath></defs>
        <g className="ov-rig">
          <circle cx="42" cy="46" r="31" fill="#16181C" stroke={accent} strokeWidth="2" />
          <image href={custom.image} x="12" y="16" width="60" height="60" preserveAspectRatio="xMidYMid slice" clipPath={'url(#clip-' + uid + ')'} />
        </g>
      </svg>
      <CustomFigureFx state={state} mood={mood} />
      </span>
    )
  }
  if (!custom?.image && !custom?.family && !custom?.body) {
    const state = rigStateFor(mood, greet, life, workload, activity)
    const pose = (BASE_BOY_STATES[state] ?? 'idle') as 'idle' | 'sleeping' | 'greet'
    return (
      <BaseBoyMascot
        state={state}
        pose={pose}
        family={look.id}
        facing={facing}
        size={size}
        costume={custom?.costume ?? 'base'}
        accessory={custom?.accessory}
        vibe={custom?.vibe}
        color={custom?.color}
      />
    )
  }
  if (!custom?.body && !custom?.image) {
    const state = rigStateFor(mood, greet, life, workload, activity)
    const fx = fxFor(state, mood)
    return (
      <span className="ov-rig ov-rig-fallback" data-rig={'fallback-' + look.id} data-state={state} data-chibi-wrap="true" data-var={variation !== "none" ? variation : undefined} data-trans={transition !== "none" ? transition : undefined} data-react={reaction !== "none" ? reaction : undefined} data-social={social !== 'none' ? social : undefined} data-beat={beat !== 'none' ? beat : undefined} data-phase={phase !== undefined ? String(phase) : undefined} style={{ width: size, height: size * 96 / 84 }}>
        <span className="ov-rig-body">
          <Chibi family={look.id} color={color} accent={accent} pose={state === 'sleeping' ? 'nap' : state === 'heavy' ? 'hot' : poseFor(mood, action, action === 'peek')} facing={facing} size={size} />
          {fx && <span className="ov-rig-fx-anchor" style={{ left: fx === 'sweat' ? '66%' : '62%', top: fx === 'sweat' ? '26%' : '6%' }}><HeadFx kind={fx} /></span>}
        </span>
        <RigProp kind={propFor(state, life)} rig={look.id} />
      </span>
    )
  }
  const modularState = rigStateFor(mood, greet, life, workload, activity)
  return (
    <span className="ov-rig ov-rig-fallback" data-rig="modular" data-state={modularState} data-var={variation !== "none" ? variation : undefined} data-trans={transition !== "none" ? transition : undefined} data-react={reaction !== "none" ? reaction : undefined} data-social={social !== 'none' ? social : undefined} data-beat={beat !== 'none' ? beat : undefined} data-phase={phase !== undefined ? String(phase) : undefined} style={{ width: size, height: size * 90 / 84, position: 'relative', display: 'inline-block' }}>
    <svg viewBox="0 0 84 90" width={size} height={size * 90 / 84} className={cls} aria-hidden="true" style={flip}>
      <defs>
        <radialGradient id={'body-' + uid} cx="0.38" cy="0.3" r="0.8">
          <stop offset="0" stopColor={shade(color, 0.35)} />
          <stop offset="0.55" stopColor={color} />
          <stop offset="1" stopColor={shade(color, -0.28)} />
        </radialGradient>
        <radialGradient id={'shadow-' + uid} cx="0.5" cy="0.5" r="0.5">
          <stop offset="0" stopColor="#000000" stopOpacity="0.45" />
          <stop offset="1" stopColor="#000000" stopOpacity="0" />
        </radialGradient>
      </defs>
      <ellipse cx="42" cy="84" rx="24" ry="4.5" fill={'url(#shadow-' + uid + ')'} />
      <g className="ov-rig ov-c-body">
        <g className="ov-c-arm-l"><Arms action={action} color={color} line={line} /></g>
        <Body shape={shape} fill={'url(#body-' + uid + ')'} accent={accent} line={line} />
        {look.id === 'sprite' && !custom?.body && (
          <g stroke={accent} strokeWidth="1.4" opacity="0.55" fill="none">
            <path d="M 26 20 L 22 30 L 30 30 Z" fill={accent} opacity="0.5" />
            <path d="M 58 20 L 54 30 L 62 30 Z" fill={accent} opacity="0.5" />
          </g>
        )}
        <ellipse cx="27.5" cy="52.5" rx="4.2" ry="2.4" fill="#ff8a8a" opacity="0.55" />
        <ellipse cx="56.5" cy="52.5" rx="4.2" ry="2.4" fill="#ff8a8a" opacity="0.55" />
        <g className="ov-c-eyes"><EyesArt eyes={eyes} mood={mood} tough={vibe === 'tough'} /></g>
        <Mouth mood={mood} vibe={vibe} />
        <g className="ov-c-acc"><Accessory kind={custom?.accessory} accent={accent} /></g>
        {look.id === 'gemini' && !custom?.body && (
          <g>
            <circle cx="70" cy="63" r="9.5" fill={shade(look.accent, 0.1)} stroke={shade(look.accent, -0.35)} strokeWidth="1.2" />
            <circle cx="67.5" cy="62" r="1.7" fill="#141414" />
            <circle cx="72.8" cy="62" r="1.7" fill="#141414" />
            <circle cx="68" cy="61.4" r="0.6" fill="#fff" />
            <path d="M 68 66 Q 70 67.5 72.5 66" stroke="#141414" strokeWidth="1" fill="none" />
          </g>
        )}
        {look.id === 'strata' && !custom?.body && (
          <g transform="translate(61 66)">
            <ellipse cx="9" cy="9" rx="11" ry="6.5" fill="#a9784b" stroke="#6e4a2a" strokeWidth="1" />
            <circle cx="18" cy="4.5" r="5" fill="#a9784b" stroke="#6e4a2a" strokeWidth="1" />
            <circle cx="19.6" cy="4" r="1" fill="#141414" />
            <path d="M 4 9 Q 9 12 14 9" stroke="#6e4a2a" strokeWidth="0.8" fill="none" opacity="0.6" />
          </g>
        )}
        {look.id === ('ink' + 'ling') && !custom?.accessory && (
          <g transform="translate(62 60) rotate(20)">
            <rect x="0" y="0" width="3" height="16" rx="1" fill="#f2994a" />
            <path d="M 0 16 L 1.5 19 L 3 16 Z" fill="#333" />
          </g>
        )}
        {look.id === 'grok' && !custom?.accessory && (
          <path d="M 27 22 L 33 26 L 28 27" fill="none" stroke={accent} strokeWidth="1.6" strokeLinecap="round" opacity="0.9" />
        )}
      </g>
    </svg>
    <CustomFigureFx state={modularState} mood={mood} />
    </span>
  )
}

// ---------- backdrops ----------

function SceneArt({ scene, glow, uid }: { scene: Scene; glow: string; uid: string }) {
  switch (scene) {
    case 'canyon': // Qwen / Strata: layered canyon library, warm gold light
      return (
        <g>
          <circle cx="150" cy="34" r="22" fill={glow} opacity="0.18" />
          <circle cx="150" cy="34" r="11" fill="#ffd89a" opacity="0.7" />
          <path d="M 0 78 L 0 44 L 28 36 L 58 48 L 92 32 L 128 44 L 160 34 L 188 46 L 188 78 Z" fill="#6a4328" />
          <path d="M 0 60 L 34 54 L 70 62 L 112 52 L 150 60 L 188 56 L 188 70 L 0 72 Z" fill="#8a5a34" opacity="0.85" />
          <path d="M 0 50 L 40 46 L 80 54 L 120 44 L 188 52" stroke="#b07a48" strokeWidth="2.5" opacity="0.7" fill="none" />
          {[14, 26, 38, 50].map((x, i) => <rect key={x} x={x} y={84 - (i % 2) * 4} width="8" height={18 + (i % 2) * 4} rx="1" fill={['#e8c48a', '#b5533a', '#d9a066', '#7a9a6a'][i]} />)}
          <rect x="10" y="102" width="54" height="4" rx="1" fill="#c89b62" />
          <path d="M 70 100 L 74 88 L 80 100 Z" fill="#f0b35a" opacity="0.9" />
          <rect x="72" y="100" width="6" height="3" fill="#8a6a3a" />
        </g>
      )
    case 'archive': // NemoChonk / Nemotron: emerald hardware workbench and endless archive
      return (
        <g>
          {[8, 32, 56].map((x) => <rect key={x} x={x} y="22" width="19" height="80" rx="2" fill="#1d3324" stroke="#2c4a33" />)}
          {[32, 44, 56, 68, 80, 92].map((y) => <path key={y} d={'M 8 ' + y + ' H 75'} stroke={glow} strokeWidth="1.2" opacity="0.5" />)}
          {[12, 36, 60].map((x, i) => <rect key={x} x={x} y={34 + i * 12} width="4" height="9" fill={i === 1 ? '#6aa9e0' : '#c9a46a'} opacity="0.8" />)}
          <rect x="104" y="80" width="74" height="7" rx="2" fill="#3a4a3a" />
          <rect x="112" y="62" width="30" height="18" rx="2" fill="#0d1a12" stroke={glow} strokeWidth="1.2" />
          <path d="M 116 68 H 130 M 116 73 H 136" stroke={glow} strokeWidth="1.4" className="ov-code" />
          <circle cx="160" cy="70" r="8" fill="none" stroke="#8a6a3a" strokeWidth="2" />
          <path d="M 160 50 L 168 66" stroke="#8a6a3a" strokeWidth="3" />
          <circle cx="150" cy="30" r="16" fill={glow} opacity="0.12" />
        </g>
      )
    case 'tent': // scout family: cheerful field-journal tent
      return (
        <g>
          <path d="M 6 104 L 58 20 L 110 104 Z" fill="#34405a" stroke="#4a5878" />
          <path d="M 58 20 L 58 104" stroke="#4a5878" />
          <path d="M 42 104 L 58 70 L 74 104 Z" fill="#1d2436" />
          <rect x="120" y="32" width="56" height="44" rx="3" fill="#9a7650" stroke="#6e5236" />
          {[128, 142, 156].map((x, i) => <rect key={x} x={x} y={40 + i * 5} width="11" height="11" fill={['#f2c94c', '#f2994a', '#8fd3f4'][i]} transform={'rotate(' + (i * 6 - 6) + ' ' + x + ' 44)'} />)}
          <path d="M 130 66 L 168 50" stroke="#e07a7a" strokeWidth="1" />
        </g>
      )
    case 'tunnel': // Neutrino: orbital particle chamber
      return (
        <g fill="none">
          <circle cx="94" cy="66" r="50" stroke={glow} strokeWidth="1.2" opacity="0.35" />
          <ellipse cx="94" cy="66" rx="78" ry="30" stroke={glow} strokeWidth="1.6" opacity="0.6" transform="rotate(-18 94 66)" />
          <ellipse cx="94" cy="66" rx="70" ry="24" stroke="#e6f7fb" strokeWidth="1" opacity="0.4" transform="rotate(22 94 66)" />
          <circle cx="94" cy="66" r="10" fill={glow} opacity="0.35" stroke="none" />
          <path d="M 6 38 L 70 60 M 182 36 L 120 60 M 16 112 L 70 86" stroke={glow} strokeWidth="2" className="ov-streak" />
          <circle cx="150" cy="44" r="3" fill="#e6f7fb" opacity="0.8" className="ov-twinkle" />
        </g>
      )
    case 'tidepool': // Dory: cozy glowing tide-pool cove
      return (
        <g>
          <path d="M 0 70 Q 30 40 70 62 Q 110 36 150 60 Q 170 50 188 62 L 188 120 L 0 120 Z" fill="#173a4d" />
          <path d="M 0 84 Q 44 72 94 84 T 188 80 L 188 120 L 0 120 Z" fill="#2a7f96" opacity="0.6" />
          <path d="M 18 108 q 6 -22 12 0 M 30 108 q 8 -28 14 0 M 40 108 q 4 -14 10 0" stroke="#ff8f8f" strokeWidth="3.5" fill="none" strokeLinecap="round" />
          <circle cx="150" cy="102" r="8" fill="#f4a261" />
          <path d="M 150 94 L 150 110 M 142 102 L 158 102 M 144 96 L 156 108 M 156 96 L 144 108" stroke="#d9824a" strokeWidth="1" />
          <ellipse cx="90" cy="30" rx="40" ry="10" fill="#bfefff" opacity="0.08" />
          {[64, 112, 140].map((x, i) => <circle key={x} cx={x} cy={62 - i * 12} r={3 + i} fill="#ffffff" opacity="0.4" className="ov-rise" />)}
        </g>
      )
    case 'observatory': // Gemini / Neon: starlit glass observatory, synthwave
      return (
        <g>
          <circle cx="94" cy="40" r="30" fill={glow} opacity="0.12" />
          <path d="M 26 100 A 36 36 0 0 1 98 100 Z" fill="#2c2154" stroke="#c77dff" strokeOpacity="0.5" />
          <path d="M 104 100 A 30 30 0 0 1 164 100 Z" fill="#352664" stroke="#ff6ad5" strokeOpacity="0.5" />
          <rect x="58" y="62" width="6" height="22" fill="#c7c7d9" transform="rotate(-20 61 73)" />
          <rect x="126" y="66" width="6" height="20" fill="#c7c7d9" transform="rotate(20 129 76)" />
          <path d="M 0 104 L 188 104" stroke="#ff6ad5" strokeWidth="1.6" opacity="0.8" />
          {[10, 50, 90, 130, 170].map((x) => <path key={x} d={'M ' + x + ' 122 L 94 104'} stroke={glow} strokeWidth="0.8" opacity="0.45" />)}
          {[112, 118].map((y) => <path key={y} d={'M 0 ' + y + ' H 188'} stroke={glow} strokeWidth="0.7" opacity="0.35" />)}
        </g>
      )
    case 'garage': // Grok: cosmic garage under a starfield
      return (
        <g>
          <rect x="110" y="30" width="66" height="48" rx="3" fill="#16241f" stroke="#3b4a44" strokeWidth="1.5" />
          <path d="M 118 44 L 140 40 L 150 62 M 140 40 L 164 50 M 150 62 L 166 66" stroke="#e8e8e8" strokeWidth="1.1" opacity="0.65" fill="none" />
          <circle cx="140" cy="40" r="2" fill="#2dd4bf" />
          <rect x="10" y="86" width="78" height="8" rx="2" fill="#6a4a2e" />
          <rect x="16" y="94" width="6" height="14" fill="#4a3320" />
          <rect x="76" y="94" width="6" height="14" fill="#4a3320" />
          <path d="M 30 86 L 34 70 L 40 86 Z" fill="#e8e8e8" opacity="0.8" />
          <circle cx="60" cy="80" r="4" fill="#f08a3c" className="ov-spark" />
          <circle cx="64" cy="74" r="1.6" fill="#ffd27a" className="ov-spark" />
        </g>
      )
    case 'study': // Claude: sunlit study, warm wood
      return (
        <g>
          <rect x="116" y="18" width="56" height="52" rx="4" fill="#f6dca8" opacity="0.4" stroke="#6b4a30" strokeWidth="2" />
          <path d="M 144 18 V 70 M 116 44 H 172" stroke="#6b4a30" strokeWidth="2.5" />
          <path d="M 120 70 L 100 120 L 160 120 Z" fill="#f6dca8" opacity="0.08" />
          <rect x="8" y="40" width="52" height="62" rx="2" fill="#3e2c1e" />
          {[44, 62, 80].map((y) => <path key={y} d={'M 8 ' + y + ' H 60'} stroke="#6b4a30" strokeWidth="2" />)}
          {[12, 20, 28, 36, 44, 52].map((x, i) => <rect key={x} x={x} y={46 + (i % 3)} width="6" height={15 - (i % 3)} fill={['#d97757', '#c9a46a', '#8a9a6a', '#b5533a'][i % 4]} />)}
          {[12, 22, 30, 40, 50].map((x, i) => <rect key={x} x={x} y={65 + (i % 2)} width="6" height={14 - (i % 2)} fill={['#c9a46a', '#d97757', '#7a8aa0'][i % 3]} />)}
          <ellipse cx="40" cy="92" rx="6" ry="5" fill="#e8dcc4" />
        </g>
      )
    case 'studio': // GPT: sleek modern studio
      return (
        <g>
          <rect x="112" y="16" width="64" height="70" rx="3" fill="#cfe8f5" opacity="0.2" stroke="#9fd8c8" strokeOpacity="0.4" />
          <path d="M 144 16 V 86 M 112 50 H 176" stroke="#9fd8c8" strokeOpacity="0.3" />
          <rect x="12" y="82" width="78" height="7" rx="2" fill="#aab4ba" />
          <rect x="18" y="89" width="5" height="16" fill="#6b757b" />
          <rect x="80" y="89" width="5" height="16" fill="#6b757b" />
          {[22, 36, 50, 64, 78].map((x, i) => <rect key={x} x={x} y={68 - (i % 2) * 3} width="5" height={14 + (i % 2) * 3} rx="1.5" fill={i === 2 ? '#10a37f' : glow} opacity="0.85" />)}
          <path d="M 30 60 L 30 40 L 44 40" stroke="#d9dee2" strokeWidth="2.5" fill="none" />
          <circle cx="44" cy="40" r="5" fill="#fff4cc" opacity="0.8" />
        </g>
      )
    case 'tavern': // Llama: rugged makerspace tavern
      return (
        <g>
          <path d="M 0 18 L 188 18" stroke="#5a3e28" strokeWidth="7" />
          <path d="M 30 0 L 30 18 M 94 0 L 94 18 M 158 0 L 158 18" stroke="#5a3e28" strokeWidth="6" />
          {[50, 130].map((x) => <g key={x}><path d={'M ' + x + ' 18 V 30'} stroke="#3a2a1e" strokeWidth="1.5" /><path d={'M ' + (x - 6) + ' 30 H ' + (x + 6) + ' L ' + (x + 4) + ' 42 H ' + (x - 4) + ' Z'} fill="#f6c453" opacity="0.85" className="ov-flicker" /></g>)}
          <rect x="128" y="62" width="48" height="42" rx="2" fill="#3a2a1e" stroke="#5a3e28" strokeWidth="2" />
          <path d="M 138 102 Q 152 68 166 102 Z" fill="#f08a3c" className="ov-flicker" />
          <path d="M 146 102 Q 152 84 158 102 Z" fill="#ffd27a" className="ov-flicker" />
          <rect x="10" y="90" width="86" height="7" rx="2" fill="#6b4a30" />
        </g>
      )
    case 'deepsea': // DeepSeek: bioluminescent ink-wash sea study
      return (
        <g>
          <circle cx="146" cy="46" r="26" fill="#0e2a40" stroke="#b08d57" strokeWidth="3.5" />
          <circle cx="146" cy="46" r="26" fill="none" stroke="#e6c98a" strokeWidth="0.8" opacity="0.6" />
          <path d="M 134 50 Q 146 40 158 50 Q 146 57 134 50 Z" fill={glow} opacity="0.8" />
          <path d="M 132 50 L 126 45 L 127 54 Z" fill={glow} opacity="0.8" />
          <circle cx="40" cy="40" r="14" fill={glow} opacity="0.08" />
          {[26, 48, 70, 92].map((x, i) => <circle key={x} cx={x} cy={90 - i * 14} r={2 + (i % 3)} fill="none" stroke="#bfefff" strokeWidth="1.2" opacity="0.6" className="ov-rise" style={{ animationDelay: i * 0.6 + 's' }} />)}
          <path d="M 16 122 Q 22 94 14 80 M 28 122 Q 36 98 28 86 M 170 122 Q 164 100 172 88" stroke="#2f7f6a" strokeWidth="3.5" fill="none" opacity="0.75" strokeLinecap="round" />
          <ellipse cx="60" cy="26" rx="8" ry="5" fill="#ff9ad5" opacity="0.55" className="ov-float" />
        </g>
      )
    case 'atelier': // Mistral: Parisian twilight skyline and cafe glow
      return (
        <g>
          <rect x="104" y="12" width="74" height="76" rx="2" fill="#2b3150" stroke="#f7f1e6" strokeOpacity="0.5" strokeWidth="2" />
          <circle cx="156" cy="28" r="7" fill="#f4ecd8" opacity="0.8" />
          <path d="M 110 70 L 122 70 L 124 52 L 128 52 L 130 40 L 132 52 L 136 52 L 138 70 L 150 70" fill="#141830" opacity="0.9" />
          <path d="M 130 40 L 130 30" stroke="#141830" strokeWidth="1.5" />
          {[112, 142, 160].map((x) => <rect key={x} x={x} y="74" width="12" height="12" fill="#ffcf7a" opacity="0.35" />)}
          <path d="M 104 14 Q 124 48 110 86 L 104 86 Z" fill="#f7f1e6" opacity="0.5" className="ov-curtain" />
          <path d="M 178 14 Q 158 48 172 86 L 178 86 Z" fill="#f7f1e6" opacity="0.5" className="ov-curtain" />
          <rect x="12" y="80" width="64" height="5" rx="1" fill="#c9b79c" transform="rotate(-6 44 82)" />
          <rect x="18" y="85" width="4" height="18" fill="#8a7860" />
          <rect x="66" y="82" width="4" height="20" fill="#8a7860" />
          {[80, 86, 92].map((x, i) => <ellipse key={x} cx={x} cy={72 - i * 2} rx="2.5" ry="5" fill="#b39ddb" />)}
        </g>
      )
    case 'plain':
    default:
      return (
        <g>
          <circle cx="150" cy="34" r="18" fill={glow} opacity="0.22" />
          <circle cx="150" cy="34" r="10" fill="#f4f1e6" opacity="0.7" />
          {[[24, 22], [52, 40], [96, 18], [120, 52], [170, 70]].map(([x, y]) => <circle key={x} cx={x} cy={y} r="1.5" fill="#ffffff" opacity="0.75" className="ov-twinkle" />)}
          <path d="M 0 104 Q 50 92 100 104 T 188 100 L 188 120 L 0 120 Z" fill={glow} opacity="0.18" />
        </g>
      )
  }
  void uid
}

function EffectArt({ effect, glow }: { effect: Effect; glow: string }) {
  const pts = [14, 38, 62, 86, 110, 134, 158, 176]
  switch (effect) {
    case 'stars':
      return <g>{pts.map((x, i) => <circle key={x} cx={x} cy={8 + (i * 13) % 40} r={i % 3 === 0 ? 1.8 : 1.1} fill="#ffffff" opacity="0.85" className="ov-twinkle" style={{ animationDelay: (i * 0.4) + 's' }} />)}</g>
    case 'fireflies':
    case 'embers':
      return <g>{pts.slice(0, 7).map((x, i) => <g key={x} className="ov-float" style={{ animationDelay: (i * 0.6) + 's' }}><circle cx={x} cy={50 + (i * 17) % 50} r="4" fill={effect === 'embers' ? '#f08a3c' : glow} opacity="0.2" /><circle cx={x} cy={50 + (i * 17) % 50} r="1.8" fill={effect === 'embers' ? '#ffd27a' : '#f6ffb0'} opacity="0.95" /></g>)}</g>
    case 'lanterns':
      return <g>{[30, 80, 130, 166].map((x, i) => <g key={x} className="ov-float" style={{ animationDelay: (i * 0.7) + 's' }}><path d={'M ' + x + ' 0 V ' + (18 + i * 6)} stroke="#6b4a30" strokeWidth="1" /><rect x={x - 5} y={18 + i * 6} width="10" height="13" rx="4" fill="#ff7a59" opacity="0.9" /><rect x={x - 5} y={18 + i * 6} width="10" height="13" rx="4" fill="#ffd27a" opacity="0.35" className="ov-flicker" /></g>)}</g>
    case 'rain':
      return <g stroke="#9fc5e8" strokeWidth="1.1" opacity="0.6">{pts.map((x, i) => <path key={x} d={'M ' + x + ' ' + (i * 9) + ' l -3 10'} className="ov-rain" style={{ animationDelay: (i * 0.2) + 's' }} />)}</g>
    case 'bubbles':
    case 'currents':
      return <g>{pts.slice(0, 7).map((x, i) => <circle key={x} cx={x} cy={104 - i * 8} r={2 + (i % 3)} fill="#bfefff" fillOpacity="0.12" stroke="#bfefff" opacity="0.6" className="ov-rise" style={{ animationDelay: (i * 0.5) + 's' }} />)}</g>
    case 'dust':
      return <g>{pts.slice(0, 6).map((x, i) => <circle key={x} cx={x + 20} cy={30 + i * 12} r="1.4" fill="#ffe6b0" opacity="0.7" className="ov-float" style={{ animationDelay: (i * 0.7) + 's' }} />)}</g>
    case 'streaks':
      return <g stroke={glow} strokeWidth="1.6" opacity="0.65" strokeLinecap="round">{[24, 48, 72].map((y, i) => <path key={y} d={'M 0 ' + y + ' H 40'} className="ov-streak" style={{ animationDelay: (i * 0.5) + 's' }} />)}</g>
    default:
      return null
  }
}

export function Backdrop({ family, custom, rich }: { family: FamilyLook; custom?: BackgroundCustom; rich?: boolean }) {
  const uid = useId().replace(/:/g, '')
  const sky = custom?.sky ?? family.sky
  const floor = custom?.floor ?? family.floor
  const glow = custom?.glow ?? family.glow
  const effect = custom?.effect ?? family.effect
  const moodTint = custom?.mood === 'dawn' ? '#ff9646' : custom?.mood === 'dusk' ? '#9646d2' : custom?.mood === 'bright' ? '#fff6d8' : custom?.mood === 'night' ? '#040a28' : null
  return (
    <svg viewBox="0 0 188 164" className="ov-backdrop" preserveAspectRatio="xMidYMid slice" aria-hidden="true" data-rich={rich ? 'true' : 'false'}>
      <defs>
        <linearGradient id={'sky-' + uid} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor={shade(sky, 0.12)} />
          <stop offset="0.7" stopColor={sky} />
          <stop offset="1" stopColor={floor} />
        </linearGradient>
        <linearGradient id={'floor-' + uid} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor={shade(floor, 0.22)} />
          <stop offset="1" stopColor={shade(floor, -0.35)} />
        </linearGradient>
        <radialGradient id={'lamp-' + uid} cx="0.5" cy="0.35" r="0.7">
          <stop offset="0" stopColor={glow} stopOpacity="0.22" />
          <stop offset="1" stopColor={glow} stopOpacity="0" />
        </radialGradient>
        <linearGradient id={'rim-' + uid} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#ffffff" stopOpacity="0.16" />
          <stop offset="0.35" stopColor="#ffffff" stopOpacity="0.02" />
          <stop offset="1" stopColor="#ffffff" stopOpacity="0.06" />
        </linearGradient>
      </defs>
      <rect width="188" height="164" fill="#16181C" />
      <rect width="188" height="164" fill={'url(#sky-' + uid + ')'} />
      {custom?.image
        ? <image href={custom.image} x="0" y="0" width="188" height="164" preserveAspectRatio="xMidYMid slice" />
        : <SceneArt scene={family.scene} glow={glow} uid={uid} />}
      {moodTint && <rect width="188" height="164" fill={moodTint} opacity={custom?.mood === 'night' ? '0.55' : '0.42'} />}
      <EffectArt effect={effect} glow={glow} />
      {/* cozy floor plane with perspective */}
      <path d="M 0 112 L 188 112 L 188 164 L 0 164 Z" fill={'url(#floor-' + uid + ')'} opacity="0.92" />
      <path d="M 0 112 L 188 112" stroke={glow} strokeWidth="1" opacity="0.45" />
      {[20, 60, 100, 140, 180].map((x) => <path key={x} d={'M ' + x + ' 164 L ' + (94 + (x - 94) * 0.55) + ' 112'} stroke="#ffffff" strokeWidth="0.5" opacity="0.07" />)}
      <rect width="188" height="164" fill={'url(#lamp-' + uid + ')'} />
      {/* glass rim lighting */}
      <rect x="1.5" y="1.5" width="185" height="161" rx="16" fill="none" stroke={'url(#rim-' + uid + ')'} strokeWidth="3" />
      <path d="M 14 6 Q 60 2 110 6" stroke="#ffffff" strokeWidth="1.2" opacity="0.22" fill="none" strokeLinecap="round" />
    </svg>
  )
}

// ---------- props ----------

export function AmbientPropArt({ prop, working }: { prop: AmbientProp; working: boolean }) {
  if (working) {
    return (
      <svg viewBox="0 0 40 30" width="42" height="31" className="ov-prop" aria-hidden="true">
        <rect x="2" y="2" width="36" height="24" rx="3" fill="#0b1a14" stroke="#3ddc97" strokeWidth="1.2" />
        <rect x="2" y="2" width="36" height="24" rx="3" fill="#3ddc97" opacity="0.08" />
        <path d="M 7 9 H 22 M 7 14 H 30 M 7 19 H 18" stroke="#3ddc97" strokeWidth="1.6" strokeLinecap="round" className="ov-code" />
        <circle cx="33" cy="7" r="1.5" fill="#3ddc97" className="ov-twinkle" />
      </svg>
    )
  }
  switch (prop) {
    case 'book': case 'ledger': case 'notebook':
      return (
        <svg viewBox="0 0 40 30" width="38" height="28" className="ov-prop" aria-hidden="true">
          <path d="M 4 6 Q 20 2 20 8 Q 20 2 36 6 V 26 Q 20 22 20 27 Q 20 22 4 26 Z" fill={prop === 'notebook' ? '#fff4cc' : '#f3e3c3'} stroke="#8a6a45" />
          <path d="M 20 8 V 27" stroke="#8a6a45" />
          <path d="M 8 12 H 16 M 8 16 H 16 M 24 12 H 32" stroke="#b9a98a" strokeWidth="0.8" />
        </svg>
      )
    case 'tea': case 'mug':
      return (
        <svg viewBox="0 0 30 30" width="28" height="28" className="ov-prop" aria-hidden="true">
          <rect x="6" y="12" width="14" height="13" rx="3" fill="#f3e3c3" stroke="#b9a98a" />
          <path d="M 20 15 q 6 2 0 7" stroke="#f3e3c3" strokeWidth="2" fill="none" />
          <path d="M 11 9 q 2 -4 0 -7 M 15 9 q 2 -4 0 -7" stroke="#ffffff" strokeWidth="1.2" fill="none" opacity="0.6" className="ov-steam" />
        </svg>
      )
    case 'bubbles':
      return (
        <svg viewBox="0 0 30 30" width="28" height="28" className="ov-prop" aria-hidden="true">
          <circle cx="10" cy="20" r="5" fill="#bfefff" fillOpacity="0.15" stroke="#bfefff" strokeWidth="1.4" className="ov-rise" />
          <circle cx="20" cy="12" r="3" fill="#bfefff" fillOpacity="0.15" stroke="#bfefff" strokeWidth="1.2" className="ov-rise" />
        </svg>
      )
    case 'telescope':
      return (
        <svg viewBox="0 0 36 30" width="34" height="28" className="ov-prop" aria-hidden="true">
          <rect x="6" y="10" width="22" height="6" rx="2" fill="#c7c7d9" transform="rotate(-25 17 13)" />
          <path d="M 16 18 L 10 28 M 18 18 L 24 28" stroke="#8a8aa0" strokeWidth="1.6" />
        </svg>
      )
    case 'gadget': case 'tools':
      return (
        <svg viewBox="0 0 32 30" width="30" height="28" className="ov-prop" aria-hidden="true">
          <circle cx="16" cy="15" r="7" fill="none" stroke="#c0c6cc" strokeWidth="3" />
          <path d="M 16 4 V 8 M 16 22 V 26 M 5 15 H 9 M 23 15 H 27" stroke="#c0c6cc" strokeWidth="3" />
        </svg>
      )
    case 'whale':
      return (
        <svg viewBox="0 0 36 24" width="34" height="22" className="ov-prop ov-float" aria-hidden="true">
          <path d="M 4 14 Q 10 4 26 8 Q 32 10 30 15 Q 22 20 10 18 Z" fill="#7fa8ff" />
          <path d="M 4 14 L 0 9 L 1 17 Z" fill="#7fa8ff" />
          <circle cx="25" cy="11" r="1" fill="#141414" />
        </svg>
      )
    case 'lavender':
      return (
        <svg viewBox="0 0 24 30" width="22" height="28" className="ov-prop" aria-hidden="true">
          <path d="M 12 28 V 12" stroke="#6b8f5e" strokeWidth="1.5" />
          {[6, 10, 14].map((y) => <ellipse key={y} cx="12" cy={y} rx="3" ry="2.4" fill="#b39ddb" />)}
        </svg>
      )
    case 'trail':
      return (
        <svg viewBox="0 0 36 16" width="34" height="16" className="ov-prop" aria-hidden="true">
          <path d="M 2 8 H 30" stroke="#7fe3f0" strokeWidth="2" strokeLinecap="round" opacity="0.7" className="ov-streak" />
        </svg>
      )
    default:
      return null
  }
}

export const SPRITE_FILE: Record<string, string> = {
  nemochonk: 'chonk',
  deepseek: 'deepseek',
  llama: 'llama',
  grok: 'grok',
  strata: 'qwen',
  gemini: 'gemini',
  mistral: 'mistral',
  gpt: 'gpt',
}

export function IllustratedMascot({ family, color, accent, mood, action, facing, size, greet = false, livingSrc, greetSrc, hueShift = 0, state = 'idle', life }: {
  family: FamilyLook['id']
  color: string
  accent: string
  mood: CubeMood
  action: RigAction
  facing: 'left' | 'right'
  size: number
  greet?: boolean
  livingSrc?: string
  greetSrc?: string
  hueShift?: number
  state?: RigState
  life?: LifeAction
}) {
  const [failed, setFailed] = useState(false)
  const pose = poseFor(mood, greet ? 'wave' : action === 'wave' || action === 'handshake' ? 'none' : action, action === 'peek')
  if (failed) return <Chibi family={family} color={color} accent={accent} pose={pose} facing={facing} size={size} />
  const base = SPRITE_FILE[family] || 'sprite'
  const file = greet ? base : base + '-living'
  const src = greet ? (greetSrc || '/overview-art/chars/' + file + '.webp') : (livingSrc || '/overview-art/chars/' + file + '.webp')
  return (
    <span className={'ov-sprite ov-pose-' + pose} data-sprite={file} data-pose={greet ? 'greet' : 'living'} data-greet={greet ? 'true' : 'false'} style={{ width: size, height: size * 1.12, transform: facing === 'left' ? 'scaleX(-1)' : undefined, filter: hueShift ? 'hue-rotate(' + hueShift + 'deg) saturate(1.05)' : undefined }}>
      <img
        src={src}
        alt=""
        draggable={false}
        className="ov-sprite-img"
        onError={() => setFailed(true)}
      />
      <CustomFigureFx state={state} mood={mood} />
      <RigProp kind={propFor(state, life)} />
    </span>
  )
}

// Custom figure packs have no rig: anchor expression effects to the upper middle of the
// figure (sprites are drawn bottom-centred), never to the habitat corner.
function CustomFigureFx({ state, mood }: { state: RigState; mood: CubeMood }) {
  const fx = fxFor(state, mood)
  if (!fx) return null
  const a = fx === 'sweat' ? [64, 24] : [56, 8]
  return (
    <span className="ov-rig" data-state={state} style={{ position: 'absolute', inset: 0, width: '100%', height: '100%' }}>
      <span className="ov-rig-fx-anchor" style={{ left: a[0] + '%', top: a[1] + '%' }}><HeadFx kind={fx} /></span>
    </span>
  )
}
