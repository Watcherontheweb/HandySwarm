import type { FamilyId } from './families'
import type { CubeMood } from './model'
import type { RigAction } from './Art'

export type ChibiPose = 'idle' | 'walk' | 'work' | 'wave' | 'nap' | 'hot'

const INK = '#2a2118'

export function poseFor(mood: CubeMood, action: RigAction, walking: boolean): ChibiPose {
  if (mood === 'hot') return 'hot'
  if (mood === 'offline' || mood === 'resting') return 'nap'
  if (action === 'wave' || action === 'handshake') return 'wave'
  if (mood === 'working') return 'work'
  if (walking || mood === 'idle') return 'walk'
  return 'idle'
}

function Eyes({ pose, cx = 34, cy = 40, gap = 16, ink = INK }: { pose: ChibiPose; cx?: number; cy?: number; gap?: number; ink?: string }) {
  const rx = cx + gap
  if (pose === 'nap') {
    return (
      <g stroke={ink} strokeWidth="1.8" fill="none" strokeLinecap="round">
        <path d={'M ' + (cx - 4) + ' ' + cy + ' Q ' + cx + ' ' + (cy + 3.5) + ' ' + (cx + 4) + ' ' + cy} />
        <path d={'M ' + (rx - 4) + ' ' + (cy - 0.6) + ' Q ' + rx + ' ' + (cy + 2.6) + ' ' + (rx + 4) + ' ' + (cy - 0.4)} />
      </g>
    )
  }
  const squint = pose === 'hot'
  return (
    <g className="ov-c-eyes">
      <ellipse cx={cx} cy={cy} rx="5.4" ry={squint ? 4.4 : 6.6} fill="#1b2433" stroke={ink} strokeWidth="0.6" />
      <ellipse cx={rx} cy={cy - 0.4} rx="5" ry={squint ? 4.2 : 6.2} fill="#1b2433" stroke={ink} strokeWidth="0.6" />
      <circle cx={cx + 1.7} cy={cy - 2.2} r="2.1" fill="#fff" />
      <circle cx={rx + 1.5} cy={cy - 2.4} r="1.9" fill="#fff" />
      <circle cx={cx - 1.6} cy={cy + 2.2} r="1.1" fill="#8fd3ff" />
      <circle cx={rx - 1.4} cy={cy + 2} r="1" fill="#8fd3ff" />
    </g>
  )
}

function Mouth({ pose, x = 42, y = 50 }: { pose: ChibiPose; x?: number; y?: number }) {
  if (pose === 'hot') return <path d={'M ' + (x - 4) + ' ' + y + ' Q ' + x + ' ' + (y - 2) + ' ' + (x + 5) + ' ' + (y + 1)} stroke="#a15a4a" strokeWidth="1.5" fill="none" strokeLinecap="round" />
  if (pose === 'nap') return <path d={'M ' + (x - 3) + ' ' + y + ' Q ' + x + ' ' + (y + 1.4) + ' ' + (x + 3) + ' ' + y} stroke="#a15a4a" strokeWidth="1.4" fill="none" strokeLinecap="round" />
  if (pose === 'work') return <path d={'M ' + (x - 4) + ' ' + (y - 0.5) + ' Q ' + (x + 1) + ' ' + (y + 3) + ' ' + (x + 5) + ' ' + (y - 1)} stroke="#a15a4a" strokeWidth="1.5" fill="none" strokeLinecap="round" />
  return <path d={'M ' + (x - 5) + ' ' + (y - 1) + ' Q ' + (x + 1) + ' ' + (y + 4.5) + ' ' + (x + 6) + ' ' + (y - 1.5)} stroke="#a15a4a" strokeWidth="1.6" fill="none" strokeLinecap="round" />
}


function Cat({ pose }: { pose: ChibiPose }) {
  const wave = pose === 'wave'
  const work = pose === 'work'
  const lounge = pose === 'nap'
  return (
    <g>
      {/* striped tail, curled to one side */}
      <g className="ov-c-tail">
        <path d={lounge ? 'M 62 70 Q 80 62 76 48 Q 70 56 64 58' : 'M 60 68 Q 80 58 74 40 Q 68 50 62 54'} fill="#f4a15d" stroke={INK} strokeWidth="1.6" strokeLinejoin="round" />
        <path d="M 70 52 Q 74 50 76 46" stroke="#c46a2e" strokeWidth="2.2" fill="none" />
        <path d="M 66 60 Q 71 57 73 53" stroke="#c46a2e" strokeWidth="2.2" fill="none" />
      </g>
      {/* plump body */}
      <ellipse cx="40" cy={lounge ? 68 : 66} rx="24" ry={lounge ? 14 : 16} fill="#f6b56a" stroke={INK} strokeWidth="1.7" />
      <ellipse cx="34" cy="70" rx="12" ry="8" fill="#fff4e4" />
      {/* back paws */}
      <ellipse cx="24" cy="80" rx="7" ry="4" fill="#f6b56a" stroke={INK} strokeWidth="1.4" />
      <ellipse cx="50" cy="81" rx="7.5" ry="4" fill="#f6b56a" stroke={INK} strokeWidth="1.4" />
      {/* front paw acting */}
      <g className={'ov-c-arm-l' + (wave ? ' ov-arm-wave' : work ? ' ov-arm-work' : '')}>
        <ellipse cx={wave ? 18 : work ? 58 : 30} cy={wave ? 48 : work ? 58 : 76} rx="6" ry="4.2" fill="#ffe8cc" stroke={INK} strokeWidth="1.4" transform={wave ? 'rotate(-30 18 48)' : undefined} />
      </g>
      {work && <rect x="54" y="50" width="14" height="10" rx="1.5" fill="#10202a" stroke="#5eead4" strokeWidth="1.2" />}
      {/* head, slightly turned */}
      <g className="ov-c-head">
      <g className="ov-c-ear-l"><path d="M 22 30 Q 20 14 30 22 Q 34 18 36 28" fill="#f6b56a" stroke={INK} strokeWidth="1.6" strokeLinejoin="round" /><path d="M 24 26 L 26 18 L 31 24 Z" fill="#f3b7a4" /></g>
      <g className="ov-c-ear-r"><path d="M 46 26 Q 54 10 60 24 Q 54 22 50 30" fill="#f6b56a" stroke={INK} strokeWidth="1.6" strokeLinejoin="round" /><path d="M 52 22 L 56 16 L 57 24 Z" fill="#f3b7a4" /></g>
      <ellipse cx="38" cy="40" rx="20" ry="18" fill="#f6b56a" stroke={INK} strokeWidth="1.8" />
      {/* tabby stripes */}
      <path d="M 30 26 Q 32 32 30 36" stroke="#c46a2e" strokeWidth="1.8" fill="none" strokeLinecap="round" />
      <path d="M 38 24 Q 39 31 37 35" stroke="#c46a2e" strokeWidth="1.8" fill="none" strokeLinecap="round" />
      <path d="M 46 26 Q 48 32 46 36" stroke="#c46a2e" strokeWidth="1.8" fill="none" strokeLinecap="round" />
      <path d="M 24 62 Q 28 58 26 54" stroke="#c46a2e" strokeWidth="2" fill="none" />
      {/* muzzle */}
      <ellipse cx="36" cy="48" rx="9" ry="6.5" fill="#fff6ea" />
      <path d="M 33 46 L 39 46 L 36 49 Z" fill="#e07a7a" stroke={INK} strokeWidth="0.6" />
      <Eyes pose={pose} cx={30} cy={40} gap={16} />
      <Mouth pose={pose} x={36} y={52} />
      {/* whiskers */}
      <g stroke={INK} strokeWidth="0.9" strokeLinecap="round" opacity="0.85">
        <path d="M 26 48 H 12" />
        <path d="M 26 51 L 13 54" />
        <path d="M 46 48 H 60" />
        <path d="M 46 51 L 59 55" />
      </g>
      {/* collar + bell */}
      <path d="M 24 56 Q 38 62 52 55" fill="none" stroke="#c2410c" strokeWidth="3" strokeLinecap="round" />
      <circle cx="38" cy="60" r="2.6" fill="#facc15" stroke={INK} strokeWidth="0.8" />
      <ellipse cx="26" cy="46" rx="3.2" ry="1.6" fill="#ff9a9a" opacity="0.65" />
      <ellipse cx="50" cy="45" rx="3" ry="1.5" fill="#ff9a9a" opacity="0.65" />
      </g>
    </g>
  )
}

function Whale({ pose }: { pose: ChibiPose }) {
  const wave = pose === 'wave'
  return (
    <g>
      {/* tail fluke */}
      <g className="ov-c-tail"><path d="M 64 58 Q 78 46 82 54 Q 74 58 76 66 Q 70 60 64 64 Z" fill="#3b6fe0" stroke={INK} strokeWidth="1.6" strokeLinejoin="round" /></g>
      {/* body */}
      <ellipse cx="40" cy="58" rx="28" ry="18" fill="#4d7cf0" stroke={INK} strokeWidth="1.8" />
      <ellipse cx="34" cy="64" rx="18" ry="10" fill="#d7ecff" />
      <path d="M 22 62 Q 34 68 48 62" fill="none" stroke="#9ec5ef" strokeWidth="1" />
      {/* side fin, waves */}
      <g className={'ov-c-fin ov-c-arm-l' + (wave ? ' ov-arm-wave' : '')}>
        <path d={wave ? 'M 28 56 Q 14 42 18 36 Q 26 46 34 52' : 'M 26 60 Q 12 66 16 74 Q 24 66 34 64'} fill="#3b6fe0" stroke={INK} strokeWidth="1.5" strokeLinejoin="round" />
      </g>
      {/* spout */}
      {pose !== 'nap' && (
        <g className="ov-c-spout">
          <path d="M 40 28 Q 36 16 42 12" fill="none" stroke="#bfe9ff" strokeWidth="2" strokeLinecap="round" />
          <circle cx="34" cy="14" r="2.2" fill="#d7f3ff" />
          <circle cx="46" cy="12" r="2.6" fill="#e8f8ff" />
          <circle cx="40" cy="8" r="1.6" fill="#fff" />
        </g>
      )}
      {/* brow ridge */}
      <path d="M 22 42 Q 30 36 38 42" fill="none" stroke={INK} strokeWidth="1.5" strokeLinecap="round" />
      <path d="M 44 41 Q 52 35 60 42" fill="none" stroke={INK} strokeWidth="1.5" strokeLinecap="round" />
      <Eyes pose={pose} cx={30} cy={48} gap={18} />
      {/* scholar glasses */}
      <g className="ov-c-acc" fill="none" stroke="#1e293b" strokeWidth="1.3">
        <circle cx="30" cy="48" r="7.2" />
        <circle cx="48" cy="47.6" r="6.8" />
        <path d="M 37 48 H 41" />
      </g>
      <Mouth pose={pose} x={39} y={58} />
      <ellipse cx="22" cy="54" rx="3" ry="1.5" fill="#ff9a9a" opacity="0.55" />
      {/* satchel */}
      <path d="M 48 62 Q 56 70 50 76" fill="none" stroke="#7c4a22" strokeWidth="1.6" />
      <rect x="46" y="68" width="12" height="9" rx="1.5" fill="#b45309" stroke={INK} strokeWidth="1.2" />
      <path d="M 48 72 H 56" stroke="#fde68a" strokeWidth="1" />
      {pose === 'work' && <rect x="16" y="70" width="13" height="9" rx="1.2" fill="#f8fafc" stroke={INK} strokeWidth="1" />}
    </g>
  )
}

function Llama({ pose }: { pose: ChibiPose }) {
  const wave = pose === 'wave'
  return (
    <g>
      {/* legs */}
      <g className={pose === 'walk' ? 'ov-leg-walk' : undefined}>
        <rect x="28" y="72" width="6" height="14" rx="2.5" fill="#e7d3b0" stroke={INK} strokeWidth="1.3" />
        <rect x="46" y="72" width="6" height="14" rx="2.5" fill="#e7d3b0" stroke={INK} strokeWidth="1.3" />
        <ellipse cx="31" cy="86" rx="4.5" ry="2.2" fill="#6b4a2b" />
        <ellipse cx="49" cy="86" rx="4.5" ry="2.2" fill="#6b4a2b" />
      </g>
      {/* woolly body */}
      <path d="M 20 62 Q 16 50 28 48 Q 34 42 44 48 Q 58 44 62 56 Q 68 66 56 74 Q 40 80 24 72 Q 16 68 20 62 Z" fill="#f3e6cc" stroke={INK} strokeWidth="1.7" strokeLinejoin="round" />
      <circle cx="26" cy="56" r="5" fill="#fbf3e2" />
      <circle cx="56" cy="58" r="4.5" fill="#fbf3e2" />
      {/* woven blanket */}
      <path d="M 24 58 Q 40 54 58 60 L 56 70 Q 40 74 26 68 Z" fill="#c2410c" stroke={INK} strokeWidth="1.2" />
      <path d="M 26 62 H 56" stroke="#facc15" strokeWidth="1.4" />
      <path d="M 27 66 H 55" stroke="#fde68a" strokeWidth="1" />
      {/* neck */}
      <path d="M 32 52 Q 30 36 38 32 Q 48 34 46 52" fill="#f6ead4" stroke={INK} strokeWidth="1.6" />
      {/* head */}
      <g className="ov-c-head">
      <g className="ov-c-ear-l"><ellipse cx="30" cy="14" rx="4.2" ry="12" fill="#f6ead4" stroke={INK} strokeWidth="1.5" transform="rotate(-16 30 14)" /><ellipse cx="30" cy="15" rx="2" ry="7" fill="#f0b7a4" transform="rotate(-16 30 15)" /></g>
      <g className="ov-c-ear-r"><ellipse cx="54" cy="12" rx="4" ry="13" fill="#f6ead4" stroke={INK} strokeWidth="1.5" transform="rotate(18 54 12)" /><ellipse cx="54" cy="13" rx="1.8" ry="7.5" fill="#f0b7a4" transform="rotate(18 54 13)" /></g>
      <ellipse cx="42" cy="30" rx="14" ry="12" fill="#f6ead4" stroke={INK} strokeWidth="1.7" />
      {/* tuft */}
      <circle cx="36" cy="18" r="5" fill="#fff8ea" stroke={INK} strokeWidth="1.1" />
      <circle cx="44" cy="16" r="5.5" fill="#fff8ea" stroke={INK} strokeWidth="1.1" />
      <circle cx="50" cy="20" r="4" fill="#fff8ea" stroke={INK} strokeWidth="1" />
      {/* snout */}
      <ellipse cx="46" cy="36" rx="8" ry="5.5" fill="#fff6e4" stroke="#c4a574" strokeWidth="1" />
      <ellipse cx="44" cy="35" rx="1.1" ry="0.8" fill={INK} />
      <ellipse cx="49" cy="35" rx="1.1" ry="0.8" fill={INK} />
      <Eyes pose={pose} cx={34} cy={28} gap={14} />
      <Mouth pose={pose} x={46} y={39} />
      </g>
      {/* scarf */}
      <path d="M 32 44 Q 42 50 52 43" fill="none" stroke="#0f766e" strokeWidth="3.2" strokeLinecap="round" />
      <path d="M 50 44 Q 58 52 54 60" fill="none" stroke="#0f766e" strokeWidth="3" strokeLinecap="round" />
      {/* front leg wave as a lifted hoof */}
      {wave && <ellipse cx="18" cy="50" rx="4" ry="6" fill="#e7d3b0" stroke={INK} strokeWidth="1.3" className="ov-arm-wave" transform="rotate(-25 18 50)" />}
      {pose === 'work' && <rect x="58" y="62" width="13" height="9" rx="1.2" fill="#10202a" stroke="#5eead4" />}
    </g>
  )
}

type Look = {
  hair: string
  jacket: string
  trim: string
  skin: string
}

function Person({ pose, look, hair, emblem, extra }: { pose: ChibiPose; look: Look; hair: 'tousled' | 'beret' | 'cape' | 'scarf' | 'cap' | 'goggles'; emblem: 'orbit' | 'knot' | 'star' | 'm' | 'hex' | 'wrench'; extra?: string }) {
  const wave = pose === 'wave'
  const work = pose === 'work'
  return (
    <g>
      {/* Capes are not a default for model mascots; the fallback figure wears none. */}
      <g className={pose === 'walk' ? 'ov-leg-walk' : undefined}>
        <rect x="33" y="72" width="7" height="13" rx="3" fill="#3f3a36" stroke={INK} strokeWidth="1.1" />
        <rect x="45" y="72" width="7" height="13" rx="3" fill="#3f3a36" stroke={INK} strokeWidth="1.1" />
        <ellipse cx="36" cy="86" rx="5.2" ry="2.4" fill="#1c1917" />
        <ellipse cx="49" cy="86" rx="5.2" ry="2.4" fill="#1c1917" />
      </g>
      {/* jacket */}
      <path d="M 28 56 Q 42 50 56 56 L 58 74 Q 42 80 26 74 Z" fill={look.jacket} stroke={INK} strokeWidth="1.6" strokeLinejoin="round" />
      <path d="M 36 56 L 42 66 L 48 56" fill="none" stroke={look.trim} strokeWidth="1.6" />
      <path d="M 30 60 Q 34 58 36 62" fill="none" stroke="#ffffff" strokeOpacity="0.35" strokeWidth="1.2" />
      {/* emblem */}
      {emblem === 'orbit' && (
        <g transform="translate(42 66)">
          <ellipse cx="0" cy="0" rx="6" ry="3.2" fill="none" stroke="#e5e7eb" strokeWidth="1.3" transform="rotate(-24)" />
          <path d="M -5 2 L 6 -3" stroke="#f8fafc" strokeWidth="1.4" />
        </g>
      )}
      {emblem === 'knot' && (
        <g transform="translate(42 66)">
          <path d="M 0 -5 L 4 0 L 0 5 L -4 0 Z" fill="#c4b5fd" stroke="#ede9fe" strokeWidth="0.8" />
          <path d="M -5 -2 Q 0 2 5 -2" fill="none" stroke="#a78bfa" strokeWidth="1" />
        </g>
      )}
      {emblem === 'star' && (
        <path d="M 42 60 L 43.6 64 L 48 64.2 L 44.6 66.6 L 45.8 71 L 42 68.4 L 38.2 71 L 39.4 66.6 L 36 64.2 L 40.4 64 Z" fill="#fde68a" stroke="#fff7ed" strokeWidth="0.6" />
      )}
      {emblem === 'm' && (
        <path d="M 37 70 L 37 62 L 42 67 L 47 62 L 47 70" fill="none" stroke="#fff7ed" strokeWidth="1.8" strokeLinejoin="round" strokeLinecap="round" />
      )}
      {emblem === 'hex' && (
        <g transform="translate(42 66)" fill="none" stroke="#ecfdf5" strokeWidth="1.2">
          <path d="M 0 -5 L 4.4 -2.5 L 4.4 2.5 L 0 5 L -4.4 2.5 L -4.4 -2.5 Z" />
          <circle cx="0" cy="0" r="1.6" fill="#d1fae5" />
        </g>
      )}
      {emblem === 'wrench' && <path d="M 40 62 L 45 70" stroke="#fde68a" strokeWidth="1.6" strokeLinecap="round" />}
      {/* arms */}
      <g className={'ov-c-arm-l' + (wave ? ' ov-arm-wave' : work ? ' ov-arm-work' : '')}>
        <path d={wave ? 'M 29 60 Q 16 50 14 40' : 'M 29 60 Q 20 68 22 76'} stroke={look.skin} strokeWidth="5.5" strokeLinecap="round" fill="none" />
        <path d={wave ? 'M 29 60 Q 16 50 14 40' : 'M 29 60 Q 20 68 22 76'} stroke={INK} strokeWidth="1.1" strokeLinecap="round" fill="none" opacity="0.0" />
        <circle cx={wave ? 14 : 22} cy={wave ? 40 : 76} r="3.2" fill={look.skin} stroke={INK} strokeWidth="1.2" />
      </g>
      <g className="ov-c-arm-r"><path d={work ? 'M 55 60 Q 68 56 70 48' : 'M 55 60 Q 64 68 62 76'} stroke={look.skin} strokeWidth="5.5" strokeLinecap="round" fill="none" /><circle cx={work ? 70 : 62} cy={work ? 48 : 76} r="3.2" fill={look.skin} stroke={INK} strokeWidth="1.2" /></g>
      {work && <rect x="62" y="42" width="14" height="10" rx="1.5" fill="#10202a" stroke="#5eead4" strokeWidth="1.2" />}
      {emblem === 'wrench' && pose !== 'work' && <path d="M 60 74 L 70 64" stroke="#94a3b8" strokeWidth="2.2" strokeLinecap="round" />}
      {/* head */}
      <g className="ov-c-head">
      <ellipse cx="42" cy="38" rx="20" ry="19" fill={look.skin} stroke={INK} strokeWidth="1.8" />
      {/* hair / hats, asymmetric */}
      {hair === 'tousled' && (
        <g>
          <path d="M 22 36 Q 20 16 36 14 Q 48 10 62 20 Q 66 30 60 36 Q 52 24 42 26 Q 32 22 22 36" fill={look.hair} stroke={INK} strokeWidth="1.5" strokeLinejoin="round" />
          <path d="M 50 16 Q 58 8 62 18" fill={look.hair} stroke={INK} strokeWidth="1.3" />
          <path d="M 28 20 Q 24 12 32 16" fill={look.hair} stroke={INK} strokeWidth="1.2" />
          <circle cx="33" cy="24" r="5.4" fill="#7dd3fc" fillOpacity="0.28" stroke="#e5e7eb" strokeWidth="1.5" />
          <circle cx="49" cy="23" r="5.4" fill="#7dd3fc" fillOpacity="0.28" stroke="#e5e7eb" strokeWidth="1.5" />
          <path d="M 38.4 23.5 H 43.6" stroke="#e5e7eb" strokeWidth="1.5" />
        </g>
      )}
      {hair === 'beret' && (
        <g>
          <path d="M 22 34 Q 24 18 42 18 Q 60 16 64 32 Q 50 26 36 28 Q 26 28 22 34" fill={look.hair} stroke={INK} strokeWidth="1.4" />
          <ellipse cx="46" cy="16" rx="16" ry="7" fill="#4c1d95" stroke={INK} strokeWidth="1.5" transform="rotate(-12 46 16)" />
          <circle cx="58" cy="12" r="2.2" fill="#c4b5fd" stroke={INK} strokeWidth="0.8" />
          <path d="M 54 40 Q 66 48 62 60" fill="none" stroke="#7c3aed" strokeWidth="3.4" strokeLinecap="round" />
        </g>
      )}
      {hair === 'cape' && (
        <g>
          <path d="M 22 36 Q 20 16 40 14 Q 58 12 64 30 Q 56 22 44 24 Q 30 22 22 36" fill={look.hair} stroke={INK} strokeWidth="1.5" />
          <path d="M 54 16 L 60 8 L 58 18" fill={look.hair} stroke={INK} strokeWidth="1.2" />
        </g>
      )}
      {hair === 'scarf' && (
        <g>
          <path d="M 22 34 Q 22 16 42 15 Q 62 16 64 34 Q 52 24 42 26 Q 30 24 22 34" fill={look.hair} stroke={INK} strokeWidth="1.5" />
          <path d="M 24 48 Q 40 56 60 46" fill="none" stroke="#fb923c" strokeWidth="4" strokeLinecap="round" />
          <path d="M 26 50 Q 40 56 58 48" fill="none" stroke="#facc15" strokeWidth="1.6" />
          <path d="M 58 48 Q 72 44 76 56 Q 68 54 62 58" fill="#fb923c" stroke={INK} strokeWidth="1.2" />
        </g>
      )}
      {hair === 'cap' && (
        <g>
          <path d="M 22 34 Q 24 16 42 16 Q 62 16 64 34 Q 52 26 42 27 Q 30 26 22 34" fill={look.hair} stroke={INK} strokeWidth="1.4" />
          <path d="M 20 30 Q 42 12 64 28 L 62 32 Q 42 20 22 34 Z" fill="#047857" stroke={INK} strokeWidth="1.5" />
          <path d="M 58 28 Q 72 28 74 34 Q 64 34 58 32" fill="#065f46" stroke={INK} strokeWidth="1.2" />
          <path d="M 28 56 L 28 74 L 56 74 L 56 56" fill="#ecfdf5" opacity="0.35" />
        </g>
      )}
      {hair === 'goggles' && (
        <g>
          <path d="M 22 36 Q 20 16 38 14 Q 56 12 64 28 Q 66 36 58 34 Q 50 22 40 26 Q 30 22 22 36" fill={look.hair} stroke={INK} strokeWidth="1.5" />
          <path d="M 52 16 Q 62 10 64 20" fill={look.hair} stroke={INK} strokeWidth="1.2" />
          <circle cx="34" cy="28" r="6" fill="#67e8f9" fillOpacity="0.35" stroke="#e5e7eb" strokeWidth="1.6" />
          <circle cx="50" cy="27" r="6" fill="#67e8f9" fillOpacity="0.35" stroke="#e5e7eb" strokeWidth="1.6" />
          <path d="M 40 28 H 44" stroke="#e5e7eb" strokeWidth="1.6" />
        </g>
      )}
      <Eyes pose={pose} cx={34} cy={40} gap={16} />
      <ellipse cx="28" cy="47" rx="3.2" ry="1.7" fill="#ff9a9a" opacity="0.7" />
      <ellipse cx="56" cy="46.5" rx="3" ry="1.6" fill="#ff9a9a" opacity="0.7" />
      <Mouth pose={pose} x={42} y={50} />
      {extra === 'brows' && pose !== 'nap' && (
        <g stroke={INK} strokeWidth="1.4" fill="none" strokeLinecap="round">
          <path d="M 29 33 Q 34 30 38 33" />
          <path d="M 46 32 Q 51 29 55 33" />
        </g>
      )}
      </g>
    </g>
  )
}

export function Chibi({ family, color: _color, accent: _accent, pose, facing = 'right', size = 78 }: {
  family: FamilyId
  color: string
  accent: string
  pose: ChibiPose
  facing?: 'left' | 'right'
  size?: number
}) {
  const flip = facing === 'left' ? 'scaleX(-1)' : undefined
  let body
  if (family === 'nemochonk') body = <Cat pose={pose} />
  else if (family === 'deepseek') body = <Whale pose={pose} />
  else if (family === 'llama') body = <Llama pose={pose} />
  else if (family === 'grok') body = <Person pose={pose} look={{ hair: '#111827', jacket: '#3f3f46', trim: '#f8fafc', skin: '#f3c7a4' }} hair="tousled" emblem="orbit" extra="brows" />
  else if (family === 'strata') body = <Person pose={pose} look={{ hair: '#4c1d95', jacket: '#5b21b6', trim: '#ddd6fe', skin: '#f6d0ae' }} hair="beret" emblem="knot" />
  else if (family === 'gemini') body = <Person pose={pose} look={{ hair: '#1d4ed8', jacket: '#2563eb', trim: '#c4b5fd', skin: '#f8d7b8' }} hair="cape" emblem="star" />
  else if (family === 'mistral') body = <Person pose={pose} look={{ hair: '#9a3412', jacket: '#f97316', trim: '#fde047', skin: '#f6d0ae' }} hair="scarf" emblem="m" />
  else if (family === 'gpt') body = <Person pose={pose} look={{ hair: '#78350f', jacket: '#10b981', trim: '#ecfdf5', skin: '#f8d7b8' }} hair="cap" emblem="hex" />
  else body = <Person pose={pose} look={{ hair: '#7c4a2d', jacket: '#d97706', trim: '#fde68a', skin: '#f6d3b0' }} hair="goggles" emblem="wrench" />
  return (
    <svg viewBox="0 0 84 96" width={size} height={size * 96 / 84} className={'ov-chibi ov-pose-' + pose} aria-hidden="true" data-chibi={family} data-pose={pose} style={{ transform: flip }}>
      <ellipse cx="42" cy="90" rx="18" ry="3.5" fill="#000" opacity="0.32" />
      <g className="ov-chibi-rig ov-c-body">
        {body}
      </g>
    </svg>
  )
}
