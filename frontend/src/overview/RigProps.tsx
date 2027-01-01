import type { RigState } from './rigState'
import type { LifeAction } from './choreography'

export type PropKind = 'laptop' | 'exam' | null
export type PawStyle = 'paw' | 'hoof' | 'fin' | 'hand'
export interface PawTheme { pawFill: string; pawStroke: string; pawStyle: PawStyle }

const PAW_THEMES: Record<string, PawTheme> = {
  chonk: { pawFill: '#ffdfb8', pawStroke: '#9a4d1a', pawStyle: 'paw' },
  nemochonk: { pawFill: '#ffdfb8', pawStroke: '#9a4d1a', pawStyle: 'paw' },
  llama: { pawFill: '#f5e6cc', pawStroke: '#785535', pawStyle: 'hoof' },
  deepseek: { pawFill: '#4f86f7', pawStroke: '#1e3a8a', pawStyle: 'fin' },
  grok: { pawFill: '#f3c6a0', pawStroke: '#6b4226', pawStyle: 'hand' },
  qwen: { pawFill: '#f6d0ae', pawStroke: '#6b4226', pawStyle: 'hand' },
  strata: { pawFill: '#f6d0ae', pawStroke: '#6b4226', pawStyle: 'hand' },
  gemini: { pawFill: '#f8d7b8', pawStroke: '#6b4226', pawStyle: 'hand' },
  mistral: { pawFill: '#f6d0ae', pawStroke: '#6b4226', pawStyle: 'hand' },
  gpt: { pawFill: '#f8d7b8', pawStroke: '#6b4226', pawStyle: 'hand' },
  sprite: { pawFill: '#f6d3b0', pawStroke: '#6b4226', pawStyle: 'hand' },
}

export function pawThemeFor(rigOrFamily?: string): PawTheme {
  const key = (rigOrFamily || 'sprite').replace(/-living$/, '').replace(/^fallback-/, '')
  return PAW_THEMES[key] || PAW_THEMES.sprite
}

// Only interactive desk/laptop props are rendered as overlays, and only when the character
// switches to its clean prop-free pose. Idle/thinking/sleeping use each character's native painted prop.
export function propFor(state: RigState, _life?: LifeAction): PropKind {
  if (state === 'benchmark') return 'exam'
  if (state === 'working' || state === 'heavy') return 'laptop'
  return null
}

// --- Swarm-generated interactive ExamDesk (neutrino-son) ---
export function ExamDesk({ pawFill, pawStroke, pawStyle }: { pawFill: string; pawStroke: string; pawStyle: 'paw' | 'hoof' | 'fin' | 'hand' }) {
  return (
    <svg viewBox="0 0 180 96" className="ov-rig-exam-svg">
      <rect x={6} y={58} width={168} height={14} rx={3} fill="#8b5a2b" stroke="#3d2310" strokeWidth={2} />
      <line x1={18} y1={72} x2={18} y2={94} stroke="#3d2310" strokeWidth={3} />
      <line x1={150} y1={72} x2={150} y2={94} stroke="#3d2310" strokeWidth={3} />
      <g transform="rotate(-3 90 48)">
        <rect x={54} y={20} width={72} height={50} rx={3} fill="#ffffff" stroke="#1e293b" strokeWidth={2.2} />
        <rect x={54} y={20} width={72} height={8} rx={3} fill="#e2e8f0" stroke="#1e293b" strokeWidth={1.5} />
        <line x1={60} y1={34} x2={120} y2={34} stroke="#94a3b8" strokeWidth={1.5} />
        <line x1={60} y1={44} x2={120} y2={44} stroke="#94a3b8" strokeWidth={1.5} />
        <line x1={60} y1={54} x2={120} y2={54} stroke="#94a3b8" strokeWidth={1.5} />
        <path className="ov-rig-chk ov-rig-chk1" d="M64 36 l4 4 l6 -6" stroke="#16a34a" strokeWidth={2} fill="none" strokeLinecap="round" />
        <path className="ov-rig-chk ov-rig-chk2" d="M64 46 l4 4 l6 -6" stroke="#16a34a" strokeWidth={2} fill="none" strokeLinecap="round" />
        <path className="ov-rig-chk ov-rig-chk3" d="M64 56 l4 4 l6 -6" stroke="#16a34a" strokeWidth={2} fill="none" strokeLinecap="round" />
        <text x={104} y={65} fontSize={12} fontWeight={700} fill="#dc2626">A+</text>
      </g>
      <circle cx={30} cy={50} r={15} fill="#f8fafc" stroke="#1e293b" strokeWidth={2.2} />
      <rect x={26} y={31} width={8} height={5} rx={1} fill="#f8fafc" stroke="#1e293b" strokeWidth={1.5} />
      <line x1={30} y1={50} x2={30} y2={39} className="ov-rig-hand" stroke="#ef4444" strokeWidth={2.4} strokeLinecap="round" style={{ transformOrigin: '30px 50px' }} />
      <g className="ov-rig-paw-l">
        {pawStyle === 'paw' ? (
          <g>
            <path d="M48 44 q-4 2 -6 8 q-2 6 4 10 q6 3 12 0 q4 -3 4 -8 q0 -6 -6 -10 q-6 -3 -10 -2 z" fill={pawFill} stroke={pawStroke} strokeWidth={2} />
            <line x1={44} y1={50} x2={52} y2={50} stroke={pawStroke} strokeWidth={1.2} />
            <line x1={44} y1={56} x2={52} y2={56} stroke={pawStroke} strokeWidth={1.2} />
          </g>
        ) : pawStyle === 'hoof' ? (
          <g>
            <path d="M48 44 q-5 3 -7 9 q-2 7 5 10 q7 2 12 -1 q4 -4 3 -9 q0 -6 -6 -9 q-6 -2 -7 -1 z" fill={pawFill} stroke={pawStroke} strokeWidth={2} />
            <line x1={48} y1={52} x2={48} y2={62} stroke={pawStroke} strokeWidth={1.5} />
          </g>
        ) : pawStyle === 'fin' ? (
          <g>
            <path d="M48 44 q-6 4 -8 10 q-2 7 6 9 q8 2 12 -2 q3 -5 0 -10 q-5 -4 -10 -2 z" fill={pawFill} stroke={pawStroke} strokeWidth={2} />
            <path d="M48 44 q-4 6 -2 12 q4 4 10 2 q4 -4 2 -10 q-4 -4 -8 -2 z" fill={pawFill} stroke={pawStroke} strokeWidth={1.5} />
          </g>
        ) : (
          <g>
            <path d="M48 44 q-5 3 -7 9 q-2 7 5 10 q7 3 12 0 q4 -4 3 -9 q0 -6 -6 -9 q-6 -2 -7 -2 z" fill={pawFill} stroke={pawStroke} strokeWidth={2} />
            <line x1={44} y1={50} x2={56} y2={50} stroke={pawStroke} strokeWidth={1.2} />
            <line x1={44} y1={56} x2={56} y2={56} stroke={pawStroke} strokeWidth={1.2} />
          </g>
        )}
      </g>
      <g className="ov-rig-write-hand">
        <g transform="rotate(28 132 52)">
          <rect x={126} y={40} width={12} height={34} rx={2} fill="#facc15" stroke="#1e293b" strokeWidth={1.5} />
          <path d="M126 74 l6 8 l6 -8 z" fill="#f97316" stroke="#1e293b" strokeWidth={1.5} />
        </g>
        {pawStyle === 'paw' ? (
          <g>
            <path d="M132 44 q-5 3 -7 9 q-2 7 5 10 q7 3 13 0 q4 -4 3 -9 q0 -6 -6 -9 q-6 -2 -8 -2 z" fill={pawFill} stroke={pawStroke} strokeWidth={2} />
            <line x1={128} y1={50} x2={140} y2={50} stroke={pawStroke} strokeWidth={1.2} />
            <line x1={128} y1={56} x2={140} y2={56} stroke={pawStroke} strokeWidth={1.2} />
          </g>
        ) : pawStyle === 'hoof' ? (
          <g>
            <path d="M132 44 q-5 3 -7 9 q-2 7 5 10 q7 2 13 -1 q4 -4 3 -9 q0 -6 -6 -9 q-6 -2 -8 -1 z" fill={pawFill} stroke={pawStroke} strokeWidth={2} />
            <line x1={132} y1={52} x2={132} y2={62} stroke={pawStroke} strokeWidth={1.5} />
          </g>
        ) : pawStyle === 'fin' ? (
          <g>
            <path d="M132 44 q-6 4 -8 10 q-2 7 6 9 q8 2 13 -2 q3 -5 0 -10 q-5 -4 -10 -2 z" fill={pawFill} stroke={pawStroke} strokeWidth={2} />
            <path d="M132 44 q-4 6 -2 12 q4 4 10 2 q4 -4 2 -9 q-4 -4 -8 -2 z" fill={pawFill} stroke={pawStroke} strokeWidth={1.5} />
          </g>
        ) : (
          <g>
            <path d="M132 44 q-5 3 -7 9 q-2 7 5 10 q7 3 -12 0 q4 -4 3 -9 q0 -6 -6 -9 q-6 -2 -8 0 z" fill={pawFill} stroke={pawStroke} strokeWidth={2} />
            <line x1={128} y1={50} x2={140} y2={56} stroke={pawStroke} strokeWidth={1.5} />
            <line x1={128} y1={56} x2={140} y2={50} stroke={pawStroke} strokeWidth={1.5} />
          </g>
        )}
      </g>
    </svg>
  );
}

// --- Swarm-generated interactive TypingLaptop (neutrino-daughter) ---
export function TypingLaptop({ pawFill, pawStroke, pawStyle }: { pawFill: string; pawStroke: string; pawStyle: 'paw' | 'hoof' | 'fin' | 'hand' }) {
  return (
    <svg viewBox="0 0 150 86" className="ov-rig-laptop-svg">
      <rect x="30" y="8" width="90" height="48" rx="5" fill="#1e293b" stroke="#0f172a" strokeWidth={2} />
      <rect x="36" y="14" width="78" height="36" rx="2" fill="#0f2933" />
      <line x1="42" y1="20" x2="66" y2="20" className="ov-rig-code ov-rig-code-1" stroke="#22c55d" strokeWidth={3} />
      <line x1="42" y1="28" x2="78" y2="28" className="ov-rig-code ov-rig-code-2" stroke="#38bdf8" strokeWidth={3} />
      <line x1="42" y1="36" x2="58" y2="36" className="ov-rig-code ov-rig-code-3" stroke="#22c55d" strokeWidth={3} />
      <line x1="42" y1="44" x2="88" y2="44" className="ov-rig-code ov-rig-code-4" stroke="#38bdf8" strokeWidth={3} />
      <polygon points="22,56 128,56 142,74 8,74" fill="#94a3b8" stroke="#1e293b" strokeWidth={2} />
      <g className="ov-rig-type-l">
        {pawStyle === 'paw' ? (
          <g fill={pawFill} stroke={pawStroke} strokeWidth={2}>
            <path d="M44 62 L58 62 L56 70 L46 70 Z" />
            <circle cx="46" cy="58" r="3" />
            <circle cx="52" cy="58" r="3" />
            <circle cx="58" cy="58" r="3" />
          </g>
        ) : pawStyle === 'hoof' ? (
          <g fill={pawFill} stroke={pawStroke} strokeWidth={2}>
            <path d="M44 62 L58 62 L60 72 L44 72 Z" />
          </g>
        ) : pawStyle === 'fin' ? (
          <g fill={pawFill} stroke={pawStroke} strokeWidth={2}>
            <path d="M44 62 L58 62 L62 70 L48 70 Z" />
          </g>
        ) : (
          <g fill={pawFill} stroke={pawStroke} strokeWidth={2}>
            <path d="M44 62 L58 62 L58 70 L44 70 Z" />
            <line x1="46" y1="62" x2="46" y2="70" stroke={pawStroke} strokeWidth={1} />
            <line x1="50" y1="62" x2="50" y2="70" stroke={pawStroke} strokeWidth={1} />
            <line x1="54" y1="62" x2="54" y2="70" stroke={pawStroke} strokeWidth={1} />
          </g>
        )}
      </g>
      <g className="ov-rig-type-r">
        {pawStyle === 'paw' ? (
          <g fill={pawFill} stroke={pawStroke} strokeWidth={2}>
            <path d="M96 62 L110 62 L108 70 L98 70 Z" />
            <circle cx="98" cy="58" r="3" />
            <circle cx="104" cy="58" r="3" />
            <circle cx="110" cy="58" r="3" />
          </g>
        ) : pawStyle === 'hoof' ? (
          <g fill={pawFill} stroke={pawStroke} strokeWidth={2}>
            <path d="M96 62 L110 62 L112 72 L96 72 Z" />
          </g>
        ) : pawStyle === 'fin' ? (
          <g fill={pawFill} stroke={pawStroke} strokeWidth={2}>
            <path d="M96 62 L110 62 L114 70 L102 70 Z" />
          </g>
        ) : (
          <g fill={pawFill} stroke={pawStroke} strokeWidth={2}>
            <path d="M96 62 L110 62 L110 70 L96 70 Z" />
            <line x1="98" y1="62" x2="98" y2="70" stroke={pawStroke} strokeWidth={1} />
            <line x1="102" y1="62" x2="102" y2="70" stroke={pawStroke} strokeWidth={1} />
            <line x1="106" y1="62" x2="106" y2="70" stroke={pawStroke} strokeWidth={1} />
          </g>
        )}
      </g>
    </svg>
  );
}

export function RigProp({ kind, rig }: { kind: PropKind; rig?: string }) {
  if (!kind) return null
  const theme = pawThemeFor(rig)
  const svg = kind === 'exam' ? <ExamDesk {...theme} /> : <TypingLaptop {...theme} />
  return (
    <span className={'ov-rig-prop ov-rig-prop-' + kind} data-rig-prop={kind} aria-hidden="true">
      {svg}
    </span>
  )
}

export type FxKind = 'sweat' | 'zzz' | 'bulb' | 'question' | 'alert' | null

export function fxFor(state: RigState, mood: string): FxKind {
  if (state === 'sleeping') return 'zzz'
  if (state === 'heavy') return 'sweat'
  if (state === 'error') return 'alert'
  if (mood === 'stalled') return 'question'
  if (state === 'thinking') return 'bulb'
  return null
}

export function HeadFx({ kind }: { kind: FxKind }) {
  if (!kind) return null
  let body
  if (kind === 'sweat') body = (
    <svg viewBox="0 0 40 48">
      <path d="M14 6 Q24 22 24 30 A10 10 0 1 1 4 30 Q4 22 14 6 Z" fill="#7fd3ff" stroke="#2b7fb3" strokeWidth="2" className="ov-rig-drop" />
      <path d="M32 26 Q37 34 37 38 A5 5 0 1 1 27 38 Q27 34 32 26 Z" fill="#a5e2ff" stroke="#2b7fb3" strokeWidth="1.6" className="ov-rig-drop ov-rig-drop2" />
      <g stroke="#ffffff" strokeWidth="2.4" fill="none" strokeLinecap="round" opacity="0.9" className="ov-rig-puff">
        <path d="M22 4 Q28 -2 34 2" transform="translate(0 4)" />
      </g>
    </svg>
  )
  else if (kind === 'zzz') body = (
    <svg viewBox="0 0 48 40">
      <text x="2" y="36" fontSize="22" fontWeight="800" fill="#ffffff" stroke="#10243f" strokeWidth="2.2" paintOrder="stroke" className="ov-rig-z">Z</text>
      <text x="20" y="24" fontSize="17" fontWeight="800" fill="#ffffff" stroke="#10243f" strokeWidth="0.8" className="ov-rig-z ov-rig-z2">z</text>
      <text x="33" y="14" fontSize="13" fontWeight="800" fill="#ffffff" stroke="#10243f" strokeWidth="0.8" className="ov-rig-z ov-rig-z3">z</text>
    </svg>
  )
  else if (kind === 'bulb') body = (
    <svg viewBox="0 0 32 40" className="ov-rig-bulb">
      <path d="M16 3 A11 11 0 0 1 23 23 Q21 26 21 29 H11 Q11 26 9 23 A11 11 0 0 1 16 3 Z" fill="#ffe08a" stroke="#b7791f" strokeWidth="1.8" />
      <path d="M12 32 H20 M13 36 H19" stroke="#9ca3af" strokeWidth="2.2" strokeLinecap="round" />
      <path d="M13 14 Q16 10 19 14" stroke="#fff7d6" strokeWidth="2" fill="none" />
    </svg>
  )
  else if (kind === 'question') body = (
    <svg viewBox="0 0 40 34" className="ov-rig-bulb">
      <ellipse cx="20" cy="15" rx="18" ry="13" fill="#ffffff" stroke="#9ca3af" strokeWidth="1.6" />
      <text x="20" y="21" textAnchor="middle" fontSize="18" fontWeight="800" fill="#333">?</text>
    </svg>
  )
  else body = (
    <svg viewBox="0 0 30 34" className="ov-rig-alert">
      <circle cx="15" cy="17" r="13" fill="#f2b84b" stroke="#b7791f" strokeWidth="1.8" />
      <path d="M15 9 V19" stroke="#3a2a10" strokeWidth="3.2" strokeLinecap="round" />
      <circle cx="15" cy="24.5" r="1.9" fill="#3a2a10" />
    </svg>
  )
  return <span className={'ov-rig-fx ov-rig-fx-' + kind} data-rig-fx={kind} data-anchor={kind === 'sweat' ? 'temple' : 'above-head'} aria-hidden="true">{body}</span>
}
