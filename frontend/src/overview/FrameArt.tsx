import type { ReactElement } from 'react'
import { frameFromSeed, frameRng, type FrameStyle } from './frames'

const W = 188
const H = 164
const BASE_T = 11

function ringPath(T: number): string {
  return 'M0 0H' + W + 'V' + H + 'H0Z M' + T + ' ' + T + 'V' + (H - T) + 'H' + (W - T) + 'V' + T + 'Z'
}

function rnd(rng: () => number, n: number): number {
  return rng() % n
}

function PatternArt({ frame }: { frame: FrameStyle }) {
  const p = frame.palette
  const rng = frameRng(frame.seed, 11)
  const metal = frame.accent
  const scale = frame.scale
  const nodes: ReactElement[] = []
  const push = (el: ReactElement) => nodes.push(el)

  if (frame.pattern === 'kintsugi') {
    push(<rect key="bg" width={W} height={H} fill={p.light} />)
    for (let i = 0; i < 9; i++) {
      let x = rnd(rng, W)
      let y = rnd(rng, H)
      let d = 'M' + x + ' ' + y
      const steps = 4 + rnd(rng, 4)
      for (let s = 0; s < steps; s++) {
        x += (rnd(rng, 28) - 12) * scale
        y += (rnd(rng, 24) - 10) * scale
        d += ' L' + x.toFixed(1) + ' ' + y.toFixed(1)
        if (s === 2) d += ' M' + x.toFixed(1) + ' ' + y.toFixed(1) + ' L' + (x + 10).toFixed(1) + ' ' + (y - 8).toFixed(1)
      }
      push(<path key={'k' + i} d={d} fill="none" stroke={metal} strokeWidth={1.1 + (i % 3) * 0.4} strokeLinecap="round" />)
    }
  } else if (frame.pattern === 'geode') {
    push(<rect key="bg" width={W} height={H} fill={p.dark} />)
    const cols = 6
    const rows = 5
    const cw = W / cols
    const ch = H / rows
    const pts: { x: number; y: number }[] = []
    for (let r = 0; r <= rows; r++) for (let c = 0; c <= cols; c++) {
      pts.push({ x: c * cw + (rnd(rng, 9) - 4) * scale, y: r * ch + (rnd(rng, 9) - 4) * scale })
    }
    const at = (c: number, r: number) => pts[r * (cols + 1) + c]
    const fills = [p.base, p.mid, p.light, p.accent, metal]
    for (let r = 0; r < rows; r++) for (let c = 0; c < cols; c++) {
      const a = at(c, r), b = at(c + 1, r), d = at(c + 1, r + 1), e = at(c, r + 1)
      const fill = fills[rnd(rng, fills.length)]
      push(<polygon key={'g' + r + '-' + c} points={[a, b, d].map((q) => q.x.toFixed(1) + ',' + q.y.toFixed(1)).join(' ')} fill={fill} stroke={p.dark} strokeWidth="0.8" />)
      push(<polygon key={'h' + r + '-' + c} points={[a, d, e].map((q) => q.x.toFixed(1) + ',' + q.y.toFixed(1)).join(' ')} fill={fills[rnd(rng, fills.length)]} stroke={p.dark} strokeWidth="0.8" opacity={0.92} />)
      if (rnd(rng, 3) === 0) push(<path key={'s' + r + '-' + c} d={'M' + a.x + ' ' + a.y + ' L' + b.x + ' ' + b.y} stroke="#ffffff" strokeWidth="0.7" opacity="0.55" />)
    }
  } else if (frame.pattern === 'damascus') {
    push(<rect key="bg" width={W} height={H} fill={p.base} />)
    for (let i = 0; i < 14; i++) {
      const y = i * (H / 12) - 4
      const amp = 4 + (i % 4) * 2 * scale
      const d = 'M-4 ' + y + ' C 30 ' + (y - amp) + ', 60 ' + (y + amp) + ', 94 ' + y + ' S 150 ' + (y - amp) + ', 196 ' + (y + amp * 0.4)
      push(<path key={'d' + i} d={d} fill="none" stroke={i % 2 ? p.light : p.dark} strokeWidth={1.2 + (i % 3) * 0.5} opacity={0.55 + frame.contrast * 0.4} />)
    }
  } else if (frame.pattern === 'circuit') {
    push(<rect key="bg" width={W} height={H} fill={p.dark} />)
    for (let i = 0; i < 16; i++) {
      let x = rnd(rng, W)
      let y = rnd(rng, H)
      let d = 'M' + x + ' ' + y
      for (let s = 0; s < 3; s++) {
        if (s % 2 === 0) x += (rnd(rng, 36) - 12)
        else y += (rnd(rng, 28) - 10)
        d += ' L' + x + ' ' + y
        if (rnd(rng, 2) === 0) {
          const mx = x + (rnd(rng, 16) - 8)
          d += ' L' + mx + ' ' + y
          x = mx
        }
      }
      push(<path key={'c' + i} d={d} fill="none" stroke={i % 3 === 0 ? metal : p.light} strokeWidth="1.15" />)
      push(<circle key={'v' + i} cx={x} cy={y} r={1.6 + (i % 2)} fill={p.dark} stroke={metal} strokeWidth="1" />)
      push(<rect key={'p' + i} x={x - 2} y={y - 2} width="4" height="4" fill={metal} opacity={i % 4 === 0 ? 0.9 : 0} />)
    }
  } else if (frame.pattern === 'stained-glass') {
    push(<rect key="bg" width={W} height={H} fill="#1a120c" />)
    const jewel = [p.base, p.mid, p.light, p.accent, '#f2c14e', '#7ec8e3', '#d96b8a']
    const step = 16 * scale
    let n = 0
    for (let y = -step; y < H + step; y += step) {
      for (let x = -step; x < W + step; x += step) {
        const ox = ((y / step) % 2) * (step / 2)
        push(<polygon key={'sg' + n} points={(x + ox) + ',' + y + ' ' + (x + ox + step) + ',' + (y + step / 2) + ' ' + (x + ox) + ',' + (y + step) + ' ' + (x + ox - step) + ',' + (y + step / 2)} fill={jewel[rnd(rng, jewel.length)]} stroke="#1c140e" strokeWidth="1.6" />)
        n++
      }
    }
  } else if (frame.pattern === 'deco') {
    push(<rect key="bg" width={W} height={H} fill={p.dark} />)
    const band = 10 * scale
    for (let i = -4; i < 28; i++) {
      const x = i * band
      push(<polygon key={'dc' + i} points={x + ',0 ' + (x + band * 0.55) + ',0 ' + (x + band * 0.55 - 18) + ',' + H + ' ' + (x - 18) + ',' + H} fill={i % 3 === 0 ? metal : i % 3 === 1 ? p.mid : p.light} opacity="0.95" />)
    }
    for (let i = 0; i < 6; i++) {
      const y = 8 + i * 26
      push(<path key={'dv' + i} d={'M0 ' + y + ' L' + (W / 2) + ' ' + (y + 10) + ' L' + W + ' ' + y} fill="none" stroke={p.accent} strokeWidth="1.2" opacity="0.8" />)
    }
  } else if (frame.pattern === 'hammered') {
    push(<rect key="bg" width={W} height={H} fill={p.mid} />)
    for (let i = 0; i < 70; i++) {
      const x = rnd(rng, W)
      const y = rnd(rng, H)
      const r = 2.2 + rnd(rng, 5) * scale * 0.6
      push(<circle key={'hm' + i} cx={x} cy={y} r={r} fill={i % 2 ? p.light : p.dark} opacity="0.45" />)
      push(<circle key={'hl' + i} cx={x - r * 0.25} cy={y - r * 0.25} r={r * 0.45} fill="#ffffff" opacity="0.28" />)
    }
  } else if (frame.pattern === 'woven') {
    push(<rect key="bg" width={W} height={H} fill={p.base} />)
    const step = Math.max(5, 7 * scale)
    for (let x = 0; x < W; x += step) push(<rect key={'wx' + x} x={x} y={0} width={step * 0.46} height={H} fill={p.mid} opacity="0.9" />)
    for (let y = 0; y < H; y += step) {
      for (let x = 0; x < W; x += step * 2) {
        const ox = (Math.floor(y / step) % 2) * step
        push(<rect key={'wy' + x + '-' + y} x={x + ox} y={y} width={step} height={step * 0.48} fill={p.light} opacity="0.82" />)
      }
    }
    for (let i = 0; i < 8; i++) push(<path key={'wd' + i} d={'M0 ' + (i * 22) + ' H' + W} stroke={p.accent} strokeWidth="0.6" opacity="0.35" />)
  } else if (frame.pattern === 'terrazzo') {
    push(<rect key="bg" width={W} height={H} fill={p.light} />)
    const chips = [p.base, p.mid, p.dark, p.accent, metal, '#f4efe6']
    for (let i = 0; i < 48; i++) {
      const x = rnd(rng, W)
      const y = rnd(rng, H)
      const s = 2 + rnd(rng, 7) * scale
      const rot = rnd(rng, 180)
      push(<polygon key={'tz' + i} points={x + ',' + y + ' ' + (x + s) + ',' + (y + s * 0.3) + ' ' + (x + s * 0.6) + ',' + (y + s) + ' ' + (x - s * 0.3) + ',' + (y + s * 0.7)} fill={chips[rnd(rng, chips.length)]} transform={'rotate(' + rot + ' ' + x + ' ' + y + ')'} />)
    }
  } else if (frame.pattern === 'agate') {
    push(<rect key="bg" width={W} height={H} fill={p.dark} />)
    const cx = 30 + rnd(rng, 120)
    const cy = 20 + rnd(rng, 110)
    for (let i = 10; i >= 1; i--) {
      const rx = i * 9 * scale
      const ry = i * 6.2 * scale
      push(<ellipse key={'ag' + i} cx={cx} cy={cy} rx={rx} ry={ry} fill="none" stroke={i % 2 ? p.light : p.mid} strokeWidth={1.4 + (i % 3) * 0.6} transform={'rotate(' + (frame.angle % 50) + ' ' + cx + ' ' + cy + ')'} />)
    }
    push(<ellipse key="core" cx={cx} cy={cy} rx={8 * scale} ry={5 * scale} fill={p.accent} />)
  } else if (frame.pattern === 'starfield') {
    push(<rect key="bg" width={W} height={H} fill={p.dark} />)
    push(<ellipse key="neb1" cx={40 + rnd(rng, 80)} cy={30 + rnd(rng, 80)} rx="46" ry="18" fill={p.mid} opacity="0.45" />)
    push(<ellipse key="neb2" cx={80 + rnd(rng, 70)} cy={70 + rnd(rng, 50)} rx="38" ry="14" fill={p.base} opacity="0.4" />)
    for (let i = 0; i < 55; i++) {
      const x = rnd(rng, W)
      const y = rnd(rng, H)
      const r = 0.4 + (rnd(rng, 16) / 10)
      push(<circle key={'st' + i} cx={x} cy={y} r={r} fill={i % 5 === 0 ? metal : i % 3 === 0 ? p.accent : '#ffffff'} opacity={0.55 + (i % 4) * 0.1} />)
    }
  } else {
    push(<rect key="bg" width={W} height={H} fill={p.base} />)
    const step = 12 * scale
    for (let y = 0; y < H + step; y += step) {
      for (let x = 0; x < W + step; x += step) {
        push(<rect key={'fr' + x + '-' + y} x={x + 1.5} y={y + 1.5} width={step - 3} height={step - 3} fill="none" stroke={metal} strokeWidth="1.3" />)
        push(<rect key={'fi' + x + '-' + y} x={x + 4} y={y + 4} width={step - 8} height={step - 8} fill={p.mid} opacity="0.55" />)
        push(<path key={'fk' + x + '-' + y} d={'M' + (x + step / 2) + ' ' + (y + 2) + ' V' + (y + step - 2) + ' M' + (x + 2) + ' ' + (y + step / 2) + ' H' + (x + step - 2)} stroke={p.light} strokeWidth="0.7" opacity="0.8" />)
      }
    }
  }
  return <g transform={'rotate(' + ((frame.angle % 17) - 8) + ' ' + (W / 2) + ' ' + (H / 2) + ')'}>{nodes}</g>
}

function Corners({ frame, T }: { frame: FrameStyle; T: number }) {
  const metal = frame.accent
  const id = frame.cornerId
  if (id === 'corner-rivets') {
    const spots = [[5, 5], [W - 5, 5], [5, H - 5], [W - 5, H - 5], [W / 2, 4], [W / 2, H - 4], [4, H / 2], [W - 4, H / 2]]
    return <g>{spots.map(([x, y], i) => <g key={i}><circle cx={x} cy={y} r="2.4" fill={metal} stroke="#1a120c" strokeWidth="0.6" /><circle cx={x - 0.6} cy={y - 0.6} r="0.7" fill="#fff" opacity="0.7" /></g>)}</g>
  }
  if (id === 'brass-brackets') {
    const L = Math.max(12, T + 6)
    return (
      <g fill="none" stroke={metal} strokeWidth="2.4" strokeLinecap="square">
        <path d={'M2 ' + L + ' V2 H' + L} />
        <path d={'M' + (W - L) + ' 2 H' + (W - 2) + ' V' + L} />
        <path d={'M2 ' + (H - L) + ' V' + (H - 2) + ' H' + L} />
        <path d={'M' + (W - L) + ' ' + (H - 2) + ' H' + (W - 2) + ' V' + (H - L)} />
      </g>
    )
  }
  if (id === 'double-pinstripe') {
    return (
      <g fill="none" stroke={metal}>
        <rect x="2.2" y="2.2" width={W - 4.4} height={H - 4.4} strokeWidth="0.8" />
        <rect x="4.4" y="4.4" width={W - 8.8} height={H - 8.8} strokeWidth="0.7" opacity="0.85" />
        <rect x={T - 2} y={T - 2} width={W - 2 * T + 4} height={H - 2 * T + 4} strokeWidth="0.8" />
      </g>
    )
  }
  if (id === 'notched-filigree') {
    return (
      <g fill={metal} opacity="0.95">
        <path d="M0 0 H16 L12 5 H5 V12 L0 16 Z" />
        <path d={'M' + W + ' 0 H' + (W - 16) + ' L' + (W - 12) + ' 5 H' + (W - 5) + ' V12 L' + W + ' 16 Z'} />
        <path d={'M0 ' + H + ' H16 L12 ' + (H - 5) + ' H5 V' + (H - 12) + ' L0 ' + (H - 16) + ' Z'} />
        <path d={'M' + W + ' ' + H + ' H' + (W - 16) + ' L' + (W - 12) + ' ' + (H - 5) + ' H' + (W - 5) + ' V' + (H - 12) + ' L' + W + ' ' + (H - 16) + ' Z'} />
      </g>
    )
  }
  if (id === 'recessed-groove') {
    return (
      <g fill="none">
        <rect x="3" y="3" width={W - 6} height={H - 6} stroke="rgba(0,0,0,0.55)" strokeWidth="2.2" />
        <rect x={T - 1.5} y={T - 1.5} width={W - 2 * T + 3} height={H - 2 * T + 3} stroke="rgba(0,0,0,0.7)" strokeWidth="2" />
        <rect x="4.4" y="4.4" width={W - 8.8} height={H - 8.8} stroke="rgba(255,255,255,0.28)" strokeWidth="0.7" />
      </g>
    )
  }
  if (id === 'chamfered-lip') {
    const c = T + 2
    return <path d={'M' + c + ' ' + T + ' H' + (W - c) + ' L' + (W - T) + ' ' + c + ' V' + (H - c) + ' L' + (W - c) + ' ' + (H - T) + ' H' + c + ' L' + T + ' ' + (H - c) + ' V' + c + ' Z'} fill="none" stroke={metal} strokeWidth="1.3" />
  }
  return (
    <g fill="none">
      <path d={'M1 8 L8 1 H' + (W - 8) + ' L' + (W - 1) + ' 8'} stroke="rgba(255,255,255,0.7)" strokeWidth="1.2" />
      <path d={'M1 ' + (H - 8) + ' L8 ' + (H - 1) + ' H' + (W - 8) + ' L' + (W - 1) + ' ' + (H - 8)} stroke="rgba(0,0,0,0.45)" strokeWidth="1.2" />
    </g>
  )
}

export default function FrameArt({ seed, thickness = BASE_T }: { seed: string; thickness?: number }) {
  const T = thickness
  const frame = frameFromSeed(seed)
  const uid = 'fr' + frame.seed.replace(/[^a-z0-9]/g, '') + frame.cutIndex
  return (
    <svg className="ov-frame-art" viewBox={'0 0 ' + W + ' ' + H} preserveAspectRatio="none" aria-hidden="true" data-frame-art={frame.readout} data-finish={frame.finishId} data-pattern={frame.pattern} data-corner={frame.cornerId} data-cut={String(frame.cutIndex).padStart(3, '0')} data-condition={frame.condition}>
      <defs>
        <clipPath id={uid + '-clip'}>
          <path d={ringPath(T)} clipRule="evenodd" />
        </clipPath>
        <linearGradient id={uid + '-bevel'} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="0.38" />
          <stop offset="45%" stopColor="#ffffff" stopOpacity="0.04" />
          <stop offset="100%" stopColor="#000000" stopOpacity="0.42" />
        </linearGradient>
      </defs>
      <g clipPath={'url(#' + uid + '-clip)'} style={{ filter: 'hue-rotate(' + frame.hueShift + 'deg)' }}>
        <PatternArt frame={frame} />
      </g>
      <path d={ringPath(T)} fill={'url(#' + uid + '-bevel)'} fillRule="evenodd" opacity="0.5" />
      <rect x="0.6" y="0.6" width={W - 1.2} height={H - 1.2} fill="none" stroke="rgba(255,255,255,0.45)" strokeWidth="1" />
      <rect x={T - 0.6} y={T - 0.6} width={W - 2 * T + 1.2} height={H - 2 * T - 1.2} fill="none" stroke="rgba(0,0,0,0.62)" strokeWidth="1.2" />
      <Corners frame={frame} T={T} />
    </svg>
  )
}
