import { useId } from 'react'

// Original drawing: a glossy early-2000s tuner gauge with flames sweeping up behind it.
// The compact drawing drops fine detail so the gauge and flames stay distinct at list size.
export default function FlamingSpeedometer({ size = 24, detailed = false }: { size?: number; detailed?: boolean }) {
  const uid = useId().replace(/[^a-zA-Z0-9_-]/g, '')
  const id = (name: string) => 'flame-gauge-' + name + '-' + uid
  const ref = (name: string) => 'url(#' + id(name) + ')'

  const point = (angle: number, radius: number): [number, number] => {
    const a = (angle * Math.PI) / 180
    return [Math.round((35 + Math.cos(a) * radius) * 100) / 100, Math.round((41 + Math.sin(a) * radius) * 100) / 100]
  }

  return (
    <svg xmlns="http://www.w3.org/2000/svg" width={size} height={size} viewBox="0 0 64 64" fill="none" aria-hidden="true" focusable="false" className="shrink-0" data-benchmark-icon={detailed ? 'large' : 'small'}>
      <defs>
        <mask id={id('gap')} maskUnits="userSpaceOnUse" x="0" y="0" width="64" height="64">
          <rect width="64" height="64" fill="white" />
          <circle cx="35" cy="41" r={detailed ? 22.5 : 23.5} fill="black" />
        </mask>
        {detailed && <>
          <linearGradient id={id('fire')} x1="30" y1="55" x2="35" y2="0" gradientUnits="userSpaceOnUse">
            <stop offset="0" stopColor="#b91c0c" />
            <stop offset=".35" stopColor="#f03d0b" />
            <stop offset=".7" stopColor="#ff7a00" />
            <stop offset="1" stopColor="#ffb000" />
          </linearGradient>
          <linearGradient id={id('inner')} x1="30" y1="40" x2="38" y2="8" gradientUnits="userSpaceOnUse">
            <stop offset="0" stopColor="#ff7e00" />
            <stop offset="1" stopColor="#fff176" />
          </linearGradient>
          <linearGradient id={id('chrome')} x1="20" y1="20" x2="48" y2="62" gradientUnits="userSpaceOnUse">
            <stop offset="0" stopColor="#ffffff" />
            <stop offset=".23" stopColor="#aeb6bf" />
            <stop offset=".43" stopColor="#f8fafc" />
            <stop offset=".53" stopColor="#59616b" />
            <stop offset=".72" stopColor="#30353c" />
            <stop offset=".9" stopColor="#dce2e8" />
            <stop offset="1" stopColor="#8c949e" />
          </linearGradient>
          <radialGradient id={id('face')} cx=".5" cy=".35" r=".7">
            <stop offset="0" stopColor="#343a43" />
            <stop offset=".65" stopColor="#111318" />
            <stop offset="1" stopColor="#000000" />
          </radialGradient>
          <linearGradient id={id('glass')} x1="0" y1="24" x2="0" y2="43" gradientUnits="userSpaceOnUse">
            <stop offset="0" stopColor="#ffffff" stopOpacity=".3" />
            <stop offset="1" stopColor="#ffffff" stopOpacity="0" />
          </linearGradient>
        </>}
      </defs>

      <g mask={ref('gap')}>
        <path
          d="M1 42C8 39 10 34 9 28C8 23 8 19 12 13C13 19 15 21 17 21C16 13 23 10 27 1C28 7 31 9 33 12C37 8 40 5 43 1C42 8 46 10 48 14C53 12 56 8 58 5C58 13 63 17 62 25C61.5 29 60 32 59 35C62 35 63 34 64 33C64 43 60 51 54 56L15 57C9 53 5 51 2 51C5 48 7 46 8 44C5 43 3 43 1 42Z"
          fill={detailed ? ref('fire') : '#ff6a13'}
          stroke={detailed ? '#b92708' : 'none'}
          strokeWidth={detailed ? .8 : 0}
          strokeLinejoin="round"
        />
        <path
          d="M14 26C17 22 20 22 22 17C23 14 25 12 27 9C27 15 33 16 34 19C38 15 40 13 42 9C43 15 47 17 48 21C52 19 55 16 56 13C56 19 59 22 57 28C52 19 44 15 35 15C25 15 18 19 14 26Z"
          fill={detailed ? ref('inner') : '#ffd43b'}
        />
        {detailed && <>
          <path d="M3 46C8 41 12 38 13 32C14 39 13 46 8 49" fill="#ffb21a" />
          <path d="M58 49C62 44 63 41 63 39C63 47 59 54 53 58" fill="#ffb21a" />
          <path d="M7 9C8 6 9 5 10 3C10 7 12 8 11 10C10 12 7 12 7 9Z" fill="#ff8a00" />
        </>}
      </g>

      {detailed ? <>
        <circle cx="35" cy="41" r="20.5" fill={ref('chrome')} stroke="#555b63" strokeWidth=".7" />
        <circle cx="35" cy="41" r="17.8" fill={ref('face')} stroke="#111" strokeWidth="1" />
        <path d="M46.73 29.27A16.6 16.6 0 0 1 51.1 46.36" stroke="#ef2924" strokeWidth="1.8" fill="none" />
        {Array.from({ length: 21 }, (_, i) => {
          const angle = 140 + i * 13
          const major = i % 4 === 0 || i === 20
          const [x1, y1] = point(angle, major ? 12.2 : 14.2)
          const [x2, y2] = point(angle, 16)
          return <line key={i} x1={x1} y1={y1} x2={x2} y2={y2} stroke={i >= 16 ? '#ff453a' : '#f4f4f5'} strokeWidth={major ? 1.5 : .75} strokeLinecap="round" />
        })}
        <path d="M32.6 42.3L48.5 28.7L36.9 43.1Z" fill="#ff3b1f" stroke="#ffb347" strokeWidth=".5" strokeLinejoin="round" />
        <path d="M34.2 39.8L31.6 43.8L35.8 42.4Z" fill="#f97316" />
        <circle cx="35" cy="41" r="3.2" fill={ref('chrome')} stroke="#000" strokeWidth=".7" />
        <circle cx="35" cy="41" r="1.1" fill="#27292d" />
        <path d="M30.5 50.5H39.5" stroke="#a1a1aa" strokeWidth="1.4" strokeLinecap="round" />
        <path d="M21 36C22.5 27.5 29 23.8 35 23.8C42 23.8 47.5 27.5 49.5 34C42 30 28 30 21 36Z" fill={ref('glass')} />
      </> : <>
        <circle cx="35" cy="41" r="18.5" fill="#111214" stroke="#eeeeee" strokeWidth="3.2" />
        <path d="M22.5 42H25.5M28 29.5L29.8 32M43.5 29.5L42 31.8M47.5 42H44.5" stroke="#e6e6e6" strokeWidth="2.6" strokeLinecap="round" />
        <path d="M32.5 43L47 29.5L37.5 44.5Z" fill="#ffcc33" stroke="#ffcc33" strokeWidth="1.7" strokeLinejoin="round" />
        <circle cx="35" cy="41" r="3.5" fill="#fff" />
      </>}
    </svg>
  )
}
