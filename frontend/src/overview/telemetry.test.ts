import { describe, expect, it } from 'vitest'
import worldSource from './OverviewWorld.tsx?raw'
import cssSource from './overview.css?raw'

describe('cube telemetry strip', () => {
  it('defaults to the compact bottom strip and expands on hover, focus, or selection', () => {
    expect(worldSource).toContain("data-telemetry-state={hovered === cube.id || focused === cube.id || selected === cube.id ? 'expanded' : 'compact'}")
    expect(worldSource).toContain('onPointerEnter={() => setHovered(cube.id)}')
    expect(worldSource).toContain('onPointerLeave={() => setHovered((h) => (h === cube.id ? null : h))}')
    expect(worldSource).toContain('onFocus={() => setFocused(cube.id)}')
    expect(worldSource).toContain('onBlur={() => setFocused((f) => (f === cube.id ? null : f))}')
    expect(cssSource).toContain('height: 20px')
    expect(cssSource).toContain('.ov-cube:hover .ov-telemetry')
    expect(cssSource).toContain('data-telemetry-state="expanded"')
    expect(cssSource).toContain('prefers-reduced-motion')
  })

  it('keeps the top name pill tiny and faint until hover, focus, or selection', () => {
    expect(worldSource).toContain("data-label-state={hovered === cube.id || focused === cube.id || selected === cube.id ? 'expanded' : 'compact'}")
    expect(cssSource).toContain('opacity: 0.5')
    expect(cssSource).toContain('.ov-cube:hover .ov-label')
    expect(cssSource).toContain('data-label-state="expanded"')
    expect(cssSource).toContain('opacity: 0.98')
  })
})
