import { describe, expect, it } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { SandboxBadge, badgeKind } from './SandboxBadge'
import { SandboxModeRow } from './SandboxModeRow'

describe('SandboxBadge & SandboxModeRow non-Linux honesty', () => {
  it('maps verified_mode=not_sandboxed_platform to honest Not sandboxed badge', () => {
    const inst = { state: 'running' as const, verified_mode: 'not_sandboxed_platform' as const, last_mode: '', process_started: true }
    expect(badgeKind(inst)).toBe('windows')
    const html = renderToStaticMarkup(<SandboxBadge inst={inst} />)
    expect(html).toContain('Not sandboxed')
    expect(html).toContain('data-sandbox-badge="windows"')
  })

  it('renders Sandboxed, Unsandboxed, Unknown, and Stopped states cleanly', () => {
    expect(renderToStaticMarkup(<SandboxBadge inst={{ state: 'running', verified_mode: 'sandboxed' }} />)).toContain('Sandboxed')
    expect(renderToStaticMarkup(<SandboxBadge inst={{ state: 'running', verified_mode: 'unsandboxed' }} />)).toContain('Unsandboxed')
    expect(renderToStaticMarkup(<SandboxBadge inst={{ state: 'running', verified_mode: 'unknown' }} />)).toContain('Mode not confirmed')
    expect(renderToStaticMarkup(<SandboxBadge inst={{ state: 'stopped', last_mode: 'not_sandboxed_platform' }} />)).toContain('Stopped (last: Unsandboxed)')
    expect(renderToStaticMarkup(<SandboxBadge inst={{ state: 'stopped', last_mode: 'sandboxed' }} />)).toContain('Stopped (last: Sandboxed)')
  })

  it('shows honest unavailable notice on Windows and macOS when sandbox_available is false', () => {
    const winHtml = renderToStaticMarkup(
      <SandboxModeRow
        mode="sandboxed"
        onChange={() => {}}
        canUnsandboxed={true}
        capability={{ platform: 'windows', sandbox_available: false, backend: 'none', reason: 'Sandboxed mode is not available on Windows yet' }}
      />
    )
    expect(winHtml).toContain('Sandboxed mode is not available on Windows yet')

    const macHtml = renderToStaticMarkup(
      <SandboxModeRow
        mode="sandboxed"
        onChange={() => {}}
        canUnsandboxed={false}
        capability={{ platform: 'darwin', sandbox_available: false, backend: 'none', reason: 'Sandboxed mode is not available on darwin yet' }}
      />
    )
    expect(macHtml).toContain('Sandboxed mode is not available on darwin yet')
    expect(macHtml).toContain('Only an adult administrator can launch an agent unsandboxed.')
  })
})
