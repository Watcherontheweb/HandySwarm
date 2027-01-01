import { describe, expect, it } from 'vitest'
import railSource from './Rail.tsx?raw'

describe('Rail Tools menu layout at high display scaling', () => {
  it('allows tool descriptions to wrap instead of truncating with ellipsis and scrolls vertically', () => {
    expect(railSource).toContain('whitespace-normal break-words')
    expect(railSource).toContain('overflow-y-auto overscroll-contain')
    expect(railSource).not.toContain('truncate text-[11px]')
  })
})
