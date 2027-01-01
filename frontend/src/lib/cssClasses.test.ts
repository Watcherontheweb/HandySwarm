import { describe, expect, it } from 'vitest'
// @ts-expect-error plain ESM helper in frontend/tools
import { extractDefinedClasses, extractTailwindClassesFromSource, findMissingRepoTailwindClasses } from '../../tools/check-css-classes.mjs'

describe('Tailwind class audit against pre-compiled index.css', () => {
  it('detects missing Tailwind utilities across conditionals, templates, clsx arrays, variants, and arbitrary values without flagging custom classes', () => {
    const sample = [
      'const track = on ? "bg-success" : "bg-bg-4"',
      'const cls = ["msg-content", "auth-card", "ov-rig", on ? "translate-x-5" : "translate-x-1"].join(" ")',
      'export function Demo({ on }: { on: boolean }) {',
      '  return <div className={`relative ${track} ${cls} hover:opacity-80 max-w-[580px] custom-hook-name`} />',
      '}',
    ].join('\n')
    const found = new Set(extractTailwindClassesFromSource(sample, 'Demo.tsx').map((e: { cls: string }) => e.cls))
    expect(found.has('relative')).toBe(true)
    expect(found.has('bg-success')).toBe(true)
    expect(found.has('bg-bg-4')).toBe(true)
    expect(found.has('translate-x-5')).toBe(true)
    expect(found.has('hover:opacity-80')).toBe(true)
    expect(found.has('max-w-[580px]')).toBe(true)
    expect(found.has('msg-content')).toBe(false)
    expect(found.has('auth-card')).toBe(false)
    expect(found.has('ov-rig')).toBe(false)
    expect(found.has('custom-hook-name')).toBe(false)

    const defined = extractDefinedClasses('.relative{position:relative}.hover\\:opacity-80:hover{opacity:.8}')
    expect(defined.has('relative')).toBe(true)
    expect(defined.has('hover:opacity-80')).toBe(true)
    expect(defined.has('translate-x-5')).toBe(false)
  })

  it('has a CSS rule in src/index.css for every Tailwind utility class used in frontend/src', () => {
    const missing = findMissingRepoTailwindClasses()
    const report = missing
      .map((m: { cls: string; locations: string[] }) => m.cls + ' <- ' + m.locations.slice(0, 3).join(', '))
      .join('\n')
    expect(report).toBe('')
  })
})
