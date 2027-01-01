import { describe, expect, it } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { createElement } from 'react'
import { Mascot } from './Art'
import { FAMILIES, FAMILY_IDS } from './families'

describe('Base boy customizer across all states', () => {
  it('shows the chosen outfit, accessory, colour and personality in idle, working, heavy, greet and sleeping states', () => {
    const custom = { costume: 'teal' as const, accessory: 'cap' as const, vibe: 'tough' as const, color: '#f7a8c4' }
    for (const [mood, greet] of [['idle', false], ['working', false], ['hot', false], ['idle', true], ['resting', false]] as const) {
      const html = renderToStaticMarkup(createElement(Mascot, {
        family: FAMILIES[FAMILY_IDS[0]],
        custom,
        mood,
        greet,
        size: 96,
      }))
      expect(html).toContain('data-rig="base-boy"')
      expect(html).toContain('data-costume="teal"')
      expect(html).toContain('/overview-art/base-boy/teal.webp')
      expect(html).toContain('data-boy-accessory="cap"')
      expect(html).toContain('ov-vibe-tough')
      expect(html).toContain('hue-rotate(')
    }
  })

  it('shows a costume-only choice without needing an accessory or colour', () => {
    const html = renderToStaticMarkup(createElement(Mascot, {
      family: FAMILIES[FAMILY_IDS[0]],
      custom: { costume: 'orange' },
      mood: 'working',
      size: 96,
    }))
    expect(html).toContain('data-rig="base-boy"')
    expect(html).toContain('data-state="working"')
    expect(html).toContain('/overview-art/base-boy/orange.webp')
  })

  it('keeps eyes open when resting or idle, sleeps only when offline, and waves on greet', () => {
    const resting = renderToStaticMarkup(createElement(Mascot, { family: FAMILIES[FAMILY_IDS[0]], mood: 'resting', size: 96 }))
    expect(resting).toContain('/overview-art/base-boy/idle.webp')
    expect(resting).not.toContain('sleeping.webp')

    const offline = renderToStaticMarkup(createElement(Mascot, { family: FAMILIES[FAMILY_IDS[0]], mood: 'offline', size: 96 }))
    expect(offline).toContain('/overview-art/base-boy/sleeping.webp')

    const wave = renderToStaticMarkup(createElement(Mascot, { family: FAMILIES[FAMILY_IDS[0]], mood: 'resting', greet: true, size: 96 }))
    expect(wave).toContain('data-state="greet"')
    expect(wave).toContain('/overview-art/base-boy/greet.webp')
  })
})
