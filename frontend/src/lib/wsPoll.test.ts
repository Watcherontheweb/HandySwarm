import { describe, expect, it } from 'vitest'
import { startPollGateway, usesPollGateway } from './ws'
import type { GatewayEvent } from './types'

describe('usesPollGateway', () => {
  it('polls inside the Windows desktop window, where WebSockets never reach the app', () => {
    expect(usesPollGateway({ hostname: 'wails.localhost' })).toBe(true)
  })
  it('keeps the WebSocket in browsers and on other desktop platforms', () => {
    expect(usesPollGateway({ hostname: '127.0.0.1' })).toBe(false)
    expect(usesPollGateway({ hostname: 'localhost' })).toBe(false)
    expect(usesPollGateway({ hostname: 'wails' })).toBe(false)
  })
})

describe('startPollGateway', () => {
  it('opens with an empty cursor, delivers READY and later events, and follows the cursor', async () => {
    const answers = [
      { cursor: 'c1', events: [{ t: 'READY', d: {} } as unknown as GatewayEvent] },
      { cursor: 'c1', events: [] },
      { cursor: 'c1', events: [{ t: 'PRESENCE_UPDATE', d: {} } as unknown as GatewayEvent] },
    ]
    const sent: string[] = []
    const got: string[] = []
    let stop = () => {}
    const done = new Promise<void>((resolve) => {
      stop = startPollGateway((ev) => { got.push(ev.t); if (got.length === 2) resolve() }, async (c) => {
        sent.push(c)
        return answers.shift() ?? { cursor: 'c1', events: [] }
      }, async () => {})
    })
    await done
    stop()
    expect(sent.slice(0, 3)).toEqual(['', 'c1', 'c1'])
    expect(got).toEqual(['READY', 'PRESENCE_UPDATE'])
  })
  it('opens a new subscription after the server reports the cursor closed', async () => {
    const answers = [
      { cursor: 'c1', events: [{ t: 'READY', d: {} } as unknown as GatewayEvent] },
      { cursor: '', events: [], closed: 'resync' },
      { cursor: 'c2', events: [{ t: 'READY', d: {} } as unknown as GatewayEvent] },
    ]
    const sent: string[] = []
    let stop = () => {}
    const done = new Promise<void>((resolve) => {
      let n = 0
      stop = startPollGateway((ev) => { if (ev.t === 'READY' && ++n === 2) resolve() }, async (c) => {
        sent.push(c)
        return answers.shift() ?? { cursor: 'c2', events: [] }
      }, async () => {})
    })
    await done
    stop()
    expect(sent.slice(0, 3)).toEqual(['', 'c1', ''])
  })
})
