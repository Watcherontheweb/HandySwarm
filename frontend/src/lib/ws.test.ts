import { describe, expect, it } from 'vitest'
import { gatewayURL } from './ws'

describe('gatewayURL', () => {
  it('uses wss:// on https pages and ws:// on http', () => {
    expect(gatewayURL({ protocol: 'https:', host: '127.0.0.1:8443' })).toBe('wss://127.0.0.1:8443/ws')
    expect(gatewayURL({ protocol: 'http:', host: '127.0.0.1:8787' })).toBe('ws://127.0.0.1:8787/ws')
    expect(gatewayURL({ protocol: 'https:', host: '[::1]:8443' })).toBe('wss://[::1]:8443/ws')
  })
  it('never puts a credential in the URL', () => {
    expect(gatewayURL({ protocol: 'https:', host: 'localhost:8443' })).not.toMatch(/[?#]/)
  })
})
