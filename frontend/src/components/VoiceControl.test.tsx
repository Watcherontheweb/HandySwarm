import { describe, expect, it } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import VoiceControl from './VoiceControl'
import {
  DEFAULT_VOICE_CATALOG,
  computeRmsLevel,
  isCuratedLicenseSafe,
  matchesWakeWord,
  validateLocalEndpoint,
} from '../lib/voice'

describe('local voice helpers & catalog invariants', () => {
  it('enforces unbundled MIT/Apache-2.0/CC0-only curated voices', () => {
    expect(DEFAULT_VOICE_CATALOG.length).toBeGreaterThanOrEqual(5)
    for (const v of DEFAULT_VOICE_CATALOG) {
      expect(v.bundled).toBe(false)
      if (v.engine === 'kokoro' || v.engine === 'piper') {
        expect(isCuratedLicenseSafe(v.license)).toBe(true)
        expect(v.user_fetched).toBe(true)
      }
    }
    expect(isCuratedLicenseSafe('GPL-3.0')).toBe(false)
    expect(isCuratedLicenseSafe('LGPL-2.1')).toBe(false)
    expect(isCuratedLicenseSafe('CC-BY-NC-4.0')).toBe(false)
  })

  it('gates transcripts cleanly with local wake-word matching', () => {
    expect(matchesWakeWord('Hey workshop, check the build status', 'hey workshop')).toEqual({
      matched: true,
      stripped: 'check the build status',
    })
    expect(matchesWakeWord('check the build status', 'hey workshop')).toEqual({
      matched: false,
      stripped: '',
    })
    expect(matchesWakeWord('Well, HEY WORKSHOP! Run tests.', 'hey workshop')).toEqual({
      matched: true,
      stripped: 'Run tests.',
    })
  })

  it('computes VAD RMS level accurately', () => {
    expect(computeRmsLevel(new Float32Array([]))).toBe(0)
    expect(computeRmsLevel(new Float32Array([0, 0, 0]))).toBe(0)
    expect(computeRmsLevel(new Float32Array([0.5, -0.5, 0.5, -0.5]))).toBeCloseTo(0.5, 5)
  })

  it('validates loopback-first local endpoint URLs', () => {
    expect(validateLocalEndpoint('')).toBeNull()
    expect(validateLocalEndpoint('http://127.0.0.1:8880')).toBeNull()
    expect(validateLocalEndpoint('http://localhost:8881/v1/audio/transcriptions')).toBeNull()
    expect(validateLocalEndpoint('http://[::1]:8880')).toBeNull()
    expect(validateLocalEndpoint('file:///etc/passwd')).not.toBeNull()
    expect(validateLocalEndpoint('http://192.0.2.10:8880')).toContain('allowed_endpoints')
  })
})

describe('VoiceControl mobile-first UI', () => {
  it('renders prominent one-tap Mute, live mic indicator, 3 modes, license badges, and BYO inputs', () => {
    const html = renderToStaticMarkup(
      <VoiceControl
        onTranscript={() => {}}
        defaultOpen={true}
        initialConfig={{ listen_mode: 'wake_word', wake_word: 'hey bench' }}
      />,
    )
    expect(html).toContain('data-voice-control')
    expect(html).toContain('data-voice-mic-btn')
    expect(html).toContain('data-voice-mute')
    expect(html).toContain('data-voice-indicator')
    expect(html).toContain('data-listen-mode="ptt"')
    expect(html).toContain('data-listen-mode="always_on"')
    expect(html).toContain('data-listen-mode="wake_word"')
    expect(html).toContain('data-wake-word-input')
    expect(html).toContain('hey bench')
    expect(html).toContain('Built-in OS / Browser Voice')
    expect(html).toContain('data-license-badge="Apache-2.0"')
    expect(html).toContain('data-license-badge="MIT"')
    expect(html).toContain('data-license-badge="CC0-1.0"')
    expect(html).toContain('User-fetched at runtime — never bundled in HandySwarm')
    expect(html).toContain('Plug in any Custom / BYO Voice')
    expect(html).toContain('data-byo-voice-id')
    expect(html).toContain('data-tts-endpoint')
    expect(html).toContain('data-stt-endpoint')
  })

  it('shows Muted state when muted is true', () => {
    const html = renderToStaticMarkup(
      <VoiceControl onTranscript={() => {}} initialConfig={{ muted: true }} />,
    )
    expect(html).toContain('Muted')
  })
})
