# Local Voice Interface (Speech-In & Talk-Back)

**Status:** Implemented (`backend/internal/node/voice`, `backend/cmd/skein-node/voicewire.go`, `frontend/src/components/VoiceControl.tsx`)  
**License Posture:** Apache-2.0 spotless; zero bundled voice/Whisper weights (D135/D136)

## Overview

SkeinWorks supports local-first, phone-friendly speech-in (STT) and talk-back (TTS) without telemetry or default cloud calls. All voice endpoints on `skein-node` are mounted behind session Proof-of-Possession (PoP) authentication and persist user settings under `<stateDir>/voice/config.json` (mode `0600`).

## API Endpoints (`skein-node`)

All routes require valid session PoP verification (`X-Skein-Session`, `X-Skein-Pop-Nonce`, `X-Skein-Pop-Sig`; JSON POST routes also accept `{session, nonce, sig}` in the body).

| Route | Method | Purpose |
| --- | --- | --- |
| `/v1/voice/catalog` | `GET` | Returns curated free voices (strictly MIT / Apache-2.0 / CC0-1.0), built-in OS/browser `speechSynthesis`, and BYO custom slot, with `bundled_count: 0`. |
| `/v1/voice/config` | `GET` | Returns persisted voice settings with `byo_headers` stripped and `byo_headers_redacted` listing header names only. |
| `/v1/voice/config` | `POST` | Validates and atomically persists partial config updates (`listen_mode`, `wake_word`, `muted`, `selected_voice_id`, `tts_endpoint`, `stt_endpoint`, `byo_voice_id`, `byo_headers`, `allowed_endpoints`). |
| `/v1/voice/transcribe` | `POST` | Accepts bounded audio (`multipart/form-data` field `file` or raw `audio/*` body) and forwards to a configured local Whisper-compatible `/v1/audio/transcriptions` server. Fails closed (`503 stt_not_configured`) when no STT endpoint is configured. |
| `/v1/voice/speak` | `POST` | Accepts `{text, voice_id?, byo_voice_id?, speed?, format?}`. Forwards to a configured local OpenAI-compatible `/v1/audio/speech` server and streams audio back (`X-Skein-Voice-Mode: local_tts`), or returns a clean `200` JSON fallback (`fallback: "browser_speech_synthesis"`, `X-Skein-Voice-Mode: browser_fallback`) when no local TTS server is configured or `browser-default` is selected. |

## Listening Modes (Mobile-First UI)

1. **Push-to-Talk (`ptt`, `proposed default`)** — Press-and-hold or tap-to-record button (`>=44px` touch target).
2. **Always On (`always_on`)** — Continuous local voice-activity-gated (VAD RMS) capture with silence timeout.
3. **Code-Word / Wake-Word (`wake_word`)** — Local-only configurable wake phrase (`"hey workshop"` `proposed default`) that gates submission until the phrase is detected and strips the wake phrase before delivering the utterance.

A live mic-active status indicator and a prominent one-tap **Mute** button are always accessible. Muting immediately stops microphone capture and cancels active `speechSynthesis` playback.

## License-Clean Curated Catalog vs. BYO Plug-In (D135/D136)

- **Never bundled:** SkeinWorks never ships voice weights, Whisper weights, or model binaries (`bundled: false` enforced by `ValidateCatalog`).
- **Built-in OS / Browser voices:** Free zero-setup fallback via Web Speech API (`speechSynthesis`).
- **Curated free local voices:** Strictly **MIT**, **Apache-2.0**, or **CC0-1.0** only (e.g., Kokoro Apache-2.0 voices, Piper MIT/CC0-1.0 voices), user-fetched at runtime. GPL, LGPL, AGPL, CC-BY-NC, and non-commercial weights are rejected from the curated catalog so SkeinWorks's Apache-2.0 license is never compromised.
- **Full BYO voice support:** Users can plug in **any** voice they want by supplying a custom `byo_voice_id` and any local OpenAI-compatible `/v1/audio/speech` endpoint (Piper, Kokoro, XTTS, or a private custom voice model), plus optional custom headers (stored `0600`, always redacted in API responses).

## Security, Loopback & Proposed Defaults

- **Zero telemetry / zero default cloud calls:** All endpoints default to empty/loopback.
- **Loopback-first SSRF protection:** `ValidateEndpointURL` accepts only `http://` or `https://` without userinfo or fragments, allows loopback (`localhost`, `127.0.0.0/8`, `::1`) by default, and rejects non-loopback hosts fail-closed unless explicitly listed in `allowed_endpoints`. Link-local / metadata (`169.254.0.0/16`, `fe80::/10`), unspecified (`0.0.0.0`, `::`), and multicast IPs are always rejected. The outbound HTTP client re-checks resolved IPs at dial time (blocking DNS rebinding) and disables HTTP redirects fail-closed.
- **Proposed defaults:**
  - `listen_mode`: `"ptt"` (`proposed default`)
  - `wake_word`: `"hey workshop"` (`proposed default`)
  - `selected_voice_id`: `"browser-default"` (`proposed default`)
  - `MaxAudioUploadBytes`: `10 MiB` (`proposed default`)
  - `MaxTranscribeRespBytes`: `1 MiB` (`proposed default`)
  - `MaxSpeakTextChars`: `4000` runes (`proposed default`)
  - `MaxSpeakAudioBytes`: `10 MiB` (`proposed default`)
  - `RequestTimeout`: `30s` (`proposed default`)
