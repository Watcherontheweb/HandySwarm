// Converts a browser microphone recording (usually WebM/Opus) into a 16 kHz
// mono 16-bit PCM WAV, which the built-in TinyASR speech-to-text engine reads.
export async function recordingToWav16k(blob: Blob): Promise<Blob> {
  const g = globalThis as unknown as { AudioContext?: typeof AudioContext; webkitAudioContext?: typeof AudioContext }
  const Ctor = g.AudioContext ?? g.webkitAudioContext
  if (!Ctor) throw new Error('This browser cannot convert the recording for TinyASR.')
  const ctx = new Ctor()
  let decoded: AudioBuffer
  try {
    decoded = await ctx.decodeAudioData(await blob.arrayBuffer())
  } finally {
    void ctx.close().catch(() => {})
  }
  const channels = decoded.numberOfChannels
  const mono = new Float32Array(decoded.length)
  for (let c = 0; c < channels; c++) {
    const data = decoded.getChannelData(c)
    for (let i = 0; i < data.length; i++) mono[i] += data[i] / channels
  }
  const target = 16000
  let out: Float32Array = mono
  if (decoded.sampleRate !== target) {
    const ratio = decoded.sampleRate / target
    const n = Math.floor(mono.length / ratio)
    out = new Float32Array(n)
    for (let i = 0; i < n; i++) {
      const x = i * ratio
      const j = Math.floor(x)
      const f = x - j
      const a = mono[Math.min(j, mono.length - 1)] ?? 0
      const b = mono[Math.min(j + 1, mono.length - 1)] ?? 0
      out[i] = a * (1 - f) + b * f
    }
  }
  const buf = new ArrayBuffer(44 + out.length * 2)
  const v = new DataView(buf)
  const str = (off: number, s: string) => { for (let i = 0; i < s.length; i++) v.setUint8(off + i, s.charCodeAt(i)) }
  str(0, 'RIFF'); v.setUint32(4, 36 + out.length * 2, true); str(8, 'WAVE')
  str(12, 'fmt '); v.setUint32(16, 16, true); v.setUint16(20, 1, true); v.setUint16(22, 1, true)
  v.setUint32(24, target, true); v.setUint32(28, target * 2, true); v.setUint16(32, 2, true); v.setUint16(34, 16, true)
  str(36, 'data'); v.setUint32(40, out.length * 2, true)
  for (let i = 0; i < out.length; i++) {
    const s = Math.max(-1, Math.min(1, out[i]))
    v.setInt16(44 + i * 2, s < 0 ? s * 0x8000 : s * 0x7fff, true)
  }
  return new Blob([buf], { type: 'audio/wav' })
}
