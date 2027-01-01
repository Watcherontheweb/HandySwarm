export function isLocalVoiceID(id: string | undefined | null): boolean {
  return !!id && (id.startsWith('local-voice:') || /^(?:\/|[a-z]:[\\/]).*\.(onnx|bin|pt|pth|safetensors|gguf|wav|mp3|ogg|flac|m4a|opus)$/i.test(id))
}

