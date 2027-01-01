import { ApiError } from './apiError'
import { passkeyProofHeaders } from './session'
import type { Attachment } from './types'

function parseBody(text: string): unknown {
  try { return JSON.parse(text) } catch { return null }
}

/** Upload one file to a room and report progress as a percentage. */
export function uploadAttachment(channelId: string, file: File, onProgress?: (pct: number) => void): Promise<Attachment> {
  const path = '/channels/' + channelId + '/attachments'
  return passkeyProofHeaders('POST', path).then((proof) => new Promise<Attachment>((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open('POST', '/api/channels/' + encodeURIComponent(channelId) + '/attachments')
    xhr.withCredentials = true
    xhr.setRequestHeader('X-Skein-Request', '1')
    Object.keys(proof).forEach((name) => xhr.setRequestHeader(name, proof[name]))
    xhr.upload.addEventListener('progress', (event) => {
      if (!event.lengthComputable || !onProgress) return
      onProgress(Math.round((event.loaded / event.total) * 100))
    })
    xhr.addEventListener('error', () => reject(new ApiError(0, 'Upload failed')))
    xhr.addEventListener('load', () => {
      const data = parseBody(xhr.responseText)
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(data as Attachment)
        return
      }
      const message = (data as { error?: string } | null)?.error ?? 'Upload failed'
      reject(new ApiError(xhr.status, message))
    })
    const form = new FormData()
    form.append('file', file, file.name)
    xhr.send(form)
  }))
}
