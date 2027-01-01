import { FileText, X } from '../lib/icons'
import { useEffect, useState } from 'react'
import { useT } from '../lib/i18n'
import type { Attachment } from '../lib/types'
import { currentSessionKey } from '../lib/sessionKey'
import { passkeyProofHeaders } from '../lib/proofHeaders'
import { BACKEND } from '../lib/api'

const IMAGE_TYPES = ['image/png', 'image/jpeg', 'image/gif', 'image/webp']

export function formatBytes(n: number): string {
  if (n < 1024) return n + ' B'
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB'
  return (n / 1024 / 1024).toFixed(1) + ' MB'
}

function isImage(item: Attachment): boolean {
  return IMAGE_TYPES.indexOf(item.content_type) !== -1
}

/** Passkey sessions must sign attachment reads; browser image tags cannot add those headers themselves. */
function AttachmentImage({ item, className, lazy = false }: { item: Attachment; className: string; lazy?: boolean }) {
  const signed = BACKEND === 'go' && !!currentSessionKey() && item.url.startsWith('/api/attachments/')
  const [src, setSrc] = useState<string | undefined>(signed ? undefined : item.url)
  useEffect(() => {
    if (!signed) {
      setSrc(item.url)
      return
    }
    let active = true
    let objectURL: string | undefined
    const controller = new AbortController()
    setSrc(undefined)
    void (async () => {
      try {
        const path = item.url.slice(4)
        const proof = await passkeyProofHeaders('GET', path)
        const res = await fetch(item.url, {
          credentials: 'same-origin',
          headers: { 'X-Skein-Request': '1', ...proof },
          signal: controller.signal,
        })
        if (!res.ok) throw new Error(String(res.status))
        const blob = await res.blob()
        if (!active) return
        objectURL = URL.createObjectURL(blob)
        setSrc(objectURL)
      } catch {
        if (active) setSrc(undefined)
      }
    })()
    return () => {
      active = false
      controller.abort()
      if (objectURL) URL.revokeObjectURL(objectURL)
    }
  }, [item.url, signed])
  return <img src={src} alt={item.filename} className={className} loading={lazy ? 'lazy' : undefined} />
}

/** Files and images attached to a message. Images open in a viewer; other files download. */
export default function AttachmentList({ items }: { items: Attachment[] }) {
  const t = useT()
  const [open, setOpen] = useState<Attachment | null>(null)
  useEffect(() => {
    if (!open) return
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setOpen(null)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open])

  const images = items.filter(isImage)
  const files = items.filter((item) => !isImage(item))

  return (
    <div className="mt-1 space-y-1" data-attachments>
      {images.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {images.map((item) => (
            <button key={item.id} type="button" onClick={() => setOpen(item)} className="overflow-hidden rounded-lg border border-line bg-bg-3" data-attachment-image={item.id} title={item.filename}>
              <AttachmentImage item={item} className="max-h-64 max-w-xs object-contain" lazy />
            </button>
          ))}
        </div>
      )}
      {files.map((item) => (
        <a key={item.id} href={item.url} download={item.filename} className="flex max-w-md items-center gap-3 rounded-lg border border-line bg-bg-3 px-3 py-2 hover:bg-bg-4" data-attachment-file={item.id}>
          <FileText size={28} className="shrink-0 text-text-2" />
          <span className="min-w-0">
            <span className="block truncate text-sm font-medium text-accent">{item.filename}</span>
            <span className="block text-xs text-text-2">{formatBytes(item.size)} · {t('Download')}</span>
          </span>
        </a>
      ))}
      {open && (
        <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/80 p-6" role="dialog" aria-label={open.filename} onClick={() => setOpen(null)} data-lightbox>
          <AttachmentImage item={open} className="max-h-full max-w-full rounded-lg" />
          <button type="button" className="absolute right-4 top-4 rounded-full bg-bg-1 p-2 text-text-0" aria-label={t('Close')} onClick={() => setOpen(null)}><X size={20} /></button>
        </div>
      )}
    </div>
  )
}
