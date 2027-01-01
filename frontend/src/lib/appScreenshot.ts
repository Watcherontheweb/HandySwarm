// Draws the current app window into a PNG, without capturing other applications.
export async function captureAppWindow(privateNames: string[] = [], hiddenSelectors: string[] = []): Promise<string> {
  const width = window.innerWidth
  const height = window.innerHeight
  const names = [...new Set(privateNames.map((n) => n.trim()).filter((n) => n.length >= 2))].sort((a, b) => b.length - a.length)
  const escape = (s: string) => s.replace(/[.*+?^\x24{}()|[\]\\]/g, '\\$&')
  const namePattern = names.length ? new RegExp(names.map(escape).join('|'), 'gi') : null
  const clean = (text: string) => {
    let out = text
      .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, '[IP removed]')
      .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[email removed]')
      .replace(/(?:\/home\/|\/Users\/|[A-Za-z]:\\Users\\)[^/\\\s]+/g, '[home]')
    if (namePattern) out = out.replace(namePattern, '[user]')
    return out
  }
  const exclude = ['[data-support-overlay]', 'script', 'style', 'link', 'noscript', 'iframe', ...hiddenSelectors].join(',')
  const imageCache = new Map<string, Promise<string>>()
  const toData = (blob: Blob) => new Promise<string>((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => resolve(String(reader.result))
    reader.onerror = () => reject(reader.error)
    reader.readAsDataURL(blob)
  })
  const inline = (src: string): Promise<string> => {
    if (!src) return Promise.resolve('')
    if (src.startsWith('data:')) return Promise.resolve(src)
    let cached = imageCache.get(src)
    if (!cached) {
      cached = fetch(src).then((r) => r.ok ? r.blob() : Promise.reject(new Error('image'))).then(toData).catch(() => '')
      imageCache.set(src, cached)
    }
    return cached
  }
  const inactive = document.implementation.createHTMLDocument('')
  const pending: Promise<void>[] = []
  let count = 0

  const copyStyles = (target: Element, cs: CSSStyleDeclaration) => {
    let css = ''
    for (let i = 0; i < cs.length; i++) {
      const p = cs.item(i)
      if (p.startsWith('--')) continue
      // Avoid fetching images referenced by CSS; they are not needed for layout.
      const value = cs.getPropertyValue(p)
      if (!value || value.includes('url(')) continue
      css += p + ':' + value + ';'
    }
    if (target instanceof HTMLElement || target instanceof SVGElement) {
      // CSS object properties are allowed by the app's content security policy.
      target.style.cssText = css + 'animation:none;transition:none;caret-color:transparent;'
    }
  }

  const clone = (source: Node): Node | null => {
    if (source.nodeType === Node.TEXT_NODE) return document.createTextNode(clean(source.textContent ?? ''))
    if (!(source instanceof Element)) return null
    if (source.matches(exclude)) return null
    const cs = getComputedStyle(source)
    if (cs.display === 'none') return null
    if (++count > 5000) throw new Error('Window is too complex to capture')
    let target: Element
    if (source instanceof HTMLCanvasElement) {
      const img = document.createElement('img')
      try { img.src = source.toDataURL('image/png') } catch { /* WebGL canvases may not retain their image. */ }
      target = img
    } else if (source instanceof HTMLImageElement) {
      const img = document.createElement('img')
      target = img
      pending.push(inline(source.currentSrc || source.src).then((data) => { if (data) img.src = data }))
    } else if (source instanceof HTMLVideoElement) {
      target = document.createElement('div')
    } else {
      // Clone in an inactive document so existing inline styles do not trigger
      // a content security policy violation before they are replaced.
      target = inactive.importNode(source, false) as Element
    }
    copyStyles(target, cs)
    if (source instanceof HTMLInputElement) {
      const input = target as HTMLInputElement
      input.removeAttribute('value')
      if (source.type !== 'password') input.setAttribute('value', clean(source.value))
      if (source.checked) input.setAttribute('checked', '')
    }
    if (source instanceof HTMLTextAreaElement) {
      target.textContent = clean(source.value)
      return target
    }
    if (source instanceof HTMLSelectElement) {
      target.textContent = clean(source.selectedOptions[0]?.textContent ?? '')
      return target
    }
    if (source.matches('[data-private], [data-sensitive]')) {
      target.textContent = ''
      return target
    }
    if (source instanceof HTMLCanvasElement || source instanceof HTMLImageElement || source instanceof HTMLVideoElement) return target

    // Keep off-screen elements' space without copying their contents.
    if (source !== document.body && !(source instanceof SVGElement)) {
      const rect = source.getBoundingClientRect()
      if (cs.display !== 'contents' && rect.width > 0 && rect.height > 0 &&
          (rect.bottom < 0 || rect.right < 0 || rect.top > height || rect.left > width) &&
          !source.querySelector('[style*="fixed"]')) {
        if (source instanceof HTMLElement) {
          ;(target as HTMLElement).style.height = cs.height
        }
        return target
      }
    }

    let parent: Node = target
    if (source instanceof HTMLElement && (source.scrollTop !== 0 || source.scrollLeft !== 0)) {
      const wrapper = document.createElement('div')
      const display = cs.display
      wrapper.style.display = display === 'flex' || display === 'inline-flex' ? 'flex' : display === 'grid' || display === 'inline-grid' ? 'grid' : 'block'
      for (const p of ['flex-direction', 'flex-wrap', 'justify-content', 'align-items', 'align-content', 'gap', 'grid-template-columns', 'grid-template-rows', 'grid-auto-flow']) {
        wrapper.style.setProperty(p, cs.getPropertyValue(p))
      }
      wrapper.style.transform = ['translate', '(' + (-source.scrollLeft) + 'px,' + (-source.scrollTop) + 'px)'].join('')
      target.appendChild(wrapper)
      parent = wrapper
    }
    for (const child of Array.from(source.childNodes)) {
      const copied = clone(child)
      if (copied) parent.appendChild(copied)
    }
    return target
  }

  const container = document.createElement('div')
  container.setAttribute('xmlns', 'http://www.w3.org/1999/xhtml')
  const body = getComputedStyle(document.body)
  container.style.cssText = 'position:relative;overflow:hidden;width:' + width + 'px;height:' + height + 'px;'
  container.style.backgroundColor = body.backgroundColor === 'rgba(0, 0, 0, 0)' ? getComputedStyle(document.documentElement).backgroundColor : body.backgroundColor
  container.style.color = body.color
  container.style.fontFamily = body.fontFamily
  for (const child of Array.from(document.body.childNodes)) {
    const copied = clone(child)
    if (copied) container.appendChild(copied)
  }
  await Promise.all(pending)
  // A transform makes fixed descendants position themselves within the captured window.
  container.style.transform = 'translateZ(0)'
  const serialized = new XMLSerializer().serializeToString(container)
  const svg = '<svg xmlns="http://www.w3.org/2000/svg" width="' + width + '" height="' + height + '"><foreignObject x="0" y="0" width="100%" height="100%">' + serialized + '</foreignObject></svg>'
  const image = new Image()
  const loaded = new Promise<void>((resolve, reject) => {
    image.onload = () => resolve()
    image.onerror = () => reject(new Error('Could not capture the app window'))
  })
  image.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg)
  await loaded
  let scale = Math.min(1, 1600 / Math.max(width, height))
  for (let attempt = 0; attempt < 4; attempt++) {
    const canvas = document.createElement('canvas')
    canvas.width = Math.max(1, Math.round(width * scale))
    canvas.height = Math.max(1, Math.round(height * scale))
    const ctx = canvas.getContext('2d')
    if (!ctx) throw new Error('Could not capture the app window')
    ctx.drawImage(image, 0, 0, canvas.width, canvas.height)
    const data = canvas.toDataURL('image/png').split(',')[1] ?? ''
    if (data && data.length < 5_000_000) return data
    scale *= 0.7
  }
  throw new Error('Could not capture the app window')
}
