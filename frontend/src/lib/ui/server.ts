import { Fragment, beginServerRender, runServerComponent, runServerContext, type Fiber } from './react'

const VOID = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr'])
const MEMO = Symbol.for('hs.memo')

const attrMap: Record<string, string> = {
  className: 'class',
  htmlFor: 'for',
  strokeWidth: 'stroke-width',
  strokeLinecap: 'stroke-linecap',
  strokeLinejoin: 'stroke-linejoin',
  fillRule: 'fill-rule',
  clipRule: 'clip-rule',
  clipPath: 'clip-path',
  strokeDasharray: 'stroke-dasharray',
  strokeDashoffset: 'stroke-dashoffset',
  fillOpacity: 'fill-opacity',
  strokeOpacity: 'stroke-opacity',
  tabIndex: 'tabindex',
  readOnly: 'readonly',
  autoComplete: 'autocomplete',
  autoFocus: 'autofocus',
  spellCheck: 'spellcheck',
  contentEditable: 'contenteditable',
  crossOrigin: 'crossorigin',
  maxLength: 'maxlength',
  minLength: 'minlength',
  colSpan: 'colspan',
  rowSpan: 'rowspan',
}

const boolAttrs = new Set(['disabled', 'checked', 'selected', 'multiple', 'readOnly', 'required', 'hidden', 'open', 'muted', 'loop', 'controls', 'autoFocus', 'reversed', 'noValidate', 'playsInline'])

const unitless = new Set(['opacity', 'zIndex', 'flex', 'flexGrow', 'flexShrink', 'fontWeight', 'lineHeight', 'order', 'zoom', 'fillOpacity', 'strokeOpacity', 'strokeWidth'])

function escapeText(s: string) {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/'/g, '&#x27;')
}
function escapeAttr(s: string) {
  return escapeText(s).replace(/"/g, '&quot;')
}
function cssName(name: string) {
  return name.replace(/[A-Z]/g, (m) => '-' + m.toLowerCase())
}
function styleText(style: any): string {
  if (!style) return ''
  if (typeof style === 'string') return style
  const parts: string[] = []
  for (const [k, v] of Object.entries(style)) {
    if (v == null || v === false) continue
    const val = typeof v === 'number' && v !== 0 && !unitless.has(k) ? v + 'px' : String(v)
    parts.push(cssName(k) + ':' + val)
  }
  return parts.join(';')
}

function isElement(v: any) {
  return v != null && typeof v === 'object' && 'type' in v && 'props' in v
}

function optionValue(node: any): string {
  if (node == null) return ''
  if (typeof node === 'string' || typeof node === 'number') return String(node)
  if (Array.isArray(node)) return node.map(optionValue).join('')
  if (isElement(node)) return optionValue(node.props?.children)
  return ''
}

function markSelected(node: any, value: any): any {
  if (Array.isArray(node)) return node.map((n) => markSelected(n, value))
  if (!isElement(node)) return node
  if (node.type === 'option') {
    const v = node.props.value != null ? String(node.props.value) : optionValue(node.props.children)
    const selected = Array.isArray(value) ? value.map(String).includes(v) : String(value) === v
    return { ...node, props: { ...node.props, selected } }
  }
  if (node.props && node.props.children != null) return { ...node, props: { ...node.props, children: markSelected(node.props.children, value) } }
  return node
}

function renderNode(node: any): string {
  if (node == null || typeof node === 'boolean') return ''
  if (typeof node === 'string' || typeof node === 'number') return escapeText(String(node))
  if (Array.isArray(node)) return node.map(renderNode).join('')
  if (!isElement(node)) return ''
  const type = node.type
  const props = node.props || {}
  if (type === Fragment) return renderNode(props.children)
  if (type && type.$$portal) return renderNode(props.children)
  if (typeof type === 'function' || (type && type.$$kind === MEMO) || (type && type.$$context)) {
    let comp = type
    if (comp && comp.$$kind === MEMO) comp = comp.type
    if (comp && comp.$$context) return runServerContext(serverFiber!, comp, props, () => renderNode(props.children))
    return renderNode(runServerComponent(serverFiber!, comp, props))
  }
  if (typeof type !== 'string') return ''
  let attrs = ''
  for (const [name, value] of Object.entries(props)) {
    if (name === 'children' || name === 'key' || name === 'ref' || name === 'dangerouslySetInnerHTML') continue
    if (type === 'select' && name === 'value') continue
    if (name.startsWith('on') && name.length > 2 && name[2] === name[2].toUpperCase()) continue
    if (name === 'style') {
      const st = styleText(value)
      if (st) attrs += ' style="' + escapeAttr(st) + '"'
      continue
    }
    if (value == null || (value === false && !name.startsWith('aria-'))) continue
    const attr = attrMap[name] || name
    if (value === false) {
      attrs += ' ' + attr + '="false"'
      continue
    }
    if (value === true) {
      attrs += boolAttrs.has(name) || name.startsWith('data-') === false && false ? ' ' + attr + '=""' : ' ' + attr + '="true"'
      if (boolAttrs.has(name)) {
        // already handled below? simplify
      }
      continue
    }
    attrs += ' ' + attr + '="' + escapeAttr(String(value)) + '"'
  }
  // fix boolean true attributes properly
  attrs = ''
  for (const [name, value] of Object.entries(props)) {
    if (name === 'children' || name === 'key' || name === 'ref' || name === 'dangerouslySetInnerHTML') continue
    if (type === 'select' && name === 'value') continue
    if (name.startsWith('on') && name.length > 2 && name[2] === name[2].toUpperCase()) continue
    if (name === 'style') {
      const st = styleText(value)
      if (st) attrs += ' style="' + escapeAttr(st) + '"'
      continue
    }
    if (value == null || (value === false && !name.startsWith('aria-'))) continue
    const attr = attrMap[name] || name
    if (value === false) {
      attrs += ' ' + attr + '="false"'
      continue
    }
    if (value === true) {
      attrs += boolAttrs.has(name) ? ' ' + attr + '=""' : ' ' + attr + '="true"'
      continue
    }
    attrs += ' ' + attr + '="' + escapeAttr(String(value)) + '"'
  }
  if (VOID.has(type)) return '<' + type + attrs + '/>'
  let inner = ''
  if (props.dangerouslySetInnerHTML) inner = String(props.dangerouslySetInnerHTML.__html ?? '')
  else if (type === 'textarea' && props.value != null) inner = escapeText(String(props.value))
  else if (type === 'select' && props.value != null) inner = renderNode(markSelected(props.children, props.value))
  else inner = renderNode(props.children)
  return '<' + type + attrs + '>' + inner + '</' + type + '>'
}

let serverFiber: Fiber | null = null

export function renderToStaticMarkup(node: any): string {
  serverFiber = beginServerRender()
  try {
    return renderNode(node)
  } finally {
    serverFiber = null
  }
}
export default { renderToStaticMarkup }
