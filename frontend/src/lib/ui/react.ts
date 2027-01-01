// Clean-room reactive UI runtime. Compatible with the hooks and element model this app uses.

export type Key = string | number | null
export type ReactNode = any
export type ReactElement = { type: any; props: any; key: string | null }
export type CSSProperties = Record<string, string | number | undefined | null>
export type SVGProps<_T = any> = Record<string, any>
export type AnchorHTMLAttributes<_T = any> = Record<string, any>
export type MouseEvent<T = any> = globalThis.MouseEvent & { currentTarget: T }
export type PointerEvent<T = any> = globalThis.PointerEvent & { currentTarget: T }
export type FormEvent<T = any> = Event & { currentTarget: T }
export type KeyboardEvent<T = any> = globalThis.KeyboardEvent & { currentTarget: T }
export type ChangeEvent<T = any> = Event & { currentTarget: T }
export type RefObject<T> = { current: T }
export type Dispatch<A> = (action: A) => void
export type SetStateAction<S> = S | ((prev: S) => S)
export type DependencyList = readonly unknown[]
export type EffectCallback = () => void | (() => void)

export const Fragment = Symbol.for('hs.fragment')
export function StrictMode(props: { children?: ReactNode }) { return props.children ?? null }

const MEMO = Symbol.for('hs.memo')

export function memo<T>(component: T, compare?: (a: any, b: any) => boolean): T {
  return { $$kind: MEMO, type: component, compare } as T
}

export function createElement(type: any, props: any, ...children: any[]): ReactElement {
  const next = { ...(props || {}) }
  const key = next.key == null ? null : String(next.key)
  delete next.key
  if (children.length === 1) next.children = children[0]
  else if (children.length > 1) next.children = children
  return { type, props: next, key }
}

export function jsx(type: any, props: any, key?: any): ReactElement {
  const next = { ...(props || {}) }
  const k = key !== undefined ? key : next.key
  delete next.key
  return { type, props: next, key: k == null ? null : String(k) }
}
export const jsxs = jsx
export const jsxDEV = jsx

export type Context<T> = {
  Provider: any
  Consumer: any
  defaultValue: T
  _current: T
}

export function createContext<T>(defaultValue: T): Context<T> {
  const ctx: Context<T> = {
    defaultValue,
    _current: defaultValue,
    Provider: null,
    Consumer: null,
  }
  ctx.Provider = function Provider(props: { value: T; children?: ReactNode }) {
    return props.children ?? null
  }
  ;(ctx.Provider as any).$$context = ctx
  ctx.Consumer = function Consumer(props: { children: (value: T) => ReactNode }) {
    return props.children(readContext(ctx))
  }
  return ctx
}

type Hook = {
  state?: any
  deps?: DependencyList
  cleanup?: void | (() => void)
  effect?: EffectCallback
  kind?: string
  ref?: { current: any }
  memo?: any
  id?: string
  storeUnsub?: () => void
}

export type Fiber = {
  vnode: any
  type: any
  parent: Fiber | null
  dom: Node | null
  nodes: Node[]
  children: Fiber[]
  hooks: Hook[]
  hookIndex: number
  mounted: boolean
  layout: Hook[]
  passive: Hook[]
  ref: any
  portalHost: Node | null
  contextValue?: any
  root?: RootState
  dirty?: boolean
}

type RootState = {
  container: Element
  fiber: Fiber | null
  scheduled: boolean
  rendering: boolean
}

const roots = new Map<Element, RootState>()
let currentFiber: Fiber | null = null
let hookIndex = 0
let idCounter = 0
const pendingRoots = new Set<RootState>()
let flushQueued = false

function schedule(root: RootState) {
  pendingRoots.add(root)
  if (flushQueued) return
  flushQueued = true
  queueMicrotask(() => {
    flushQueued = false
    const list = [...pendingRoots]
    pendingRoots.clear()
    for (const r of list) renderRoot(r)
  })
}

function readContext<T>(ctx: Context<T>): T {
  let fiber = currentFiber
  while (fiber) {
    if (fiber.type && (fiber.type as any).$$context === ctx) return fiber.contextValue as T
    fiber = fiber.parent
  }
  return ctx.defaultValue
}

export function useContext<T>(ctx: Context<T>): T {
  return readContext(ctx)
}

function hookSlot(): Hook {
  const fiber = currentFiber!
  const i = hookIndex++
  if (!fiber.hooks[i]) fiber.hooks[i] = {}
  return fiber.hooks[i]
}

export function useState<S>(initial: S | (() => S)): [S, Dispatch<SetStateAction<S>>] {
  const fiber = currentFiber!
  const slot = hookSlot()
  if (!('state' in slot)) slot.state = typeof initial === 'function' ? (initial as () => S)() : initial
  const root = fiber.root!
  const set = (action: SetStateAction<S>) => {
    const next = typeof action === 'function' ? (action as (prev: S) => S)(slot.state) : action
    if (Object.is(next, slot.state)) return
    slot.state = next
    {
    let dirtyFiber: Fiber | null = fiber
    while (dirtyFiber) {
      dirtyFiber.dirty = true
      dirtyFiber = dirtyFiber.parent
    }
  }
    schedule(root)
  }
  return [slot.state, set]
}

export function useReducer<S, A>(reducer: (s: S, a: A) => S, initial: S, init?: (i: S) => S): [S, Dispatch<A>] {
  const fiber = currentFiber!
  const slot = hookSlot()
  if (!('state' in slot)) slot.state = init ? init(initial) : initial
  const root = fiber.root!
  const dispatch = (action: A) => {
    const next = reducer(slot.state, action)
    if (Object.is(next, slot.state)) return
    slot.state = next
    {
    let dirtyFiber: Fiber | null = fiber
    while (dirtyFiber) {
      dirtyFiber.dirty = true
      dirtyFiber = dirtyFiber.parent
    }
  }
    schedule(root)
  }
  return [slot.state, dispatch]
}

export function useRef<T>(initial: T): { current: T } {
  const slot = hookSlot()
  if (!slot.ref) slot.ref = { current: initial }
  return slot.ref as { current: T }
}

function depsChanged(prev: DependencyList | undefined, next: DependencyList | undefined) {
  if (!next || !prev) return true
  if (prev.length !== next.length) return true
  return next.some((d, i) => !Object.is(d, prev[i]))
}

export function useMemo<T>(factory: () => T, deps?: DependencyList): T {
  const slot = hookSlot()
  if (!('memo' in slot) || depsChanged(slot.deps, deps)) {
    slot.memo = factory()
    slot.deps = deps
  }
  return slot.memo
}

export function useCallback<T extends (...args: any[]) => any>(fn: T, deps?: DependencyList): T {
  return useMemo(() => fn, deps)
}

export function useEffect(effect: EffectCallback, deps?: DependencyList) {
  const fiber = currentFiber!
  const slot = hookSlot()
  slot.kind = 'passive'
  if (!fiber.mounted || depsChanged(slot.deps, deps) || deps === undefined) {
    slot.effect = effect
    slot.deps = deps
    fiber.passive.push(slot)
  }
}

export function useLayoutEffect(effect: EffectCallback, deps?: DependencyList) {
  const fiber = currentFiber!
  const slot = hookSlot()
  slot.kind = 'layout'
  if (!fiber.mounted || depsChanged(slot.deps, deps) || deps === undefined) {
    slot.effect = effect
    slot.deps = deps
    fiber.layout.push(slot)
  }
}

export function useId(): string {
  const slot = hookSlot()
  if (!slot.id) slot.id = ':r' + (idCounter++).toString(36) + ':'
  return slot.id
}

export function useSyncExternalStore<T>(subscribe: (onStoreChange: () => void) => () => void, getSnapshot: () => T, getServerSnapshot?: () => T): T {
  const fiber = currentFiber!
  const slot = hookSlot()
  const snap = getSnapshot()
  slot.state = snap
  const root = fiber.root
  if (root && !slot.storeUnsub) {
    slot.kind = 'store'
    slot.effect = () => {
      const check = () => {
        const next = getSnapshot()
        if (!Object.is(next, slot.state)) {
          slot.state = next
          {
    let dirtyFiber: Fiber | null = fiber
    while (dirtyFiber) {
      dirtyFiber.dirty = true
      dirtyFiber = dirtyFiber.parent
    }
  }
          schedule(root)
        }
      }
      const unsub = subscribe(check)
      check()
      return unsub
    }
    fiber.passive.push(slot)
  }
  if (!root && getServerSnapshot) return getServerSnapshot()
  return snap
}

function isElement(v: any): v is ReactElement {
  return v != null && typeof v === 'object' && 'type' in v && 'props' in v
}

function flatten(node: any, out: any[]) {
  if (node == null || typeof node === 'boolean') return
  if (Array.isArray(node)) {
    for (const n of node) flatten(n, out)
    return
  }
  if (isElement(node) && node.type === Fragment) {
    flatten(node.props.children, out)
    return
  }
  out.push(node)
}

function childList(children: any): any[] {
  const out: any[] = []
  flatten(children, out)
  return out
}

const SVG_NS = 'http://www.w3.org/2000/svg'
const svgTags = new Set(['svg', 'path', 'circle', 'rect', 'line', 'polyline', 'polygon', 'g', 'defs', 'clipPath', 'ellipse', 'text', 'tspan', 'use', 'symbol', 'mask', 'linearGradient', 'radialGradient', 'stop', 'pattern', 'foreignObject'])

const unitless = new Set(['opacity', 'zIndex', 'flex', 'flexGrow', 'flexShrink', 'fontWeight', 'lineHeight', 'order', 'zoom', 'fillOpacity', 'strokeOpacity', 'strokeWidth', 'gridColumn', 'gridRow'])

function cssName(name: string) {
  return name.replace(/[A-Z]/g, (m) => '-' + m.toLowerCase())
}

function setStyle(el: HTMLElement | SVGElement, style: any) {
  const s = (el as HTMLElement).style
  if (!s) return
  if (typeof style === 'string') {
    el.setAttribute('style', style)
    return
  }
  const prev = (el as any).__hsStyle || {}
  for (const k of Object.keys(prev)) {
    if (!style || !(k in style)) s.removeProperty(cssName(k))
  }
  const next: any = {}
  if (style) {
    for (const [k, v] of Object.entries(style)) {
      if (v == null || v === false) continue
      const val = typeof v === 'number' && v !== 0 && !unitless.has(k) ? v + 'px' : String(v)
      s.setProperty(cssName(k), val)
      next[k] = v
    }
  }
  ;(el as any).__hsStyle = next
}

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
  stopColor: 'stop-color',
  stopOpacity: 'stop-opacity',
  textAnchor: 'text-anchor',
  fontSize: 'font-size',
  fontFamily: 'font-family',
  fontWeight: 'font-weight',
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
  acceptCharset: 'accept-charset',
  httpEquiv: 'http-equiv',
}

const boolAttrs = new Set(['disabled', 'checked', 'selected', 'multiple', 'readOnly', 'required', 'hidden', 'open', 'muted', 'loop', 'controls', 'autoFocus', 'default', 'reversed', 'async', 'defer', 'noValidate', 'playsInline'])

function eventName(prop: string, tag: string): string | null {
  if (!prop.startsWith('on') || prop.length < 3 || prop[2] !== prop[2].toUpperCase()) return null
  const raw = prop.slice(2)
  const lower = raw.toLowerCase()
  if (lower === 'change' && (tag === 'input' || tag === 'textarea')) return 'input'
  if (lower === 'doubleclick') return 'dblclick'
  return lower
}

function applyProp(el: Element, name: string, value: any, _prev: any, tag: string) {
  if (name === 'children' || name === 'key' || name === 'ref' || name === 'dangerouslySetInnerHTML') return
  if (name === 'style') {
    setStyle(el as HTMLElement, value)
    return
  }
  const ev = eventName(name, tag)
  if (ev) {
    const store = (el as any).__hsEvents || ((el as any).__hsEvents = {})
    if (!store[ev]) {
      el.addEventListener(ev, (event) => {
        const handler = store[ev]
        if (typeof handler === 'function') handler(event)
      })
    }
    store[ev] = value
    return
  }
  if (name === 'value' && (tag === 'input' || tag === 'textarea' || tag === 'select')) {
    const next = value == null ? '' : String(value)
    if ((el as HTMLInputElement).value !== next) (el as HTMLInputElement).value = next
    return
  }
  if (name === 'checked' && tag === 'input') {
    ;(el as HTMLInputElement).checked = !!value
    return
  }
  const attr = attrMap[name] || name
  if (value == null || value === false) {
    el.removeAttribute(attr)
    return
  }
  if (value === true && boolAttrs.has(name)) {
    el.setAttribute(attr, '')
    return
  }
  el.setAttribute(attr, String(value))
}

function updateProps(el: Element, props: any, prevProps: any, tag: string) {
  const prev = prevProps || {}
  for (const name of Object.keys(prev)) {
    if (name in props) continue
    if (name === 'children' || name === 'ref' || name === 'key') continue
    const ev = eventName(name, tag)
    if (ev && (el as any).__hsEvents) (el as any).__hsEvents[ev] = null
    else if (name === 'style') setStyle(el as HTMLElement, null)
    else if (name === 'dangerouslySetInnerHTML') el.innerHTML = ''
    else el.removeAttribute(attrMap[name] || name)
  }
  for (const name of Object.keys(props)) applyProp(el, name, props[name], prev[name], tag)
  if (props.dangerouslySetInnerHTML) {
    const html = props.dangerouslySetInnerHTML.__html ?? ''
    if (!prev.dangerouslySetInnerHTML || prev.dangerouslySetInnerHTML.__html !== html) el.innerHTML = html
  }
}

function attachRef(ref: any, node: any) {
  if (!ref) return
  if (typeof ref === 'function') ref(node)
  else ref.current = node
}

function detachRef(ref: any) {
  if (!ref) return
  if (typeof ref === 'function') ref(null)
  else ref.current = null
}

function createFiber(vnode: any, parent: Fiber | null, root: RootState): Fiber {
  return {
    vnode,
    type: isElement(vnode) ? vnode.type : typeof vnode,
    parent,
    dom: null,
    nodes: [],
    children: [],
    hooks: [],
    hookIndex: 0,
    mounted: false,
    layout: [],
    passive: [],
    ref: null,
    portalHost: null,
    root,
  }
}

function removeNodes(nodes: Node[]) {
  for (const n of nodes) n.parentNode?.removeChild(n)
}

function unmountFiber(fiber: Fiber) {
  for (const child of fiber.children) unmountFiber(child)
  for (const slot of fiber.hooks) {
    if (slot.cleanup) {
      slot.cleanup()
      slot.cleanup = undefined
    }
  }
  if (fiber.ref) detachRef(fiber.ref)
  if ((fiber as any).isPortal) {
    removeNodes(fiber.nodes)
  } else if (fiber.dom && fiber.parent && (fiber.dom.nodeType === 1 || fiber.dom.nodeType === 3)) {
    // removed by parent node list if host; text/host remove self if still attached and parent is host
  }
  if (fiber.dom && (typeof fiber.type === 'string' || fiber.type === 'text')) {
    fiber.dom.parentNode?.removeChild(fiber.dom)
  }
}

function subtreeDirty(fiber: Fiber): boolean {
  if (fiber.dirty) return true
  return fiber.children.some(subtreeDirty)
}

function renderComponent(fiber: Fiber, parentDom: Node, before: Node | null) {
  let type = fiber.vnode.type
  if (type && type.$$kind === MEMO) {
    type = type.type
  }
  fiber.dirty = false
  const props = fiber.vnode.props || {}
  if (type && type.$$context) {
    fiber.contextValue = props.value
    fiber.type = type
  }
  const prevFiber = currentFiber
  const prevHook = hookIndex
  currentFiber = fiber
  hookIndex = 0
  fiber.layout = []
  fiber.passive = []
  let rendered: any
  try {
    rendered = type(props)
  } finally {
    currentFiber = prevFiber
    hookIndex = prevHook
  }
  fiber.mounted = true
  reconcileChildren(fiber, childList(rendered), parentDom, before)
  fiber.nodes = fiber.children.flatMap((c) => c.nodes)
}

function sameType(fiber: Fiber, vnode: any) {
  if (!isElement(vnode)) return fiber.type === 'text' && (typeof vnode === 'string' || typeof vnode === 'number')
  if (fiber.vnode && (fiber.vnode.type as any)?.$$portal && (vnode.type as any)?.$$portal) {
    return fiber.vnode.props.container === vnode.props.container
  }
  return fiber.vnode && isElement(fiber.vnode) && fiber.vnode.type === vnode.type
}

function mountVNode(vnode: any, parent: Fiber | null, root: RootState, parentDom: Node, before: Node | null): Fiber {
  const fiber = createFiber(vnode, parent, root)
  if (typeof vnode === 'string' || typeof vnode === 'number') {
    const text = document.createTextNode(String(vnode))
    fiber.type = 'text'
    fiber.dom = text
    fiber.nodes = [text]
    parentDom.insertBefore(text, before && before.parentNode === parentDom ? before : null)
    return fiber
  }
  const type = vnode.type
  if (type && (type as any).$$portal) {
    ;(fiber as any).isPortal = true
    fiber.portalHost = vnode.props.container
    reconcileChildren(fiber, childList(vnode.props.children), fiber.portalHost!, null)
    fiber.nodes = []
    return fiber
  }
  if (typeof type === 'string') {
    const svg = svgTags.has(type) || (parentDom as Element).namespaceURI === SVG_NS
    const el = svg && type !== 'foreignObject' ? document.createElementNS(SVG_NS, type) : document.createElement(type)
    fiber.dom = el
    fiber.nodes = [el]
    updateProps(el, vnode.props || {}, {}, type)
    if (!vnode.props?.dangerouslySetInnerHTML) {
      reconcileChildren(fiber, childList(vnode.props?.children), el, null)
    }
    if (type === 'select' && vnode.props?.value != null) {
      ;(el as HTMLSelectElement).value = String(vnode.props.value)
    }
    parentDom.insertBefore(el, before && before.parentNode === parentDom ? before : null)
    fiber.ref = vnode.props?.ref ?? null
    if (fiber.ref) attachRef(fiber.ref, el)
    return fiber
  }
  renderComponent(fiber, parentDom, before)
  return fiber
}

function updateVNode(fiber: Fiber, vnode: any, parentDom: Node, before: Node | null) {
  const prev = fiber.vnode
  fiber.vnode = vnode
  if (fiber.type === 'text') {
    const text = String(vnode)
    if (fiber.dom && fiber.dom.nodeValue !== text) fiber.dom.nodeValue = text
    fiber.nodes = fiber.dom ? [fiber.dom] : []
    return
  }
  if ((fiber as any).isPortal) {
    fiber.portalHost = vnode.props.container
    reconcileChildren(fiber, childList(vnode.props.children), fiber.portalHost!, null)
    fiber.nodes = []
    return
  }
  if (typeof fiber.vnode.type === 'string') {
    const el = fiber.dom as Element
    updateProps(el, vnode.props || {}, prev.props || {}, fiber.vnode.type)
    if (!vnode.props?.dangerouslySetInnerHTML) reconcileChildren(fiber, childList(vnode.props?.children), el, null)
    if (fiber.vnode.type === 'select' && vnode.props?.value != null) {
      ;(el as HTMLSelectElement).value = String(vnode.props.value)
    }
    const nextRef = vnode.props?.ref ?? null
    if (fiber.ref !== nextRef) {
      if (fiber.ref) detachRef(fiber.ref)
      fiber.ref = nextRef
      if (nextRef) attachRef(nextRef, el)
    }
    fiber.nodes = [el]
    return
  }
  let type = vnode.type
  let compare: ((a: any, b: any) => boolean) | undefined
  if (type && type.$$kind === MEMO) {
    compare = type.compare
  }
  if (compare || (type && type.$$kind === MEMO)) {
    const eq = compare || shallowEqual
    if (eq(prev.props, vnode.props) && !subtreeDirty(fiber)) {
      fiber.nodes = fiber.children.flatMap((c) => c.nodes)
      return
    }
  }
  renderComponent(fiber, parentDom, before)
}

function shallowEqual(a: any, b: any) {
  if (Object.is(a, b)) return true
  if (!a || !b) return false
  const ak = Object.keys(a)
  const bk = Object.keys(b)
  if (ak.length !== bk.length) return false
  return ak.every((k) => Object.is(a[k], b[k]))
}

function reconcileChildren(parent: Fiber, next: any[], parentDom: Node, before: Node | null) {
  const old = parent.children
  const used = new Set<Fiber>()
  const result: Fiber[] = []
  const keyed = new Map<string, Fiber>()
  old.forEach((f, i) => {
    const key = isElement(f.vnode) ? f.vnode.key : null
    keyed.set(key == null ? 'i:' + i : 'k:' + key, f)
  })
  const plan: Array<{ vnode: any; existing: Fiber | null }> = []
  next.forEach((vnode, i) => {
    const key = isElement(vnode) ? vnode.key : null
    const mapKey = key == null ? 'i:' + i : 'k:' + key
    const existing = keyed.get(mapKey)
    if (existing && !used.has(existing) && sameType(existing, vnode)) {
      used.add(existing)
      plan.push({ vnode, existing })
    } else {
      plan.push({ vnode, existing: null })
    }
  })
  for (const f of old) {
    if (!used.has(f)) unmountFiber(f)
  }
  // Update from the end so each child knows the DOM node that follows it.
  const built: Fiber[] = new Array(plan.length)
  let follow: Node | null = before && before.parentNode === parentDom ? before : null
  for (let i = plan.length - 1; i >= 0; i--) {
    const item = plan[i]
    const fiber = item.existing
      ? (updateVNode(item.existing, item.vnode, parentDom, follow), item.existing)
      : mountVNode(item.vnode, parent, parent.root!, parentDom, follow)
    built[i] = fiber
    if (fiber.nodes.length) follow = fiber.nodes[0]
  }
  result.push(...built)
  parent.children = result
  // Place nodes in order, stopping before the sibling that follows this parent.
  // A component re-render must not move its nodes to the end of a parent that
  // also holds sibling nodes; doing that detaches the node under the pointer
  // and the browser drops the click (left-rail buttons).
  const ordered = result.flatMap((c) => c.nodes)
  let anchor: Node | null = before && before.parentNode === parentDom ? before : null
  for (let i = ordered.length - 1; i >= 0; i--) {
    const node = ordered[i]
    if (node === anchor) {
      anchor = node
      continue
    }
    if (node.parentNode !== parentDom || node.nextSibling !== anchor) {
      parentDom.insertBefore(node, anchor && anchor.parentNode === parentDom ? anchor : null)
    }
    anchor = node
  }
}

function collectEffects(fiber: Fiber, layout: Hook[], passive: Hook[]) {
  for (const c of fiber.children) collectEffects(c, layout, passive)
  layout.push(...fiber.layout)
  passive.push(...fiber.passive)
  fiber.layout = []
  fiber.passive = []
}

function runEffects(list: Hook[]) {
  for (const slot of list) {
    if (slot.cleanup) slot.cleanup()
    const cleanup = slot.effect ? slot.effect() : undefined
    slot.cleanup = typeof cleanup === 'function' ? cleanup : undefined
    slot.effect = undefined
  }
}

function renderRoot(root: RootState) {
  if (!root.fiber) return
    const kids = root.fiber.children.map((c) => c.vnode)
  reconcileChildren(root.fiber, kids, root.container, null)
  const layout: Hook[] = []
  const passive: Hook[] = []
  collectEffects(root.fiber, layout, passive)
  runEffects(layout)
    queueMicrotask(() => runEffects(passive))
}

export function mountRoot(container: Element, element: any) {
  let root = roots.get(container)
  if (!root) {
    root = { container, fiber: null, scheduled: false, rendering: false }
    roots.set(container, root)
  }
  if (!root.fiber) {
    const holder = createFiber({ type: 'root', props: {}, key: null }, null, root)
    holder.dom = container
    root.fiber = holder
    reconcileChildren(holder, childList(element), container, null)
  } else {
    reconcileChildren(root.fiber, childList(element), container, null)
  }
  const layout: Hook[] = []
  const passive: Hook[] = []
  collectEffects(root.fiber, layout, passive)
  runEffects(layout)
  queueMicrotask(() => runEffects(passive))
}

export function unmountRoot(container: Element) {
  const root = roots.get(container)
  if (!root || !root.fiber) return
  for (const c of root.fiber.children) unmountFiber(c)
  root.fiber = null
  container.textContent = ''
  roots.delete(container)
}

export function createPortalMarker(children: any, container: Element) {
  const type: any = function Portal() { return null }
  type.$$portal = true
  return { type, props: { children, container }, key: null }
}

const React = {
  Fragment,
  StrictMode,
  memo,
  createElement,
  createContext,
  useState,
  useEffect,
  useLayoutEffect,
  useMemo,
  useCallback,
  useRef,
  useReducer,
  useContext,
  useId,
  useSyncExternalStore,
}
export default React

export function beginServerRender() {
  const fiber = createFiber({ type: 'server', props: {}, key: null }, null, { container: null as any, fiber: null, scheduled: false, rendering: false })
  currentFiber = fiber
  hookIndex = 0
  return fiber
}
export function runServerContext<T>(fiber: Fiber, type: any, props: any, render: () => T): T {
  const parent = currentFiber || fiber
  const child: Fiber = createFiber({ type, props, key: null }, parent, fiber.root!)
  child.contextValue = props.value
  child.type = type
  const prev = currentFiber
  const prevHook = hookIndex
  currentFiber = child
  hookIndex = 0
  try {
    return render()
  } finally {
    currentFiber = prev
    hookIndex = prevHook
  }
}

export function runServerComponent(fiber: Fiber, type: any, props: any) {
  const parent = currentFiber || fiber
  const child: Fiber = createFiber({ type, props, key: null }, parent, fiber.root!)
  if (type && type.$$context) child.contextValue = props.value
  child.type = type
  const prev = currentFiber
  const prevHook = hookIndex
  currentFiber = child
  hookIndex = 0
  try {
    return type(props)
  } finally {
    currentFiber = prev
    hookIndex = prevHook
  }
}
