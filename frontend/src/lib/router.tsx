import { createContext, useContext, useEffect, useMemo, useState, type AnchorHTMLAttributes, type MouseEvent, type ReactNode } from 'react'

type LocationState = { pathname: string; search: string; hash: string }

const listeners = new Set<() => void>()

function current(): LocationState {
  return { pathname: window.location.pathname, search: window.location.search, hash: window.location.hash }
}

function notify() { listeners.forEach((l) => l()) }

function go(to: string, replace = false) {
  if (replace) window.history.replaceState(null, '', to)
  else window.history.pushState(null, '', to)
  notify()
}

const LocationContext = createContext<LocationState>({ pathname: '/', search: '', hash: '' })
const ParamsContext = createContext<Record<string, string>>({})

export function BrowserRouter({ children }: { children: ReactNode }) {
  const [loc, setLoc] = useState(current)
  useEffect(() => {
    const onPop = () => setLoc(current())
    const onNav = () => setLoc(current())
    window.addEventListener('popstate', onPop)
    listeners.add(onNav)
    return () => {
      window.removeEventListener('popstate', onPop)
      listeners.delete(onNav)
    }
  }, [])
  return <LocationContext.Provider value={loc}>{children}</LocationContext.Provider>
}

export function useLocation(): LocationState {
  return useContext(LocationContext)
}

export function useNavigate() {
  return (to: string, opts?: { replace?: boolean }) => go(to, !!opts?.replace)
}

export function useParams<T extends Record<string, string | undefined> = Record<string, string | undefined>>(): T {
  return useContext(ParamsContext) as T
}

function split(path: string): string[] {
  return path.split('/').filter(Boolean)
}

function matchPath(pattern: string, pathname: string): Record<string, string> | null {
  if (pattern === '*') return {}
  const p = split(pattern)
  const a = split(pathname)
  const params: Record<string, string> = {}
  let i = 0
  for (; i < p.length; i++) {
    const part = p[i]
    if (part === '*') return params
    if (part.endsWith('?')) {
      const name = part.slice(1, -1)
      if (i < a.length) params[name] = decodeURIComponent(a[i])
      continue
    }
    if (i >= a.length) return null
    if (part.startsWith(':')) {
      params[part.slice(1)] = decodeURIComponent(a[i])
      continue
    }
    if (part !== a[i]) return null
  }
  if (a.length !== p.length && !p.some((part) => part.endsWith('?'))) return null
  if (p.some((part) => part.endsWith('?')) && a.length > p.length) return null
  return params
}

export function useMatch(pattern: string): { params: Record<string, string> } | null {
  const loc = useLocation()
  const params = matchPath(pattern, loc.pathname)
  return params ? { params } : null
}

export function Routes({ children }: { children: ReactNode }) {
  const loc = useLocation()
  const items = Array.isArray(children) ? children : [children]
  for (const child of items) {
    if (!child || typeof child !== 'object' || !('props' in child)) continue
    const props = (child as { props: { path?: string; element?: ReactNode } }).props
    const params = matchPath(props.path ?? '*', loc.pathname)
    if (params) return <ParamsContext.Provider value={params}>{props.element}</ParamsContext.Provider>
  }
  return null
}

export function Route(_props: { path?: string; element?: ReactNode }) {
  return null
}

export function Navigate({ to, replace }: { to: string; replace?: boolean }) {
  useEffect(() => { go(to, !!replace) }, [to, replace])
  return null
}

type LinkProps = AnchorHTMLAttributes<HTMLAnchorElement> & { to: string; replace?: boolean }

export function Link({ to, replace, onClick, children, ...rest }: LinkProps) {
  const click = (e: MouseEvent<HTMLAnchorElement>) => {
    onClick?.(e)
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return
    e.preventDefault()
    go(to, !!replace)
  }
  return <a href={to} onClick={click} {...rest}>{children}</a>
}

export function NavLink({ to, className, children, ...rest }: Omit<LinkProps, 'className' | 'children'> & { className?: string | ((state: { isActive: boolean }) => string); children?: ReactNode | ((state: { isActive: boolean }) => ReactNode) }) {
  const loc = useLocation()
  const active = loc.pathname === to || loc.pathname.startsWith(to + '/')
  const cls = typeof className === 'function' ? className({ isActive: active }) : className
  return <Link to={to} {...rest} className={cls} aria-current={active ? 'page' : undefined}>{typeof children === 'function' ? children({ isActive: active }) : children}</Link>
}

export function useSearchParams(): [URLSearchParams] {
  const loc = useLocation()
  return useMemo(() => [new URLSearchParams(loc.search)], [loc.search])
}
