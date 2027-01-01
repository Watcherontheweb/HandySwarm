import { useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { api, BACKEND } from '../lib/api'
import { useT } from '../lib/i18n'
import { STORAGE_PREFIX } from '../lib/brand'
import { useStore } from '../store'
import { useNavigate } from '../lib/router'
import { MODEL_SETUP_EVENT, setTourModelStep, requestTourScan } from '../lib/modelSetupTour'
import {
  findTourTarget, placeTourCard, shouldStartTour, stageTour, tourModelNext, tourStepOpened, tourSteps, MODEL_TOUR_IDS,
  TOUR_RESTART, TOUR_END, type TourStep,
} from '../lib/featureTour'

interface Box { left: number; top: number; right: number; bottom: number }
interface Prefs { feature_tour?: string; tour_limited?: boolean }

function mockKey(me: string): string { return STORAGE_PREFIX + 'featureTour.' + me }

async function loadPrefs(me: string): Promise<Prefs> {
  if (BACKEND === 'go') return api.get<Prefs>('/users/@me/prefs')
  let status = ''
  try { status = localStorage.getItem(mockKey(me)) ?? '' } catch { /* storage unavailable */ }
  return { feature_tour: status }
}

async function savePrefs(me: string, status: 'completed' | 'skipped'): Promise<void> {
  if (BACKEND === 'go') { await api.put('/users/@me/prefs', { feature_tour: status }); return }
  try { localStorage.setItem(mockKey(me), status) } catch { /* storage unavailable */ }
}

export default function FeatureTour() {
  const ready = useStore((s) => s.ready)
  const meId = useStore((s) => s.meId)
  if (!ready || !meId) return null
  return <UserTour key={meId} me={meId} />
}

function UserTour({ me }: { me: string }) {
  const t = useT()
  const goPath = useNavigate()
  const chatOnly = useStore((s) => s.chatAccess.chatOnly)
  const user = useStore((s) => s.users[me])
  const [active, setActive] = useState(false)
  const [steps, setSteps] = useState<TourStep[]>([])
  const [skipped, setSkipped] = useState<string[]>([])
  const [index, setIndex] = useState(0)
  const [direction, setDirection] = useState<1 | -1>(1)
  const [run, setRun] = useState(0)
  const [box, setBox] = useState<Box | null>(null)
  const [overviewSetup, setOverviewSetup] = useState(false)
  const [viewport, setViewport] = useState({ w: window.innerWidth, h: window.innerHeight })
  const [cardSize, setCardSize] = useState({ w: 320, h: 190 })
  const card = useRef<HTMLDivElement>(null)
  const target = useRef<HTMLElement | null>(null)
  const botPath = useRef<string>('/bots')
  const serverLimited = useRef(false)
  const pending = useRef(0)
  const history = useRef<number[]>([])
  const cardMove = useRef<() => void>(() => {})
  const cardJump = useRef<(id: string) => void>(() => {})
  const goRef = useRef(goPath)
  goRef.current = goPath
  const finished = useRef(false)
  const step = active ? steps[index] : undefined
  const localLimited = chatOnly || !!user?.is_minor || user?.account_profile === 'kid'

  const begin = (limited: boolean) => {
    serverLimited.current = limited
    setSteps(tourSteps(limited))
    setSkipped([])
    history.current = []
    setIndex(0)
    setDirection(1)
    setBox(null)
    finished.current = false
    setRun((n) => n + 1)
    setActive(true)
  }
  const beginRef = useRef(begin)
  beginRef.current = begin

  useEffect(() => {
    let alive = true
    const timer = window.setTimeout(() => {
      void loadPrefs(me).then((p) => {
        if (!alive) return
        serverLimited.current = !!p.tour_limited
        if (shouldStartTour(p)) beginRef.current(localLimited || !!p.tour_limited)
      }).catch(() => { /* Do not interrupt the user if preferences cannot be loaded. */ })
    }, 500)
    const restart = () => {
      window.clearTimeout(timer)
      beginRef.current(localLimited || serverLimited.current)
      stageTour({ closeAll: true, launcher: false })
    }
    window.addEventListener(TOUR_RESTART, restart)
    return () => { alive = false; window.clearTimeout(timer); window.removeEventListener(TOUR_RESTART, restart) }
    // The tour is keyed by user; changing preferences during a session should not restart it.
  }, [me])

  const finish = (status: 'completed' | 'skipped') => {
    if (finished.current) return
    finished.current = true
    setActive(false)
    setBox(null)
    setTourModelStep('')
    window.dispatchEvent(new Event(TOUR_END))
    void savePrefs(me, status).catch(() => {
      useStore.getState().pushToast(t('Could not save the tour status. The tour may appear again next time.'))
    })
  }

  const live = useRef({ finish, steps, index, skipped, direction, step })
  live.current = { finish, steps, index, skipped, direction, step }

  const enter = (n: number, dir: 1 | -1) => {
    // Update immediately so two quick events cannot act on the same step.
    live.current.index = n
    live.current.direction = dir
    live.current.step = live.current.steps[n]
    setDirection(dir)
    setIndex(n)
    setRun((v) => v + 1)
  }

  const setSkippedSteps = (ids: string[]) => {
    live.current.skipped = ids
    setSkipped(ids)
  }

  const move = (dir: 1 | -1, automatic = false) => {
    const l = live.current
    let n = l.index + dir
    if (dir === -1) {
      if (history.current.length > 0) n = history.current.pop()!
      else {
        while (n >= 0 && l.skipped.includes(l.steps[n].id)) n--
      }
      if (n < 0) return
      if (l.steps[n].id === 'model-choice') {
        setSkippedSteps(l.skipped.filter((id) => !MODEL_TOUR_IDS.includes(id)))
      }
      enter(n, -1)
      return
    }
    if (n >= l.steps.length) { l.finish('completed'); return }
    if (!automatic) history.current.push(l.index)
    // If the user moves forward linearly, bypass steps from the other model setup branch.
    while (n < l.steps.length && l.skipped.includes(l.steps[n].id) && MODEL_TOUR_IDS.includes(l.steps[n].id)) n++
    if (n >= l.steps.length) { l.finish('completed'); return }
    enter(n, 1)
  }
  const moveRef = useRef(move)
  moveRef.current = move

  const jump = (id: string) => {
    const l = live.current
    const n = l.steps.findIndex((s) => s.id === id)
    if (n < 0 || !l.step) return
    const current = l.index
    if (n === current) return
    history.current.push(current)
    if (id === 'model-new' || id === 'model-existing' || id === 'bots' || id === 'model-test' || id === 'model-start') {
      let skip = l.skipped.filter((s) => s !== id)
      if (MODEL_TOUR_IDS.includes(l.steps[current].id)) {
        for (let i = Math.min(current, n); i < n; i++) {
          const s = l.steps[i].id
          if (i !== current && MODEL_TOUR_IDS.includes(s) && !skip.includes(s)) {
            // Mark only steps that the user has not visited in this branch.
            if (!history.current.some((h) => l.steps[h]?.id === s)) skip = [...skip, s]
          }
        }
        // Remove the unused alternative from the displayed count.
        const unused = id === 'model-new' && l.steps[current].id === 'model-choice' ? ['model-existing']
          : id === 'model-test' && l.steps[current].id === 'model-existing' ? ['model-new', 'model-start'] : []
        for (const s of unused) if (!skip.includes(s)) skip.push(s)
      }
      setSkippedSteps(skip)
    }
    enter(n, 1)
  }
  const jumpRef = useRef(jump)
  jumpRef.current = jump

  useEffect(() => () => setTourModelStep(''), [])

  useEffect(() => {
    if (!step) return
    pending.current = 0
    target.current = null
    setBox(null)

    const onModels = step.kind === 'model'
    if (!step.id.startsWith('overview')) {
      document.querySelector<HTMLElement>('[data-drawer-close]')?.click()
    }
    // Keep an opened menu visible while explaining it.
    if (!step.keepMenu) stageTour({ closeAll: true, launcher: step.prepare === 'launcher' })

    let destination = step.open
    if (step.page === 'bots') destination = '/bots'
    else if (step.page === 'bot') destination = botPath.current
    else if (step.page === 'routing') destination = '/routing'
    else if (step.page === 'swarm') destination = window.location.pathname === '/swarm' ? undefined : '/swarm'
    if (destination && window.location.pathname !== destination) goRef.current(destination)
    setTourModelStep(onModels ? step.id : '')

    const started = Date.now()
    let missingSince = started
    let scrolled = false
    let scrollTries = 0
    let lastView = ''
    let userScrolled = false
    let moved = false

    const next = (dir: 1 | -1, automatic = false) => {
      if (moved) return
      moved = true
      moveRef.current(dir, automatic)
    }
    cardMove.current = () => next(1)
    const skipMissing = () => {
      const id = step.id
      setSkippedSteps(Array.from(new Set([...live.current.skipped, id])))
      if (live.current.direction === -1) {
        next(-1)
      } else {
        next(1, true)
      }
    }

    const tick = () => {
      if (moved) return
      const now = Date.now()
      setViewport((v) => v.w === window.innerWidth && v.h === window.innerHeight ? v : { w: window.innerWidth, h: window.innerHeight })
      if (card.current) {
        const el = card.current.getBoundingClientRect()
        if (el.width && el.height) setCardSize((s) => s.w === el.width && s.h === el.height ? s : { w: el.width, h: el.height })
      }
      if (step.kind === 'final') { setBox(null); return }

      if (pending.current) {
        const path = window.location.pathname
        const opened = tourStepOpened(step, path, (sel) => !!document.querySelector(sel))
        if (opened || now - pending.current >= 800) {
          if (!opened && step.path && !step.path.endsWith('/') && path !== step.path) goRef.current(step.path)
          if (step.id === 'bot-card' && path.startsWith('/bots/')) botPath.current = path
          next(1)
        }
        return
      }

      const el = step.target ? findTourTarget(step.target) : null
      const emptyOverview = step.id === 'overview' && !!el?.hasAttribute('data-overview-setup')
      setOverviewSetup(emptyOverview)
      if ((step.id === 'overview-computer' || step.id === 'overview-details') && findTourTarget('[data-overview-setup]')) {
        skipMissing()
        return
      }
      const wrongChat = step.id === 'chat-info' && !window.location.pathname.startsWith('/channels/@me/')
      target.current = wrongChat ? null : el
      if (!el || wrongChat) {
        setBox(null)
        const wait = step.id === 'overview' || onModels ? 3000 : step.page || step.open ? 2000 : 1200
        if (now - missingSince > wait) {
          if (step.optional) {
            // Without a bot, the following bot details and chat steps cannot be shown.
            if (step.id === 'bot-card' && live.current.direction === 1) {
              const bots = Object.values(useStore.getState().users).some((u) => u.account_type === 'agent' && !u.agent?.archived)
              const nextIndex = live.current.steps.findIndex((s) => s.id === 'workspaces')
              if (!bots && nextIndex >= 0) {
                moved = true
                setSkippedSteps(Array.from(new Set([...live.current.skipped, 'bot-card', 'bot-chat', 'chat-info'])))
                enter(nextIndex, 1)
                return
              }
            }
            skipMissing()
          }
          // Other steps remain visible with a way to continue.
        }
        return
      }
      const rect = el.getBoundingClientRect()
      const action = el.querySelector<HTMLElement>('[data-model-scan]')
      const actionRect = action?.getBoundingClientRect()
      const actionHidden = !!actionRect && (actionRect.bottom > window.innerHeight - 4 || actionRect.top < 0)
      const viewKey = window.innerWidth + 'x' + window.innerHeight
      if (viewKey !== lastView) { lastView = viewKey; scrollTries = 0; userScrolled = false }
      const offscreen = rect.bottom <= 0 || rect.top >= window.innerHeight || (rect.bottom > window.innerHeight + 1 && rect.top > window.innerHeight * 0.5) || actionHidden
      if (!userScrolled && (!scrolled || (offscreen && scrollTries < 12))) {
        scrolled = true
        if (offscreen) scrollTries++
        (actionHidden && action ? action : el).scrollIntoView?.({ block: actionHidden ? 'center' : (rect.height > window.innerHeight * 0.6 || offscreen ? 'start' : 'nearest'), inline: 'nearest' })
      }
      missingSince = now
      const r = el.getBoundingClientRect()
      const b = {
        left: Math.max(0, r.left - 5),
        top: Math.max(0, r.top - 5),
        right: Math.min(window.innerWidth, r.right + 5),
        bottom: Math.min(window.innerHeight, r.bottom + 5),
      }
      if (b.right < b.left) b.right = b.left
      if (b.bottom < b.top) b.bottom = b.top
      setBox((old) => old && old.left === b.left && old.top === b.top && old.right === b.right && old.bottom === b.bottom ? old : b)
    }

    const block = (e: Event) => {
      e.preventDefault()
      e.stopPropagation()
      e.stopImmediatePropagation()
    }
    const extraDialog = (node: Node | null): HTMLElement | null => {
      if (!onModels || !(node instanceof Element)) return null
      return node.closest<HTMLElement>('[role="dialog"], [role="alertdialog"]')
    }
    const onClick = (e: MouseEvent) => {
      const node = e.target as Node | null
      if (node && (card.current?.contains(node) || (node instanceof Element && !!node.closest("[data-tour-card]")))) return
      const el = target.current
      if (step.id === 'overview' && node instanceof Element && el?.hasAttribute('data-overview-setup') && el.contains(node)) {
        const action = node.closest<HTMLElement>('[data-overview-action]')?.getAttribute('data-overview-action')
        if (action === 'scan' || action === 'setup') {
          block(e)
          if (!moved) {
            moved = true
            if (action === 'scan') requestTourScan()
            jumpRef.current(action === 'scan' ? 'model-existing' : 'model-new')
          }
        }
        return
      }
      if (onModels && node && ((el && el.contains(node)) || extraDialog(node))) return
      if (step.kind === 'info' || step.kind === 'final') { block(e); return }
      if (!el || !node || !el.contains(node) || pending.current || moved) { block(e); return }
      live.current.direction = 1
      setDirection(1)
      pending.current = Date.now()
      window.setTimeout(tick, 0)
    }
    const onKey = (e: KeyboardEvent) => {
      const node = e.target as Node | null
      if (node && (card.current?.contains(node) || (node instanceof Element && !!node.closest("[data-tour-card]")))) return
      if (onModels && node && ((target.current && target.current.contains(node)) || extraDialog(node))) return
      if (e.key === 'Escape') { e.stopPropagation(); e.stopImmediatePropagation(); return }
      if ((e.key === 'Enter' || e.key === ' ') && (step.kind || !target.current || !node || !target.current.contains(node))) block(e)
      else if (e.key !== 'Tab' && e.key !== 'Shift' && e.key !== 'Enter' && e.key !== ' ') {
        e.stopPropagation()
        e.stopImmediatePropagation()
      }
    }
    const onModel = (e: Event) => {
      if (moved || !onModels) return
      const id = tourModelNext(step.id, (e as CustomEvent<string>).detail)
      if (!id || id === step.id) return
      moved = true
      jumpRef.current(id)
    }
    cardJump.current = (id: string) => {
      if (moved) return
      moved = true
      jumpRef.current(id)
    }

    const timer = window.setInterval(tick, 100)
    const initial = window.setTimeout(tick, 0)
    const onWheel = () => { userScrolled = true }
    window.addEventListener('wheel', onWheel, { passive: true })
    window.addEventListener('click', onClick, true)
    window.addEventListener('keydown', onKey, true)
    window.addEventListener('contextmenu', blockOtherContext, true)
    window.addEventListener(MODEL_SETUP_EVENT, onModel)
    function blockOtherContext(e: Event) {
      const node = e.target as Node | null
      if (node && (card.current?.contains(node) || (node instanceof Element && !!node.closest("[data-tour-card]")))) return
      if (onModels && node && target.current?.contains(node)) return
      block(e)
    }
    return () => {
      moved = true
      window.clearInterval(timer)
      window.clearTimeout(initial)
      window.removeEventListener('wheel', onWheel)
      window.removeEventListener('click', onClick, true)
      window.removeEventListener('keydown', onKey, true)
      window.removeEventListener('contextmenu', blockOtherContext, true)
      window.removeEventListener(MODEL_SETUP_EVENT, onModel)
      target.current = null
    }
    // Each run represents entering one step.
  }, [active, run])

  if (!step) return null
  const visible = steps.filter((s) => !skipped.includes(s.id))
  const count = visible.findIndex((s) => s.id === step.id) + 1
  let pos = placeTourCard(box, cardSize.w, cardSize.h, viewport.w, viewport.h)
  if (step.kind === 'model' && box) {
    const p = placeTourCard(box, cardSize.w, cardSize.h, viewport.w, viewport.h)
    const overlaps = p.left < box.right && p.left + cardSize.w > box.left && p.top < box.bottom && p.top + cardSize.h > box.top
    pos = overlaps ? { left: Math.max(8, viewport.w - cardSize.w - 8), top: Math.max(8, viewport.h - cardSize.h - 8) } : p
  }
  // Let wheel and scrollbar gestures reach the page underneath; clicks are still blocked by the capture listener.
  const blocker = { position: 'fixed' as const, pointerEvents: 'none' as const }
  const previous = history.current.length > 0 || steps.slice(0, index).some((s) => !skipped.includes(s.id))
  const button = 'rounded-md border border-line bg-bg-0 px-3 py-1.5 text-xs font-semibold text-text-0 disabled:opacity-40'

  return createPortal(
    <div className="fixed inset-0" style={{ zIndex: 10000, pointerEvents: 'none' }} data-feature-tour={step.id}>
      {box ? (
        <>
          <div style={{ ...blocker, left: 0, top: 0, right: 0, height: box.top }} />
          <div style={{ ...blocker, left: 0, top: box.bottom, right: 0, bottom: 0 }} />
          <div style={{ ...blocker, left: 0, top: box.top, width: box.left, height: box.bottom - box.top }} />
          <div style={{ ...blocker, left: box.right, top: box.top, right: 0, height: box.bottom - box.top }} />
          <div aria-hidden className="fixed rounded-xl border-2 border-accent" style={{ left: box.left, top: box.top, width: box.right - box.left, height: box.bottom - box.top, boxShadow: '0 0 0 9999px rgba(0, 0, 0, 0.72)', pointerEvents: 'none' }} data-tour-spotlight />
        </>
      ) : <div className="fixed inset-0" style={{ background: 'rgba(0, 0, 0, 0.72)', pointerEvents: 'none' }} />}
      <div ref={card} role="dialog" aria-label={t('Feature tour')} aria-live="polite" className="fixed rounded-2xl border border-line bg-bg-1 p-4 text-text-0 shadow-2xl" style={{ left: pos.left, top: pos.top, width: 'min(320px, calc(100vw - 16px))', maxHeight: 'calc(100vh - 16px)', overflowY: 'auto', pointerEvents: 'auto' }} data-tour-card>
        <div className="mb-2 flex items-center justify-between gap-3">
          <span className="text-xs font-medium text-text-2" data-tour-count>{t('Step {n} of {total}', { n: count, total: visible.length })}</span>
          <button type="button" className="rounded-md px-2 py-1 text-xs font-medium text-text-1 hover:bg-bg-3" onClick={() => finish('skipped')} data-tour-skip>{t('Skip tour')}</button>
        </div>
        <h2 className="text-base font-semibold">{t(step.title)}</h2>
        <p className="mt-1 text-sm text-text-1">{t(step.id === 'overview' && overviewSetup ? 'This is Overview. Set up a model here to get started: scan this computer for running models and servers, or set up a new model and server.' : step.text)}</p>
        <div className="mt-3 flex flex-wrap justify-end gap-2">
          <button type="button" disabled={!previous} onClick={() => move(-1)} className={button} data-tour-back>{t('Back')}</button>
          {step.kind === 'model' && <button type="button" onClick={() => cardJump.current('bots')} className={button} data-tour-skip-model>{t('Skip model setup')}</button>}
          {!step.kind && !box && <button type="button" onClick={() => cardMove.current()} className={button} data-tour-continue>{t('Next')}</button>}
          {(step.kind === 'info') && <button type="button" onClick={() => cardMove.current()} className={button} data-tour-next>{t('Next')}</button>}
          {step.kind === 'final' && <button type="button" onClick={() => finish('completed')} className={button} data-tour-finish>{t('Finish tour')}</button>}
        </div>
      </div>
    </div>,
    document.body,
  )
}
